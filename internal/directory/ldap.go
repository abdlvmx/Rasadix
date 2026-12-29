// Package directory reads a scoped directory over TLS. It never writes to LDAP.
package directory

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"rasadix/internal/config"
)

type Person struct {
	Key, Name, Login, Dept, Email, Phone, Title string
	Disabled                                    bool
}

func Valid(c config.Directory) bool {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "ldaps" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return false
	}
	_, err = ldap.ParseDN(c.Base)
	return err == nil && c.Base != "" && c.Bind != "" && c.Password != "" && (c.Kind == "ad" || c.Kind == "ldap")
}

func person(e *ldap.Entry, ad bool) Person {
	get := func(k string) string { return strings.TrimSpace(e.GetEqualFoldAttributeValue(k)) }
	p := Person{Name: get("displayName"), Email: get("mail"), Phone: get("telephoneNumber"), Title: get("title"), Dept: get("department")}
	if p.Name == "" {
		p.Name = get("cn")
	}
	if ad {
		if id := e.GetEqualFoldRawAttributeValue("objectGUID"); len(id) == 16 {
			p.Key = hex.EncodeToString(id)
		}
		p.Login = get("sAMAccountName")
		flag, err := strconv.Atoi(get("userAccountControl"))
		if err != nil {
			p.Key = ""
		}
		p.Disabled = flag&2 != 0
	} else {
		p.Key = get("entryUUID")
		p.Login = get("uid")
		p.Disabled = get("pwdAccountLockedTime") != "" || strings.EqualFold(get("nsAccountLock"), "true")
	}
	if p.Dept == "" {
		p.Dept = get("ou")
	}
	if p.Dept == "" {
		if dn, err := ldap.ParseDN(e.DN); err == nil {
			for _, r := range dn.RDNs {
				for _, a := range r.Attributes {
					if strings.EqualFold(a.Type, "ou") {
						p.Dept = a.Value
						return p
					}
				}
			}
		}
	}
	return p
}

func Read(ctx context.Context, c config.Directory) ([]Person, error) {
	if !Valid(c) {
		return nil, errors.New("Укажите LDAPS-сервер, базу поиска, логин и пароль.")
	}
	u, _ := url.Parse(c.URL)
	port := u.Port()
	if port == "" {
		port = "636"
	}
	dial := tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second}, Config: &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}}
	socket, err := dial.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, errors.New("Не удалось установить LDAPS-соединение. Проверьте адрес и доверие к сертификату.")
	}
	defer socket.Close()
	socket.SetDeadline(time.Now().Add(35 * time.Second))
	conn := ldap.NewConn(socket, true)
	conn.Start()
	defer conn.Close()
	conn.SetTimeout(10 * time.Second)
	if err = conn.Bind(c.Bind, c.Password); err != nil {
		return nil, errors.New("Не удалось войти в каталог. Проверьте служебную учётную запись.")
	}
	filter := "(objectClass=inetOrgPerson)"
	if c.Kind == "ad" {
		filter = "(&(objectCategory=person)(objectClass=user))"
	}
	page := ldap.NewControlPaging(500)
	req := ldap.NewSearchRequest(c.Base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 15, false, filter, []string{"displayName", "cn", "mail", "telephoneNumber", "title", "department", "ou", "objectGUID", "sAMAccountName", "userAccountControl", "entryUUID", "uid", "pwdAccountLockedTime", "nsAccountLock"}, []ldap.Control{page})
	var people []Person
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		res, err := conn.Search(req)
		if err != nil || len(res.Referrals) > 0 {
			return nil, errors.New("Каталог вернул неполный результат. Проверьте Base DN и права чтения.")
		}
		if len(people)+len(res.Entries) > 10000 {
			return nil, errors.New("Более 10 000 записей. Сузьте область поиска.")
		}
		for _, entry := range res.Entries {
			people = append(people, person(entry, c.Kind == "ad"))
		}
		next, _ := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if next == nil || len(next.Cookie) == 0 {
			return people, nil
		}
		page.SetCookie(next.Cookie)
	}
}
