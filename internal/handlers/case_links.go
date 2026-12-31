//go:build !standard

package handlers

import (
	"net/netip"
	"net/url"
	"rasadix/internal/securityevents"
	"strings"
)

type evidenceLink struct {
	Host, User, IP string
	Device         int64
}
type technique struct{ Tactic, ID, Name string }

func (t technique) Link() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(t.ID, ".", "/") + "/"
}
func (l evidenceLink) Search() string {
	q := url.Values{"tab": {"explorer"}, "hours": {"168"}}
	if l.Host != "" {
		q.Set("host", l.Host)
	}
	if l.User != "" {
		q.Set("user", l.User)
	}
	if l.IP != "" {
		q.Set("ip", l.IP)
	}
	return "/events?" + q.Encode()
}
func (d *casePage) link(l evidenceLink) {
	if l.User == "-" {
		l.User = ""
	}
	if _, err := netip.ParseAddr(l.IP); err != nil {
		l.IP = ""
	}
	if l.Host == "" && l.User == "" && l.IP == "" {
		return
	}
	if d.Links == nil {
		d.Links = map[evidenceLink]int{}
	}
	if _, ok := d.Links[l]; !ok {
		d.Nodes = append(d.Nodes, l)
	}
	d.Links[l]++
}
func (d *casePage) evidence(f securityevents.FindingDetails, host string) {
	for _, e := range f.Evidence {
		user := securityevents.AccountName(e)
		if user == "" || user == "-" {
			user = e.Fields["User"]
		}
		d.link(evidenceLink{Device: f.DeviceID, Host: host, IP: e.Fields["IpAddress"], User: user})
	}
	var t technique
	switch f.RuleID {
	case "failed_logons", "linux_ssh_failures":
		t = technique{"Доступ к учётным данным", "T1110", "Подбор паролей"}
	case "service_installed":
		t = technique{"Закрепление", "T1543.003", "Служба Windows"}
	case "linux_service":
		t = technique{"Закрепление", "T1543.002", "Служба systemd"}
	case "linux_user_created", "windows_user_created":
		t = technique{"Закрепление", "T1136", "Создание учётной записи"}
	default:
		return
	}
	if d.Matrix == nil {
		d.Matrix = map[string][]technique{}
	}
	for _, old := range d.Matrix[t.Tactic] {
		if old.ID == t.ID {
			return
		}
	}
	d.Matrix[t.Tactic] = append(d.Matrix[t.Tactic], t)
}
