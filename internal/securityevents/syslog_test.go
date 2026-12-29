//go:build !standard

package securityevents

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSyslogInputs(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	id, err := s.CreateSource(ctx, "firewall")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	dir := t.TempDir()
	write := func(name, typ string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cert := srv.TLS.Certificates[0]
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	crt := write("server.pem", "CERTIFICATE", cert.Certificate[0])
	priv := write("key.pem", "PRIVATE KEY", der)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	for i, proto := range []string{"udp", "tcp", "tls"} {
		c := SyslogInput{Transport: proto, Listen: "127.0.0.1:0", Peers: map[string]string{"127.0.0.1": key}}
		if proto == "tls" {
			c.Cert = crt
			c.KeyFile = priv
		}
		addr, stop, err := s.listenSyslog(c)
		if err != nil {
			t.Fatal(err)
		}
		var conn net.Conn
		if proto == "tls" {
			conn, err = tls.Dial("tcp", addr, &tls.Config{RootCAs: pool})
		} else {
			conn, err = net.Dial(proto, addr)
		}
		if err != nil {
			stop()
			t.Fatal(err)
		}
		msg := `<134>1 2026-01-02T03:04:05Z host app - - - CEF:0|Vendor|Firewall|1|42|Denied\|request|8|src=192.0.2.1 password=PRIVATE`
		if proto == "tcp" {
			msg = "<34>Oct 11 22:14:15 host sshd[1]: Example\r\n"
		}
		if proto == "tls" {
			msg = fmt.Sprintf("%d %s", len(msg), msg)
		}
		_, err = conn.Write([]byte(msg))
		conn.Close()
		if err != nil {
			stop()
			t.Fatal(err)
		}
		for n := 0; n < 100; n++ {
			_, rows, err := s.Sources(ctx)
			if err == nil && len(rows) == i+1 {
				e := rows[0]
				if proto != "tcp" && (e.Severity != "high" || !strings.Contains(e.Message, "Denied|request") || strings.Contains(e.Message, "PRIVATE")) {
					t.Error(e)
				}
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		stop()
		_, rows, err := s.Sources(ctx)
		if err != nil || len(rows) != i+1 {
			t.Fatal(proto, len(rows), err)
		}
	}
}

func TestSyslogRejectAndFrame(t *testing.T) {
	for _, raw := range []string{"<192>bad", "CEF:0|broken", "<34>one\n<34>two", "<7>CEF:0|a|b|1|id|bad|99|"} {
		if _, err := parseSyslog(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	r := bufio.NewReader(strings.NewReader("5 <1>ab<2>cd\r\n20000 x"))
	for _, want := range []string{"<1>ab", "<2>cd"} {
		b, err := readSyslogFrame(r)
		if err != nil || string(b) != want {
			t.Fatal(string(b), err)
		}
	}
	if _, err := readSyslogFrame(r); err == nil {
		t.Fatal("oversize frame")
	}
	s := openTestStore(t)
	ctx := context.Background()
	id, err := s.CreateSource(ctx, "allowed")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	addr, stop, err := s.listenSyslog(SyslogInput{Transport: "tcp", Listen: "127.0.0.1:0", Peers: map[string]string{"192.0.2.1": key}})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	fmt.Fprintln(conn, "<14>192.0.2.1 forged")
	_, err = conn.Read(make([]byte, 1))
	if n, ok := err.(net.Error); err == nil || ok && n.Timeout() {
		t.Fatal("unknown peer not disconnected")
	}
	_, rows, err := s.Sources(ctx)
	if err != nil || len(rows) != 0 {
		t.Fatal("unexpected message", err)
	}
}
