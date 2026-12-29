//go:build !standard

package securityevents

import (
	"context"
	"testing"
	"time"

	"rasadix/internal/eventlog"
)

func TestChainsLateEvidence(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	p := enabledStorePolicy(t, s, 1, "linux_auth")
	base := time.Now().UTC().Add(-time.Hour)
	event := func(id, n int, user string) Event {
		return linuxRecord(id, n, base.Add(time.Duration(n)*time.Second), user)
	}
	read := func() []ChainIncident {
		t.Helper()
		rows, err := s.Chains(ctx, base.Add(-time.Hour), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	acceptFindingEvents(t, s, p, 1, 1, event(eventlog.SSHAccepted, 10, "Ann"), event(eventlog.SSHFailed, 1, "Ann"), event(eventlog.SSHFailed, 2, "Ann"), event(eventlog.SSHFailed, 3, "Ann"), event(eventlog.SSHFailed, 4, "Ann"), event(eventlog.SSHFailed, 5, "Bob"), event(eventlog.SSHFailed, 11, "Ann"))
	if len(read()) != 0 {
		t.Fatal("unrelated attempts counted")
	}
	acceptFindingEvents(t, s, p, 1, 2, event(eventlog.SSHFailed, 6, "Ann"), event(eventlog.SudoAllowed, 12, "Ann"))
	id, err := s.CreateSource(ctx, "Firewall")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	e := ExternalEvent{ID: "b", Type: "network", Severity: "high", Message: "deny", EventFields: EventFields{Timestamp: base.Format(time.RFC3339), Action: "deny", SrcIP: "2001:db8::1"}}
	for range 2 {
		if _, err = s.AcceptExternal(ctx, key, e); err != nil {
			t.Fatal(err)
		}
	}
	rows := read()
	if len(rows) != 1 || len(rows[0].Steps) != 8 || rows[0].Steps[0].Source != "Firewall" || rows[0].Severity != "Критическая" {
		t.Fatalf("%+v", rows)
	}
}

func TestChainsExternalWindow(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	send := func(source string) func(string, string, string, time.Duration) {
		id, err := s.CreateSource(ctx, source)
		if err != nil {
			t.Fatal(err)
		}
		key, err := s.ChangeSourceKey(ctx, id, 1, true)
		if err != nil {
			t.Fatal(err)
		}
		return func(id, host, outcome string, offset time.Duration) {
			e := ExternalEvent{ID: id, Type: "auth", Message: "login", Severity: "medium", EventFields: EventFields{Action: "login", Outcome: outcome, Host: host, User: "Ann", SrcIP: "192.0.2.1", Timestamp: base.Add(offset).Format(time.RFC3339Nano)}}
			if _, err := s.AcceptExternal(ctx, key, e); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, b := send("VPN"), send("SSO")
	check := func(n int) {
		t.Helper()
		rows, err := s.Chains(ctx, base.Add(-time.Hour), time.Now())
		if err != nil || len(rows) != n {
			t.Fatal(rows, err)
		}
	}
	b("success", "HOST", "success", 0)
	b("second", "host", "success", time.Second)
	for _, id := range []string{"1", "2", "3", "4"} {
		a(id, "host", "failure", -time.Second)
	}
	a("old", "host", "failure", -10*time.Minute-2*time.Millisecond)
	a("other", "host2", "failure", -time.Minute)
	check(0)
	a("boundary", "host", "failure", -10*time.Minute)
	check(1)
	b("prior", "host", "success", -time.Millisecond)
	check(1)
	if _, err := s.db.Exec("DELETE FROM external_events WHERE external_id='boundary'"); err != nil {
		t.Fatal(err)
	}
	check(0)
}

func TestChainsWindows(t *testing.T) {
	s := openTestStore(t)
	p := enabledStorePolicy(t, s, 1, eventlog.WindowsExtended)
	base := time.Now().UTC().Add(-time.Hour)
	var events []Event
	for i := 1; i <= 6; i++ {
		e := failedEvent(uint64(i), base.Add(time.Duration(i)*time.Second), "192.0.2.1")
		e.Fields["TargetUserName"] = "Alice"
		if i == 6 {
			e.EventID = 4624
		}
		events = append(events, e)
	}
	acceptFindingEvents(t, s, p, 1, 1, events...)
	rows, err := s.Chains(context.Background(), base, time.Now())
	if err != nil || len(rows) != 1 || len(rows[0].Steps) != 6 {
		t.Fatal(rows, err)
	}
}
