//go:build securityevents

package securityevents

import (
	"context"
	"database/sql"
	"errors"

	"path/filepath"
	"strings"
	"testing"
	"time"

	"rasadix/internal/eventlog"
)

func linuxRecord(id int, record int, stamp time.Time, name string) Event {
	spec, _ := eventlog.LinuxSpec(id)
	fields := map[string]string{"User": name}
	if spec.Channel == "SSH" {
		fields["IpAddress"] = "2001:db8::1"
	}
	if spec.Channel == "systemd" {
		fields = map[string]string{"Unit": name}
	}
	return Event{Version: 1, StreamID: strings.Repeat("c", 32), Channel: spec.Channel, Provider: spec.Provider, EventID: id, RecordID: uint64(record), TimeUTC: stamp, Fields: fields}
}

func TestLinuxSSHSequence(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	p := enabledStorePolicy(t, s, 1, "linux_auth")
	base := time.Now().UTC().Add(-time.Hour)
	event := func(id, n int, user string) Event {
		return linuxRecord(id, n, base.Add(time.Duration(n)*time.Second), user)
	}
	good := event(eventlog.SSHAccepted, 10, "Ann")
	good.Fields["IpAddress"] = "2001:0db8:0::1"
	bad := event(eventlog.SSHFailed, 6, "Ann")
	bad.Fields["IpAddress"] = "2001:db8::2"
	missing := event(eventlog.SSHFailed, 7, "Ann")
	delete(missing.Fields, "IpAddress")
	acceptFindingEvents(t, s, p, 1, 1, good, bad, missing, event(eventlog.SSHInvalid, 8, "Ann"), event(eventlog.SSHFailed, 9, "ann"))
	for i := 1; i <= 4; i++ {
		acceptFindingEvents(t, s, p, 1, int64(10+i), event(eventlog.SSHFailed, i, "Ann"))
	}
	if len(allFindings(t, s)) != 0 {
		t.Fatal("mixed identities, invalid-user notices or successes counted as failures")
	}
	b := acceptFindingEvents(t, s, p, 1, 15, event(eventlog.SSHFailed, 5, "Ann"))
	if err := s.AcceptBatch(ctx, 1, "personal-token", b); err != nil {
		t.Fatal(err)
	}
	acceptFindingEvents(t, s, p, 1, 16, event(eventlog.SSHAccepted, 11, "Ann"), event(eventlog.SSHFailed, 12, "Ann"))
	f := allFindings(t, s)
	if len(f) != 2 {
		t.Fatalf("expected series and success, got %+v", f)
	}
	for _, item := range f {
		d, err := s.Finding(ctx, item.ID)
		if err != nil || len(d.Evidence) != 6 || d.EventCount != 6 {
			t.Fatalf("unexpected evidence %+v %v", d, err)
		}
		if d.RuleID == "linux_ssh_success" && (d.Severity != "high" || d.LastEvent.UnixMilli() != good.TimeUTC.UnixMilli()) {
			t.Fatalf("post-login activity counted: %+v", d)
		}
		if err = s.UpdateFinding(ctx, item.ID, item.Revision, "closed", 0, "", "admin"); err != nil {
			t.Fatal(err)
		}
	}
	if a, err := s.PendingActions(ctx); err != nil || len(a) != 0 {
		t.Fatal("closed incident queued", a, err)
	}
	acceptFindingEvents(t, s, p, 1, 17, event(eventlog.SSHAccepted, 13, "Ann"))
	if len(allFindings(t, s)) != 2 {
		t.Fatal("reused closed evidence")
	}
}

func TestLinuxSSHIndependentThresholdAndExpiry(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	p := enabledStorePolicy(t, s, 1, "linux_auth")
	rule, _ := ruleDefinition("linux_ssh_success")
	rule.Threshold = 2
	rule.AutoTicket = false
	rule.Email = true
	if err := s.SetRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	if err := s.AddException(ctx, Exception{RuleID: "linux_ssh_failures", Scope: "ip", Value: "2001:0db8::1", Reason: "planned", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Add(-time.Hour)
	var events []Event
	for n, sec := range []int{0, 1, 302, 303, 304, 305, 306, 307} {
		id := eventlog.SSHFailed
		if n == 2 || n == 4 || n == 7 {
			id = eventlog.SSHAccepted
		}
		events = append(events, linuxRecord(id, n+1, base.Add(time.Duration(sec)*time.Second), "sam"))
	}
	acceptFindingEvents(t, s, p, 1, 1, events...)
	f := allFindings(t, s)
	if len(f) != 1 || f[0].RuleID != rule.ID || f[0].EventCount != 3 || f[0].FirstEvent.UnixMilli() != events[5].TimeUTC.UnixMilli() {
		t.Fatalf("wrong sequence: %+v", f)
	}
	actions, err := s.PendingActions(ctx)
	if err != nil || len(actions) != 1 || actions[0].Ticket || !actions[0].Email {
		t.Fatal(actions, err)
	}
	for _, want := range []bool{true, false} {
		if ok, err := s.CompleteAction(ctx, actions[0]); err != nil || ok != want {
			t.Fatal(ok, err)
		}
	}
}

func TestLinuxServiceSudoAndExceptions(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	p := enabledStorePolicy(t, s, 1, "linux_all")
	rule, _ := ruleDefinition("linux_service")
	rule.Units = "*.service"
	if err := s.SetRule(ctx, rule); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	rule.Units = "db.service, api.service web.service"
	if err := s.SetRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	if err := s.AddException(ctx, Exception{RuleID: "linux_sudo", DeviceID: 1, Scope: "account", Value: "Sam", Reason: "planned", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Add(-time.Hour)
	event := func(id, n int, name string) Event {
		return linuxRecord(id, n, base.Add(time.Duration(n)*time.Second), name)
	}
	acceptFindingEvents(t, s, p, 1, 1, event(eventlog.UnitStopped, 2, "db.service"), event(eventlog.UnitStopping, 1, "db.service"), event(eventlog.UnitStarted, 3, "db.service"), event(eventlog.UnitFailed, 4, "docker.service"), event(eventlog.UnitError, 5, "api.service"), event(eventlog.SudoAllowed, 6, "sam"), event(eventlog.SudoDenied, 7, "sam"), event(eventlog.SudoFailed, 8, "sam"), event(eventlog.SudoDenied, 9, "Sam"), event(eventlog.SudoDenied, 10, "Sam"), event(eventlog.SudoFailed, 11, "Sam"))
	if f := allFindings(t, s); len(f) != 0 {
		t.Fatal("routine change, exceptions or unrelated unit alarmed", f)
	}
	acceptFindingEvents(t, s, p, 1, 2, event(eventlog.UnitStopped, 12, "db.service"), event(eventlog.UnitFailed, 13, "api.service"), event(eventlog.UnitFailed, 14, "api.service"), event(eventlog.SudoDenied, 15, "sam"))
	f := allFindings(t, s)
	if len(f) != 3 {
		t.Fatalf("unexpected incidents %+v", f)
	}
	for _, i := range f {
		if i.EventCount != map[string]int{"api.service": 2, "db.service": 1, "sudo · sam": 3}[i.Summary] {
			t.Fatal(i)
		}
	}
	if actions, err := s.PendingActions(ctx); err != nil || len(actions) != 3 {
		t.Fatal(actions, err)
	}
	if _, err := s.Policy(ctx, 1, "other-token"); err != nil {
		t.Fatal(err)
	}
	if tableCount(t, s, "events_actions") != 0 || tableCount(t, s, "events_rule_samples") != 0 {
		t.Fatal("registration cleanup")
	}
}

func TestLinuxUpgradePreservesWindowsSamples(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	p := enabledStorePolicy(t, s, 1, "security")
	base := time.Now().UTC().Add(-time.Minute)
	for i := 1; i <= 4; i++ {
		acceptFindingEvents(t, s, p, 1, int64(i), failedEvent(uint64(i), base, "192.0.2.1"))
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`DROP TRIGGER events_sample_cleanup;
 ALTER TABLE events_rule_samples RENAME TO temp_samples;
 CREATE TABLE events_rule_samples(event_seq INTEGER PRIMARY KEY,device_id INTEGER NOT NULL,rule_id TEXT NOT NULL,rule_revision INTEGER NOT NULL,group_key TEXT NOT NULL,event_time INTEGER NOT NULL);
 INSERT INTO events_rule_samples SELECT event_seq,device_id,rule_id,rule_revision,group_key,event_time FROM temp_samples;
 DROP TABLE temp_samples;
 CREATE TRIGGER events_sample_cleanup AFTER DELETE ON events_records BEGIN DELETE FROM events_rule_samples WHERE event_seq=old.seq; END;
 DELETE FROM events_rules WHERE id GLOB 'linux_*';
 DROP TABLE events_linux_options;
 DROP TRIGGER events_actions_cleanup;
 DROP TABLE events_actions;`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	acceptFindingEvents(t, s, p, 1, 5, failedEvent(5, base, "192.0.2.1"))
	if f := allFindings(t, s); len(f) != 1 || f[0].EventCount != 5 {
		t.Fatal(f)
	}
	if _, err = s.db.Exec("DELETE FROM events_records"); err != nil || tableCount(t, s, "events_rule_samples") != 0 {
		t.Fatal("sample cleanup", err)
	}
}

func TestLinuxRestoreDoesNotReplayActions(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	p := enabledStorePolicy(t, s, 1, "linux_system")
	acceptFindingEvents(t, s, p, 1, 1, linuxRecord(eventlog.UnitFailed, 1, time.Now().UTC(), "docker.service"))
	if actions, err := s.PendingActions(ctx); err != nil || len(actions) != 1 {
		t.Fatal(actions, err)
	}
	dir := filepath.Join(t.TempDir(), "backups")
	snapshot, err := s.CreateBackup(ctx, dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.StageRestore(ctx, dir, snapshot.Name); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = ApplyRestore(ctx, s.path); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if actions, err := restored.PendingActions(ctx); err != nil || len(actions) != 0 || len(allFindings(t, restored)) != 1 {
		t.Fatal(actions, err)
	}
}
