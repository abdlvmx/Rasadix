//go:build !standard

package securityevents

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"rasadix/internal/eventlog"
)

func TestLinuxAgentContactAndRestart(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	started := now
	s.now = func() time.Time { return now }
	p := enabledStorePolicy(t, s, 1, "linux_system")
	windows := enabledStorePolicy(t, s, 2, "security")
	enabledStorePolicy(t, s, 3, "linux_all")
	poll := func(id int64, p Policy, state string) {
		t.Helper()
		if err := s.UpdateStatus(ctx, id, "personal-token", Status{State: state, Generation: p.Generation}); err != nil {
			t.Fatal(err)
		}
	}
	poll(1, p, "collecting")
	poll(2, windows, "collecting")
	check := func(since time.Time, want string) {
		t.Helper()
		list, err := s.SilentAgents(ctx, since)
		if err != nil || fmt.Sprint(list) != want {
			t.Fatalf("candidates %v %v, want %s", list, err, want)
		}
	}
	confirm := func(token string) {
		t.Helper()
		if err := s.ConfirmAgentSilence(ctx, started, 1, token, "linux"); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(179 * time.Second)
	check(started, "[]")
	now = now.Add(time.Second)
	check(started, "[1]")
	check(now.Add(-time.Minute), "[]") // server just restarted
	confirm("replacement-token")
	if len(allFindings(t, s)) != 0 {
		t.Fatal("wrong registration")
	}
	poll(1, p, "collecting")
	confirm("personal-token")
	if len(allFindings(t, s)) != 0 {
		t.Fatal("poll between discovery and confirmation")
	}
	now = now.Add(2 * time.Minute)
	acceptFindingEvents(t, s, p, 1, 1, linuxRecord(eventlog.UnitStarted, 1, now, "demo.service"))
	now = now.Add(2 * time.Minute)
	check(started, "[]")
	now = now.Add(time.Minute)
	check(started, "[1]")
	confirm("personal-token")
	f := allFindings(t, s)
	if len(f) != 1 || f[0].RuleID != "linux_agent" || f[0].Severity != "high" {
		t.Fatal(f)
	}
	d, err := s.Finding(ctx, f[0].ID)
	if err != nil || len(d.Evidence) != 1 || d.Evidence[0].EventID != eventlog.AgentSilent || d.Evidence[0].Fields["LastContact"] != now.Add(-3*time.Minute).Format(time.RFC3339) {
		t.Fatal(d, err)
	}
	if err = s.UpdateFinding(ctx, d.ID, d.Revision, "closed", 0, "", "admin"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.now = func() time.Time { return now }
	now = now.Add(15 * time.Minute)
	check(started, "[]")
	confirm("personal-token")
	if len(allFindings(t, s)) != 1 {
		t.Fatal("duplicate after restart")
	}
	poll(1, p, "collecting")
	poll(1, p, "stopping")
	poll(1, p, "stopping")
	now = now.Add(10 * time.Minute)
	check(started, "[]")
	if f = allFindings(t, s); len(f) != 2 || f[0].EventCount != 1 {
		t.Fatal(f)
	}
	events, err := s.EventsFiltered(ctx, EventFilter{Channel: "Agent", DeviceID: 1})
	if err != nil || len(events) != 2 || events[0].EventID != eventlog.AgentStopping {
		t.Fatal(events, err)
	}
	if _, err = s.SetPolicy(ctx, 1, "personal-token", false, "linux_system"); err != nil {
		t.Fatal(err)
	}
	check(started, "[]")
	if tableCount(t, s, "events_agent_outages") != 0 {
		t.Fatal("marker survived policy reset")
	}
}

func TestLinuxAgentRuleControls(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	s.now = func() time.Time { return now }
	p := enabledStorePolicy(t, s, 1, "linux_extended")
	started := now
	if err := s.UpdateStatus(ctx, 1, "personal-token", Status{Generation: p.Generation, State: "collecting"}); err != nil {
		t.Fatal(err)
	}
	rule, _ := ruleDefinition("linux_agent")
	rule.WindowMinutes = 10
	if err := s.SetRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	now = now.Add(9 * time.Minute)
	if ids, err := s.SilentAgents(ctx, started); err != nil || len(ids) != 0 {
		t.Fatal(ids, err)
	}
	if err := s.AddException(ctx, Exception{DeviceID: 1, RuleID: rule.ID, Scope: "device", Reason: "planned restart", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if err := s.ConfirmAgentSilence(ctx, started, 1, "personal-token", "linux"); err != nil {
		t.Fatal(err)
	}
	if len(allFindings(t, s)) != 0 || tableCount(t, s, "events_records") != 1 {
		t.Fatal("maintenance did not suppress detection only")
	}
	rule.Revision++
	rule.Enabled = false
	if err := s.SetRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"collecting", "stopping"} {
		if err := s.UpdateStatus(ctx, 1, "personal-token", Status{Generation: p.Generation, State: state}); err != nil {
			t.Fatal(err)
		}
	}
	if len(allFindings(t, s)) != 0 {
		t.Fatal("disabled rule fired")
	}
}

func TestExtendedLinuxInputAndExceptions(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	old := enabledStorePolicy(t, s, 1, "linux_all")
	p := enabledStorePolicy(t, s, 2, "linux_extended")
	file := linuxRecord(eventlog.SSHConfigChanged, 1, now, "")
	file.Fields = map[string]string{"Path": "/etc/ssh/sshd_config", "Change": "modified"}
	reject := func(device int64, p Policy, e Event) {
		t.Helper()
		batch := Batch{ID: fmt.Sprintf("%032x", 101), Generation: p.Generation, Events: []Event{e}}
		if err := s.AcceptBatch(ctx, device, "personal-token", batch); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted invalid %v: %v", e, err)
		}
	}
	reject(1, old, file)
	for _, path := range []string{"/etc/shadow", "/etc/hosts", "/etc/ssh/sshd_config.d/../../shadow", "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/sshd_config.d/../foo.conf"} {
		invalid := file
		invalid.Fields = map[string]string{"Path": path, "Change": "created"}
		reject(2, p, invalid)
	}
	for _, fields := range []map[string]string{{"Path": "/etc/ssh/sshd_config", "Change": "raw"}, {"Path": "/etc/ssh/sshd_config", "Change": "modified", "Content": "secret"}, {"Path": "/etc/ssh/sshd_config"}} {
		bad := file
		bad.Fields = fields
		reject(2, p, bad)
	}
	group := linuxRecord(eventlog.PrivilegedGroupAdded, 2, now, "alice")
	reject(2, p, group)
	group.Fields["Group"] = "users"
	reject(2, p, group)
	group.Fields["Group"] = "wheel"
	fake := linuxRecord(eventlog.AgentSilent, 3, now, "")
	fake.Fields = map[string]string{"LastContact": now.Format(time.RFC3339)}
	reject(2, p, fake)
	for _, e := range []Exception{
		{RuleID: "linux_ssh_config", Scope: "path", Value: "/etc/ssh/sshd_config"},
		{RuleID: "linux_group_added", Scope: "group", Value: "wheel"},
		{RuleID: "linux_user_created", Scope: "account", Value: "alice"},
	} {
		e.DeviceID = 2
		e.ExpiresAt = now.Add(time.Hour)
		e.Reason = "test"
		if err := s.AddException(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	acceptFindingEvents(t, s, p, 2, 1, file, group, linuxRecord(eventlog.AccountCreated, 4, now, "alice"))
	if len(allFindings(t, s)) != 0 {
		t.Fatal("exception ignored")
	}
	cfg := linuxRecord(eventlog.SystemFileChanged, 5, now, "")
	cfg.Fields = map[string]string{"Path": "/etc/sudoers.d/team", "Change": "created"}
	acceptFindingEvents(t, s, p, 2, 2, cfg)
	cfg.RecordID++
	cfg.Fields["Change"] = "removed"
	acceptFindingEvents(t, s, p, 2, 3, cfg)
	f := allFindings(t, s)
	if len(f) != 1 || f[0].RuleID != "linux_system_file" || f[0].EventCount != 2 || tableCount(t, s, "events_actions") != 1 {
		t.Fatal(f)
	}
}
