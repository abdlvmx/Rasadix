//go:build !standard

package securityevents

import (
	"context"
	"fmt"
	"rasadix/internal/eventlog"
	"testing"
	"time"
)

func TestScenarioPresets(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Date(2026, 1, 12, 22, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	var keys []string
	for _, name := range []string{"Firewall", "SSO"} {
		id, err := s.CreateSource(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		key, err := s.ChangeSourceKey(ctx, id, 1, true)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	rules := ScenarioPresets()
	rules[4].Zone = "UTC"
	seq := 0
	send := func(source int, k, user, host string, minutes int) {
		seq++
		outcome := "success"
		if k == "failure" {
			k = "login"
			outcome = "failure"
		}
		e := ExternalEvent{ID: fmt.Sprint(seq), Type: "auth", Message: "test", Severity: "medium", EventFields: EventFields{Action: k, Outcome: outcome, User: user, Host: host, SrcIP: "192.0.2.3", Timestamp: now.Add(-time.Duration(minutes) * time.Minute).Format(time.RFC3339)}}
		if _, err := s.AcceptExternal(ctx, keys[source], e); err != nil {
			t.Fatal(err)
		}
	}
	check := func(i, n int) {
		t.Helper()
		hits, err := s.PreviewChain(ctx, rules[i], 1)
		if err != nil || len(hits) != n {
			t.Fatalf("preset %d: %d %v", i, len(hits), err)
		}
	}
	send(1, "login", "Ann", "one", 600)
	check(4, 0)
	send(1, "login", "Ann", "one", 10)
	send(1, "login", "Ann", "one", 9)
	check(0, 0)
	check(4, 2)
	send(1, "login", "Ann", "two", 8)
	check(0, 1)
	for i := 0; i < 5; i++ {
		send(1, "failure", "Ann", "one", 5)
	}
	check(1, 0)
	for i := 0; i < 4; i++ {
		send(1, "failure", fmt.Sprint(i), "one", 4)
	}
	check(1, 1)
	send(0, "malware_detected", "", "two", 6)
	check(2, 0)
	send(1, "login", "Bob", "two", 4)
	check(2, 1)
	send(0, "admin_grant", "Ann", "one", 3)
	check(3, 0)
	send(0, "account_create", "Ann", "one", 7)
	check(3, 1)
	for i := 0; i < 49; i++ {
		send(0, "block", "", "", 3)
	}
	check(5, 0)
	send(0, "block", "", "", 2)
	check(5, 1)
	r := rules[2]
	r.Steps = []string{"threat", "login", "custom_action"}
	r.Enabled = true
	send(1, "custom_action", "Bob", "two", 1)
	if _, err := s.SaveChainRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	hits, err := s.Chains(ctx, now.Add(-time.Hour), now)
	if err != nil || len(hits) != 1 || len(hits[0].Steps) != 3 {
		t.Fatal(len(hits), err)
	}
}

func TestScenarioAccountAgents(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour)
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i, e := range []Event{
		linuxRecord(eventlog.AccountCreated, 1, base, "Ann"), linuxRecord(eventlog.PrivilegedGroupAdded, 2, base.Add(time.Second), "Ann"),
		{Channel: "Security", EventID: 4720, TimeUTC: base, Fields: map[string]string{"TargetSid": "S-1-5-21-1"}},
		{Channel: "Security", EventID: 4732, TimeUTC: base.Add(time.Second), Fields: map[string]string{"MemberSid": "S-1-5-21-1"}},
	} {
		if err = recordAgentSignal(ctx, tx, 1, int64(i+1), e); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	hits, err := s.PreviewChain(ctx, ScenarioPresets()[3], 1)
	if err != nil || len(hits) != 2 {
		t.Fatal(len(hits), err)
	}
}

func TestScenarioBoundaries(t *testing.T) {
	r := ScenarioPresets()[4]
	r.Start = "22:00"
	r.End = "06:00"
	r.Zone = "Europe/Moscow"
	loc, err := r.location()
	if err != nil {
		t.Fatal(err)
	}
	friday := time.Date(2026, 1, 16, 19, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		offset time.Duration
		want   bool
	}{{-time.Minute, false}, {0, true}, {7 * time.Hour, true}, {8 * time.Hour, false}, {24 * time.Hour, false}} {
		if r.working(friday.Add(tc.offset).In(loc)) != tc.want {
			t.Fatal(tc.offset)
		}
	}
	s := openTestStore(t)
	ctx := context.Background()
	id, err := s.CreateSource(ctx, "Test")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return friday.Add(24 * time.Hour) }
	r = ScenarioPresets()[5]
	r.Threshold = 2
	for _, n := range []int{-2, -1, 0} {
		e := ExternalEvent{ID: fmt.Sprint(n), Type: "network", Severity: "high", Message: "test", EventFields: EventFields{Action: "block", SrcIP: "192.0.2.1", Timestamp: friday.Add(time.Duration(n) * time.Minute).Format(time.RFC3339)}}
		if _, err = s.AcceptExternal(ctx, key, e); err != nil {
			t.Fatal(err)
		}
	}
	hits, err := s.PreviewChain(ctx, r, 1)
	if err != nil || len(hits) != 0 {
		t.Fatal("replayed completed sequence", len(hits), err)
	}
}
