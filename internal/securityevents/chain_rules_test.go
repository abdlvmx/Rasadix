//go:build !standard

package securityevents

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestChainRuleSettings(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "events.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	id, err := s.CreateSource(ctx, "VPN")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	send := func(action, outcome, user string, n int) {
		e := ExternalEvent{ID: action + outcome, Type: "auth", Message: "test", Severity: "high", EventFields: EventFields{Action: action, Outcome: outcome, User: user, Host: "host", SrcIP: "192.0.2.3", Timestamp: now.Add(time.Duration(n) * time.Minute).Format(time.RFC3339)}}
		if _, err := s.AcceptExternal(ctx, key, e); err != nil {
			t.Fatal(err)
		}
	}
	send("login", "failure", "Bob", -9)
	send("login", "success", "Ann", -4)
	r := NewChainRule()
	r.Name = "Test"
	r.Threshold = 1
	r.Severity = "Средняя"
	check := func(want int) {
		t.Helper()
		hits, err := s.PreviewChain(ctx, r, 1)
		if err != nil || len(hits) != want {
			t.Fatal(hits, err)
		}
	}
	check(0)
	r.Match = "block_ip"
	check(0)
	send("block", "failure", "Bob", -8)
	check(1)
	r.Match = "ip"
	check(1)
	r.Minutes = 4
	check(0)
	r.Minutes = 5
	r.Sources = []int64{0}
	check(0)
	r.Sources = []int64{id}
	check(1)
	r.ExceptIP = "192.0.2.3"
	check(0)
	r.ExceptIP = ""
	r.ExceptUser = "Bob"
	check(0)
	r.ExceptUser = ""
	r.ExceptHost = "HOST"
	check(0)
	r.ExceptHost = ""
	r.RequirePrivilege = true
	check(0)
	send("sudo", "success", "Ann", -2)
	check(1)
	r.After = 1
	check(0)
	r.RequirePrivilege = false
	r.Enabled = true
	rid, err := s.SaveChainRule(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	live := func(want int) {
		t.Helper()
		hits, err := s.Chains(ctx, now.Add(-time.Hour), now)
		if err != nil || len(hits) != want || want > 0 && hits[0].Severity != "Средняя" {
			t.Fatal(hits, err)
		}
	}
	live(1)
	r.ID = rid
	r.Revision = 1
	r.Enabled = false
	if _, err = s.SaveChainRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	live(0)
	if _, err = s.SaveChainRule(ctx, r); err != ErrFindingConflict {
		t.Fatal(err)
	}
	r.Match = "bad"
	if _, err = s.SaveChainRule(ctx, r); err != ErrInvalid {
		t.Fatal(err)
	}
}
