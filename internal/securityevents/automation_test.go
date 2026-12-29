//go:build !standard

package securityevents

import (
	"database/sql"
	"testing"
	"time"
)

func TestAutomationThresholdAndRetry(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	now := time.Now()
	s.now = func() time.Time { return now }
	add := func(sev string) {
		t.Helper()
		if _, err := s.db.Exec("INSERT INTO investigations(title,severity,stamp) VALUES('case',?,?)", sev, now.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	add("critical")
	if err := s.ConfigureActions(ctx, 1, "critical", "high"); err != nil {
		t.Fatal(err)
	}
	add("medium")
	add("Высокая")
	d, err := s.NextDelivery(ctx)
	if err != nil || d.Action != "webhook" || d.ID != 3 {
		t.Fatal(d, err)
	}
	if err = s.FinishDelivery(ctx, d, false); err != nil {
		t.Fatal(err)
	}
	if _, err = s.NextDelivery(ctx); err != sql.ErrNoRows {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	next, err := s.NextDelivery(ctx)
	if err != nil || next.Token != d.Token || next.Tries != 2 {
		t.Fatal(next, err)
	}
	if err = s.FinishDelivery(ctx, next, true); err != nil {
		t.Fatal(err)
	}
	add("critical")
	if err = s.ConfigureActions(ctx, 1, "critical", "off"); err != nil {
		t.Fatal(err)
	}
	next, err = s.NextDelivery(ctx)
	if err != nil || next.ID != 4 || next.Action != "ticket" {
		t.Fatal(next, err)
	}
	if err = s.FinishDelivery(ctx, next, true); err != nil {
		t.Fatal(err)
	}
	if _, err = s.NextDelivery(ctx); err != sql.ErrNoRows {
		t.Fatal(err)
	}
	state, err := s.Automation(ctx)
	if err != nil || len(state.History) != 2 || state.Webhook != "off" {
		t.Fatal(state, err)
	}
}

func TestAutomationFeedAtomic(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	v := Advisory{CVE: "CVE-2000-0000", Product: "Example", Version: "1", Remedy: "feed", Score: 9}
	if err := s.ReplaceFeed(ctx, []Advisory{v}); err != nil {
		t.Fatal(err)
	}
	if due, err := s.FeedDue(ctx); err != nil || due {
		t.Fatal(due, err)
	}
	if err := s.ReplaceFeed(ctx, []Advisory{v, v}); err == nil {
		t.Fatal("duplicate accepted")
	}
	check := func(want string) {
		t.Helper()
		m, err := s.Catalog(ctx, 1, [][2]string{{"Example", "1"}})
		if err != nil || len(m) != 1 || m[0].Remedy != want {
			t.Fatal(m, err)
		}
	}
	check("feed")
	v.Remedy = "manual"
	if err := s.SaveCatalog(ctx, []Advisory{v}); err != nil {
		t.Fatal(err)
	}
	check("manual")
}
