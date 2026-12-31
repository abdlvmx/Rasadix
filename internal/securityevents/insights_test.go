//go:build !standard

package securityevents

import (
	"testing"
	"time"
)

func TestInsightsFlow(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	p := enabledStorePolicy(t, s, 1, "security")
	base := time.Now().UTC().Add(-2 * time.Minute)
	var batch []Event
	for i := 1; i <= 5; i++ {
		batch = append(batch, failedEvent(uint64(i), base.Add(time.Duration(i)*time.Second), "10.0.0.1"))
	}
	acceptFindingEvents(t, s, p, 1, 1, batch...)
	findings := allFindings(t, s)
	if len(findings) != 1 {
		t.Fatal(len(findings))
	}
	r := Rule{ID: findings[0].RuleID, Threshold: 5, WindowMinutes: 5}
	v, e := s.PreviewDetection(ctx, r)
	if e != nil || v.Devices != 1 || v.Windows != 1 || v.Scanned != 5 {
		t.Fatal(v, e)
	}
	r.Threshold = 6
	if v, e = s.PreviewDetection(ctx, r); e != nil || v.Windows != 0 || len(allFindings(t, s)) != 1 {
		t.Fatal(v, e)
	}
	signals, e := s.MapSignals(ctx, true)
	if e != nil || signals[1][0] != 1 {
		t.Fatalf("map: %v %v", signals, e)
	}
	inbox := func(actor int64) []Investigation {
		rows, err := s.Inbox(ctx, actor, false, []int64{1}, false, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	rows := inbox(9)
	if len(rows) != 1 || rows[0].EventCount != 5 {
		t.Fatal(rows)
	}
	c := rows[0]
	if e = s.PauseNotice(ctx, 9, false, []int64{}, c.ID, c.Revision, 1); e == nil {
		t.Fatal("unscoped pause")
	}
	if e = s.PauseNotice(ctx, 9, false, []int64{1}, c.ID, c.Revision, 1); e != nil || len(inbox(9)) != 0 || len(inbox(8)) != 1 {
		t.Fatal(e)
	}
	old := s.now
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if len(inbox(9)) != 1 {
		t.Fatal("pause did not expire")
	}
	s.now = old
	if _, e = s.db.Exec("UPDATE investigations SET state='closed' WHERE id=?", c.ID); e != nil {
		t.Fatal(e)
	}
	stats, e := s.ResponseStats(ctx, false, []int64{1}, []int64{1, 2})
	if e != nil || stats.Detected != 1 || stats.Resolved != 1 || stats.Agents != 1 || stats.Enabled != 1 || stats.Fresh != 1 {
		t.Fatal(stats, e)
	}
	stats, e = s.ResponseStats(ctx, false, []int64{}, []int64{1})
	if e != nil || stats.Detected != 0 || stats.Agents != 0 || stats.MTTD != "—" {
		t.Fatal(stats, e)
	}
}
