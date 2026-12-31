//go:build !standard

package securityevents

import (
	"database/sql"
	"testing"
	"time"
)

func TestWorkspaceFlows(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(24 * time.Hour).Add(15 * time.Hour)
	s.now = func() time.Time { return now }
	add := func(id int, device int, state string) {
		t.Helper()
		_, err := s.db.Exec("INSERT INTO investigations(finding,device,title,severity,stamp,state,result) VALUES(?,?,'Service','high',?,?,'Service verified')", id, device, now.UnixMilli(), state)
		if err != nil {
			t.Fatal(err)
		}
	}
	add(1, 1, "new")
	p := Play{Name: "test", Note: "check", Level: "high", Origin: "agent", Hours: 4, Ticket: true, Actor: 7}
	if err := s.PreviewPlay(ctx, &p); err != nil || p.Matches != 1 {
		t.Fatal(p, err)
	}
	if err := s.AddPlay(ctx, p); err != nil {
		t.Fatal(err)
	}
	add(2, 1, "new")
	d, err := s.NextDelivery(ctx)
	if err != nil || d.ID != 2 || d.Action != "ticket" {
		t.Fatal(d, err)
	}
	if err = s.FinishDelivery(ctx, d, true); err != nil {
		t.Fatal(err)
	}
	if _, err = s.NextDelivery(ctx); err != sql.ErrNoRows {
		t.Fatal(err)
	}
	notes, err := s.Notes(ctx, 2)
	if err != nil || len(notes) != 1 || notes[0].Author != "SOAR" {
		t.Fatal(notes, err)
	}
	var deadline string
	if err = s.db.QueryRow("SELECT deadline FROM investigations WHERE id=2").Scan(&deadline); err != nil || deadline == "" {
		t.Fatal(deadline, err)
	}
	add(3, 2, "closed")
	if err = s.WriteArticle(ctx, 0, "Service", "Local support"); err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][]int64{{1}, {2}, {}} {
		refs, e := s.References(ctx, false, ids, "Service", 2)
		want := 1
		if len(ids) > 0 && ids[0] == 2 {
			want = 2
		}
		if e != nil || len(refs) != want {
			t.Fatal(ids, refs, e)
		}
	}
	for i := 0; i < 5; i++ {
		ip := "192.0.2.1"
		stamp := now.Add(-time.Duration(i+1) * 24 * time.Hour)
		if i == 0 {
			ip = "192.0.2.2"
			stamp = now.Add(-time.Hour)
		}
		if _, err = s.db.Exec(`INSERT INTO chain_events(source,seq,device,host,account,ip,kind,stamp,label) VALUES(0,?,1,'test','user',?,'login',?,'ok')`, i+1, ip, stamp.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	rows, e := s.Deviations(ctx, []int64{1})
	if e != nil || len(rows) != 1 || !rows[0].NewIP || !rows[0].OddHour {
		t.Fatal(rows, e)
	}
	if rows, e = s.Deviations(ctx, []int64{2}); e != nil || len(rows) != 0 {
		t.Fatal(rows, e)
	}
	b := Branch{ID: 1, Devices: 2, Open: 1}
	if err = s.ConfigureBranch(ctx, b.ID, "Org", true, true); err != nil {
		t.Fatal(err)
	}
	b.Mail = true
	for i := range 2 {
		if send, e := s.Snapshot(ctx, b); e != nil || send != (i == 0) {
			t.Fatal("daily mail", send, e)
		}
	}
	snapshots, e := s.BranchHistory(ctx, 1)
	if e != nil || len(snapshots) != 1 || snapshots[0].Devices != 2 {
		t.Fatal(snapshots, e)
	}

	now = now.Add(24 * time.Hour)
	if err = s.ConfigureBranch(ctx, b.ID, "Org", true, false); err != nil {
		t.Fatal(err)
	}
	if send, e := s.Snapshot(ctx, b); e != nil || send {
		t.Fatal("stale opt-in", send, e)
	}
	b.Mail = false
	b.Open, b.High = 4, 2
	if send, e := s.Snapshot(ctx, b); e != nil || send {
		t.Fatal("archive only", send, e)
	}
	snapshots, e = s.BranchHistory(ctx, b.ID)
	if e != nil || len(snapshots) != 2 || snapshots[0].Change != 3 || snapshots[0].HighChange != 2 {
		t.Fatal(snapshots, e)
	}
}
