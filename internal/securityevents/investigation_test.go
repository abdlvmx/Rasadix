//go:build !standard

package securityevents

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestCorrelationCheckpointAndRestart(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC().Add(-time.Hour)
	r := ScenarioPresets()[5]
	r.Enabled = true
	r.Threshold = 1
	id, err := s.SaveChainRule(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 27; i++ {
		if _, err = s.db.Exec(`INSERT INTO chain_events(source,seq,device,host,account,ip,kind,stamp,label) VALUES(1,?,0,'vpn','user','192.0.2.1','block',?,'Blocked')`, i, now.Add(time.Duration(i)*time.Second).UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Correlate(ctx); err != nil {
		t.Fatal(err)
	}
	path := s.path
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Correlate(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Investigations(ctx, true, nil, CaseFilter{})
	if err != nil || len(rows) != 27 {
		t.Fatal(len(rows), err)
	}
	if rows, err = s.Investigations(ctx, false, nil, CaseFilter{}); err != nil || len(rows) != 0 {
		t.Fatal("external data leaked")
	}
	hits, err := s.StoredChains(ctx, now, time.Now())
	if err != nil || len(hits) != 20 || hits[0].Version != 1 || hits[0].RuleID != id {
		t.Fatal(len(hits), err)
	}
	if _, err = s.db.Exec("DELETE FROM correlation_progress"); err != nil {
		t.Fatal(err)
	}
	if err = s.Correlate(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, err = s.Investigations(ctx, true, nil, CaseFilter{}); err != nil || len(rows) != 27 {
		t.Fatal("duplicate after replay", len(rows), err)
	}
}

func TestGroupedCaseRequiresAllDevices(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	for i := 1; i < 3; i++ {
		if _, err := s.db.Exec("INSERT INTO investigations(finding,device,title,severity,stamp) VALUES(?,?,?,'high',?)", i, i, fmt.Sprint(i), time.Now().UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.Investigations(ctx, false, []int64{1, 2}, CaseFilter{Finding: 1})
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if err = s.SaveInvestigation(ctx, rows[0], 2, "analyst", "merged"); err != nil {
		t.Fatal(err)
	}
	for _, scope := range [][]int64{{}, {1}, {2}} {
		rows, err = s.Investigations(ctx, false, scope, CaseFilter{})
		if err != nil || len(rows) != 0 {
			t.Fatalf("scope %v: %v %v", scope, rows, err)
		}
	}
	rows, err = s.Investigations(ctx, false, []int64{1, 2}, CaseFilter{Finding: 2})
	if err != nil || len(rows) != 2 || rows[0].Finding != 1 {
		t.Fatal(rows, err)
	}
	if _, err = s.db.Exec("DELETE FROM investigations WHERE finding=2"); err != nil {
		t.Fatal(err)
	}
	if rows, err = s.Investigations(ctx, false, []int64{1}, CaseFilter{}); err != nil || len(rows) != 0 {
		t.Fatal("expired member widened access", err)
	}
	if notes, err := s.Notes(ctx, 1); err != nil || len(notes) != 1 {
		t.Fatal("lost investigation notes", err)
	}
}

func BenchmarkCorrelationBurst(b *testing.B) {
	s, err := Open(b.TempDir() + "/burst.db")
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	ctx := b.Context()
	rule := ScenarioPresets()[5]
	rule.Enabled = true
	if _, err = s.SaveChainRule(ctx, rule); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err = s.db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<10000)
 INSERT INTO chain_events(source,seq,device,host,account,ip,kind,stamp,label)
 SELECT 1,i+?,0,'vpn','user','192.0.2.1','block',i+?,'Blocked' FROM n`, 10000*i, time.Now().UnixMilli()-12000); err != nil {
			b.Fatal(err)
		}
		if err = s.Correlate(ctx); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	q, err := s.QueueSummary(ctx, true, nil)
	if err != nil || q.Open < 200 {
		b.Fatal(q, err)
	}
	b.ReportMetric(float64(q.Open), "cases")
}
