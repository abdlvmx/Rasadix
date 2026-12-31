//go:build !standard

package securityevents

import (
	"testing"
	"time"
)

func TestPatchLifecycleAndStorage(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	if err := s.SetRawDays(ctx, 0); err != ErrInvalid {
		t.Fatal(err)
	}
	if err := s.SetRawDays(ctx, 1); err != nil {
		t.Fatal(err)
	}
	now := s.now()
	if err := s.SampleVolume(ctx); err != nil {
		t.Fatal(err)
	}
	health, err := s.Health(ctx)
	if err != nil || health.Days != 1 || health.Remaining != -1 {
		t.Fatal(health, err)
	}
	id, err := s.CreateSource(ctx, "Test")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.AcceptExternal(ctx, key, ExternalEvent{ID: "one", Type: "auth", Message: "example", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE external_events SET received_at=?", now.Add(-26*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err = s.cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = s.db.QueryRow("SELECT count(*) FROM external_events").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	a := Advisory{Product: "Test", Version: "1", CVE: "CVE-2000-0000"}
	s.SetPriorities(&Priorities{KEV: map[string]bool{a.CVE: true}})
	hits := []PatchMatch{{Advisory: Advisory{Score: 10}}, {Advisory: a}}
	s.Prioritize(hits)
	if !hits[0].KEV {
		t.Fatal(hits)
	}
	if err = s.TrackPatches(ctx, 1, [][2]string{{"Test", "1"}}, hits[:1]); err != nil {
		t.Fatal(err)
	}
	if err = s.AssignPatch(ctx, 1, a, 5, "2027-01-03"); err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][]int64{nil, {1}, {}, {2}} {
		tasks, e := s.PatchTasks(ctx, ids, 5, false, 0)
		if e != nil || (len(tasks) == 1) != (ids == nil || len(ids) > 0 && ids[0] == 1) {
			t.Fatal(ids, tasks, e)
		}
	}
	for _, list := range [][][2]string{nil, {{"Other", "1"}}, {{"Test", "1"}, {"Test", "2"}}, {{"Test", "2"}}} {
		if err = s.TrackPatches(ctx, 1, list, nil); err != nil {
			t.Fatal(err)
		}
		data, err := s.Remediations(ctx, 1)
		if err != nil || len(data) != 1 || data[0].Owner != 5 || (data[0].Closed != "") != (len(list) == 1 && list[0][1] == "2") {
			t.Fatal(data, err)
		}
	}
	for _, ids := range [][]int64{nil, {1}, {2}, {}} {
		days, err := s.PatchTrend(ctx, ids)
		if err != nil {
			t.Fatal(err)
		}
		want := 0
		if ids == nil || len(ids) > 0 && ids[0] == 1 {
			want = 1
		}
		if days[6].Opened != want || days[6].Replaced != want {
			t.Fatal(days)
		}
	}
}
