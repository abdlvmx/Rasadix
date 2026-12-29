//go:build !standard

package securityevents

import (
	"strings"
	"testing"
	"time"
)

func TestActivityAndZoom(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 1, 18, 14, 30, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	ctx := t.Context()
	id, err := s.CreateSource(ctx, "VPN")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		now = now.Add(-time.Hour)
		if _, err = s.AcceptExternal(ctx, key, ExternalEvent{ID: now.String(), Type: "auth", Message: "example", Severity: "high"}); err != nil {
			t.Fatal(i, err)
		}
	}
	now = now.Add(5 * time.Hour)
	a, err := s.Activity(ctx, true, nil)
	if err != nil || a.Total != 5 || a.Peak != 1 || a.Hours[23].Count != 1 || a.MiB == 0 {
		t.Fatal(a, err)
	}
	for _, ids := range [][]int64{nil, {}, {5}} {
		a, err = s.Activity(ctx, false, ids)
		if err != nil || a.Total != 0 || a.MiB != 0 {
			t.Fatal(a, err)
		}
	}
	f := ExploreFilter{Page: 1, Hours: 24}
	page, err := s.Explore(ctx, f, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range page.Buckets {
		f.FromUTC = b.From
		f.ToUTC = b.To
		sub, err := s.Explore(ctx, f, nil, nil, true)
		if err != nil || sub.Total != b.Count {
			t.Fatal(b, sub.Total, err)
		}
	}
	var series [168]int
	for _, i := range []int{23, 47, 71} {
		series[i] = 2
	}
	series[167] = 10
	if !strings.Contains(volumeSignal(series), "Всплеск") {
		t.Fatal(volumeSignal(series))
	}
	series[167] = 0
	if !strings.Contains(volumeSignal(series), "Нет событий") {
		t.Fatal(volumeSignal(series))
	}
}
