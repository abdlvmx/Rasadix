//go:build securityevents

package securityevents

import (
	"context"
	"fmt"
	"testing"
	"time"

	"rasadix/internal/eventlog"
)

func TestIncidentSnapshotFiltersBeforeRanking(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	stamp := time.Now().UTC().Add(-time.Hour)
	p := enabledStorePolicy(t, s, 1, "linux_auth")
	var records []Event
	for n := 1; n <= 5; n++ {
		records = append(records, linuxRecord(eventlog.SSHFailed, n, stamp.Add(time.Duration(n)*time.Second), "sam"))
	}
	records = append(records, linuxRecord(eventlog.SSHAccepted, 6, stamp.Add(6*time.Second), "sam"))
	acceptFindingEvents(t, s, p, 1, 1, records...)
	win := enabledStorePolicy(t, s, 2, "security")
	var windows []Event
	for n := 1; n <= 5; n++ {
		windows = append(windows, failedEvent(uint64(n), stamp, "::ffff:192.0.2.56"))
	}
	acceptFindingEvents(t, s, win, 2, 2, windows...)
	_, list, err := s.IncidentSnapshot(ctx, nil, 0)
	if err != nil || len(list) != 3 || list[0].Source != "192.0.2.56" || list[1].Source != "2001:db8::1" {
		t.Fatal(list, err)
	}
	for _, test := range []struct {
		ids    []int64
		device int64
		want   int
	}{{nil, 1, 2}, {[]int64{}, 0, 0}, {[]int64{2}, 0, 1}, {[]int64{1}, 2, 0}} {
		_, list, err = s.IncidentSnapshot(ctx, test.ids, test.device)
		if err != nil || len(list) != test.want {
			t.Fatal(test, list, err)
		}
	}
	f := allFindings(t, s)
	if err = s.UpdateFinding(ctx, f[0].ID, f[0].Revision, "false_positive", 0, "", "admin"); err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateFinding(ctx, f[1].ID, f[1].Revision, "closed", 0, "", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE events_findings SET observed_at=? WHERE id=?", time.Now().Add(-8*24*time.Hour).UnixMilli(), f[2].ID); err != nil {
		t.Fatal(err)
	}
	_, list, err = s.IncidentSnapshot(ctx, nil, 0)
	if err != nil || len(list) != 1 || list[0].Status != "closed" {
		t.Fatal(list, err)
	}
}

func TestIncidentSnapshotBeyondFindingsPage(t *testing.T) {
	s := openTestStore(t)
	p := enabledStorePolicy(t, s, 1, "system")
	var records []Event
	for n := 1; n <= 123; n++ {
		e := validStoreEvent()
		e.RecordID = uint64(n)
		e.Fields["ServiceName"] = fmt.Sprintf("test-service-%d", n)
		records = append(records, e)
	}
	acceptFindingEvents(t, s, p, 1, 1, records...)
	_, list, err := s.IncidentSnapshot(context.Background(), nil, 0)
	if err != nil || len(list) != 123 || list[0].Source != "" {
		t.Fatal(len(list), err)
	}
}
