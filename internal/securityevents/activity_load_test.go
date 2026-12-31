//go:build !standard

package securityevents

import (
	"testing"
	"time"
)

func TestActivityBoundaries(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 1, 18, 14, 30, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	end := now.Truncate(time.Hour).UnixMilli()
	_, err := s.db.Exec(`WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<50000)
 INSERT INTO events_records(device_id,channel,stream_id,record_id,event_time,received_at,payload,payload_hash)
 SELECT i%2+1,'test','s',i,0,?-i*3600,'{}','' FROM n`, end)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		ids             []int64
		total, previous int
	}{{nil, 24000, 24000}, {[]int64{2}, 12000, 12000}, {[]int64{}, 0, 0}} {
		start := time.Now()
		a, err := s.Activity(t.Context(), true, test.ids)
		t.Logf("report %d: %s", test.total, time.Since(start))
		if err != nil || a.Total != test.total || a.Previous != test.previous || a.Peak != test.total/24 {
			t.Fatalf("total=%d previous=%d peak=%d err=%v", a.Total, a.Previous, a.Peak, err)
		}
	}
}
