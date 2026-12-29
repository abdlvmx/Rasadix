//go:build !standard

package securityevents

import (
	"context"
	"fmt"
	"testing"
	"time"

	"rasadix/internal/eventlog"
)

func TestExplorer(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	p := enabledStorePolicy(t, s, 1, "linux_auth")
	base := time.Now().UTC().Add(-time.Hour)
	for i := 1; i <= 5; i++ {
		acceptFindingEvents(t, s, p, 1, int64(i), linuxRecord(eventlog.SSHFailed, i, base.Add(time.Duration(i)*time.Second), "Ann"))
	}
	id, err := s.CreateSource(ctx, "VPN")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 31; i++ {
		e := ExternalEvent{ID: fmt.Sprint(i), Type: "auth", Message: "Блокировка", Severity: "high", EventFields: EventFields{Action: "deny", SrcIP: "192.0.2.3", User: "Bob", Host: "Office"}}
		if _, err = s.AcceptExternal(ctx, key, e); err != nil {
			t.Fatal(err)
		}
	}
	read := func(f ExploreFilter, ids []int64, external bool, want int) ExploreResult {
		t.Helper()
		f.Hours = 24
		if f.Page == 0 {
			f.Page = 1
		}
		result, err := s.Explore(ctx, f, ids, map[int64]string{1: "node"}, external)
		if err != nil || result.Total != want {
			t.Fatal(result.Total, err)
		}
		count := 0
		for _, b := range result.Buckets {
			count += b.Count
		}
		if count != want {
			t.Fatal(count)
		}
		return result
	}
	read(ExploreFilter{}, nil, true, 36)
	read(ExploreFilter{}, []int64{}, true, 0)
	read(ExploreFilter{}, nil, false, 5)
	os := read(ExploreFilter{User: "Ann", Host: "node", IP: "2001:db8::1"}, []int64{1}, false, 5)
	if len(os.Rows[0].Findings) == 0 {
		t.Fatal("missing finding")
	}
	r := read(ExploreFilter{Page: 2, User: "bob", Host: "office", IP: "192.0.2.3", Text: "блокировка", Source: "vpn", Severity: "high"}, nil, true, 31)
	if len(r.Rows) != 1 || r.Rows[0].Signal != "block" {
		t.Fatal(len(r.Rows))
	}
}
