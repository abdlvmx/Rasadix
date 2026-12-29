//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNormalizeInputs(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	id, _ := s.CreateSource(ctx, "Lab")
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	var j ExternalEvent
	if err = json.Unmarshal([]byte(`{"id":"a","type":"connection","severity":"HIGH","message":"test","src_ip":"::ffff:192.0.2.1","dst_port":443,"user":"Alice","action":"deny","protocol":"TCP","timestamp":"2026-03-01T04:00:00+03:00"}`), &j); err != nil {
		t.Fatal(err)
	}
	h := "<134>1 2026-03-01T01:00:00Z host app - - - "
	kv := "src=192.0.2.1 dpt=443 suser=Alice act=blocked proto=tcp"
	for _, raw := range []string{"", h + kv, h + "CEF:0|Vendor|Firewall|1|42|Denied|8|" + kv + " password=PRIVATE"} {
		e := j
		if raw != "" {
			e, err = parseSyslog(raw)
			if err != nil {
				t.Fatal(err)
			}
		}
		if ok, err := s.AcceptExternal(ctx, key, e); err != nil || !ok {
			t.Fatal(err)
		}
		if ok, err := s.AcceptExternal(ctx, key, e); err != nil || ok {
			t.Fatal("retry", err)
		}
	}
	_, rows, err := s.Sources(ctx)
	if err != nil || len(rows) != 3 {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.SrcIP != "192.0.2.1" || r.DstPort != 443 || r.User != "Alice" || r.Action != "block" || r.Protocol != "tcp" || r.Timestamp != "2026-03-01T01:00:00Z" {
			t.Fatal(r)
		}
	}
	if rows[0].Vendor != "Vendor" || strings.Contains(rows[0].Message, "PRIVATE") {
		t.Fatal(rows[0])
	}
	j.User = "Bob"
	if _, err = s.AcceptExternal(ctx, key, j); !errors.Is(err, ErrFindingConflict) {
		t.Fatal(err)
	}
	j.SrcIP = "bad"
	if _, err = s.AcceptExternal(ctx, key, j); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestNormalizeLegacyStore(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/events.db"
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.CreateSource(ctx, "Lab")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	e := ExternalEvent{ID: "old", Type: "connection", Severity: "high", Message: "legacy"}
	if ok, err := s.AcceptExternal(ctx, key, e); err != nil || !ok {
		t.Fatal(err)
	}
	// Recreate the previous schema in this temporary database.
	if _, err = s.db.Exec("ALTER TABLE external_events DROP COLUMN normalized"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	if ok, err := migrated.AcceptExternal(ctx, key, e); err != nil || ok {
		t.Fatal("retry", err)
	}
	_, rows, err := migrated.Sources(ctx)
	if err != nil || len(rows) != 1 || rows[0].Message != e.Message || rows[0].Format != "" {
		t.Fatal(rows, err)
	}
}
