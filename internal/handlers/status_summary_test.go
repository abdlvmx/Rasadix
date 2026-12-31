package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDevicesStatusSummary(t *testing.T) {
	a, limited, full, _, _, own, other := scopeFixture(t)
	admin := sessionFor(t, a, "dashboard-admin", "admin")
	if _, err := a.DB.Exec("UPDATE devices SET status='offline' WHERE id=?", other); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB.Exec("UPDATE devices SET cpu_usage=90 WHERE id=?", own); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB.Exec("INSERT INTO devices(hostname,status) VALUES ('unknown-host','unknown')"); err != nil {
		t.Fatal(err)
	}
	check := func(c *http.Cookie, total, unknown int) {
		t.Helper()
		get := func(suffix string) map[string]json.RawMessage {
			w := mfaRequest(a, "GET", "/api/devices/status"+suffix, nil, c)
			var body map[string]json.RawMessage
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
				t.Fatal(w.Code, w.Body.String())
			}
			return body
		}
		old, small := get(""), get("?summary=1")
		if old["devices"] == nil || small["devices"] != nil || len(small) != 2 {
			t.Fatal("unexpected response fields")
		}
		for _, key := range []string{"summary", "issues_revision"} {
			if old[key] == nil || string(old[key]) != string(small[key]) {
				t.Fatalf("%s: %s vs %s", key, old[key], small[key])
			}
		}
		var counts map[string]int
		if json.Unmarshal(small["summary"], &counts) != nil || counts["total"] != total || counts["unknown"] != unknown {
			t.Fatal(counts)
		}
	}
	check(limited, 1, 0)
	check(full, 3, 1)
	check(admin, 3, 1)
	if _, err := a.DB.Exec("DELETE FROM device_group_members WHERE device_id=?", own); err != nil {
		t.Fatal(err)
	}
	check(limited, 0, 0)
}

func BenchmarkDashboardStatus(b *testing.B) {
	for _, n := range []int{100, 1000, 5000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			a := newTestApp(b)
			c := sessionFor(b, a, "dashboard-admin", "admin")
			if _, err := a.DB.Exec("WITH RECURSIVE d(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM d WHERE i<?) INSERT INTO devices(hostname,status,last_seen) SELECT 'host-'||i,'online',datetime('now') FROM d", n); err != nil {
				b.Fatal(err)
			}
			for _, mode := range []string{"full", "summary"} {
				b.Run(mode, func(b *testing.B) {
					h := a.Routes()
					path := "/api/devices/status"
					if mode == "summary" {
						path += "?summary=1"
					}
					var size int
					for b.Loop() {
						r := httptest.NewRequest("GET", path, nil)
						r.RemoteAddr = "127.0.0.1:1234"
						r.AddCookie(c)
						w := httptest.NewRecorder()
						h.ServeHTTP(w, r)
						if w.Code != 200 {
							b.Fatal(w.Body.String())
						}
						size = w.Body.Len()
					}
					b.ReportMetric(float64(size), "JSON-B/op")
				})
			}
		})
	}
}
