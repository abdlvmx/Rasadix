package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestSearchSoftwareScopeUnicode(t *testing.T) {
	a, limited, full, _, _, own, other := scopeFixture(t)
	if _, err := a.DB.Exec("INSERT INTO software(device_id,name) VALUES (?, 'Моя Ёлка'), (?, 'Моя Ёлка'), (?, 'Моя Ёлка'), (?, 'Ёлка секрет')", own, own, other, other); err != nil {
		t.Fatal(err)
	}
	for i, c := range []*http.Cookie{limited, full} {
		w := mfaRequest(a, "GET", "/api/search?q="+url.QueryEscape("ёЛК"), nil, c)
		var result struct{ Groups []searchGroup }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Groups) != 1 || len(result.Groups[0].Items) != i+1 {
			t.Fatal(w.Body.String())
		}
		first := result.Groups[0].Items[0]
		if first.Label != "Моя Ёлка" || first.Sub != fmt.Sprintf("установлено на %d ПК", i+1) {
			t.Fatal(first)
		}
	}
}

func BenchmarkGlobalSearch(b *testing.B) {
	for _, names := range []int{20, 5000} {
		b.Run(fmt.Sprint(names), func(b *testing.B) {
			a, limited, _, _, group, _, _ := scopeFixture(b)
			admin := sessionFor(b, a, "search-admin", "admin")
			exec := func(sql string, args ...any) {
				if _, err := a.DB.Exec(sql, args...); err != nil {
					b.Fatal(err)
				}
			}
			exec("WITH RECURSIVE d(i) AS (SELECT 100 UNION ALL SELECT i+1 FROM d WHERE i<5099) INSERT INTO devices(id,hostname,status) SELECT i,'host-'||i,'online' FROM d")
			exec("INSERT INTO device_group_members(group_id,device_id) SELECT ?,id FROM devices WHERE id>=100 AND id%2=0", group)
			start := time.Now()
			exec("WITH RECURSIVE d(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM d WHERE i<20) INSERT INTO software(device_id,name) SELECT id,'app-'||((id*20+i)%?) FROM devices,d WHERE id>=100", names)
			elapsed := time.Since(start)
			var size int64
			if err := a.DB.QueryRow("SELECT page_count*page_size FROM pragma_page_count, pragma_page_size").Scan(&size); err != nil {
				b.Fatal(err)
			}
			b.Logf("insert=%v bytes=%d", elapsed, size)
			h := a.Routes()
			for i, c := range []*http.Cookie{admin, limited} {
				for _, q := range []string{"missing-test", "app"} {
					b.Run([]string{"admin", "limited"}[i]+"/"+q, func(b *testing.B) {
						for b.Loop() {
							r := httptest.NewRequest("GET", "/api/search?q="+q, nil)
							r.RemoteAddr = "127.0.0.1:1234"
							r.AddCookie(c)
							w := httptest.NewRecorder()
							h.ServeHTTP(w, r)
							if w.Code != 200 {
								b.Fatal(w.Body.String())
							}
						}
					})
				}
			}
		})
	}
}
