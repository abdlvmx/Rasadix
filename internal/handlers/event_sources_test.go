//go:build !standard

package handlers

import (
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"rasadix/internal/securityevents"
)

func TestExternalEventSource(t *testing.T) {
	a := newTestApp(t)
	store, err := securityevents.Open(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	a.Events = store
	eventsConfigureTLS(t)
	admin := sessionFor(t, a, "source-admin", "admin")
	analyst := sessionFor(t, a, "source-reader", "analyst")
	path := "/events?tab=sources"
	if w := mfaRequest(a, "GET", path, nil, analyst); w.Code != 403 {
		t.Fatal("analyst", w.Code)
	}
	change := func(op, rev string, want int) string {
		t.Helper()
		v := url.Values{"action": {op}, "name": {"Gateway"}, "revision": {rev}, "id": {"1"}}
		w := mfaRequest(a, "POST", "/events/sources", v, admin)
		if w.Code != want {
			t.Fatal(op, w.Code, w.Body.String()[:min(100, w.Body.Len())])
		}
		if want != 200 {
			return ""
		}
		m := regexp.MustCompile(`<code id="source-key">([a-f0-9]{64})</code>`).FindStringSubmatch(w.Body.String())
		if m == nil {
			t.Fatal("missing key")
		}
		return m[1]
	}
	change("create", "", 303)
	change("create", "", 409)
	key := change("issue", "1", 200)
	change("issue", "1", 409)
	const valid = `{"id":"evt1","type":"test","severity":"high","message":"<test>","user":"<Alice>","src_ip":"::ffff:192.0.2.1","action":"deny"}`
	send := func(scheme, k, body string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", scheme+"://127.0.0.1/api/agent-events/ingest", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer "+k)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.Routes().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	send("http", key, valid, 403)
	send("https", strings.Repeat("a", 64), valid, 401)
	send("https", key, valid+"{}", 400)
	send("https", key, valid, 201)
	send("https", key, valid, 200)
	send("https", key, strings.Replace(valid, "high", "low", 1), 409)
	html := mfaRequest(a, "GET", path, nil, admin).Body.String()
	if !strings.Contains(html, "&lt;Alice&gt;") || !strings.Contains(html, "192.0.2.1") || !strings.Contains(html, "Действие · block") || strings.Contains(html, key) || strings.Count(html, "&lt;test&gt;") != 1 || !strings.Contains(html, "Gateway") {
		t.Fatal("journal or key visibility")
	}
	next := change("issue", "2", 200)
	send("https", key, valid, 401)
	change("disable", "3", 303)
	send("https", next, valid, 401)
}
