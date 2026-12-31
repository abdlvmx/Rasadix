package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAPIQuotaIsolation(t *testing.T) {
	// No network operations: the downstream handler only records admission.
	h := (&App{}).withSecurity(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	call := func(method, path, peer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = peer
		r.AddCookie(&http.Cookie{Name: csrfCookie, Value: "test"})
		r.Header.Set("X-CSRF-Token", "test")
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		method, path string
		max          int
	}{
		{"POST", "/api/scan", 6},
		{"GET", "/api/diagnostics/archive", 10},
		{"GET", "/api/search?q=xx", 180},
		{"POST", "/api/ping", 120},
		{"POST", "/api/tasks/1/cancel", 120},
		{"GET", "/api/devices/status", 1200},
		{"GET", "/events/api/v1/queue", 600},
		{"POST", "/api/agent-heartbeat", 120},
	} {
		t.Run(tc.path, func(t *testing.T) {
			for i := 0; i < tc.max; i++ {
				if w := call(tc.method, tc.path, "127.0.0.1:1234"); w.Code != 204 {
					t.Fatalf("request %d: %d", i+1, w.Code)
				}
			}
			w := call(tc.method, tc.path, "127.0.0.1:9876")
			delay, err := strconv.Atoi(w.Header().Get("Retry-After"))
			if w.Code != 429 || err != nil || delay < 1 || delay > 60 {
				t.Errorf("limit: status=%d Retry-After=%d", w.Code, delay)
			}
			if w := call(tc.method, tc.path, "127.0.0.2:9876"); w.Code != 204 {
				t.Error("different peer blocked")
			}
		})
	}
	for _, path := range []string{"/api/agent-tasks/poll", "/api/agent-events/ingest", "/api/agent-package", "/api/devices/42/tasks", "/events/api/v1/inbox"} {
		if w := call("GET", path, "127.0.0.1:1111"); w.Code != 429 {
			t.Errorf("%s: expected shared budget, got %d", path, w.Code)
		}
	}
	if w := call("GET", "/healthz", "127.0.0.1:1111"); w.Code != 204 {
		t.Fatal("health check throttled")
	}
}

func TestWindowLimiterConcurrentAndBounded(t *testing.T) {
	l := newWindowLimiter(10, time.Minute)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if l.allow("peer") {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 10 {
		t.Fatalf("accepted %d", accepted.Load())
	}
	for i := 1; i < maxLimiterKeys; i++ {
		l.m[strconv.Itoa(i)] = &winEntry{count: 1, reset: time.Now().Add(time.Minute)}
	}
	if l.allow("extra") || l.allow("peer") {
		t.Fatal("full limiter discarded active limits")
	}
	l.m["peer"].reset = time.Now().Add(-time.Second)
	if !l.allow("peer") {
		t.Fatal("expired window still blocked")
	}
}

func TestAPIRejectsInvalidInput(t *testing.T) {
	a := newTestApp(t)
	admin := sessionFor(t, a, "api-admin", "admin")
	for _, path := range []string{
		"/api/devices/0/software", "/api/devices/-1/metrics", "/api/devices/text/tasks",
		"/api/devices/9223372036854775808/disks", "/api/metrics/fleet?hours=2",
		"/api/devices/1/metrics?hours=6&hours=24", "/api/search?q=ab&q=cd",
		"/api/search?q=%FF", "/api/search?q=%00x", "/api/search?q=" + strings.Repeat("x", 257),
	} {
		if w := mfaRequest(a, "GET", path, nil, admin); w.Code != 400 {
			t.Errorf("%s: got %d", path, w.Code)
		}
	}
	for _, path := range []string{"/api/search?q=" + url.QueryEscape("Сеть"), "/api/search", "/api/metrics/fleet", "/api/devices/1/metrics?hours=2160"} {
		if w := mfaRequest(a, "GET", path, nil, admin); w.Code != 200 {
			t.Errorf("%s: got %d", path, w.Code)
		}
	}
	for _, body := range []string{"", "{}", "null", `{"ip":123}`, `{"ip":"invalid"}`, `{"ip":"","extra":1}`, `{"ip":""}{}`} {
		r := httptest.NewRequest("POST", "/api/ping", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(admin)
		w := httptest.NewRecorder()
		a.Ping(w, r)
		if w.Code != 400 {
			t.Errorf("ping %q: got %d", body, w.Code)
		}
	}
}

func TestPingInput(t *testing.T) {
	for _, tc := range []struct{ typ, body, want string }{
		{"application/json; charset=utf-8", `{"ip":"192.0.2.1"}`, "192.0.2.1"},
		{"", `{"ip":"2001:db8::1"}`, "2001:db8::1"},
		{"application/x-www-form-urlencoded", "ip=192.0.2.2&csrf_token=abc", "192.0.2.2"},
		{"application/x-www-form-urlencoded", "ip=192.0.2.2&ip=192.0.2.1", ""},
		{"application/json", `{"ip":"192.0.2.1","ip":"192.0.2.2"}`, ""},
		{"application/json", `{"ip":"192.0.2.1","unknown":true}`, ""},
		{"application/json", `{"ip":"192.0.2.1"} {}`, ""},
		{"application/json", `{"ip":"example.org"}`, ""},
		{"application/json", `{"ip":"192.0.2.1/24"}`, ""},
		{"text/html", `{"ip":"192.0.2.1"}`, ""},
	} {
		r := httptest.NewRequest("POST", "/api/ping", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", tc.typ)
		if got, ok := pingAddress(r); ok != (tc.want != "") || ok && got != tc.want {
			t.Errorf("%s: got %q valid=%t", tc.body, got, ok)
		}
	}
}

func TestAPIRoutesHaveLimits(t *testing.T) {
	limits := newAPILimits()
	for _, route := range append(routesFromSource(t), routesFromFile(t, "securityevents.go")...) {
		p := route.pattern
		if !strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/events/api/") {
			continue
		}
		l := limits.forRequest(route.method, requestPath(p))
		if l == nil || l.max <= 0 || l.window != time.Minute {
			t.Errorf("missing quota: %s", p)
		}
		if (l == limits.agents) != isAgentRoute(p) {
			t.Errorf("wrong agent quota: %s", p)
		}
	}
}

func TestAPIBodyLimits(t *testing.T) {
	h := (&App{}).withSecurity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for path, size := range map[string]int{
		"/api/ping": 4096, "/api/agent-heartbeat": 1 << 20,
		"/api/agent-services": 8 << 20, "/api/agent-software": 8 << 20,
	} {
		for _, n := range []int{size, size + 1} {
			r := httptest.NewRequest("POST", path, strings.NewReader(strings.Repeat("x", n)))
			r.RemoteAddr = "127.0.0.1:1234"
			r.AddCookie(&http.Cookie{Name: csrfCookie, Value: "test"})
			r.Header.Set("X-CSRF-Token", "test")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if n == size && w.Code != 204 || n > size && w.Code != 413 {
				t.Errorf("%s bytes=%d: %d", path, n, w.Code)
			}
		}
	}
}

func TestAgentAPIEnvelopeCompatibility(t *testing.T) {
	app := newTestApp(t)
	key := testNonce(t)
	res, err := app.DB.Exec("INSERT INTO devices (hostname, agent_token) VALUES ('API-test', ?)", key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.Routes())
	defer srv.Close()
	const path = "/api/agent-tasks/poll"
	for _, payload := range []map[string]any{{}, {"protocol": 2, "future_field": true}} {
		if code, _ := agentPost(t, app, srv, path, key, payload); code != 200 {
			t.Fatalf("valid agent payload: %d", code)
		}
	}
	broken := []byte(`{"timestamp":`)
	code, _, _ := rawPost(t, srv, path, map[string]string{
		hdrDevice: strconv.FormatInt(id, 10), hdrSig: mac(key, broken),
	}, broken)
	if code != http.StatusBadRequest {
		t.Errorf("malformed agent payload: %d", code)
	}
}
