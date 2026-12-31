package handlers

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"rasadix/internal/config"
)

func TestHTTPSCookiesAreSecureAndHTTPRemainsUsable(t *testing.T) {
	for _, secure := range []bool{false, true} {
		r := httptest.NewRequest("GET", "http://panel.example.test/", nil)
		if secure {
			r.TLS = &tls.ConnectionState{}
		}
		w := httptest.NewRecorder()
		setSessionCookie(w, "secret", r)
		ensureCSRF(w, r)
		cookies := w.Result().Cookies()
		if len(cookies) != 2 {
			t.Fatalf("cookies: %+v", cookies)
		}
		for _, c := range cookies {
			if c.Secure != secure {
				t.Errorf("%s secure=%t want %t", c.Name, c.Secure, secure)
			}
		}
		w = httptest.NewRecorder()
		clearSessionCookie(w, r)
		if c := w.Result().Cookies()[0]; c.Secure != secure || c.MaxAge != -1 {
			t.Fatalf("logout cookie: %+v", c)
		}
	}
}

func TestHTTPSAgentAddressKeepsConfiguredCertificateName(t *testing.T) {
	t.Setenv("NETADMIN_DATA_DIR", t.TempDir())
	cfg := config.Load()
	cfg.TLSCertFile, cfg.TLSKeyFile, cfg.PublicURL = "server.crt", "server.key", "https://panel.example.test:8765"
	if err := config.Save(cfg); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "https://192.168.1.20:8765/settings", nil)
	if got := agentServerURL(r); got != cfg.PublicURL {
		t.Fatalf("agent URL changed certificate name: %q", got)
	}
	if got := localServerURL(r); got != cfg.PublicURL {
		t.Fatalf("local installer URL: %q", got)
	}
}

func TestHSTSOnlyOnConfiguredHTTPSHost(t *testing.T) {
	app := newTestApp(t)
	app.HSTS = config.HSTSPolicy{Host: "panel.example.test", Value: "max-age=300"}
	handler := app.Routes()
	for _, tc := range []struct{ target, want string }{
		{"https://PANEL.example.test:8765/login", "max-age=300"},
		{"https://panel.example.test/missing", "max-age=300"},
		{"http://panel.example.test/login", ""},
		{"https://alias.example.test/login", ""},
		{"https://localhost/login", ""},
		{"https://127.0.0.1/login", ""},
	} {
		r := httptest.NewRequest("GET", tc.target, nil)
		r.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if got := w.Header().Get("Strict-Transport-Security"); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.target, got, tc.want)
		}
	}
}

func TestAuthCookieLifecycle(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		r := httptest.NewRequest("GET", scheme+"://localhost/login", nil)
		r.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		setSessionCookie(w, "session-value", r)
		clearSessionCookie(w, r)
		setMFACookie(w, r, "challenge")
		setMFACookie(w, r, "")
		cookies := w.Result().Cookies()
		if len(cookies) != 4 {
			t.Fatalf("got %d cookies", len(cookies))
		}
		for i, c := range cookies {
			path, same := "/", http.SameSiteLaxMode
			if i >= 2 {
				path, same = "/login", http.SameSiteStrictMode
			}
			if !c.HttpOnly || c.Secure != (scheme == "https") || c.SameSite != same || c.Path != path || c.Domain != "" || c.MaxAge != []int{28800, -1, 300, -1}[i] {
				t.Errorf("%s cookie %d: %+v", scheme, i, c)
			}
		}
	}
}

func TestHTTPSUpgradesExistingCSRFCookie(t *testing.T) {
	r := httptest.NewRequest("GET", "https://panel.example.test/", nil)
	r.AddCookie(&http.Cookie{Name: csrfCookie, Value: "existing"})
	w := httptest.NewRecorder()
	if ensureCSRF(w, r) != "existing" {
		t.Fatal("changed CSRF token during HTTPS transition")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatal("expected a Secure, JS-readable CSRF cookie")
	}
}
