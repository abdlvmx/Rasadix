package handlers

import (
	"net/http"
	"net/http/httptest"
	"rasadix/internal/auth"
	"testing"
)

func TestSessionRecheckedOnNextRequest(t *testing.T) {
	a, limited, full, user, _, _, _ := scopeFixture(t)
	h := a.Routes()
	check := func(c *http.Cookie, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/devices/status?summary=1", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.AddCookie(c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
	}
	check(limited, 200)
	check(full, 200)
	if _, err := a.DB.Exec("UPDATE users SET is_active=0 WHERE id=?", user); err != nil {
		t.Fatal(err)
	}
	check(limited, 403)
	check(full, 200)
	auth.DeleteSession(a.DB, full.Value)
	check(full, 403)
}
