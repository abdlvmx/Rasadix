package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"rasadix/internal/auth"
	"rasadix/internal/directory"
	"strings"
	"testing"

	"rasadix/internal/config"
)

func TestDirectoryAccess(t *testing.T) {
	a := newTestApp(t)
	admin := sessionFor(t, a, "admin", "admin")
	viewer := sessionFor(t, a, "viewer", "viewer")
	csrf := &http.Cookie{Name: csrfCookie, Value: "dir-test"}
	f := url.Values{"action": {"save"}, "csrf_token": {csrf.Value}, "kind": {"ad"}, "url": {"ldaps://example.org"}, "base": {"DC=example,DC=org"}, "bind": {"sync@example.org"}, "password": {"test_secret"}}
	const path = "/settings/directory"
	if post(t, a, path, f, viewer, csrf).Code != 403 {
		t.Fatal("viewer allowed")
	}
	a.Demo = true
	if post(t, a, path, f, admin, csrf).Code != 403 {
		t.Fatal("demo allowed")
	}
	a.Demo = false
	rec := post(t, a, path, f, admin, csrf)
	if !strings.Contains(rec.Body.String(), "Подключение сохранено") || strings.Contains(rec.Body.String(), "test_secret") {
		t.Fatal("save or masking")
	}
	f.Set("url", "ldaps://other.example.org")
	f.Set("password", "")
	post(t, a, path, f, admin, csrf)
	if config.Load().Directory.URL != "ldaps://example.org" {
		t.Fatal("password reused on new host")
	}
}

func TestDirectoryLocalActivation(t *testing.T) {
	a := newTestApp(t)
	admin := sessionFor(t, a, "admin", "admin")
	actor := &http.Cookie{Name: csrfCookie, Value: "dir-test"}
	c := config.Directory{Kind: "ldap", URL: "ldaps://example.org", Accounts: true}
	people := []directory.Person{{Key: "abc", Name: "Employee", Login: "employee"}}
	sync := func() {
		p, err := directory.Sync(t.Context(), a.DB, c, people, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = directory.Sync(t.Context(), a.DB, c, people, p.Token); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	var id int64
	if err := a.DB.QueryRow("SELECT id FROM users WHERE username='employee'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/users/%d/toggle", id)
	f := url.Values{"csrf_token": {actor.Value}}
	if post(t, a, path, f, admin, actor).Code != 400 {
		t.Fatal("empty password accepted")
	}
	f.Set("password", "Local-Password-542")
	if post(t, a, path, f, admin, actor).Code != 303 {
		t.Fatal("activation failed")
	}
	var hash string
	if err := a.DB.QueryRow("SELECT password_hash FROM users WHERE id=? AND is_active=1", id).Scan(&hash); err != nil || !auth.VerifyPassword(f.Get("password"), hash) {
		t.Fatal("local password not set")
	}
	if _, err := auth.CreateSession(a.DB, id); err != nil {
		t.Fatal(err)
	}
	people[0].Disabled = true
	sync()
	if post(t, a, path, f, admin, actor).Code != 409 {
		t.Fatal("directory lock bypassed")
	}
	var count int
	if err := a.DB.QueryRow("SELECT count(*) FROM sessions WHERE user_id=?", id).Scan(&count); err != nil || count != 0 {
		t.Fatal("sessions not revoked")
	}
}
