package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"rasadix/internal/auth"
	"rasadix/internal/config"
	"rasadix/internal/maintenance"
)

func TestSessionAdministration(t *testing.T) {
	a := newTestApp(t)
	admin := sessionFor(t, a, "admin-maint", "admin")
	other := sessionFor(t, a, "other-maint", "user")
	req := httptest.NewRequest("GET", "/users", nil)
	req.AddCookie(admin)
	sessions, err := auth.ActiveSessions(a.DB, req)
	if err != nil || len(sessions) != 2 {
		t.Fatal(err, len(sessions))
	}
	w := mfaRequest(a, "GET", "/users", nil, admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Активные сессии") || strings.Contains(w.Body.String(), other.Value) {
		t.Fatal(w.Code)
	}
	for _, s := range sessions {
		path := "/users/" + strconv.FormatInt(s.ID, 10) + "/manage"
		v := url.Values{"action": {"revoke"}, "session_id": {s.Selector}}
		if s.Current {
			if w = mfaRequest(a, "POST", path, v, admin); w.Code != 409 {
				t.Fatal(w.Code)
			}
			continue
		}
		if w = mfaRequest(a, "POST", path, v, other); w.Code != 403 {
			t.Fatal(w.Code)
		}
		if w = mfaRequest(a, "POST", path, v, admin); w.Code != 303 {
			t.Fatal(w.Code)
		}
		req := httptest.NewRequest("GET", "/users", nil)
		req.AddCookie(other)
		if auth.CurrentUser(a.DB, req) != nil {
			t.Fatal("session still active")
		}
		v = url.Values{"action": {"role"}, "previous": {"user"}, "role": {"viewer"}}
		if w = mfaRequest(a, "POST", path, v, admin); w.Code != 303 {
			t.Fatal(w.Code)
		}
		if w = mfaRequest(a, "POST", path, v, admin); w.Code != 409 {
			t.Fatal("stale role accepted", w.Code)
		}
	}
}

func TestMaintenanceScheduling(t *testing.T) {
	a := newTestApp(t)
	admin := sessionFor(t, a, "release-admin", "admin")
	op := sessionFor(t, a, "release-user", "user")
	path := "/settings/maintenance"
	form := url.Values{"operation": {"snapshot"}}
	post := func(c *http.Cookie, code int) {
		t.Helper()
		w := mfaRequest(a, "POST", path, form, c)
		if w.Code != code {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	post(op, 403)
	post(admin, 400)
	form.Set("confirm", "yes")
	post(admin, 303)
	if maintenance.Pending(config.DataDir()) != "snapshot" {
		t.Fatal("request not persisted")
	}
	w := mfaRequest(a, "GET", "/settings", nil, admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Отменить операцию") {
		t.Fatal(w.Code)
	}
	form.Set("operation", "cancel")
	post(admin, 303)
	if maintenance.Pending(config.DataDir()) != "" {
		t.Fatal("not cancelled")
	}
}
func TestPilotUpdate(t *testing.T) {
	a := newTestApp(t)
	addAgentBuild(t, a, "agent.exe", "matching-edition-fixture", "deadbeef")
	_, err := a.DB.Exec("INSERT INTO devices(id,hostname,agent_token) VALUES(12,'pc1','x'),(13,'pc2','y')")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"999", "12"} {
		w := httptest.NewRecorder()
		a.DeployAgentUpdate(w, adminReq(t, a, "POST", "/packages/agent-update", "package_id=1&rollout=pilot&pilot_id="+id))
		if id == "999" && w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
	var n, id int
	if err = a.DB.QueryRow("SELECT count(*),min(device_id) FROM agent_tasks WHERE kind='selfupdate'").Scan(&n, &id); err != nil || n != 1 || id != 12 {
		t.Fatal(n, id, err)
	}
}
