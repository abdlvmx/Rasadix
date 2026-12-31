//go:build !standard

package handlers

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rasadix/internal/config"
	"rasadix/internal/edition"
	"rasadix/internal/securityevents"
)

func TestSwitchSIEMAndRestore(t *testing.T) {
	a := newTestApp(t)
	dir := config.DataDir()
	stop, err := a.StartEvents(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	if a.Events == nil || !edition.Enabled() {
		t.Fatal("missing default SIEM")
	}
	f := findingFixture(t, a)
	before, err := a.Events.Policy(t.Context(), f.DeviceID, "event-token")
	if err != nil {
		t.Fatal(err)
	}
	admin := sessionFor(t, a, "caseadmin", "admin")
	analyst := sessionFor(t, a, "caseanalyst", "analyst")
	post := url.Values{"mode": {"standard"}, "confirm": {"1"}}
	if w := mfaRequest(a, "POST", "/settings/mode", post, analyst); w.Code != 403 {
		t.Fatalf("analyst: %d", w.Code)
	}
	if w := mfaRequest(a, "POST", "/settings/mode", post, admin); w.Code != 303 {
		t.Fatal(w.Code)
	}
	if a.Events != nil || edition.Enabled() {
		t.Fatal("store running")
	}
	for _, code := range []string{"INC-ABC123", "EV-ABC123", "NORMAL123"} {
		result, err := a.DB.Exec("INSERT INTO tickets(code,title) VALUES(?, 'private-test-title')", code)
		if err != nil {
			t.Fatal(err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "/help/track?code="+code, nil)
		rec := httptest.NewRecorder()
		a.HelpTrack(rec, req)
		want := code == "NORMAL123"
		if !want {
			reply := httptest.NewRequest("POST", "/help/track/reply", strings.NewReader("code="+code+"&body=test"))
			reply.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			a.HelpReply(out, reply)
			if out.Code != 404 {
				t.Errorf("public reply for %s: %d", code, out.Code)
			}
		}
		if rec.Code != 200 || strings.Contains(rec.Body.String(), "private-test-title") != want || a.ticketVisible(req, id) != want {
			t.Errorf("wrong ticket visibility: %s", code)
		}
	}
	for _, p := range []string{"/events", "/events/api/v1/queue", "/events/operations?view=report", "/events?tab=center", "/events/cases", "/events/findings/1", "/%65vents", "/events%2fcases"} {
		if w := mfaRequest(a, "GET", p, nil, admin); w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/api/agent-events/batch", "/api/agent-events/ingest", "/events/chains", "/events/operations", "/events/assistant", "/events/respond", "/events/cases"} {
		if w := mfaRequest(a, "POST", p, url.Values{}, admin); w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	w := eventsSignedCall(t, a, f.DeviceID, "event-token", "/api/agent-events/poll", map[string]any{}, true)
	if w.Code != 404 {
		t.Fatalf("disabled poll: %d", w.Code)
	}
	if w = mfaRequest(a, "GET", "/dashboard", nil, admin); w.Code != 200 || strings.Contains(w.Body.String(), "/events") || strings.Contains(w.Body.String(), "Rasadix Events") || strings.Contains(w.Body.String(), "SIEM") {
		t.Error("Standard dashboard contains Events or failed", w.Code)
	}
	stop()
	stop, err = a.StartEvents(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.Events != nil {
		t.Fatal("mode lost after restart")
	}
	post.Set("mode", "siem")
	if w = mfaRequest(a, "POST", "/settings/mode", post, admin); w.Code != 303 {
		t.Fatal(w.Code)
	}
	after, err := a.Events.Policy(t.Context(), f.DeviceID, "event-token")
	if err != nil || !after.Enabled || after.Generation == before.Generation {
		t.Fatalf("stale policy: %+v %v", after, err)
	}
	if _, err = a.Events.Finding(context.Background(), f.ID); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateStandard(t *testing.T) {
	a := newTestApp(t)
	sessionFor(t, a, "existing", "admin")
	stop, err := a.StartEvents(config.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if a.Events != nil || edition.Enabled() {
		t.Fatal("upgraded without consent")
	}
}

func TestCaseHistoryAccessAndConflict(t *testing.T) {
	a := newEventsTestApp(t)
	f := findingFixture(t, a)
	admin := sessionFor(t, a, "investigator", "admin")
	viewer := sessionFor(t, a, "readonly", "viewer")
	if w := mfaRequest(a, "GET", "/events/cases", nil, viewer); w.Code != 403 {
		t.Fatal(w.Code)
	}
	rows, err := a.Events.Investigations(context.Background(), true, nil, securityevents.CaseFilter{Finding: f.ID})
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	c := rows[0]
	v := url.Values{"id": {fmt.Sprint(c.ID)}, "revision": {fmt.Sprint(c.Revision)}, "state": {"closed"}, "comment": {"<test-comment>"}}
	if w := mfaRequest(a, "POST", "/events/cases", v, admin); w.Code != 400 {
		t.Fatalf("missing result %d", w.Code)
	}
	v.Set("result", "Проверено")
	if w := mfaRequest(a, "POST", "/events/cases", v, admin); w.Code != 303 {
		t.Fatalf("%d: %s", w.Code, w.Body.String())
	}
	if w := mfaRequest(a, "POST", "/events/cases", v, admin); w.Code != 409 {
		t.Fatalf("stale revision %d", w.Code)
	}
	w := mfaRequest(a, "GET", fmt.Sprintf("/events/cases?finding=%d&report=1", f.ID), nil, admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "&lt;test-comment&gt;") || strings.Contains(w.Body.String(), "<test-comment>") {
		t.Fatalf("report: %d", w.Code)
	}
}

func TestFirstRunDefersSIEMUntilSetup(t *testing.T) {
	for _, selected := range []string{"standard", "siem"} {
		t.Run(selected, func(t *testing.T) {
			a := newTestApp(t)
			dir := config.DataDir()
			if selected == "standard" {
				t.Setenv("RASADIX_SYSLOG_CONFIG", filepath.Join(dir, "missing.json"))
			}
			stop, err := a.StartServerMode(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			absent := func() {
				t.Helper()
				if _, err := os.Stat(filepath.Join(dir, "security-events.db")); !os.IsNotExist(err) || a.Events != nil {
					t.Fatal("SIEM started before consent", err)
				}
			}
			absent()
			if w := mfaRequest(a, "GET", "/events", nil); w.Code != 404 {
				t.Fatalf("before setup %d", w.Code)
			}
			form := url.Values{"username": {"firstadmin"}, "password": {"Bootstrap-245!"}}
			if selected == "standard" {
				form.Set("mode", selected)
				retry := mfaRequest(a, "POST", "/setup", url.Values{"mode": {selected}, "username": {"firstadmin"}, "password": {"short"}})
				if retry.Code != 200 || !strings.Contains(retry.Body.String(), `value="standard" selected`) || !strings.Contains(retry.Body.String(), `value="firstadmin"`) {
					t.Fatal("setup lost the selected mode or username after validation")
				}
				absent()
			}
			w := mfaRequest(a, "POST", "/setup", form)
			if w.Code != 303 {
				t.Fatal(w.Code, w.Body.String())
			}
			if selected == "standard" {
				absent()
				if edition.Enabled() {
					t.Fatal("wrong mode")
				}
			} else if a.Events == nil || !edition.Enabled() {
				t.Fatal("SIEM not started")
			}
		})
	}
}
