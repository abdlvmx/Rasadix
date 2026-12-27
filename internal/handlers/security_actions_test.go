//go:build securityevents

package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"rasadix/internal/config"
	"rasadix/internal/eventlog"
	"rasadix/internal/securityevents"
)

func TestLinuxIncidentPanelAndTicket(t *testing.T) {
	ctx := context.Background()
	a := newTestApp(t)
	eventsConfigureTLS(t)
	// Drive the action worker explicitly at each database boundary.
	store, err := securityevents.Open(config.DataDir() + "/actions-test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	a.Events = store
	admin := sessionFor(t, a, "events-admin", "admin")
	analyst := sessionFor(t, a, "events-analyst", "analyst")
	viewer := sessionFor(t, a, "events-viewer", "viewer")
	id := eventsTestPC(t, a, "linux-token")
	if _, err = a.DB.Exec(`UPDATE devices SET device_type='Сервер', os_type='Linux',agent_capabilities='["linux_events_v1"]' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	p, err := a.Events.SetPolicy(ctx, id, "linux-token", true, "linux_all")
	if err != nil {
		t.Fatal(err)
	}
	page := func(path string, cookie *http.Cookie, h http.HandlerFunc) string {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if strings.HasPrefix(path, "/tickets/") {
			r.SetPathValue("id", strings.TrimPrefix(path, "/tickets/"))
		}
		if strings.HasPrefix(path, "/events/findings/") {
			r.SetPathValue("id", strings.TrimPrefix(path, "/events/findings/"))
		}
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	settings := page("/events?tab=rules", admin, a.SecurityEventsPage)
	for _, expected := range []string{"linux_sudo", "linux_ssh_success", "linux_ssh_failures", "linux_service", "nginx.service", `name="ticket"`, `name="email"`, "Добавить исключение"} {
		if !strings.Contains(settings, expected) {
			t.Fatalf("missing setting %q", expected)
		}
	}
	rule := "linux_sudo"
	form := url.Values{"revision": {"1"}, "enabled": {"1"}, "threshold": {"2"}, "window": {"10"}, "ticket": {"1"}, "email": {"1"}}
	if w := findingFormCall(a, admin, "/events/rules/"+rule, rule, form, a.UpdateSecurityRule); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	ex := url.Values{"device": {strconv.FormatInt(id, 10)}, "hours": {"2"}, "reason": {"test"}, "value": {"different"}, "scope": {"account"}}
	if w := findingFormCall(a, admin, "/events/rules/"+rule+"/exceptions", rule, ex, a.AddSecurityException); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	batch := eventsTestBatch(p)
	e := securityevents.Event{StreamID: p.Generation, EventID: eventlog.SudoDenied, Provider: "sudo", Channel: "sudo", Version: 1, TimeUTC: time.Now().UTC(), RecordID: 1, Fields: map[string]string{"User": "privateuser"}}
	batch.Events = []securityevents.Event{e, e}
	batch.Events[1].RecordID = 2
	for range 2 {
		w := eventsSignedCall(t, a, id, "linux-token", "/api/agent-events/batch", map[string]any{"batch": batch}, true)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	actions, err := a.Events.PendingActions(ctx)
	if err != nil || len(actions) != 1 || !actions[0].Email || !actions[0].Ticket {
		t.Fatal(actions, err)
	}
	path := fmt.Sprintf("/events/findings/%d", actions[0].FindingID)
	if body := page("/events?tab=findings&rule=linux_sudo", analyst, a.SecurityEventsPage); !strings.Contains(body, path) || !strings.Contains(body, "privateuser") {
		t.Fatal("missing finding")
	}
	if body := page("/dashboard", admin, a.Dashboard); !strings.Contains(body, "Новые инциденты Linux") || !strings.Contains(body, path) {
		t.Fatal("missing administrator alert")
	}
	if body := page("/dashboard", viewer, a.Dashboard); strings.Contains(body, "Новые инциденты Linux") || strings.Contains(body, path) {
		t.Fatal("alert leaked")
	}
	// Ticket committed, process interrupted before Events acknowledged it.
	if _, err = a.DB.Exec(`CREATE TRIGGER delayed BEFORE INSERT ON tickets BEGIN SELECT RAISE(FAIL,'retry later'); END`); err != nil {
		t.Fatal(err)
	}
	var messages []string
	send := func(text string) { messages = append(messages, text) }
	if err = a.processIncidentActions(ctx, send); err == nil || len(messages) != 0 {
		t.Fatal("action lost during outage")
	}
	if _, err = a.DB.Exec(`DROP TRIGGER delayed`); err != nil {
		t.Fatal(err)
	}
	if err = a.createIncidentTicket(ctx, actions[0]); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = a.processIncidentActions(ctx, send); err != nil {
			t.Fatal(err)
		}
	}
	if len(messages) != 1 || strings.Contains(messages[0], "privateuser") || !strings.Contains(messages[0], path) {
		t.Fatal("incorrect notification", messages)
	}
	var code, title, description string
	var count int
	if err = a.DB.QueryRow(`SELECT COUNT(*),code,title,description FROM tickets WHERE reporter_name='Rasadix Events'`).Scan(&count, &code, &title, &description); err != nil || count != 1 || strings.Contains(title+description, "privateuser") || !strings.Contains(description, path) {
		t.Fatal(count, err, title, description)
	}
	var tid int64
	if err = a.DB.QueryRow(`SELECT id FROM tickets WHERE code=?`, code).Scan(&tid); err != nil {
		t.Fatal(err)
	}
	if body := page(fmt.Sprintf("/tickets/%d", tid), admin, a.TicketDetailPage); !strings.Contains(body, `href="`+path+`"`) {
		t.Fatal("missing ticket backlink")
	}
	if body := page("/help/track?code="+code, nil, a.HelpTrack); strings.Contains(body, title) {
		t.Fatal("internal ticket exposed at public portal")
	}
	if body := page(path, admin, a.SecurityFindingPage); strings.Count(body, "Внутренняя заявка №") != 1 || !strings.Contains(body, "privateuser") {
		t.Fatal("missing ticket link or evidence")
	}
	if body := page(path, analyst, a.SecurityFindingPage); strings.Contains(body, "Внутренняя заявка №") {
		t.Fatal("ticket link exposed to analyst")
	}
}
