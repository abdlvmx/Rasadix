//go:build !standard

package handlers

import (
	"fmt"
	"net/url"
	"rasadix/internal/securityevents"
	"strings"
	"testing"
)

func TestOperationsFlow(t *testing.T) {
	a := newEventsTestApp(t)
	f := findingFixture(t, a)
	admin := sessionFor(t, a, "administrator", "admin")
	analyst := sessionFor(t, a, "second", "analyst")
	viewer := sessionFor(t, a, "readonly", "viewer")
	const inbox = "/events/operations?view=inbox"
	const report = "/events/operations?view=report"
	asset := fmt.Sprintf("/events/operations?view=asset&device=%d", f.DeviceID)
	if _, err := a.DB.Exec("INSERT INTO software(device_id,name,version) VALUES(?,'Example','1')", f.DeviceID); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{inbox, "/events/api/v1/inbox", report, asset, "/events/operations?view=patches", report + "&export=csv", "/events?tab=explorer&export=csv", "/events?tab=explorer&export=json"} {
		if w := mfaRequest(a, "GET", path, nil, viewer); w.Code != 403 {
			t.Fatalf("%s viewer %d", path, w.Code)
		}
		w := mfaRequest(a, "GET", path, nil, admin)
		if w.Code != 200 || w.Body.Len() == 0 || strings.Contains(path, "export=") && !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
			t.Fatalf("%s %d %.150s", path, w.Code, w.Body.String())
		}
	}
	rows, err := a.Events.Investigations(t.Context(), true, nil, securityevents.CaseFilter{Finding: f.ID})
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	c := rows[0]
	preview := fmt.Sprintf("/events/cases?id=%d&preview=1", c.ID)
	if w := mfaRequest(a, "GET", preview, nil, viewer); w.Code != 403 {
		t.Fatal("preview exposed", w.Code)
	}
	if w := mfaRequest(a, "GET", preview, nil, analyst); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), fmt.Sprintf(`"id":%d`, c.ID)) {
		t.Fatal("case preview", w.Code)
	}
	if w := mfaRequest(a, "GET", "/events/api/v1/inbox", nil, admin); !strings.Contains(w.Body.String(), `"count":1`) {
		t.Fatal("notice missing", w.Body.String())
	}

	v := url.Values{"id": {fmt.Sprint(c.ID)}, "revision": {fmt.Sprint(c.Revision)}, "action": {"read"}}
	if w := mfaRequest(a, "POST", inbox, v, admin); w.Code != 303 {
		t.Fatal("read", w.Code, w.Body.String())
	}
	if w := mfaRequest(a, "GET", "/events/api/v1/inbox", nil, admin); !strings.Contains(w.Body.String(), `"count":0`) {
		t.Fatal("stale notice", w.Body.String())
	}
	if strings.Contains(mfaRequest(a, "GET", inbox, nil, admin).Body.String(), "INC-") || !strings.Contains(mfaRequest(a, "GET", inbox, nil, analyst).Body.String(), "INC-") {
		t.Fatal("receipts not personal")
	}
	if w := mfaRequest(a, "POST", "/events/respond", v, admin); w.Code != 400 {
		t.Fatal("missing confirmation", w.Code)
	}
	v.Set("confirm", "yes")
	if w := mfaRequest(a, "POST", "/events/respond", v, analyst); w.Code != 403 {
		t.Fatal(w.Code)
	}
	for range 2 {
		if w := mfaRequest(a, "POST", "/events/respond", v, admin); w.Code != 303 {
			t.Fatal("ticket", w.Code, w.Body.String())
		}
	}
	var count int
	if err := a.DB.QueryRow("SELECT count(*) FROM tickets WHERE code LIKE 'INC-%'").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	v = url.Values{"action": {"catalog"}, "catalog": {`[{"CVE":"CVE-2000-0000","Product":"Example","Version":"1","Score":7,"Remedy":"TestPatch"}]`}}
	if w := mfaRequest(a, "POST", asset, v, analyst); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := mfaRequest(a, "POST", asset, v, admin); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := mfaRequest(a, "GET", asset, nil, analyst); !strings.Contains(w.Body.String(), "TestPatch") {
		t.Fatal("missing patch", w.Code)
	}
	v = url.Values{"action": {"exclude"}, "product": {"Example"}, "version": {"1"}, "cve": {"CVE-2000-0000"}, "days": {"2"}}
	if w := mfaRequest(a, "POST", asset, v, admin); w.Code != 400 {
		t.Fatal(w.Code)
	}
	v.Set("reason", "ExceptionTest")
	if w := mfaRequest(a, "POST", asset, v, analyst); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := mfaRequest(a, "POST", asset, v, admin); w.Code != 303 {
		t.Fatal(w.Code)
	}
	if w := mfaRequest(a, "GET", asset, nil, admin); !strings.Contains(w.Body.String(), "ExceptionTest") {
		t.Fatal("missing exception", w.Code)
	}
	v.Set("action", "restore")
	if w := mfaRequest(a, "POST", asset, v, admin); w.Code != 303 {
		t.Fatal(w.Code)
	}
	if w := mfaRequest(a, "GET", asset, nil, admin); strings.Contains(w.Body.String(), "ExceptionTest") {
		t.Fatal("exception persists", w.Code)
	}
	if _, err = a.DB.Exec("UPDATE software SET version='2' WHERE device_id=?", f.DeviceID); err != nil {
		t.Fatal(err)
	}
	if w := mfaRequest(a, "GET", asset, nil, admin); strings.Contains(w.Body.String(), "TestPatch") {
		t.Fatal("wrong version")
	}
}

func TestOperationsExpression(t *testing.T) {
	f, v := explorerQuery(url.Values{"text": {"source:VPN AND severity:high"}, "fromUTC": {"2026-01-01T10:00"}, "toUTC": {"2026-01-01T12:00"}})
	if !f.Valid() || v.Has("text") || f.Source != "VPN" || f.Severity != "high" {
		t.Fatal(f, v)
	}
	f, _ = explorerQuery(url.Values{"text": {"a:b AND c:d"}})
	if f.Text != "a:b AND c:d" {
		t.Fatal(f)
	}
}
