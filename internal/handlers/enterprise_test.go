//go:build !standard

package handlers

import (
	"net/url"
	"strings"
	"testing"
)

func TestWorkspaceRoutes(t *testing.T) {
	a := newEventsTestApp(t)
	admin := sessionFor(t, a, "administrator", "admin")
	analyst := sessionFor(t, a, "analyst", "analyst")
	for _, tab := range []string{"playbooks", "branches", "behavior", "knowledge"} {
		w := mfaRequest(a, "GET", "/events/operations?view="+tab, nil, admin)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "</html>") {
			t.Fatalf("%s %d", tab, w.Code)
		}
	}
	v := url.Values{"action": {"preview"}, "name": {"PreviewTest"}, "origin": {"any"}, "level": {"high"}, "note": {"Verify"}, "hours": {"4"}}
	path := "/events/operations?view=playbooks"
	if w := mfaRequest(a, "POST", path, v, analyst); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := mfaRequest(a, "POST", path, v, admin); w.Code != 200 || !strings.Contains(w.Body.String(), "Никакие действия") {
		t.Fatal(w.Code)
	}
	v.Set("action", "play")
	if w := mfaRequest(a, "POST", path, v, admin); w.Code != 400 {
		t.Fatal(w.Code)
	}
	v.Set("confirm", "yes")
	if w := mfaRequest(a, "POST", path, v, admin); w.Code != 303 {
		t.Fatal(w.Code)
	}
}
