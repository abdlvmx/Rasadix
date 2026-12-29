//go:build !standard

package handlers

import (
	"context"
	"html"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"rasadix/internal/securityevents"
)

func TestExplorerPanel(t *testing.T) {
	a := newTestApp(t)
	s, err := securityevents.Open(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a.Events = s
	admin := sessionFor(t, a, "explorer-admin", "admin")
	analyst := sessionFor(t, a, "explorer-analyst", "analyst")
	ctx := context.Background()
	id, err := s.CreateSource(ctx, "VPN")
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.ChangeSourceKey(ctx, id, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	e := securityevents.ExternalEvent{ID: "first", Type: "network", Severity: "high", Message: "secret <test>", EventFields: securityevents.EventFields{Action: "deny", SrcIP: "192.0.2.1"}}
	if _, err = s.AcceptExternal(ctx, key, e); err != nil {
		t.Fatal(err)
	}
	e.ID = "second"
	e.Action = ""
	if _, err = s.AcceptExternal(ctx, key, e); err != nil {
		t.Fatal(err)
	}
	rule := securityevents.ScenarioPresets()[5]
	rule.Threshold = 1
	rule.Enabled = true
	if _, err = s.SaveChainRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	if err = s.Correlate(ctx); err != nil {
		t.Fatal(err)
	}
	v := url.Values{"action": {"save"}, "name": {"MyVPN"}, "query": {"tab=explorer&text=secret"}}
	if w := mfaRequest(a, "POST", "/events/searches", v, admin); w.Code != 303 {
		t.Fatal(w.Code)
	}
	path := "/events?tab=explorer"
	w := mfaRequest(a, "GET", path, nil, admin)
	body := w.Body.String()
	for _, want := range []string{"secret &lt;test&gt;", "MyVPN", "Создать правило · type:network", "#chain-2-", "Создать правило · block", "Нормализованные поля"} {
		if w.Code != 200 || !strings.Contains(body, want) {
			t.Fatal(w.Code, want, body[:min(len(body), 100)])
		}
	}
	if w := mfaRequest(a, "GET", path, nil, analyst); w.Code != 200 || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "MyVPN") {
		t.Fatal(w.Code)
	}
	link := regexp.MustCompile(`href="([^"]+)">Создать правило · block`).FindStringSubmatch(body)
	if len(link) != 2 {
		t.Fatal("missing draft link")
	}
	draft := mfaRequest(a, "GET", html.UnescapeString(link[1]), nil, admin)
	if draft.Code != 200 || !strings.Contains(draft.Body.String(), `value="block" required`) || !strings.Contains(draft.Body.String(), `name="source" value="1" checked`) {
		t.Fatal(draft.Code, "draft not prefilled")
	}
	v.Set("action", "remove")
	if w := mfaRequest(a, "POST", "/events/searches", v, admin); w.Code != 303 {
		t.Fatal(w.Code)
	}
}
