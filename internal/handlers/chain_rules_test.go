//go:build !standard

package handlers

import (
	"net/url"
	"path/filepath"
	"rasadix/internal/securityevents"
	"strings"
	"testing"
)

func TestChainRulesPanel(t *testing.T) {
	a := newTestApp(t)
	s, err := securityevents.Open(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a.Events = s
	admin := sessionFor(t, a, "chain-admin", "admin")
	analyst := sessionFor(t, a, "chain-analyst", "analyst")
	path := "/events?tab=chains"
	if w := mfaRequest(a, "GET", path, nil, analyst); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := mfaRequest(a, "GET", path, nil, admin); w.Code != 200 || !strings.Contains(w.Body.String(), "Сохранить правило") {
		t.Fatal(w.Code)
	}
	v := url.Values{"action": {"preview"}, "id": {"0"}, "revision": {"0"}, "name": {"VPN <test>"}, "threshold": {"3"}, "minutes": {"6"}, "after": {"0"}, "match": {"ip"}, "severity": {"Средняя"}, "days": {"7"}, "source": {"0"}}
	if w := mfaRequest(a, "POST", "/events/chains", v, analyst); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := mfaRequest(a, "POST", "/events/chains", v, admin); w.Code != 200 || !strings.Contains(w.Body.String(), "Изменения не сохранены") {
		t.Fatal(w.Code)
	}
	v.Set("action", "save")
	if w := mfaRequest(a, "POST", "/events/chains", v, admin); w.Code != 303 {
		t.Fatal(w.Code)
	}
	if w := mfaRequest(a, "GET", path+"&edit=2", nil, admin); w.Code != 200 || !strings.Contains(w.Body.String(), "VPN &lt;test&gt;") {
		t.Fatal(w.Code)
	}
}

func TestScenarioEditor(t *testing.T) {
	a := newTestApp(t)
	s, err := securityevents.Open(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a.Events = s
	admin := sessionFor(t, a, "scenario-admin", "admin")
	for _, k := range []string{"new", "0", "1", "2", "3", "4", "5"} {
		w := mfaRequest(a, "GET", "/events?tab=chains&preset="+k, nil, admin)
		if w.Code != 200 || strings.Count(w.Body.String(), `name="step"`) != 6 {
			t.Fatal(k, w.Code)
		}
	}
	v := url.Values{"action": {"preview"}, "id": {"0"}, "revision": {"0"}, "name": {"SOC"}, "threshold": {"1"}, "minutes": {"6"}, "match": {"scenario"}, "group": {"ip"}, "step": {"threat", "login", "custom_action", "", "", ""}, "severity": {"Средняя"}, "days": {"7"}}
	if w := mfaRequest(a, "POST", "/events/chains", v, admin); w.Code != 200 || !strings.Contains(w.Body.String(), "custom_action") {
		t.Fatal(w.Code)
	}
	v.Set("action", "save")
	if w := mfaRequest(a, "POST", "/events/chains", v, admin); w.Code != 303 {
		t.Fatal(w.Code)
	}
	if w := mfaRequest(a, "GET", "/events?tab=chains&edit=2", nil, admin); w.Code != 200 || !strings.Contains(w.Body.String(), "custom_action") {
		t.Fatal(w.Code)
	}
}
