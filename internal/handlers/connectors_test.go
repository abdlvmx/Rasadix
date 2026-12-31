//go:build !standard

package handlers

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"rasadix/internal/securityevents"
)

func TestDirectConnectors(t *testing.T) {
	t.Setenv(feedEnv, "")
	t.Setenv(hookEnv, "")
	a := newEventsTestApp(t)
	admin := sessionFor(t, a, "direct-test", "admin")
	analyst := sessionFor(t, a, "only-read", "analyst")
	path := "/events/operations?view=automation"
	v := url.Values{"action": {"connection"}, "section": {"model"}, "model": {"test-model"}, "port": {"1234"}}
	if w := mfaRequest(a, "POST", path, v, analyst); w.Code != 403 {
		t.Fatal(w.Code)
	}
	for _, form := range []url.Values{v, {"section": {"jira"}, "site": {"example.atlassian.net"}, "email": {"test@example.org"}, "token": {"jira-secret"}, "project": {"SOC"}, "type": {"Task"}}, {"section": {"telegram"}, "chat": {"-123"}, "bot": {"123:bot-secret"}}, {"section": {"nvd"}, "watch": {"CVE-2025-1234"}, "key": {"nvd-secret"}}} {
		form.Set("action", "connection")
		if w := mfaRequest(a, "POST", path, form, admin); w.Code != 303 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	w := mfaRequest(a, "GET", path, nil, admin)
	if w.Code != 200 || strings.Contains(w.Body.String(), "-secret") || !strings.Contains(w.Body.String(), "test-model") {
		t.Fatal("unexpected settings response", w.Code)
	}
	if data, e := os.ReadFile(integrationPath()); e != nil || strings.Contains(string(data), "-secret") || !strings.HasPrefix(string(data), sealedConnectors) {
		t.Fatal("unprotected connectors", e)
	}
	c, err := loadConnectors()
	if err != nil || !c.JiraReady() || !c.TelegramReady() || c.Port != "1234" {
		t.Fatal("settings")
	}
	ctx := t.Context()
	client := &http.Client{Transport: automationTransport(func(r *http.Request) (*http.Response, error) {
		code := 200
		reply := ""
		switch r.URL.Host {
		case "services.nvd.nist.gov":
			if r.URL.Query().Get("cveIds") != c.Watch || r.Header.Get("apiKey") != c.NVDKey {
				t.Fatal("nvd")
			}
			reply = `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-1234","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.8}}]}}}]}`
		case "example.atlassian.net":
			_, token, _ := r.BasicAuth()
			if token != c.JiraToken || r.URL.Path != "/rest/api/3/issue" {
				t.Fatal("jira")
			}
			code = 201
			reply = `{"key":"SOC-1"}`
		case "api.telegram.org":
			if r.URL.Path != "/bot"+c.Bot+"/sendMessage" {
				t.Fatal("telegram")
			}
			reply = `{"ok":true}`
		default:
			t.Fatal("wrong destination")
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})}
	for _, action := range []string{"telegram", "jira"} {
		if err = sendDirect(ctx, client, c, securityevents.Delivery{ID: 5, Action: action, Severity: "high"}); err != nil {
			t.Fatal(err)
		}
	}
	records, err := fetchNVD(ctx, client, c)
	if err != nil || len(records) != 1 || records[0].Score != "7.8" {
		t.Fatal(records, err)
	}
	if err = a.Events.SaveNVD(ctx, c.Watch, records, true); err != nil {
		t.Fatal(err)
	}
	if err = a.Events.SaveNVD(ctx, c.Watch, nil, false); err != nil {
		t.Fatal(err)
	}
	state, due, err := a.Events.NVD(ctx, c.Watch)
	if err != nil || due || len(state.Records) != 1 {
		t.Fatal(state, due, err)
	}
	v.Set("port", "20128")
	if w = mfaRequest(a, "POST", path, v, admin); w.Code != 400 {
		t.Fatal(w.Code)
	}
}
