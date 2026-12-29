//go:build !standard

package handlers

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"rasadix/internal/securityevents"
	"strings"
	"testing"
)

type automationTransport func(*http.Request) (*http.Response, error)

func (f automationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestAutomationEndpoints(t *testing.T) {
	t.Setenv(feedEnv, "")
	t.Setenv(hookEnv, "https://example.invalid/notify")
	t.Setenv(modelEnv, "local")
	a := newEventsTestApp(t)
	f := findingFixture(t, a)
	admin := sessionFor(t, a, "administrator", "admin")
	analyst := sessionFor(t, a, "analyst", "analyst")
	path := "/events/operations?view=automation"
	v := url.Values{"action": {"configure"}, "ticket": {"critical"}, "webhook": {"high"}, "confirm": {"yes"}}
	for _, method := range []string{"GET", "POST"} {
		if w := mfaRequest(a, method, path, v, analyst); w.Code != 403 {
			t.Fatal(method, w.Code)
		}
	}
	if w := mfaRequest(a, "POST", path, v, admin); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := mfaRequest(a, "GET", path, nil, admin); w.Code != 200 || !strings.Contains(w.Body.String(), "Сохранить сценарии") {
		t.Fatal(w.Code)
	}
	ctx := t.Context()
	cases, err := a.Events.Investigations(ctx, true, nil, securityevents.CaseFilter{Finding: f.ID})
	if err != nil || len(cases) != 1 {
		t.Fatal(err)
	}
	c := cases[0]
	if w := mfaRequest(a, "GET", fmt.Sprintf("/events/cases?id=%d", c.ID), nil, analyst); w.Code != 200 || !strings.Contains(w.Body.String(), "incident-chat") {
		t.Fatal(w.Code)
	}
	v = url.Values{"id": {fmt.Sprint(c.ID)}, "revision": {"9999"}, "question": {"check"}}
	if w := mfaRequest(a, "POST", "/events/assistant", v, analyst); w.Code != 409 {
		t.Fatal(w.Code)
	}
	client := &http.Client{Transport: automationTransport(func(r *http.Request) (*http.Response, error) {
		var response string
		switch r.URL.Path {
		case "/v1/chat/completions":
			if r.URL.Host != "127.0.0.1:8081" {
				t.Fatal(r.URL)
			}
			response = `{"choices":[{"message":{"content":"ok"}}]}`
		case "/feed":
			response = `[{"CVE":"CVE-2000-0000","Product":"Example","Version":"1","Score":7,"Remedy":"TestPatch"}]`
		case "/notify":
			data, _ := io.ReadAll(r.Body)
			if r.Header.Get("Idempotency-Key") != "key" || strings.Contains(string(data), "secret") {
				t.Fatal(string(data))
			}
		default:
			t.Fatal(r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
	})}
	if err = a.updateFeed(ctx, client, "https://example.invalid/feed"); err != nil {
		t.Fatal(err)
	}
	if err = deliverHook(ctx, client, securityevents.Delivery{ID: 1, Severity: "secret", Token: "key"}); err != nil {
		t.Fatal(err)
	}
	if answer, err := askModel(ctx, client, "local", "8081", []chatMessage{{"user", "hi"}}); err != nil || answer != "ok" {
		t.Fatal(answer, err)
	}
}
