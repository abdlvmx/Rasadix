//go:build !standard

package handlers

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"rasadix/internal/securityevents"
)

func TestAssistantStreamAndHistory(t *testing.T) {
	t.Setenv(modelEnv, "local")
	a := newEventsTestApp(t)
	f := findingFixture(t, a)
	user := sessionFor(t, a, "chat-user", "analyst")
	other := sessionFor(t, a, "chat-other", "analyst")
	cases, err := a.Events.Investigations(t.Context(), true, nil, securityevents.CaseFilter{Finding: f.ID})
	if err != nil || len(cases) != 1 {
		t.Fatal(err)
	}
	old := loopbackModel
	defer func() { loopbackModel = old }()
	calls := 0
	loopbackModel = &http.Client{Transport: automationTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "127.0.0.1:8081" {
			t.Fatal(req.URL)
		}
		calls++
		data := "data: {\"choices\":[{\"delta\":{\"content\":\"Привет\"}}]}\n\ndata: [DONE]\n\n"
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(data))}, nil
	})}
	post := func(c *http.Cookie, action string) *httptest.ResponseRecorder {
		v := url.Values{"id": {fmt.Sprint(cases[0].ID)}, "revision": {fmt.Sprint(cases[0].Revision)}, "question": {"Объясни"}, "chat_action": {action}, "csrf_token": {"chat-test"}}
		r := httptest.NewRequest("POST", "https://127.0.0.1/events/assistant", strings.NewReader(v.Encode()))
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("Accept", "application/x-ndjson")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(c)
		r.AddCookie(&http.Cookie{Name: csrfCookie, Value: "chat-test"})
		w := httptest.NewRecorder()
		a.Routes().ServeHTTP(w, r)
		return w
	}
	w := post(user, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Привет") || !strings.Contains(w.Body.String(), `"done":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if !strings.Contains(post(user, "").Body.String(), `"cached":true`) || calls != 1 {
		t.Fatal("repeat request")
	}
	if strings.Contains(post(other, "history").Body.String(), "Привет") || !strings.Contains(post(user, "history").Body.String(), "Привет") {
		t.Fatal("session history")
	}
	if post(user, "clear").Code != 204 || strings.Contains(post(user, "history").Body.String(), "Привет") {
		t.Fatal("clear")
	}
	if _, err = readModelStream(strings.NewReader("data: {}\n"), func(string) error { return nil }); err == nil {
		t.Fatal("truncated stream")
	}
	partial := `data: {"choices":[{"delta":{"content":"часть"},"finish_reason":"length"}]}

data: [DONE]

`
	if _, err = readModelStream(strings.NewReader(partial), func(string) error { return nil }); err == nil {
		t.Fatal("incomplete answer accepted")
	}
	if n, _ := patchPoints(securityevents.PatchMatch{KEV: true}); n != 35 {
		t.Fatal(n)
	}
	if n, _ := patchPoints(securityevents.PatchMatch{KEV: true, Review: true}); n != 0 {
		t.Fatal(n)
	}
}
