package handlers

import (
	"net/http"
	"net/url"
	"rasadix/internal/config"
	"strings"
	"testing"
)

func TestChannelSettings(t *testing.T) {
	a := newTestApp(t)
	admin := sessionFor(t, a, "admin", "admin")
	viewer := sessionFor(t, a, "viewer", "viewer")
	csrf := &http.Cookie{Name: csrfCookie, Value: "test-csrf"}
	form := url.Values{"action": {"save"}, "secret": {"123:private_secret"}, "chat": {"-55"}, "rule": {"important"}, "csrf_token": {csrf.Value}}
	path := "/settings/channels/telegram"
	if r := post(t, a, path, form, viewer, csrf); r.Code != 403 {
		t.Fatalf("viewer: %d", r.Code)
	}
	a.Demo = true
	if r := post(t, a, path, form, admin, csrf); r.Code != 403 {
		t.Fatalf("demo: %d", r.Code)
	}
	a.Demo = false
	for _, rule := range []string{"important", "off"} {
		form.Set("rule", rule)
		if r := post(t, a, path, form, admin, csrf); r.Code != 303 || config.Load().TelegramToken != "123:private_secret" || config.Load().TelegramRule != rule {
			t.Fatalf("save failed: %d", r.Code)
		}
		form.Set("secret", "")
	}
	body := adminRequest(t, a, "GET", "/settings?tab=integrations").Body.String()
	if strings.Contains(body, "private_secret") || !strings.Contains(body, "Журнал доставки") || !strings.Contains(body, `aria-label="Настройки"`) {
		t.Fatal("settings render or secret masking")
	}
	form.Set("action", "clear")
	post(t, a, path, form, admin, csrf)
	if config.Load().TelegramToken != "" {
		t.Fatal("token retained")
	}
}
