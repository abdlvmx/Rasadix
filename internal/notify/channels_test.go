package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"rasadix/internal/config"
	"rasadix/internal/db"
	"strings"
	"testing"
	"time"
)

type fakeChannel func(*http.Request) (*http.Response, error)

func (f fakeChannel) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeliveryChannels(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NETADMIN_DATA_DIR", dir)
	c := config.Config{TelegramToken: "123:secret", TelegramChat: "-123", TelegramRule: "important", WebhookRule: "all", WebhookURL: "https://hook.example/secret"}
	if err := config.Save(c); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(config.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = db.InitSchema(d); err != nil {
		t.Fatal(err)
	}
	old := channelClient
	defer func() { channelClient = old }()
	channelClient = &http.Client{Transport: fakeChannel(func(r *http.Request) (*http.Response, error) {
		var body map[string]any
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("expected JSON POST")
		}
		status := 200
		switch r.URL.Host {
		case "api.telegram.org":
			if body["chat_id"] != "-123" || body["text"] != "notification" {
				t.Error("wrong Telegram payload")
			}
		case "hook.example":
			if body["source"] != "Rasadix" || body["message"] != "notification" {
				t.Error("wrong webhook payload")
			}
			status = 503
		default:
			t.Error("unexpected host")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	})}
	stop := StartChannels(d)
	defer stop()
	Message("notification")
	Incident("notification")
	deadline := time.Now().Add(2 * time.Second)
	for len(Recent(d)) < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond * 10)
	}
	got := Recent(d)
	if len(got) != 3 {
		t.Fatalf("expected 3 deliveries: %v", got)
	}
	count := 0
	for _, row := range got {
		if row.Channel == "Telegram" && row.Result == "Принято" && row.Kind == "Инцидент" {
			count++
		} else if row.Channel != "Webhook" || row.Result != "HTTP 503" {
			t.Errorf("unexpected result: %+v", row)
		}
	}
	if count != 1 {
		t.Fatal("expected one Telegram incident")
	}
	if allowed("off", "critical") || allowed("critical", "general") || !allowed("critical", "critical") {
		t.Fatal("wrong routing")
	}
	c.WebhookURL = "http://example.org"
	if ValidChannel(c, "webhook") {
		t.Error("plain HTTP accepted")
	}
}
