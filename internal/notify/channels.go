package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"

	"sync/atomic"
	"time"

	"rasadix/internal/config"
	"rasadix/internal/tz"
)

var botToken = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)
var chatID = regexp.MustCompile(`^(-?[0-9]+|@[a-zA-Z0-9_]+)$`)

func ValidChannel(cfg config.Config, channel string) bool {
	switch channel {
	case "telegram":
		return botToken.MatchString(cfg.TelegramToken) && chatID.MatchString(cfg.TelegramChat)
	case "webhook":
		u, err := url.Parse(cfg.WebhookURL)
		return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
	}
	return false
}

func allowed(rule, kind string) bool {
	return rule == "all" || rule == "important" && (kind == "critical" || kind == "incident") || rule == "critical" && kind == "critical"
}

type event struct{ channel, kind, text, target string }

func target(c config.Config, channel string) string {
	if channel == "telegram" {
		return c.TelegramToken + "/" + c.TelegramChat
	}
	return c.WebhookURL
}

type dispatcher struct{ queue chan event }

var current atomic.Pointer[dispatcher]

func enqueue(c config.Config, kind, text string) {
	d := current.Load()
	if d == nil {
		return
	}
	for channel, rule := range map[string]string{"telegram": c.TelegramRule, "webhook": c.WebhookRule} {
		if allowed(rule, kind) {
			select {
			case d.queue <- event{channel, kind, text, target(c, channel)}:
			default:
				log.Printf("notify: queue full (%s)", channel)
			}
		}
	}
}

// Один ограниченный обработчик на сервер. Не блокируем сбор метрик сетевыми запросами.
func StartChannels(db *sql.DB) func() {
	ctx, cancel := context.WithCancel(context.Background())
	d := &dispatcher{queue: make(chan event, 128)}
	done := make(chan struct{})
	current.Store(d)
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case e := <-d.queue:
				c := config.Load()
				rule := c.TelegramRule
				if e.channel == "webhook" {
					rule = c.WebhookRule
				}
				if e.target == target(c, e.channel) && allowed(rule, e.kind) {
					deliver(ctx, db, c, e)
				}
			}
		}
	}()
	return func() { current.CompareAndSwap(d, nil); cancel(); <-done }
}

var channelClient = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func send(ctx context.Context, client *http.Client, c config.Config, e event) string {
	if !ValidChannel(c, e.channel) {
		return "Не настроено"
	}
	endpoint := c.WebhookURL
	payload := map[string]any{"event": e.kind, "message": e.text, "source": "Rasadix"}
	if e.channel == "telegram" {
		endpoint = "https://api.telegram.org/bot" + c.TelegramToken + "/sendMessage"
		text := []rune(e.text)
		if len(text) > 4000 {
			text = append(text[:3999], '…')
		}
		payload = map[string]any{"chat_id": c.TelegramChat, "text": string(text), "link_preview_options": map[string]bool{"is_disabled": true}}
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "Ошибка адреса"
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return "Ошибка соединения"
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Sprintf("HTTP %d", res.StatusCode)
	}
	if e.channel == "telegram" {
		var reply struct {
			OK bool `json:"ok"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply) != nil || !reply.OK {
			return "Ошибка Telegram"
		}
	}
	return "Принято"
}

func deliver(ctx context.Context, db *sql.DB, c config.Config, e event) bool {
	result := send(ctx, channelClient, c, e)
	if _, err := db.Exec("INSERT INTO notification_delivery(channel,kind,result) VALUES(?,?,?)", e.channel, e.kind, result); err != nil {
		log.Printf("notify journal: %v", err)
	} else if _, err = db.Exec("DELETE FROM notification_delivery WHERE id <= (SELECT max(id)-500 FROM notification_delivery)"); err != nil {
		log.Printf("notify cleanup: %v", err)
	}
	return result == "Принято"
}
func TestChannel(ctx context.Context, db *sql.DB, c config.Config, channel string) bool {
	return deliver(ctx, db, c, event{channel: channel, kind: "test", text: "Rasadix · Проверка уведомлений"})
}

type Delivery struct{ Time, Channel, Kind, Result string }

func Recent(db *sql.DB) []Delivery {
	rows, err := db.Query("SELECT created,channel,kind,result FROM notification_delivery ORDER BY id DESC LIMIT 20")
	if err != nil {
		log.Printf("notify journal: %v", err)
		return nil
	}
	defer rows.Close()
	var list []Delivery
	for rows.Next() {
		var d Delivery
		if rows.Scan(&d.Time, &d.Channel, &d.Kind, &d.Result) != nil {
			continue
		}
		d.Time = tz.Full(d.Time)
		d.Channel = map[string]string{"telegram": "Telegram", "webhook": "Webhook"}[d.Channel]
		d.Kind = map[string]string{"test": "Проверка", "general": "Общее", "incident": "Инцидент", "critical": "Критическое"}[d.Kind]
		list = append(list, d)
	}
	return list
}
