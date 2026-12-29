package handlers

import (
	"net/http"
	"strings"

	"rasadix/internal/auth"
	"rasadix/internal/config"
	"rasadix/internal/notify"
)

type channelView struct {
	ID, Name, Rule, Chat string
	Configured           bool
}

func channelViews(c config.Config) []channelView {
	return []channelView{
		{"telegram", "Telegram", c.TelegramRule, c.TelegramChat, notify.ValidChannel(c, "telegram")},
		{"webhook", "Webhook", c.WebhookRule, "", notify.ValidChannel(c, "webhook")},
	}
}

func (a *App) UpdateChannel(w http.ResponseWriter, r *http.Request) {
	user := auth.CurrentUser(a.DB, r)
	if a.Demo || user == nil || user.Role != "admin" {
		http.Error(w, "forbidden", 403)
		return
	}
	channel := r.PathValue("channel")
	if channel != "telegram" && channel != "webhook" {
		http.NotFound(w, r)
		return
	}
	redirect := func(query string) {
		http.Redirect(w, r, "/settings?tab=integrations&"+query+"#channels", http.StatusSeeOther)
	}
	c := config.Load()
	action := r.PostFormValue("action")
	switch action {
	case "test":
		if !notify.ValidChannel(c, channel) {
			redirect("error=channel_invalid")
			return
		}
		auth.LogAction(a.DB, user.ID, "test_notification", channel, "")
		if notify.TestChannel(r.Context(), a.DB, c, channel) {
			redirect("message=channel_sent")
		} else {
			redirect("error=channel_failed")
		}
		return
	case "save", "clear":
		rule := r.PostFormValue("rule")
		secret := strings.TrimSpace(r.PostFormValue("secret"))
		if action == "clear" {
			rule = "off"
		} else if rule != "off" && rule != "all" && rule != "important" && rule != "critical" {
			redirect("error=channel_invalid")
			return
		}
		if channel == "telegram" {
			c.TelegramRule = rule
			if secret != "" {
				c.TelegramToken = secret
			}
			c.TelegramChat = strings.TrimSpace(r.PostFormValue("chat"))
			if action == "clear" {
				c.TelegramChat = ""
				c.TelegramToken = ""
			}
		} else {
			c.WebhookRule = rule
			if secret != "" {
				c.WebhookURL = secret
			}
			if action == "clear" {
				c.WebhookURL = ""
			}
		}
		if action == "save" && !notify.ValidChannel(c, channel) {
			redirect("error=channel_invalid")
			return
		}
		if err := config.Save(c); err != nil {
			redirect("error=channel_save")
			return
		}
		auth.LogAction(a.DB, user.ID, "update_settings", channel, action+" "+rule)
		redirect("message=channel_saved")
	default:
		http.Error(w, "bad request", 400)
	}
}
