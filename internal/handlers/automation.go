//go:build !standard

package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"rasadix/internal/auth"
	"rasadix/internal/securityevents"
)

const feedEnv = "RASADIX_CVE_FEED"
const hookEnv = "RASADIX_SIEM_WEBHOOK"
const modelEnv = "RASADIX_LOCAL_MODEL"

// Destinations are deployment settings. No addresses, credentials or URLs come from incident data.
var automationClient = &http.Client{Transport: &http.Transport{MaxIdleConns: 4, IdleConnTimeout: time.Minute}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func integrationRequest(ctx context.Context, method, endpoint string, body io.Reader) (*http.Request, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, securityevents.ErrInvalid
	}
	return http.NewRequestWithContext(ctx, method, endpoint, body)
}
func readLimited(r io.Reader, n int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	if err != nil || int64(len(b)) > n {
		return nil, securityevents.ErrInvalid
	}
	return b, nil
}
func (a *App) updateFeed(ctx context.Context, client *http.Client, source string) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var input io.ReadCloser
	if strings.HasPrefix(source, "https://") {
		req, err := integrationRequest(ctx, "GET", source, nil)
		if err != nil {
			return err
		}
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		if res.StatusCode != 200 {
			res.Body.Close()
			return securityevents.ErrInvalid
		}
		input = res.Body
	} else {
		if info, err := os.Stat(source); err != nil || !info.Mode().IsRegular() {
			return securityevents.ErrInvalid
		}
		file, err := os.Open(source)
		if err != nil {
			return err
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			file.Close()
			return securityevents.ErrInvalid
		}
		input = file
	}
	defer input.Close()
	data, err := readLimited(input, 32<<20)
	if err != nil {
		return err
	}
	items, err := decodeCatalog(string(data), 100000)
	if err != nil {
		return err
	}
	return a.Events.ReplaceFeed(ctx, items)
}

func deliverHook(ctx context.Context, client *http.Client, d securityevents.Delivery) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	severity := "high"
	if d.Severity == "critical" || d.Severity == "Критическая" {
		severity = "critical"
	}
	payload, _ := json.Marshal(map[string]any{"event": "incident.open", "incident": d.ID, "severity": severity, "path": fmt.Sprintf("/events/cases?id=%d", d.ID), "delivery_id": d.Token})
	endpoint, token := os.Getenv(hookEnv), os.Getenv("RASADIX_SIEM_WEBHOOK_TOKEN")
	if endpoint == "" {
		settings, e := loadConnectors()
		if e != nil {
			return e
		}
		endpoint, token = settings.Webhook, settings.WebhookToken
		client = publicConnectorClient
	}
	req, err := integrationRequest(ctx, "POST", endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", d.Token)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return securityevents.ErrInvalid
	}
	return nil
}
func (a *App) processDeliveries(ctx context.Context, client *http.Client) error {
	for range 20 {
		d, err := a.Events.NextDelivery(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		switch d.Action {
		case "ticket":
			_, err = a.caseTicket(ctx, securityevents.Investigation{ID: d.ID, Revision: d.Revision, Severity: d.Severity})
		case "jira", "telegram":
			var settings connectors
			settings, err = loadConnectors()
			if err == nil {
				err = sendDirect(ctx, client, settings, d)
			}
		case "webhook":
			err = deliverHook(ctx, client, d)
		default:
			err = securityevents.ErrInvalid
		}
		success := err == nil
		if err = a.Events.FinishDelivery(ctx, d, success); err != nil {
			return err
		}
		auth.LogAction(a.DB, d.Actor, "automation_"+d.Action, fmt.Sprint(d.ID), fmt.Sprintf("attempt=%d success=%t", d.Tries, success))
	}
	return nil
}
func (a *App) automationLoop(ctx context.Context, feed bool) {
	interval := 15 * time.Second
	if feed {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if feed {
			if cfg, e := loadConnectors(); e == nil && cfg.Watch != "" {
				if _, due, e := a.Events.NVD(ctx, cfg.Watch); e == nil && due {
					items, e := fetchNVD(ctx, automationClient, cfg)
					if ctx.Err() == nil {
						if err := a.Events.SaveNVD(ctx, cfg.Watch, items, e == nil); err != nil {
							log.Print("SIEM: ошибка сохранения NVD")
						}
					}
				}
			}
			source, client := os.Getenv(feedEnv), automationClient
			if source == "" {
				cfg, _ := loadConnectors()
				source = cfg.Feed
				client = publicConnectorClient
			}
			if source != "" {
				due, err := a.Events.FeedDue(ctx)
				if err != nil {
					log.Print("SIEM: ошибка чтения статуса каталога")
				} else if due && a.updateFeed(ctx, client, source) != nil && ctx.Err() == nil {
					log.Print("SIEM: обновление каталога отклонено, сохранена предыдущая версия")
					if err = a.Events.FeedFailed(ctx); err != nil {
						log.Print("SIEM: ошибка записи статуса каталога")
					}
				}
			}
		} else if err := a.processDeliveries(ctx, automationClient); err != nil && ctx.Err() == nil {
			log.Print("SIEM: ошибка очереди реагирования")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
