//go:build !standard

package handlers

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	"rasadix/internal/auth"
	"rasadix/internal/securityevents"
	"rasadix/internal/web"
)

type operationsData struct {
	Settings                                 connectors
	NVD                                      securityevents.NVDState
	Secure, EnvHook, EnvFeed                 bool
	Automation                               securityevents.Automation
	HasFeed, HasHook, HasModel               bool
	Protection                               []string
	User                                     *auth.User
	Active, Tab, Host, Seen                  string
	Demo, High, Global                       bool
	Device                                   int64
	Software, Score, IncidentRisk, PatchRisk int
	Rows                                     []securityevents.Investigation
	Matches                                  []securityevents.PatchMatch
	Queue                                    securityevents.QueueSummary
	Stats                                    securityevents.Activity
}

func (a *App) operations(w http.ResponseWriter, r *http.Request) {
	u, ok := a.findingAccess(w, r, r.Method == "POST")
	if !ok {
		return
	}
	ctx := r.Context()
	ids, err := a.eventsScopeIDs(r)
	if err != nil {
		findingError(w, err)
		return
	}
	q := r.URL.Query()
	d := operationsData{User: u, Demo: a.Demo, Global: u.IsAdmin() && ids == nil, Tab: q.Get("view"), High: q.Get("high") == "1", Device: caseNumber(q.Get("device"))}
	d.Active = "siem-" + d.Tab
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "POST" {
		switch r.PostFormValue("action") {
		case "connection":
			if !d.Global || r.TLS == nil {
				http.Error(w, "Настройка подключений доступна администратору по HTTPS", 403)
				return
			}
			err = a.saveConnectors(r)
			if err == nil {
				auth.LogAction(a.DB, u.ID, "events_connector", r.PostFormValue("section"), "")
			}
		case "configure":
			if !d.Global {
				http.Error(w, "Только администратор", 403)
				return
			}
			ticket, hook := r.PostFormValue("ticket"), r.PostFormValue("webhook")
			if r.PostFormValue("confirm") != "yes" {
				findingError(w, securityevents.ErrInvalid)
				return
			}
			integrationsMu.Lock()
			defer integrationsMu.Unlock()
			c, e := loadConnectors()
			if e != nil {
				findingError(w, e)
				return
			}
			if hook != "off" && os.Getenv(hookEnv) == "" && c.Webhook == "" {
				findingError(w, securityevents.ErrInvalid)
				return
			}
			levels := map[string]string{"ticket": ticket, "webhook": hook}
			for _, name := range []string{"jira", "telegram"} {
				value := r.PostFormValue(name)
				if value == "" {
					continue
				}
				if value != "off" && ((name == "jira" && !c.JiraReady()) || (name == "telegram" && !c.TelegramReady())) {
					findingError(w, securityevents.ErrInvalid)
					return
				}
				levels[name] = value
			}
			err = a.Events.SetActions(ctx, u.ID, levels)
			if err == nil {
				auth.LogAction(a.DB, u.ID, "events_automation", "SIEM", fmt.Sprint(levels))
			}
		case "read":
			id, rev := caseNumber(r.PostFormValue("id")), caseNumber(r.PostFormValue("revision"))
			if id <= 0 || rev <= 0 {
				findingError(w, securityevents.ErrInvalid)
				return
			}
			_, err = a.Events.Inbox(ctx, u.ID, d.Global, ids, d.High, id, rev)
		case "exclude", "restore":
			if !d.Global {
				http.Error(w, "Только администратор", 403)
				return
			}
			if err = a.assetReport(r, &d, ids); err != nil {
				findingError(w, err)
				return
			}
			err = securityevents.ErrInvalid
			for _, m := range d.Matches {
				if m.CVE != r.PostFormValue("cve") || m.Product != r.PostFormValue("product") || m.Version != r.PostFormValue("version") {
					continue
				}
				days, _ := strconv.Atoi(r.PostFormValue("days"))
				restore := r.PostFormValue("action") == "restore"
				err = a.Events.ExcludePatch(ctx, d.Device, m.Advisory, r.PostFormValue("reason"), days, restore)
				if err == nil {
					auth.LogAction(a.DB, u.ID, "events_patch_"+r.PostFormValue("action"), fmt.Sprint(d.Device), fmt.Sprintf("%s days=%d", m.CVE, days))
				}
				break
			}
		case "catalog":
			if !d.Global {
				http.Error(w, "Только администратор", 403)
				return
			}
			var items []securityevents.Advisory
			items, err = parseCatalog(r.PostFormValue("catalog"))
			if err == nil {
				err = a.Events.SaveCatalog(ctx, items)
			}
			if err == nil {
				auth.LogAction(a.DB, u.ID, "events_catalog", "CVE", fmt.Sprint(len(items)))
			}
		default:
			err = securityevents.ErrInvalid
		}
		if err != nil {
			findingError(w, err)
			return
		}
		http.Redirect(w, r, "/events/operations?"+q.Encode(), 303)
		return
	}
	switch d.Tab {
	case "automation":
		if !d.Global {
			http.Error(w, "Только администратор", 403)
			return
		}
		d.HasFeed = os.Getenv(feedEnv) != ""
		d.HasHook = os.Getenv(hookEnv) != ""
		d.Secure = r.TLS != nil
		d.Settings, err = loadConnectors()
		if err != nil {
			findingError(w, err)
			return
		}
		d.EnvFeed, d.EnvHook = d.HasFeed, d.HasHook
		d.HasHook = d.EnvHook || d.Settings.Webhook != ""
		d.HasFeed = d.EnvFeed || d.Settings.Feed != ""
		d.HasModel = d.Settings.Model != ""
		if d.Settings.Watch != "" {
			d.NVD, _, err = a.Events.NVD(ctx, d.Settings.Watch)
			if err != nil {
				findingError(w, err)
				return
			}
		}
		d.Automation, err = a.Events.Automation(ctx)
	case "inbox":
		d.Rows, err = a.Events.Inbox(ctx, u.ID, d.Global, ids, d.High, 0, 0)
	case "report":
		d.Queue, err = a.Events.QueueSummary(ctx, d.Global, ids)
		if err == nil {
			d.Stats, err = a.Events.Activity(ctx, d.Global, ids)
		}
		if err == nil && q.Get("export") == "csv" {
			records := [][]string{{"UTC", "Events"}}
			for _, h := range d.Stats.Hours {
				records = append(records, []string{h.Label, strconv.Itoa(h.Count)})
			}
			sendCSV(w, records)
			return
		}
	case "asset":
		err = a.assetReport(r, &d, ids)
	default:
		err = securityevents.ErrInvalid
	}
	if err != nil {
		findingError(w, err)
		return
	}
	web.RenderPage(w, "operations", d)
}

func (a *App) assetReport(r *http.Request, d *operationsData, ids []int64) error {
	ctx := r.Context()
	if err := a.DB.QueryRowContext(ctx, "SELECT hostname,coalesce(last_seen,'') FROM devices WHERE id=? AND "+a.deviceScopeSQL("devices.id"), d.Device).Scan(&d.Host, &d.Seen); err != nil {
		return err
	}
	rows, err := a.DB.QueryContext(ctx, "SELECT DISTINCT name,version FROM software WHERE device_id=? AND name<>'' AND version<>''", d.Device)
	if err != nil {
		return err
	}
	defer rows.Close()
	software := make([][2]string, 0)
	for rows.Next() {
		var v [2]string
		if err = rows.Scan(&v[0], &v[1]); err != nil {
			return err
		}
		software = append(software, v)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	d.Protection, err = a.protectionInventory(ctx, d.Device)
	if err != nil {
		return err
	}
	d.Software = len(software)
	d.Matches, err = a.Events.Catalog(ctx, d.Device, software)
	if err != nil {
		return err
	}
	d.Rows, err = a.Events.AssetCases(ctx, d.Device, ids)
	if err != nil {
		return err
	}
	for _, c := range d.Rows {
		switch c.Severity {
		case "critical", "Критическая":
			d.IncidentRisk += 40
		case "high", "Высокая":
			d.IncidentRisk += 30
		default:
			d.IncidentRisk += 10
		}
	}
	for _, v := range d.Matches {
		if v.Reason != "" {
			continue
		}
		if v.Score >= 7 {
			d.PatchRisk += 20
		} else if v.Score > 0 {
			d.PatchRisk += 5
		}
	}
	d.Score = min(100, d.PatchRisk+d.IncidentRisk)
	return nil
}

var advisoryID = regexp.MustCompile("^CVE-[0-9]{4}-[0-9]{4,19}$")

func parseCatalog(raw string) ([]securityevents.Advisory, error) {
	if len(raw) > 1<<20 {
		return nil, securityevents.ErrInvalid
	}
	return decodeCatalog(raw, 2000)
}
func decodeCatalog(raw string, limit int) ([]securityevents.Advisory, error) {
	var entries []struct {
		CVE, Product, Version, Remedy string
		Score                         *float64
	}
	if json.Unmarshal([]byte(raw), &entries) != nil || len(entries) == 0 || len(entries) > limit {
		return nil, securityevents.ErrInvalid
	}
	items := make([]securityevents.Advisory, 0, len(entries))
	for _, entry := range entries {
		if entry.Score == nil {
			return nil, securityevents.ErrInvalid
		}
		v := securityevents.Advisory{CVE: entry.CVE, Product: entry.Product, Version: entry.Version, Score: *entry.Score, Remedy: entry.Remedy}
		if !advisoryID.MatchString(v.CVE) || v.Score < 0 || v.Score > 10 || strings.TrimSpace(v.Product) == "" || strings.TrimSpace(v.Version) == "" || strings.TrimSpace(v.Remedy) == "" || len(v.Product) > 256 || len(v.Version) > 128 || len(v.Remedy) > 1024 {
			return nil, securityevents.ErrInvalid
		}
		items = append(items, v)
	}
	return items, nil
}

func (a *App) respondCase(w http.ResponseWriter, r *http.Request) {
	u, ok := a.eventsAdminAccess(w, r)
	if !ok {
		return
	}
	id, rev := caseNumber(r.PostFormValue("id")), caseNumber(r.PostFormValue("revision"))
	if id <= 0 || rev <= 0 || r.PostFormValue("confirm") != "yes" {
		findingError(w, securityevents.ErrInvalid)
		return
	}
	rows, err := a.readCases(r, u, securityevents.CaseFilter{ID: id})
	if err != nil {
		findingError(w, err)
		return
	}
	c := rows[0]
	if c.Revision != rev || c.State != "new" && c.State != "in_progress" {
		findingError(w, securityevents.ErrFindingConflict)
		return
	}
	created, err := a.caseTicket(r.Context(), c)
	if err != nil {
		findingError(w, err)
		return
	}
	if created {
		auth.LogAction(a.DB, u.ID, "events_response_ticket", fmt.Sprint(id), "")
	}
	http.Redirect(w, r, fmt.Sprintf("/events/cases?id=%d&ticket=1#detail", id), 303)
}

func sendCSV(w http.ResponseWriter, records [][]string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=events.csv")
	for _, row := range records {
		for i, v := range row {
			if first := strings.TrimSpace(v); first != "" && strings.ContainsAny(first[:1], "=+-@") {
				row[i] = "'" + v
			}
		}
	}
	csv.NewWriter(w).WriteAll(records)
}

func (a *App) caseTicket(ctx context.Context, c securityevents.Investigation) (bool, error) {
	id, rev := c.ID, c.Revision
	key, err := a.Events.CaseCode(ctx, id, rev)
	if err != nil {
		return false, err
	}
	priority := "normal"
	switch c.Severity {
	case "high", "critical", "Высокая", "Критическая":
		priority = "high"
	}
	res, err := a.DB.ExecContext(ctx, `INSERT INTO tickets(code,title,description,category,priority,reporter_name) VALUES(?,?,?,?,?,'Rasadix Events') ON CONFLICT(code) DO NOTHING`, "INC-"+key, fmt.Sprintf("Проверить INC-%d", id), fmt.Sprintf("Откройте /events/cases?id=%d с правами аналитика. Данные расследования оставляйте в карточке.", id), "Программное обеспечение", priority)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
