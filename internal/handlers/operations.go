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
	Response                securityevents.ResponseStats
	Timeline                []securityevents.TimelineEntry
	Reasons                 []string
	ModelAdvice, ModelCheck string

	enterpriseData
	Tasks                                    []securityevents.PatchTask
	TaskFilter                               string
	DeviceNames                              map[int64]string
	Trend                                    []securityevents.PatchDay
	OwnerNames                               map[int64]string
	Health                                   securityevents.StoreHealth
	PriorityStamp                            string
	History                                  []securityevents.Remediation
	Eligible                                 []findingAdmin
	Programs                                 map[string]int
	Mirror                                   securityevents.MirrorStatus
	MirrorEnabled                            bool
	Inventory                                []inventoryResult
	Search                                   string
	Next, After                              int64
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
		case "play", "preview", "remove_play", "branch", "article", "remove_article":
			if !d.Global {
				http.Error(w, "Только администратор", 403)
				return
			}
			err = a.workspaceEdit(r, &d)
			if err == nil && d.Preview {
				d.Tab = "playbooks"
				d.Plays, err = a.Events.Plays(ctx)
				if err == nil {
					web.RenderPage(w, "operations", d)
					return
				}
			}
		case "retention":
			if !d.Global {
				http.Error(w, "Только администратор", 403)
				return
			}
			days, _ := strconv.Atoi(r.PostFormValue("days"))
			if r.PostFormValue("confirm") != "yes" {
				findingError(w, securityevents.ErrInvalid)
				return
			}
			err = a.Events.SetRawDays(ctx, days)
			if err == nil {
				auth.LogAction(a.DB, u.ID, "events_retention", "raw", fmt.Sprint(days))
			}
		case "connection":
			if !d.Global || r.TLS == nil {
				http.Error(w, "Настройка подключений доступна администратору по HTTPS", 403)
				return
			}
			err = a.saveConnectors(r)
			if err == nil {
				if r.PostFormValue("section") == "mirror" {
					a.Events.WakeMirror()
				}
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
		case "pause":
			hours, _ := strconv.Atoi(r.PostFormValue("hours"))
			err = a.Events.PauseNotice(ctx, u.ID, d.Global, ids, caseNumber(r.PostFormValue("id")), caseNumber(r.PostFormValue("revision")), hours)
		case "read":
			id, rev := caseNumber(r.PostFormValue("id")), caseNumber(r.PostFormValue("revision"))
			if id <= 0 || rev <= 0 {
				findingError(w, securityevents.ErrInvalid)
				return
			}
			_, err = a.Events.Inbox(ctx, u.ID, d.Global, ids, d.High, id, rev)
		case "exclude", "restore", "assign":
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
				if r.PostFormValue("action") == "assign" {
					owner := caseNumber(r.PostFormValue("owner"))
					if m.Review || owner < 0 || owner > 0 && !a.findingAssigneeAllowed(r, owner, d.Device) {
						break
					}
					err = a.Events.AssignPatch(ctx, d.Device, m.Advisory, owner, r.PostFormValue("deadline"))
					if err == nil {
						auth.LogAction(a.DB, u.ID, "events_patch_assign", fmt.Sprint(d.Device), fmt.Sprintf("%s owner=%d deadline=%s", m.CVE, owner, r.PostFormValue("deadline")))
					}
					break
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
		if r.PostFormValue("action") == "read" && r.Header.Get("Accept") == "application/json" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, "/events/operations?"+q.Encode(), 303)
		return
	}
	if d.Tab == "patches" || d.Tab == "asset" || d.Tab == "automation" {
		d.MirrorEnabled = mirrorEnabled()
		if d.MirrorEnabled {
			d.Mirror = a.Events.MirrorStatus(ctx)
		}
	}
	d.PriorityStamp = a.Events.PriorityStamp()
	if d.Global && (d.Tab == "automation" || d.Tab == "report") {
		d.Health, err = a.Events.Health(ctx)
		if err != nil {
			findingError(w, err)
			return
		}
	}
	switch d.Tab {
	case "playbooks":
		if !d.Global {
			http.Error(w, "Только администратор", 403)
			return
		}
		d.Draft = securityevents.Play{Level: "high", Origin: "any", Hours: 4}
		d.Plays, err = a.Events.Plays(ctx)
	case "behavior":
		err = a.behavior(r, &d, ids)
	case "knowledge":
		d.Search = strings.TrimSpace(q.Get("q"))
		if len(d.Search) > 500 {
			err = securityevents.ErrInvalid
			break
		}
		if d.Search != "" {
			d.References, err = a.Events.References(ctx, d.Global, ids, d.Search, 0)
		}
		if err == nil {
			d.Articles, err = a.Events.Articles(ctx)
		}
	case "branches":
		err = a.branchReport(ctx, &d, false)
		if err == nil && q.Get("export") == "json" {
			writeJSON(w, d.Branches)
			return
		}
		if err == nil && q.Get("export") == "csv" {
			records := [][]string{{"Organization", "Branch", "Devices", "Open", "High", "Overdue"}}
			for _, b := range d.Branches {
				records = append(records, []string{b.Organization, b.Name, fmt.Sprint(b.Devices), fmt.Sprint(b.Open), fmt.Sprint(b.High), fmt.Sprint(b.Overdue)})
			}
			sendCSV(w, records)
			return
		}

	case "patches":
		if q.Get("tasks") != "" {
			err = a.patchTasks(r, &d, ids)
		} else {
			err = a.inventoryReport(r, &d)
		}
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
		d.ModelAdvice = modelAdvice()
		if q.Get("check_model") == "1" && !a.Demo && d.HasModel {
			d.ModelCheck = checkModel(ctx, d.Settings)
		}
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
		d.Trend, err = a.Events.PatchTrend(ctx, ids)
		if err != nil {
			findingError(w, err)
			return
		}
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
		if err == nil {
			agents, e := a.DB.QueryContext(ctx, "SELECT id FROM devices WHERE coalesce(agent_token,'')<>'' AND "+a.deviceScopeSQL("devices.id"))
			if e != nil {
				findingError(w, e)
				return
			}
			var registered []int64
			for agents.Next() {
				var id int64
				if e = agents.Scan(&id); e != nil {
					break
				}
				registered = append(registered, id)
			}
			agents.Close()
			if e == nil {
				e = agents.Err()
			}
			if e != nil {
				findingError(w, e)
				return
			}
			d.Response, err = a.Events.ResponseStats(ctx, d.Global, ids, registered)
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
	d.MirrorEnabled = mirrorEnabled()
	d.Matches, err = a.Events.DeviceCatalog(ctx, d.Device, software, d.MirrorEnabled)
	if err != nil {
		return err
	}
	a.Events.Prioritize(d.Matches)
	if d.Global {
		d.OwnerNames = map[int64]string{}
		people, e := a.findingAdmins(r)
		if e != nil {
			return e
		}
		for _, person := range people {
			if a.findingAssigneeAllowed(r, person.ID, d.Device) {
				d.Eligible = append(d.Eligible, person)
				d.OwnerNames[person.ID] = person.Name
			}
		}
	}
	tracked, e := a.Events.Remediations(ctx, d.Device)
	if e != nil {
		return e
	}
	open := map[[3]string]securityevents.Remediation{}
	for _, v := range tracked {
		if v.Closed != "" {
			if len(d.History) < 50 {
				d.History = append(d.History, v)
			}
		} else {
			open[[3]string{v.Product, v.Version, v.CVE}] = v
		}
	}
	for i := range d.Matches {
		v := &d.Matches[i]
		m := open[[3]string{v.Product, v.Version, v.CVE}]
		v.Owner = m.Owner
		v.Deadline = m.Deadline
	}
	d.Rows, err = a.Events.AssetCases(ctx, d.Device, ids)
	if err != nil {
		return err
	}
	d.Timeline, err = a.Events.DeviceTimeline(ctx, d.Device, ids)
	if err != nil {
		return err
	}
	for _, c := range d.Rows {
		points := 10
		switch c.Severity {
		case "critical", "Критическая":
			points = 40
		case "high", "Высокая":
			points = 30
		}
		d.IncidentRisk += points
		d.Reasons = append(d.Reasons, fmt.Sprintf("+%d · INC-%d · %s · %s", points, c.ID, c.Importance(), c.Title))
	}
	for _, v := range d.Matches {
		if v.Reason != "" || v.Review {
			continue
		}
		points, why := patchPoints(v)
		if points == 0 {
			continue
		}
		d.PatchRisk += points
		d.Reasons = append(d.Reasons, fmt.Sprintf("+%d · %s · %s %s · %s", points, v.CVE, v.Product, v.Version, why))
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

func patchPoints(v securityevents.PatchMatch) (int, string) {
	switch {
	case v.Reason != "" || v.Review:
		return 0, ""
	case v.KEV:
		return 35, "CISA KEV"
	case v.Probability >= 0.1:
		return 25, "EPSS ≥ 10%"
	case v.Score >= 7:
		return 20, "CVSS ≥ 7"
	case v.Score > 0:
		return 5, "CVSS < 7"
	}
	return 0, ""
}
