//go:build !standard

package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	"rasadix/internal/auth"
	"rasadix/internal/deviceaccess"
	"rasadix/internal/notify"
	"rasadix/internal/securityevents"
)

type enterpriseData struct {
	Plays             []securityevents.Play
	Draft             securityevents.Play
	Preview           bool
	Deviations        []securityevents.Deviation
	Branches, Archive []securityevents.Branch
	Articles          []securityevents.Article
	References        []securityevents.Reference
}

func (a *App) workspaceEdit(r *http.Request, d *operationsData) error {
	ctx := r.Context()
	action := r.PostFormValue("action")
	id := caseNumber(r.PostFormValue("id"))
	var err error
	switch action {
	case "play", "preview":
		hours, e := strconv.Atoi(r.PostFormValue("hours"))
		if e != nil {
			return securityevents.ErrInvalid
		}
		p := securityevents.Play{Actor: d.User.ID, Name: r.PostFormValue("name"), Origin: r.PostFormValue("origin"), Level: r.PostFormValue("level"), Note: r.PostFormValue("note"), Hours: hours, Free: r.PostFormValue("free") == "yes", Ticket: r.PostFormValue("ticket") == "yes"}
		if action == "preview" {
			if err = a.Events.PreviewPlay(ctx, &p); err != nil {
				return err
			}
			d.Draft = p
			d.Preview = true
			return nil
		}
		if r.PostFormValue("confirm") != "yes" {
			return securityevents.ErrInvalid
		}
		err = a.Events.AddPlay(ctx, p)
	case "remove_play":
		if id <= 0 || r.PostFormValue("confirm") != "yes" {
			return securityevents.ErrInvalid
		}
		err = a.Events.RemovePlay(ctx, id)
	case "article", "remove_article":
		if action == "article" {
			id = 0
		} else if id <= 0 || r.PostFormValue("confirm") != "yes" {
			return securityevents.ErrInvalid
		}
		err = a.Events.WriteArticle(ctx, id, r.PostFormValue("title"), r.PostFormValue("body"))
	case "branch":
		if _, _, err = deviceaccess.GroupByID(ctx, a.DB, id); err != nil {
			return err
		}
		err = a.Events.ConfigureBranch(ctx, id, r.PostFormValue("org"), r.PostFormValue("schedule") == "yes", r.PostFormValue("mail") == "yes")
	default:
		return securityevents.ErrInvalid
	}
	if err == nil {
		auth.LogAction(a.DB, d.User.ID, "siem_"+action, fmt.Sprint(id), "")
	}
	return err
}

func (a *App) branchReport(ctx context.Context, d *operationsData, snapshot bool) error {
	config, err := a.Events.Branches(ctx)
	if err != nil {
		return err
	}
	if snapshot && len(config) == 0 {
		return nil
	}
	groups, err := deviceaccess.Groups(ctx, a.DB)
	if err != nil {
		return err
	}
	var allowed deviceaccess.Scope
	if a.scope != nil {
		allowed, err = deviceaccess.UserScope(ctx, a.DB, a.scope.ID)
		if err != nil {
			return err
		}
	}
	for _, g := range groups {
		if a.scope != nil && !slices.Contains(allowed.GroupIDs, g.ID) {
			continue
		}
		b := config[g.ID]
		b.ID = g.ID
		b.Name = g.Name
		if snapshot && (!b.Scheduled || b.Day == time.Now().UTC().Format("2006-01-02")) {
			continue
		}
		_, ids, e := deviceaccess.GroupByID(ctx, a.DB, g.ID)
		if e != nil {
			return e
		}
		if ids == nil {
			ids = []int64{}
		}
		b.Devices = len(ids)
		summary, e := a.Events.QueueSummary(ctx, false, ids)
		if e != nil {
			return e
		}
		b.Open, b.High, b.Overdue = summary.Open, summary.High, summary.Overdue
		if snapshot {
			send, e := a.Events.Snapshot(ctx, b)
			if e != nil {
				return e
			}
			if send && ctx.Err() == nil && !a.Demo {
				body := fmt.Sprintf("Сводка SOC за %s UTC · группа №%d\nУстройств: %d\nОткрытых инцидентов: %d\nВысокий риск: %d\nПросрочено: %d", time.Now().UTC().Format("2006-01-02"), b.ID, b.Devices, b.Open, b.High, b.Overdue)
				if history, e := a.Events.BranchHistory(ctx, b.ID); e == nil && len(history) > 1 {
					last := history[0]
					body += fmt.Sprintf("\nИзменение с %s: открытые %+d, высокий риск %+d, просроченные %+d", history[1].Day, last.Change, last.HighChange, last.Overdue-history[1].Overdue)
				}
				if err := notify.SendSummary(ctx, body); err != nil {
					log.Printf("SIEM: не отправлена сводка группы %d, проверьте SMTP", b.ID)
				}
			}
		} else {
			d.Branches = append(d.Branches, b)
			if d.Device == g.ID && d.Global {
				d.Archive, e = a.Events.BranchHistory(ctx, g.ID)
				if e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func (a *App) behavior(r *http.Request, d *operationsData, ids []int64) error {
	ctx := r.Context()
	rows, err := a.Events.Deviations(ctx, ids)
	if err != nil {
		return err
	}
	d.DeviceNames = map[int64]string{}
	for _, v := range rows {
		if _, ok := d.DeviceNames[v.Device]; !ok {
			var name string
			err = a.DB.QueryRowContext(ctx, "SELECT hostname FROM devices WHERE id=? AND "+a.deviceScopeSQL("devices.id"), v.Device).Scan(&name)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return err
			}
			d.DeviceNames[v.Device] = name
		}
		d.Deviations = append(d.Deviations, v)
	}
	return nil
}

// Read-only views share the UI's session and group grants. Never serialize
// operationsData itself: it also holds private connector configuration.
func (a *App) siemAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	u, ok := a.findingAccess(w, r, false)
	if !ok {
		return
	}
	ids, err := a.eventsScopeIDs(r)
	if err != nil {
		findingError(w, err)
		return
	}
	var data any
	var d operationsData
	switch r.PathValue("resource") {
	case "branches":
		err = a.branchReport(r.Context(), &d, false)
		data = d.Branches
	case "behavior":
		err = a.behavior(r, &d, ids)
		data = d.Deviations
	case "inbox":
		rows, e := a.Events.Inbox(r.Context(), u.ID, u.IsAdmin() && ids == nil, ids, false, 0, 0)
		if e != nil {
			findingError(w, e)
			return
		}
		type notice struct {
			Events            int
			ID, Revision      int64
			Title, Importance string
			At                time.Time
		}
		notices := make([]notice, 0, min(len(rows), 8))
		for _, c := range rows[:min(8, len(rows))] {
			notices = append(notices, notice{c.EventCount, c.ID, c.Revision, c.Title, c.Importance(), c.At})
		}
		data = map[string]any{"items": notices, "count": len(rows)}
	case "queue":
		data, err = a.Events.QueueSummary(r.Context(), u.IsAdmin() && ids == nil, ids)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		findingError(w, err)
		return
	}
	writeJSON(w, data)
}

func (a *App) mapSignals(r *http.Request, u *auth.User) map[int64][3]int {
	if a.Events == nil || a.scope != nil || u.DeviceRestricted || !u.CanAnalyzeEvents() {
		return nil
	}
	signals, err := a.Events.MapSignals(r.Context(), u.IsAdmin())
	if err != nil {
		log.Print("SIEM: нет данных для карты")
		return nil
	}
	return signals
}
