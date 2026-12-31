//go:build !standard

package handlers

import (
	"database/sql"
	"fmt"
	"net/http"

	"slices"
	"strconv"
	"strings"
	"time"

	"rasadix/internal/auth"
	"rasadix/internal/securityevents"
	"rasadix/internal/web"
)

type casePage struct {
	Links                map[evidenceLink]int
	Nodes                []evidenceLink
	Matrix               map[string][]technique
	ModelEnabled         bool
	Checks               []string
	EvidenceCount        int
	User                 *auth.User
	Active, Filter       string
	Ticket, Demo, Report bool
	Page, Prev, Next     int
	Rows                 []securityevents.Investigation
	Selected             *securityevents.Investigation
	Members              []findingPageData
	Timeline             []securityevents.Note
	Owners               map[int64]string
	Eligible             []findingAdmin
}

func caseNumber(raw string) int64 {
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return -1
	}
	return v
}

func (a *App) readCases(r *http.Request, u *auth.User, f securityevents.CaseFilter) ([]securityevents.Investigation, error) {
	ids, err := a.eventsScopeIDs(r)
	if err != nil {
		return nil, err
	}
	rows, err := a.Events.Investigations(r.Context(), u.IsAdmin() && ids == nil, ids, f)
	if err == nil && len(rows) == 0 && (f.ID != 0 || f.Finding != 0) {
		err = sql.ErrNoRows
	}
	return rows, err
}

func (a *App) caseOwnerAllowed(r *http.Request, id int64, members []securityevents.Investigation) bool {
	for _, m := range members {
		if m.Finding == 0 {
			var ok bool
			if a.DB.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND role='admin' AND is_active=1)", id).Scan(&ok) != nil || !ok {
				return false
			}
		} else if !a.findingAssigneeAllowed(r, id, m.Device) {
			return false
		}
	}
	return true
}

func (a *App) casesPage(w http.ResponseWriter, r *http.Request) {
	u, ok := a.findingAccess(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	id, finding, page := caseNumber(q.Get("id")), caseNumber(q.Get("finding")), caseNumber(q.Get("page"))
	if id < 0 || finding < 0 || page < 0 || page > 100000 {
		findingError(w, securityevents.ErrInvalid)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if q.Get("preview") == "1" {
		if id <= 0 {
			findingError(w, securityevents.ErrInvalid)
			return
		}
		members, err := a.readCases(r, u, securityevents.CaseFilter{ID: id})
		if err != nil {
			findingError(w, err)
			return
		}
		c := members[0]
		owner := ""
		if c.Owner != 0 {
			people, err := a.findingAdmins(r)
			if err != nil {
				findingError(w, err)
				return
			}
			for _, p := range people {
				if p.ID == c.Owner {
					owner = p.Name
					break
				}
			}
		}
		writeJSON(w, map[string]any{
			"id": c.ID, "title": c.Title, "level": c.Importance(), "state": c.Label(), "owner": owner,
			"deadline": c.Deadline, "at": c.At, "result": c.Result, "members": len(members),
		})
		return
	}
	local, _ := loadConnectors()
	data := casePage{ModelEnabled: !a.Demo && local.Model != "", User: u, Active: "siem-cases", Demo: a.Demo, Filter: q.Get("filter"), Page: max(int(page), 1), Owners: map[int64]string{}, Report: q.Get("report") == "1"}
	filter := securityevents.CaseFilter{Offset: (data.Page - 1) * 40}
	switch data.Filter {
	case "mine":
		filter.Owner = u.ID
	case "high", "free", "late":
		filter.Focus = data.Filter
		filter.Open = true
	case "open":
		filter.Open = true
	default:
		data.Filter = "all"
	}
	rows, err := a.readCases(r, u, filter)
	if err != nil {
		findingError(w, err)
		return
	}
	if len(rows) > 40 {
		data.Next = data.Page + 1
		rows = rows[:40]
	}
	data.Prev = data.Page - 1
	data.Rows = rows
	people, err := a.findingAdmins(r)
	if err != nil {
		findingError(w, err)
		return
	}
	for _, p := range people {
		data.Owners[p.ID] = p.Name
	}
	if id == 0 && finding == 0 && len(rows) > 0 {
		id = rows[0].ID
	}
	if id != 0 || finding != 0 {
		members, err := a.readCases(r, u, securityevents.CaseFilter{ID: id, Finding: finding})
		if err != nil {
			findingError(w, err)
			return
		}
		c := members[0]
		data.Selected = &c
		if u.IsAdmin() {
			key, e := a.Events.ResponseKey(r.Context(), c.ID)
			if e != nil {
				findingError(w, e)
				return
			}
			if key != "" {
				if e = a.DB.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM tickets WHERE code=?)", "INC-"+key).Scan(&data.Ticket); e != nil {
					findingError(w, e)
					return
				}
			}
		}
		for _, person := range people {
			if a.caseOwnerAllowed(r, person.ID, members) {
				data.Eligible = append(data.Eligible, person)
			}
		}
		data.Timeline, err = a.Events.Notes(r.Context(), c.ID)
		if err != nil {
			findingError(w, err)
			return
		}
		for _, m := range members {
			if m.Finding == 0 {
				continue
			}
			f, hostname, err := a.currentFinding(r, m.Finding)
			if err != nil {
				findingError(w, err)
				return
			}
			detail := findingPageData{Finding: findingView(f.Finding, hostname, data.Owners[f.AssigneeID])}
			if err = a.loadIncidentTickets(r.Context(), &detail); err != nil {
				findingError(w, err)
				return
			}
			data.Members = append(data.Members, detail)
			data.evidence(f, hostname)
			data.EvidenceCount += len(f.Evidence)
			for _, check := range investigationChecks(f.RuleID) {
				if len(data.Checks) < 6 && !slices.Contains(data.Checks, check) {
					data.Checks = append(data.Checks, check)
				}
			}
			for _, e := range f.Evidence {
				data.Timeline = append(data.Timeline, securityevents.Note{At: e.TimeUTC, Author: hostname, Body: fmt.Sprintf("%s · %s #%d", securityevents.DescribeEvent(e).Title, e.Channel, e.RecordID)})
			}
			for _, n := range f.Comments {
				data.Timeline = append(data.Timeline, securityevents.Note{At: n.CreatedAt, Author: n.Author, Body: n.Text})
			}
		}
		if c.Chain != nil {
			data.link(evidenceLink{Host: c.Chain.Host, User: c.Chain.User, IP: c.Chain.IP})
			data.EvidenceCount = len(c.Chain.Steps)
			data.Checks = []string{"Сопоставьте время шагов и источники в хронологии.", "Проверьте, относятся ли события к одной учётной записи или одному узлу."}
			for _, e := range c.Chain.Steps {
				at, err := time.Parse("2006-01-02 15:04:05.000", e.Time)
				if err != nil {
					findingError(w, err)
					return
				}
				data.Timeline = append(data.Timeline, securityevents.Note{At: at, Author: e.Source, Body: fmt.Sprintf("%s · %s #%d", e.Kind, e.Label, e.Seq)})
			}
		}
		slices.SortStableFunc(data.Timeline, func(x, y securityevents.Note) int { return x.At.Compare(y.At) })
	}
	web.RenderPage(w, "investigations", data)
}

func (a *App) saveCase(w http.ResponseWriter, r *http.Request) {
	u, ok := a.findingAccess(w, r, true)
	if !ok {
		return
	}
	id, rev, owner, attach := caseNumber(r.PostFormValue("id")), caseNumber(r.PostFormValue("revision")), caseNumber(r.PostFormValue("owner")), caseNumber(r.PostFormValue("attach"))
	if id <= 0 || rev <= 0 || owner < 0 || attach < 0 {
		findingError(w, securityevents.ErrInvalid)
		return
	}
	members, err := a.readCases(r, u, securityevents.CaseFilter{ID: id})
	if err != nil {
		findingError(w, err)
		return
	}
	c := members[0]
	if c.Revision != rev {
		findingError(w, securityevents.ErrFindingConflict)
		return
	}
	if attach > 0 {
		if c.Finding == 0 || len(members) >= 20 {
			findingError(w, securityevents.ErrInvalid)
			return
		}
		f, _, err := a.currentFinding(r, attach)
		if err != nil {
			findingError(w, err)
			return
		}
		members = append(members, securityevents.Investigation{Finding: f.ID, Device: f.DeviceID})
	}
	if owner > 0 && !a.caseOwnerAllowed(r, owner, members) {
		findingError(w, securityevents.ErrInvalid)
		return
	}
	c.Owner = owner
	c.State = r.PostFormValue("state")
	c.Deadline = r.PostFormValue("deadline")
	c.Result = strings.TrimSpace(r.PostFormValue("result"))
	if err = a.Events.SaveInvestigation(r.Context(), c, attach, u.Username, strings.TrimSpace(r.PostFormValue("comment"))); err != nil {
		findingError(w, err)
		return
	}
	auth.LogAction(a.DB, u.ID, "investigation", fmt.Sprint(id), fmt.Sprintf("state=%s owner=%d finding=%d", c.State, c.Owner, attach))
	http.Redirect(w, r, fmt.Sprintf("/events/cases?id=%d", id), 303)
}

func (a *App) searchCases(r *http.Request, admin bool, q string) []searchItem {
	if a.Events == nil {
		return nil
	}
	ids, err := a.eventsScopeIDs(r)
	if err != nil {
		return nil
	}
	rows, err := a.Events.SearchCases(r.Context(), admin && ids == nil, ids, q, searchLimit)
	if err != nil {
		return nil
	}
	var items []searchItem
	for _, c := range rows {
		items = append(items, searchItem{Label: fmt.Sprintf("INC-%d · %s", c.ID, c.Title), Sub: c.Label(), Href: fmt.Sprintf("/events/cases?id=%d", c.ID)})
	}
	return items
}
