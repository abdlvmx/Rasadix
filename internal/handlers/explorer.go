//go:build !standard

package handlers

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"rasadix/internal/securityevents"
	"rasadix/internal/web"
)

type explorerPanel struct {
	securityevents.ExploreResult
	Filter            securityevents.ExploreFilter
	Saved             []securityevents.SavedSearch
	Query, Prev, Next string
	External          bool
}

func explorerQuery(v url.Values) (securityevents.ExploreFilter, url.Values) {
	clean := url.Values{"tab": {"explorer"}}
	for _, k := range []string{"text", "ip", "user", "host", "severity", "source", "hours", "fromUTC", "toUTC"} {
		if x := strings.TrimSpace(v.Get(k)); x != "" {
			clean.Set(k, x)
		}
	}
	// Only expand a complete expression. Literal messages containing colons stay searchable.
	if terms := strings.Split(clean.Get("text"), " AND "); len(terms) > 1 {
		fields := url.Values{}
		for _, term := range terms {
			key, value, _ := strings.Cut(strings.TrimSpace(term), ":")
			switch key {
			case "source", "severity", "ip", "user", "host":
			default:
				key = ""
			}
			if key == "" || value == "" || fields.Has(key) || clean.Has(key) {
				break
			}
			fields.Set(key, value)
		}
		if len(fields) == len(terms) {
			clean.Del("text")
			for k := range fields {
				clean.Set(k, fields.Get(k))
			}
		}
	}
	for _, key := range []string{"fromUTC", "toUTC"} {
		if t, e := time.Parse("2006-01-02T15:04", clean.Get(key)); e == nil {
			clean.Set(key, t.Format(time.RFC3339))
		}
	}
	f := securityevents.ExploreFilter{FromUTC: clean.Get("fromUTC"), ToUTC: clean.Get("toUTC"), Text: clean.Get("text"), IP: clean.Get("ip"), User: clean.Get("user"), Host: clean.Get("host"), Severity: clean.Get("severity"), Source: clean.Get("source"), Hours: 24, Page: 1}
	if clean.Has("hours") {
		f.Hours, _ = strconv.Atoi(clean.Get("hours"))
	}
	if v.Has("page") {
		f.Page, _ = strconv.Atoi(v.Get("page"))
	}
	return f, clean
}

func (a *App) explorerPage(w http.ResponseWriter, r *http.Request, data eventsPageData, names map[int64]string) {
	ctx := r.Context()
	ids, err := a.eventsScopeIDs(r)
	if err != nil {
		findingError(w, err)
		return
	}
	f, q := explorerQuery(r.URL.Query())
	p := explorerPanel{Filter: f, Query: q.Encode(), External: data.User.IsAdmin() && ids == nil}
	p.ExploreResult, err = a.Events.Explore(ctx, f, ids, names, p.External)
	if err != nil {
		findingError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Query().Get("export") {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=events.json")
		json.NewEncoder(w).Encode(p.Rows)
		return
	case "csv":
		records := [][]string{{"UTC", "Source", "Host", "Severity", "Title", "User", "Source IP", "Destination IP"}}
		for _, v := range p.Rows {
			records = append(records, []string{v.Received, v.Source, v.Host, v.Severity, v.Title, v.User, v.SrcIP, v.DstIP})
		}
		sendCSV(w, records)
		return
	}
	for i, b := range p.Buckets {
		from, _ := time.Parse(time.RFC3339Nano, b.From)
		to, _ := time.Parse(time.RFC3339Nano, b.To)
		if b.Count == 0 || to.Sub(from) < 24*time.Millisecond {
			continue
		}
		values, _ := url.ParseQuery(p.Query)
		values.Set("fromUTC", b.From)
		values.Set("toUTC", b.To)
		p.Buckets[i].URL = "/events?" + values.Encode()
	}
	p.Saved, err = a.Events.Searches(ctx, data.User.ID)
	if err != nil {
		findingError(w, err)
		return
	}
	if f.Page > 1 {
		q.Set("page", strconv.Itoa(f.Page-1))
		p.Prev = "/events?" + q.Encode()
	}
	if f.Page*securityevents.ExploreSize < p.Total {
		q.Set("page", strconv.Itoa(f.Page+1))
		p.Next = "/events?" + q.Encode()
	}
	if p.External && !a.Demo {
		for i := range p.Rows {
			e := &p.Rows[i]
			if e.Signal == "" {
				continue
			}
			group := "source"
			switch {
			case e.SrcIP != "":
				group = "ip"
			case e.Host != "":
				group = "host"
			case e.User != "":
				group = "user"
			}
			e.Draft = "/events?" + url.Values{"tab": {"chains"}, "preset": {"new"}, "signal": {e.Signal}, "source_id": {strconv.FormatInt(e.SourceID, 10)}, "group": {group}}.Encode()
		}
	}
	data.Explorer = p
	w.Header().Set("Cache-Control", "no-store")
	web.RenderPage(w, "securityevents", data)
}

func (a *App) saveExplorer(w http.ResponseWriter, r *http.Request) {
	u, ok := a.findingAccess(w, r, true)
	if !ok {
		return
	}
	v, err := url.ParseQuery(r.PostFormValue("query"))
	f, q := explorerQuery(v)
	op := r.PostFormValue("action")
	if err != nil || !f.Valid() || op != "save" && op != "remove" {
		http.Error(w, "Проверьте фильтры", 400)
		return
	}
	if err = a.Events.SaveSearch(r.Context(), u.ID, r.PostFormValue("name"), q.Encode(), op == "remove"); err != nil {
		findingError(w, err)
		return
	}
	http.Redirect(w, r, "/events?"+q.Encode(), 303)
}
