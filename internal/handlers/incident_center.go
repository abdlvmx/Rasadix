//go:build !standard

package handlers

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"rasadix/internal/securityevents"
	"rasadix/internal/tz"
)

const incidentPageSize = 20

type incidentBar struct {
	Label, Range, Link string
	Count              int
	Percent            float64
	Peak               bool
}
type incidentRow struct {
	securityevents.Incident
	Host, State, Importance string
}
type severityGroup struct {
	Code, Label string
	Count       int
}

type incidentCenter struct {
	Distribution                                                      []severityGroup
	Queue                                                             securityevents.QueueSummary
	Chains                                                            []securityevents.ChainIncident
	Day, Week, Total, Open, High, Enabled                             int
	Risk, Tone, Period, Interval, Peak, Filter, Platform, RefreshLink string
	DayLink, WeekLink, OpenLink, HighLink, ResetLink, Prev, Next      string
	Now                                                               time.Time
	Bars, Hosts, Sources                                              []incidentBar
	Rows                                                              []incidentRow
	Start, End, Matches                                               int
}

func (a *App) loadIncidentCenter(r *http.Request, data *eventsPageData, names map[int64]string) error {
	ids, err := a.eventsScopeIDs(r)
	if err != nil {
		return err
	}
	now, all, err := a.Events.IncidentSnapshot(r.Context(), ids, data.DeviceID)
	if err != nil {
		return err
	}
	c, err := buildCenter(r.URL.Query(), data.DeviceID, now, all, names)
	if err != nil {
		return err
	}
	for _, d := range data.Devices {
		if c.Platform != "" && d.Linux != (c.Platform == "linux") {
			continue
		}
		if (data.DeviceID == 0 || d.ID == data.DeviceID) && d.Policy.Enabled {
			c.Enabled++
		}
	}
	if data.User.IsAdmin() && ids == nil && data.DeviceID == 0 && c.Platform == "" && c.Filter == "" && c.Prev == "" {
		period := 7 * 24 * time.Hour
		if c.Period == "24h" {
			period = 24 * time.Hour
		}
		c.Chains, err = a.Events.StoredChains(r.Context(), c.Now.Add(-period), c.Now)
		if err != nil {
			return err
		}
		for i, h := range c.Chains {
			if h.Device != 0 {
				c.Chains[i].Host = fmt.Sprintf("%s (№%d)", names[h.Device], h.Device)
			}
		}
	}
	c.Queue, err = a.Events.QueueSummary(r.Context(), data.User.IsAdmin() && ids == nil, ids)
	if err != nil {
		return err
	}
	data.Center = c
	return nil
}

// One page can be narrowed to a host. Clicking a metric, time interval or IP
// drills into the list only, keeping the surrounding totals available.
func buildCenter(q url.Values, device int64, now time.Time, all []securityevents.Incident, names map[int64]string) (incidentCenter, error) {
	// Keep rolling bucket boundaries fixed while following a chart link or paging.
	// Current permissions and retention have already been applied by the store.
	if raw := q.Get("at"); raw != "" {
		stamp, err := strconv.ParseInt(raw, 10, 64)
		end := time.UnixMilli(stamp).UTC()
		if err != nil || end.After(now) || !end.After(now.Add(-7*24*time.Hour)) {
			return incidentCenter{}, securityevents.ErrInvalid
		}
		now = end
		for len(all) > 0 && all[0].ObservedAt.After(now) {
			all = all[1:]
		}
	}
	platform := q.Get("platform")
	if platform != "" {
		if platform != "linux" && platform != "windows" {
			return incidentCenter{}, securityevents.ErrInvalid
		}
		var filtered []securityevents.Incident
		for _, i := range all {
			if i.Platform == platform {
				filtered = append(filtered, i)
			}
		}
		all = filtered
	}
	c := incidentCenter{Platform: platform, Period: q.Get("period"), Week: len(all), Now: now}
	if c.Period == "" {
		c.Period = "7d"
	}
	bins, step, layout := 7, 24*time.Hour, "02.01"
	c.Interval = "24 ч"
	switch c.Period {
	case "24h":
		bins, step, layout = 12, 2*time.Hour, "15:04"
		c.Interval = "2 ч"
	case "7d":
	default:
		return c, securityevents.ErrInvalid
	}
	link := func(period string, host int64, focus string, page int) string {
		v := url.Values{"tab": {"center"}, "period": {period}}
		if platform != "" {
			v.Set("platform", platform)
		}
		if host > 0 {
			v.Set("device", strconv.FormatInt(host, 10))
		}
		suffix := ""
		if focus != "" {
			v.Set("focus", focus)
		}
		if page > 1 {
			v.Set("page", strconv.Itoa(page))
		}
		// Page zero opens a new overview, positive pages target its list.
		if page > 0 {
			v.Set("at", strconv.FormatInt(now.UnixMilli(), 10))
			suffix = "#incident-list"
		}
		return "/events?" + v.Encode() + suffix
	}
	c.RefreshLink = link(c.Period, device, "", 0)
	c.DayLink = link("24h", device, "", 0)
	c.WeekLink = link("7d", device, "", 0)
	c.OpenLink = link(c.Period, device, "open", 1)
	c.HighLink = link(c.Period, device, "high", 1)
	c.ResetLink = link(c.Period, device, "", 1)
	loc := tz.Loc()
	for i := range bins {
		start := now.Add(-time.Duration(bins-i) * step).In(loc)
		end := start.Add(step)
		label := start.Format("02.01 15:04") + " – " + end.Format("02.01 15:04")
		c.Bars = append(c.Bars, incidentBar{Label: start.Format(layout), Range: label, Link: link(c.Period, device, "bin-"+strconv.Itoa(i), 1)})
	}
	focus := q.Get("focus")
	selected := -1
	var source string
	switch {
	case focus == "":
	case focus == "open":
		c.Filter = "Открытые"
	case focus == "high":
		c.Filter = "Открытые высокой важности"
	case strings.HasPrefix(focus, "bin-"):
		n, err := strconv.Atoi(strings.TrimPrefix(focus, "bin-"))
		if err != nil || n < 0 || n >= bins {
			return c, securityevents.ErrInvalid
		}
		selected = n
		c.Filter = c.Bars[n].Range
	case strings.HasPrefix(focus, "ip-"):
		ip, err := netip.ParseAddr(strings.TrimPrefix(focus, "ip-"))
		if err != nil || ip.Zone() != "" || ip.Unmap().IsUnspecified() {
			return c, securityevents.ErrInvalid
		}
		source = ip.Unmap().String()
		c.Filter = "IP · " + source
	default:
		return c, securityevents.ErrInvalid
	}
	page := 1
	if raw := q.Get("page"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > len(all)+1 {
			return c, securityevents.ErrInvalid
		}
		page = n
	}
	hostLabel := func(id int64) string {
		if names[id] != "" {
			return names[id]
		}
		return fmt.Sprintf("Устройство №%d", id)
	}
	hosts := map[int64]int{}
	ips := map[string]int{}
	counts := make(map[string]int)
	for _, i := range all {
		age := now.Sub(i.ObservedAt)
		if age < 24*time.Hour {
			c.Day++
		}
		idx := bins - 1 - int(age/step)
		if idx < 0 || idx >= bins {
			continue
		}
		c.Bars[idx].Count++
		c.Total++
		hosts[i.DeviceID]++
		if i.Source != "" {
			ips[i.Source]++
		}
		open := i.Status == "new" || i.Status == "in_progress"
		high := open && i.Severity == "high"
		if open {
			c.Open++
			counts[i.Severity]++
		}
		if high {
			c.High++
		}
		if (focus == "open" && !open) || (focus == "high" && !high) || (selected >= 0 && selected != idx) || (source != "" && source != i.Source) {
			continue
		}
		c.Matches++
		if c.Matches <= (page-1)*incidentPageSize || len(c.Rows) == incidentPageSize {
			continue
		}
		c.Rows = append(c.Rows, incidentRow{Incident: i, Host: hostLabel(i.DeviceID), State: securityevents.FindingStateLabel(i.Status), Importance: securityevents.SeverityLabel(i.Severity)})
	}
	if page > 1 && len(c.Rows) == 0 {
		return c, securityevents.ErrInvalid
	}
	if c.Matches > 0 {
		c.Start = (page-1)*incidentPageSize + 1
		c.End = c.Start + len(c.Rows) - 1
	}
	if page > 1 {
		c.Prev = link(c.Period, device, focus, page-1)
	}
	if c.End < c.Matches {
		c.Next = link(c.Period, device, focus, page+1)
	}
	remaining := c.Open
	for _, code := range []string{"critical", "high", "medium", "low", "info"} {
		if n := counts[code]; n > 0 {
			c.Distribution = append(c.Distribution, severityGroup{code, securityevents.SeverityLabel(code), n})
			remaining -= n
		}
	}
	if remaining > 0 {
		c.Distribution = append(c.Distribution, severityGroup{"unknown", "Не указана", remaining})
	}
	switch {
	case counts["critical"] > 0:
		c.Risk, c.Tone = "Критический", "critical"
	case c.High > 0:
		c.Risk, c.Tone = "Высокий", "high"
	case counts["medium"] > 0:
		c.Risk, c.Tone = "Средний", "medium"
	case counts["low"]+counts["info"] > 0:
		c.Risk, c.Tone = "Низкий", "low"
	case c.Open > 0:
		c.Risk, c.Tone = "Не определён", "quiet"
	case c.Total > 0:
		c.Risk, c.Tone = "Нет открытых", "quiet"
	default:
		c.Risk, c.Tone = "Нет данных", "quiet"
	}
	peak := 0
	for _, bar := range c.Bars {
		peak = max(peak, bar.Count)
	}
	if peak > 0 {
		for idx := range c.Bars {
			b := &c.Bars[idx]
			b.Percent = float64(b.Count) * 100 / float64(peak)
			if b.Count == peak {
				b.Peak = true
				c.Peak = fmt.Sprintf("Максимум за интервал · %d", peak)
			}
		}
	}
	for id, n := range hosts {
		c.Hosts = append(c.Hosts, incidentBar{Label: hostLabel(id), Count: n, Link: link(c.Period, id, "", 0)})
	}
	for ip, n := range ips {
		c.Sources = append(c.Sources, incidentBar{Label: ip, Count: n, Link: link(c.Period, device, "ip-"+ip, 1)})
	}
	c.Hosts = rankIncidents(c.Hosts)
	c.Sources = rankIncidents(c.Sources)
	return c, nil
}

func rankIncidents(rows []incidentBar) []incidentBar {
	slices.SortFunc(rows, func(a, b incidentBar) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		if a.Label != b.Label {
			return strings.Compare(a.Label, b.Label)
		}
		return strings.Compare(a.Link, b.Link)
	})
	rows = rows[:min(5, len(rows))]
	for n := range rows {
		rows[n].Percent = float64(rows[n].Count) * 100 / float64(rows[0].Count)
	}
	return rows
}
