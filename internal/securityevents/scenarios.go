//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"rasadix/internal/tz"
)

type Scenario struct {
	Steps            []string
	Group, Distinct  string
	Outside          bool
	Start, End, Zone string
	Weekdays         bool
}

func ScenarioPresets() []ChainRule {
	makeRule := func(name, group, distinct string, n, m int, steps ...string) ChainRule {
		return ChainRule{Name: name, Match: "scenario", Severity: "Высокая", Threshold: n, Minutes: m, Scenario: Scenario{Steps: steps, Group: group, Distinct: distinct, Start: "09:00", End: "18:00", Zone: tz.Loc().String(), Weekdays: true}}
	}
	rules := []ChainRule{
		makeRule("Вход с нескольких устройств", "user", "host", 2, 15, "login"),
		makeRule("Отказы разным пользователям с одного IP", "ip", "user", 5, 10, "failure"),
		makeRule("Угроза и последующий вход", "host", "", 1, 30, "threat", "login"),
		makeRule("Создание пользователя и выдача прав", "user_host", "", 1, 30, "account_create", "admin_grant"),
		makeRule("Вход вне рабочего времени", "user", "", 1, 1, "login"),
		makeRule("Массовые блокировки с одного IP", "ip", "", 50, 5, "block"),
	}
	rules[4].Outside = true
	return rules
}

var actionCode = regexp.MustCompile("^[a-z0-9_][a-z0-9_.:-]{0,63}$")

func (s Scenario) location() (*time.Location, error) {
	if !s.Outside {
		return time.UTC, nil
	}
	if s.Zone == "" || s.Start == s.End || len(s.Start) != 5 || len(s.End) != 5 {
		return nil, ErrInvalid
	}
	for _, v := range []string{s.Start, s.End} {
		if _, err := time.Parse("15:04", v); err != nil {
			return nil, ErrInvalid
		}
	}
	return time.LoadLocation(s.Zone)
}
func (s Scenario) valid() bool {
	if len(s.Steps) < 1 || len(s.Steps) > 6 || !slices.Contains([]string{"user", "host", "ip", "user_host", "user_ip", "source"}, s.Group) || !slices.Contains([]string{"", "host", "ip", "user", "source"}, s.Distinct) || len(s.Zone) > 100 {
		return false
	}
	if s.Distinct != "" && slices.Contains(strings.Split(s.Group, "_"), s.Distinct) {
		return false
	}
	for _, k := range s.Steps {
		if !actionCode.MatchString(k) {
			return false
		}
	}
	_, err := s.location()
	return err == nil
}
func (s Scenario) working(t time.Time) bool {
	clock := t.Format("15:04")
	if s.Start < s.End {
		if clock < s.Start || clock >= s.End {
			return false
		}
	} else {
		if clock >= s.End && clock < s.Start {
			return false
		}
		if clock < s.End {
			t = t.AddDate(0, 0, -1)
		}
	}
	return !s.Weekdays || t.Weekday() != time.Saturday && t.Weekday() != time.Sunday
}

type signal struct {
	id, stamp, device, source, seq    int64
	host, user, ip, kind, label, name string
}

func (e signal) field(k string) string {
	host := e.host
	if e.device != 0 {
		host = "#" + strconv.FormatInt(e.device, 10)
	} else if host != "" && host != "-" {
		host = "host:" + host
	} else {
		host = ""
	}
	switch k {
	case "host":
		return host
	case "ip":
		return e.ip
	case "source":
		if e.source == 0 {
			return host
		}
		return fmt.Sprint("source:", e.source)
	case "user":
		return e.user
	case "user_host":
		if e.user != "" && host != "" {
			return e.user + "\x00" + host
		}
	case "user_ip":
		if e.user != "" && e.ip != "" {
			return e.user + "\x00" + e.ip
		}
	}
	return ""
}
func (e signal) step() ChainStep {
	name := e.name
	if e.device != 0 {
		name = fmt.Sprintf("Агент №%d", e.device)
	} else if e.host != "" {
		name += " · " + e.host
	}
	if e.user != "" {
		name += " · " + e.user
	}
	if e.ip != "" {
		name += " · " + e.ip
	}
	return ChainStep{SourceID: e.source, Time: time.UnixMilli(e.stamp).UTC().Format("2006-01-02 15:04:05.000"), Source: name, Seq: e.seq, Kind: e.kind, Label: e.label}
}

type scenarioWindow struct {
	first  []signal
	counts map[string]int
	later  []signal
}

// Consume a completed sequence once. Distinct counts slide with the first step.
func (w *scenarioWindow) push(r ChainRule, e signal) []signal {
	steps := r.Steps
	cutoff := e.stamp - int64(r.Minutes)*60000
	for len(w.first) > 0 && w.first[0].stamp < cutoff {
		k := w.first[0].field(r.Distinct)
		w.counts[k]--
		if w.counts[k] == 0 {
			delete(w.counts, k)
		}
		w.first = w.first[1:]
	}
	for len(w.later) > 0 && w.later[0].stamp < cutoff {
		w.later = w.later[1:]
	}
	if e.kind == steps[0] && (r.Distinct == "" || e.field(r.Distinct) != "") {
		if w.counts == nil {
			w.counts = map[string]int{}
		}
		w.first = append(w.first, e)
		w.counts[e.field(r.Distinct)]++
	}
	if len(steps) > 2 && slices.Contains(steps[1:len(steps)-1], e.kind) {
		w.later = append(w.later, e)
	}
	if e.kind != steps[len(steps)-1] || len(w.first) < r.Threshold || r.Distinct != "" && len(w.counts) < r.Threshold {
		return nil
	}
	if len(steps) == 1 {
		return w.first
	}
	// Pick intermediate steps backwards to leave the longest window for the threshold.
	tail := make([]signal, len(steps)-1)
	tail[len(tail)-1] = e
	j := len(w.later) - 1
	for i := len(steps) - 2; i >= 1; i-- {
		for j >= 0 && (w.later[j].stamp >= tail[i].stamp || w.later[j].kind != steps[i]) {
			j--
		}
		if j < 0 {
			return nil
		}
		tail[i-1] = w.later[j]
		j--
	}
	n := len(w.first)
	for n > 0 && w.first[n-1].stamp >= tail[0].stamp {
		n--
	}
	if n < r.Threshold {
		return nil
	}
	if r.Distinct != "" && n < len(w.first) {
		seen := map[string]bool{}
		for _, v := range w.first[:n] {
			seen[v.field(r.Distinct)] = true
		}
		if len(seen) < r.Threshold {
			return nil
		}
	}
	return append(w.first[:n:n], tail...)
}

func (s *Store) runScenario(ctx context.Context, r ChainRule, from, to time.Time, limit int) ([]ChainIncident, error) {
	if !r.Scenario.valid() {
		return nil, ErrInvalid
	}
	loc, err := r.location()
	if err != nil {
		return nil, err
	}
	steps, _ := json.Marshal(r.Steps)
	sources, _ := json.Marshal(r.Sources)
	rows, err := s.db.QueryContext(ctx, `SELECT c.id,c.stamp,c.device,c.source,c.seq,c.host,c.account,c.ip,c.kind,c.label,coalesce(s.name,'')
 FROM chain_events c LEFT JOIN external_sources s ON s.id=c.source
 WHERE c.kind IN (SELECT value FROM json_each(?)) AND c.stamp BETWEEN ? AND ?
 AND (?=0 OR c.source IN (SELECT value FROM json_each(?))) ORDER BY c.stamp,c.id`, string(steps), from.Add(-time.Duration(r.Minutes)*time.Minute).UnixMilli(), to.UnixMilli(), len(r.Sources), string(sources))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := map[string]*scenarioWindow{}
	var out []ChainIncident
	for rows.Next() {
		var e signal
		if err = rows.Scan(&e.id, &e.stamp, &e.device, &e.source, &e.seq, &e.host, &e.user, &e.ip, &e.kind, &e.label, &e.name); err != nil {
			return nil, err
		}
		host := e.host
		if e.device != 0 {
			host = e.field("host")
		}
		if r.ExceptHost != "" && host == r.ExceptHost || r.ExceptIP != "" && e.ip == r.ExceptIP || r.ExceptUser != "" && e.user == r.ExceptUser {
			continue
		}
		key := e.field(r.Group)
		if key == "" {
			continue
		}
		at := time.UnixMilli(e.stamp)
		if r.Outside && r.working(at.In(loc)) {
			continue
		}
		w := groups[key]
		if w == nil {
			w = &scenarioWindow{}
			groups[key] = w
		}
		events := w.push(r, e)
		if len(events) == 0 {
			continue
		}
		delete(groups, key)
		if at.Before(from) {
			continue
		}
		hit := ChainIncident{RuleID: r.ID, RuleName: r.Name, ID: e.id, Device: e.device, Host: e.host, User: e.user, IP: e.ip, Severity: r.Severity, at: at}
		for _, v := range events {
			hit.Steps = append(hit.Steps, v.step())
		}

		out = append(out, hit)
		if limit > 0 && len(out) > limit {
			out = out[1:]
		}
	}
	slices.Reverse(out)
	return out, rows.Err()
}
