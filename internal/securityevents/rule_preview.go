//go:build !standard

package securityevents

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

type RulePreview struct {
	Scanned, Excluded, Windows, Devices int
	Limited                             bool
}
type previewGroup struct {
	windows    *[]eventWindow
	add        func(int64, int)
	markerTime int64
	markerKind int
}

// PreviewDetection never inserts samples, findings, notifications or jobs.
func (s *Store) PreviewDetection(ctx context.Context, r Rule) (RulePreview, error) {
	var out RulePreview
	if _, ok := ruleDefinition(r.ID); !ok || r.Agent() || r.WindowMinutes < 1 || r.WindowMinutes > 120 || r.Threshold < 1 || r.Threshold > 100 || !r.Series() && r.Threshold != 1 {
		return out, ErrInvalid
	}
	var err error
	if r.ID == "linux_service" {
		r.Units, err = normalizeUnits(r.Units)
		if err != nil {
			return out, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	now := s.now()
	exceptions, err := readExceptions(ctx, tx, now)
	if err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `WITH recent AS (
 SELECT seq,event_time,received_at FROM events_records WHERE received_at>=? ORDER BY received_at DESC,seq DESC LIMIT 5001),
 sample AS (SELECT * FROM recent ORDER BY received_at DESC,seq DESC LIMIT 5000)
 SELECT e.device_id,p.profile,e.payload,(SELECT count(*)>5000 FROM recent) FROM sample h JOIN events_records e ON e.seq=h.seq
 JOIN events_policies p ON p.device_id=e.device_id ORDER BY h.event_time,h.seq`, now.Add(-24*time.Hour).UnixMilli())
	if err != nil {
		return out, err
	}
	defer rows.Close()
	type key struct {
		device int64
		group  string
	}
	groups := map[key]*previewGroup{}
	rules := map[string]Rule{r.ID: r}
	for rows.Next() {
		var device int64
		var profile string
		var raw []byte
		var e Event
		if err = rows.Scan(&device, &profile, &raw, &out.Limited); err != nil {
			return out, err
		}
		out.Scanned++
		if err = json.Unmarshal(raw, &e); err != nil {
			return out, err
		}
	matches:
		for _, m := range eventMatches(e, rules, profile) {
			if m.id != r.ID {
				continue
			}
			for _, ex := range exceptions {
				if matchesException(ex, device, e, r.ID) {
					out.Excluded++
					continue matches
				}
			}
			stamp := e.TimeUTC.UnixMilli()
			k := key{device, m.key}
			g := groups[k]
			if g == nil {
				g = &previewGroup{}
				g.windows, g.add = windowCollector(r, stamp, int64(r.WindowMinutes)*60000)
				groups[k] = g
			}
			if m.kind < 0 {
				g.markerKind = m.kind
				g.markerTime = stamp
				continue
			}
			if m.kind == stopped && g.markerKind == marker && stamp-g.markerTime <= 120000 {
				continue
			}
			g.add(stamp, m.kind)
		}
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	devices := map[int64]bool{}
	for k, g := range groups {
		if len(*g.windows) > 0 {
			out.Windows += len(*g.windows)
			devices[k.device] = true
		}
	}
	out.Devices = len(devices)
	return out, nil
}
