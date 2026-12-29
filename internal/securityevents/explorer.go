//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"strings"
	"time"
)

const explorerSchema = `CREATE TABLE IF NOT EXISTS explorer_searches(
 owner INTEGER NOT NULL,name TEXT NOT NULL,query TEXT NOT NULL,PRIMARY KEY(owner,name));
 CREATE TABLE IF NOT EXISTS explorer_original(seq INTEGER PRIMARY KEY,body TEXT NOT NULL);
 CREATE TRIGGER IF NOT EXISTS explorer_cleanup AFTER DELETE ON external_events BEGIN
 DELETE FROM explorer_original WHERE seq=OLD.seq; END;
 CREATE INDEX IF NOT EXISTS explorer_evidence ON events_finding_evidence(event_seq,device_id);`

type SavedSearch struct{ Name, Query string }

func (s *Store) SaveSearch(ctx context.Context, owner int64, name, query string, remove bool) error {
	name = strings.TrimSpace(name)
	if owner <= 0 || name == "" || !boundedText(name, 240, false) || len(query) > 4096 {
		return ErrInvalid
	}
	if remove {
		_, err := s.db.ExecContext(ctx, "DELETE FROM explorer_searches WHERE owner=? AND name=?", owner, name)
		return err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO explorer_searches SELECT ?,?,? WHERE (SELECT count(*) FROM explorer_searches WHERE owner=?)<50 OR EXISTS(SELECT 1 FROM explorer_searches WHERE owner=? AND name=?) ON CONFLICT(owner,name) DO UPDATE SET query=excluded.query`, owner, name, query, owner, owner, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrFindingConflict
	}
	return nil
}
func (s *Store) Searches(ctx context.Context, owner int64) ([]SavedSearch, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name,query FROM explorer_searches WHERE owner=? ORDER BY name", owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SavedSearch
	for rows.Next() {
		var v SavedSearch
		if err = rows.Scan(&v.Name, &v.Query); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type ExploreFilter struct {
	Text, IP, User, Host, Severity, Source string
	FromUTC, ToUTC                         string
	Hours, Page                            int
}

func (f ExploreFilter) Valid() bool {
	if f.FromUTC != "" || f.ToUTC != "" {
		from, e1 := time.Parse(time.RFC3339Nano, f.FromUTC)
		to, e2 := time.Parse(time.RFC3339Nano, f.ToUTC)
		if e1 != nil || e2 != nil || to.Sub(from) < 24*time.Millisecond || to.Sub(from) > 168*time.Hour {
			return false
		}
	}
	return (f.IP == "" || normalizedIP(f.IP) != "") && slices.Contains([]int{1, 24, 168}, f.Hours) && f.Page >= 1 && f.Page <= 1000000 && len(f.Text) <= 512 && len(f.User) <= 256 && len(f.Host) <= 256 && len(f.Source) <= 256 && slices.Contains([]string{"", "info", "low", "medium", "high", "critical", "unknown"}, f.Severity)
}

type ExploreRow struct {
	EventFields
	Seq, SourceID, Device                                              int64
	Source, Received, Title, Severity, Raw, Normalized, Signal, Format string
	Findings                                                           []int64
	Chains                                                             []ChainIncident
	Draft                                                              string
}

func (r ExploreRow) Importance() string {
	switch r.Severity {
	case "critical":
		return "Критическая"
	case "low":
		return "Низкая"
	case "unknown":
		return "Не указана"
	}
	return SeverityLabel(r.Severity)
}

type ExploreBucket struct {
	Label, From, To, URL string
	Count, Percent       int
}
type ExploreResult struct {
	Rows    []ExploreRow
	Total   int
	Buckets []ExploreBucket
	At      time.Time
}

const ExploreSize = 30

func (s *Store) Explore(ctx context.Context, f ExploreFilter, devices []int64, names map[int64]string, external bool) (ExploreResult, error) {
	var out ExploreResult
	if !f.Valid() {
		return out, ErrInvalid
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	cutoff := now.Add(-7 * 24 * time.Hour)
	start := now.Add(-time.Duration(f.Hours) * time.Hour)
	if f.FromUTC != "" {
		start, _ = time.Parse(time.RFC3339Nano, f.FromUTC)
		end, _ := time.Parse(time.RFC3339Nano, f.ToUTC)
		start = start.UTC()
		if end.Sub(cutoff) < 24*time.Millisecond || start.After(now) {
			return out, ErrInvalid
		}
		if start.Before(cutoff) {
			start = cutoff
		}
		if end.Before(now) {
			now = end.UTC().Add(-time.Millisecond)
		}
		if now.UnixMilli()-start.UnixMilli() < 23 {
			return out, ErrInvalid
		}
	}
	out.At = now
	width := (now.UnixMilli() - start.UnixMilli() + 1) / 24
	for i := range 24 {
		end := start.Add(time.Duration(int64(i+1)*width) * time.Millisecond)
		if i == 23 {
			end = now.Add(time.Millisecond)
		}
		out.Buckets = append(out.Buckets, ExploreBucket{From: start.Add(time.Duration(int64(i)*width) * time.Millisecond).Format(time.RFC3339Nano), To: end.Format(time.RFC3339Nano), Label: start.Add(time.Duration(int64(i)*width) * time.Millisecond).Format("02.01 15:04")})
	}
	q := `SELECT seq,received_at,device_id,0,'','',coalesce((
 SELECT f.severity FROM events_finding_evidence v JOIN events_findings f ON v.finding_id=f.id AND f.device_id=v.device_id
 WHERE v.event_seq=a.seq AND v.device_id=a.device_id AND f.status<>'false_positive'
 ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC LIMIT 1),'unknown'),
 '','',payload,'',coalesce((SELECT kind FROM chain_events WHERE source=0 AND seq=a.seq),''),
 (SELECT json_group_array(v.finding_id) FROM events_finding_evidence v JOIN events_findings f ON f.id=v.finding_id AND f.device_id=v.device_id WHERE v.event_seq=a.seq AND v.device_id=a.device_id AND f.observed_at>=?)
 FROM events_records a WHERE received_at BETWEEN ? AND ?`
	args := []any{cutoff.UnixMilli(), start.UnixMilli(), now.UnixMilli()}
	q, args, err := appendDeviceScope(q, args, devices)
	if err != nil {
		return out, err
	}
	if external && devices == nil {
		q += ` UNION ALL SELECT e.seq,e.received_at,0,s.id,s.name,e.kind,e.severity,e.message,e.external_id,coalesce((SELECT body FROM explorer_original WHERE seq=e.seq),''),e.normalized,
 coalesce((SELECT kind FROM chain_events WHERE source=s.id AND seq=e.seq),''),'[]' FROM external_events e JOIN external_sources s ON s.id=e.source_id WHERE e.received_at BETWEEN ? AND ?`
		args = append(args, start.UnixMilli(), now.UnixMilli())
	}
	plain := f.Text == "" && f.IP == "" && f.User == "" && f.Host == "" && f.Source == "" && f.Severity == ""
	peak := 1
	q += " ORDER BY 2 DESC,1 DESC,4 DESC"
	if plain {
		// Count using the time indexes, without reading event payloads outside the page.
		times, params, err := appendDeviceScope("SELECT received_at FROM events_records WHERE received_at BETWEEN ? AND ?", []any{start.UnixMilli(), now.UnixMilli()}, devices)
		if err != nil {
			return out, err
		}
		if external && devices == nil {
			times += " UNION ALL SELECT received_at FROM external_events WHERE received_at BETWEEN ? AND ?"
			params = append(params, start.UnixMilli(), now.UnixMilli())
		}
		counts, err := s.db.QueryContext(ctx, "SELECT min(23,(received_at-?)/?),count(*) FROM ("+times+") GROUP BY 1", append([]any{start.UnixMilli(), width}, params...)...)
		if err != nil {
			return out, err
		}
		for counts.Next() {
			var bucket, n int
			if err = counts.Scan(&bucket, &n); err != nil {
				counts.Close()
				return out, err
			}
			out.Buckets[bucket].Count = n
			out.Total += n
			peak = max(peak, n)
		}
		if err = counts.Err(); err != nil {
			return out, err
		}
		q += " LIMIT ? OFFSET ?"
		args = append(args, ExploreSize, (f.Page-1)*ExploreSize)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	ip := normalizedIP(f.IP)
	for rows.Next() {
		var r ExploreRow
		var stamp int64
		var payload, normalized, kind, id, findings string
		if err = rows.Scan(&r.Seq, &stamp, &r.Device, &r.SourceID, &r.Source, &kind, &r.Severity, &r.Title, &id, &payload, &normalized, &r.Signal, &findings); err != nil {
			return out, err
		}
		inPage := plain || out.Total >= ExploreSize*(f.Page-1) && out.Total < ExploreSize*f.Page
		if r.Device > 0 {
			var e Event
			if err = json.Unmarshal([]byte(payload), &e); err != nil {
				return out, err
			}
			d := DescribeEvent(e)
			r.Host = names[r.Device]
			if r.Host == "" {
				r.Host = fmt.Sprintf("#%d", r.Device)
			}
			r.Source = e.Channel + " · " + e.Provider
			r.Title = d.Title + " · " + d.Summary
			r.Format = "agent"
			r.Timestamp = e.TimeUTC.UTC().Format(time.RFC3339Nano)
			r.User = e.Fields["User"]
			r.TargetUser = AccountName(e)
			r.SrcIP = normalizedIP(e.Fields["IpAddress"])
			r.Action = r.Signal
			kind = fmt.Sprint(e.EventID)
			id = fmt.Sprint(e.RecordID)
			r.Raw = payload
			if r.Signal == "failure" {
				r.Action = "login"
				r.Outcome = "failure"
			} else if r.Signal == "login" {
				r.Outcome = "success"
			}
		} else {
			fields, err := decodeFields(normalized)
			if err != nil {
				return out, err
			}
			r.EventFields = fields.EventFields
			r.Format = fields.Format
			r.Raw = payload
			if r.Raw == "" {
				r.Raw = r.Title
			}
		}
		if ip != "" && ip != r.SrcIP && ip != r.DstIP || f.Host != "" && !strings.EqualFold(f.Host, r.Host) || f.User != "" && !strings.EqualFold(f.User, r.User) && !strings.EqualFold(f.User, r.TargetUser) || f.Source != "" && !strings.Contains(strings.ToLower(r.Source), strings.ToLower(f.Source)) || f.Severity != "" && f.Severity != r.Severity {
			continue
		}
		if f.Text != "" && !strings.Contains(strings.ToLower(strings.Join([]string{r.Title, r.Source, r.Host, r.Signal, kind, id, payload, normalized}, " ")), strings.ToLower(f.Text)) {
			continue
		}
		if inPage {
			if err = json.Unmarshal([]byte(findings), &r.Findings); err != nil {
				return out, err
			}
			r.Received = time.UnixMilli(stamp).UTC().Format("02.01.2006 15:04:05")
			b, err := json.MarshalIndent(struct {
				EventFields
				Type     string `json:"type,omitempty"`
				ID       string `json:"id,omitempty"`
				Severity string `json:"severity"`
			}{r.EventFields, kind, id, r.Severity}, "", "  ")
			if err != nil {
				return out, err
			}
			r.Normalized = string(b)
			out.Rows = append(out.Rows, r)
		}
		if plain {
			continue
		}
		out.Total++
		b := &out.Buckets[min(23, (stamp-start.UnixMilli())/width)]
		b.Count++
		peak = max(peak, b.Count)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	for i := range out.Buckets {
		b := &out.Buckets[i]
		if b.Count > 0 {
			b.Percent = max(2, b.Count*100/peak)
		}
	}
	if len(out.Rows) == 0 {
		return out, nil
	}
	var chains []ChainIncident
	if external && devices == nil {
		chains, err = s.StoredChains(ctx, cutoff, s.now())
		if err != nil {
			return out, err
		}
	}
	for i := range out.Rows {
		r := &out.Rows[i]
		for _, h := range chains {
			for _, step := range h.Steps {
				if step.Seq == r.Seq && step.SourceID == r.SourceID {
					r.Chains = append(r.Chains, h)
					break
				}
			}
		}
	}
	return out, nil
}
