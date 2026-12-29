//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"
)

// Incident is the projection needed by the overview. ObservedAt is the time
// the server last added evidence, independent of the agent's clock.
type Incident struct {
	ID, DeviceID                                      int64
	Title, Severity, Status, Source, Detail, Platform string
	ObservedAt                                        time.Time
}

// IncidentSnapshot includes every retained card in scope, before ranking or
// paging. SSH and Windows login groups have one source IP per card. Read only
// one saved record for those groups, never parse the human-readable summary.
func (s *Store) IncidentSnapshot(ctx context.Context, devices []int64, device int64) (time.Time, []Incident, error) {
	if device < 0 {
		return time.Time{}, nil, ErrInvalid
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	query := `SELECT f.id,f.device_id,f.title,f.severity,f.status,f.observed_at,
 CASE WHEN f.rule_id GLOB 'linux_*' THEN 'linux' ELSE 'windows' END,
 f.summary,
 CASE WHEN f.rule_id IN ('linux_ssh_failures','linux_ssh_success','failed_logons','windows_logon_success')
 THEN (SELECT e.payload FROM events_finding_evidence e WHERE e.finding_id=f.id AND e.device_id=f.device_id ORDER BY e.event_seq LIMIT 1) END
 FROM events_findings f WHERE f.status<>'false_positive' AND f.observed_at>? AND f.observed_at<=?`
	args := []any{now.Add(-RetentionDays * 24 * time.Hour).UnixMilli(), now.UnixMilli()}
	if device != 0 {
		query += " AND f.device_id=?"
		args = append(args, device)
	}
	query, args, err := appendDeviceScope(query, args, devices)
	if err != nil {
		return now, nil, err
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY f.observed_at DESC,f.id DESC", args...)
	if err != nil {
		return now, nil, err
	}
	defer rows.Close()
	var result []Incident
	for rows.Next() {
		var i Incident
		var stamp int64
		var payload []byte
		if err = rows.Scan(&i.ID, &i.DeviceID, &i.Title, &i.Severity, &i.Status, &stamp, &i.Platform, &i.Detail, &payload); err != nil {
			return now, nil, err
		}
		i.ObservedAt = time.UnixMilli(stamp).UTC()
		if len(payload) > 0 {
			var e Event
			if err = json.Unmarshal(payload, &e); err != nil {
				return now, nil, err
			}
			ip, err := netip.ParseAddr(e.Fields["IpAddress"])
			if err == nil && ip.Zone() == "" && !ip.Unmap().IsUnspecified() {
				i.Source = ip.Unmap().String()
			}
		}
		result = append(result, i)
	}
	return now, result, rows.Err()
}
