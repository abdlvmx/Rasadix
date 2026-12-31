//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Capture the initial detection once. Repeated findings advance observed_at,
// and editing a closed case must not move its resolution timestamp.
const insightsSchema = `
CREATE TABLE IF NOT EXISTS response_times(
 incident INTEGER PRIMARY KEY, first_event INTEGER, detected INTEGER NOT NULL, resolved INTEGER);
CREATE INDEX IF NOT EXISTS response_detected ON response_times(detected);
CREATE TRIGGER IF NOT EXISTS response_start AFTER INSERT ON investigations
 WHEN NEW.finding IS NOT NULL BEGIN
 INSERT OR IGNORE INTO response_times(incident,first_event,detected)
 SELECT NEW.id,first_event,observed_at FROM events_findings WHERE id=NEW.finding;
END;
CREATE TRIGGER IF NOT EXISTS response_end AFTER UPDATE OF state ON investigations
 WHEN OLD.state<>NEW.state BEGIN
 UPDATE response_times SET resolved=CASE WHEN NEW.state='closed'
 THEN CAST(unixepoch('subsec')*1000 AS INTEGER) END WHERE incident=NEW.id;
END;
CREATE TABLE IF NOT EXISTS notice_pause(
 actor INTEGER,incident INTEGER,revision INTEGER,until_ms INTEGER,PRIMARY KEY(actor,incident)) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS insights_expire AFTER DELETE ON investigations BEGIN
 DELETE FROM response_times WHERE incident=OLD.id;
 DELETE FROM notice_pause WHERE incident=OLD.id;
END;`

type ResponseStats struct {
	Detected, Resolved                   int
	MTTD, MTTR                           string
	Agents, Enabled, Fresh, Loss, Queued int
}

func (s *Store) ResponseStats(ctx context.Context, admin bool, ids, agents []int64) (ResponseStats, error) {
	var out ResponseStats
	scope, err := json.Marshal(ids)
	if err != nil {
		return out, err
	}
	now := s.now()
	var d, r float64
	err = s.db.QueryRowContext(ctx, `WITH durations AS (
 SELECT CASE WHEN t.first_event>0 AND t.detected>=t.first_event THEN t.detected-t.first_event END AS delay,
 CASE WHEN i.state='closed' AND t.resolved>=t.detected THEN t.resolved-t.detected END AS elapsed
 FROM response_times t JOIN investigations i ON i.id=t.incident
 WHERE i.parent=0 AND i.state<>'false_positive' AND t.detected BETWEEN ? AND ?`+caseScopeSQL+`)
 SELECT count(delay),coalesce(avg(delay),0),count(elapsed),coalesce(avg(elapsed),0) FROM durations`,
		now.Add(-7*24*time.Hour).UnixMilli(), now.UnixMilli(), admin && ids == nil, ids == nil, string(scope), string(scope)).Scan(&out.Detected, &d, &out.Resolved, &r)
	if err != nil {
		return out, err
	}
	out.MTTD = durationLabel(d, out.Detected)
	out.MTTR = durationLabel(r, out.Resolved)
	if len(agents) == 0 {
		return out, nil
	}
	devices, err := json.Marshal(agents)
	if err != nil {
		return out, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT count(*),count(p.device_id),
 count(*) FILTER(WHERE max(coalesce(d.last_poll,0),coalesce(st.last_received,0))>=?),
 count(*) FILTER(WHERE d.loss_at>=?),count(*) FILTER(WHERE d.queue_since>0)
 FROM json_each(?) a LEFT JOIN events_policies p ON p.device_id=a.value AND p.enabled=1
 LEFT JOIN events_delivery d ON d.device_id=p.device_id AND d.generation=p.generation
 LEFT JOIN events_status st ON st.device_id=p.device_id
 WHERE ? OR a.value IN (SELECT value FROM json_each(?))`,
		now.Add(-DeliveryTimeout).UnixMilli(), now.Add(-24*time.Hour).UnixMilli(), string(devices), ids == nil, string(scope)).Scan(&out.Agents, &out.Enabled, &out.Fresh, &out.Loss, &out.Queued)
	return out, err
}

func durationLabel(ms float64, n int) string {
	if n == 0 {
		return "—"
	}
	if ms < 1000 {
		return "< 1 с"
	}
	if ms < 60000 {
		return fmt.Sprintf("%.0f с", ms/1000)
	}
	if ms < 3600000 {
		return fmt.Sprintf("%.1f мин", ms/60000)
	}
	return fmt.Sprintf("%.1f ч", ms/3600000)
}

// A pause applies only to the current revision for one analyst. New evidence
// reopens the notification immediately. Automated deliveries are independent.
func (s *Store) PauseNotice(ctx context.Context, actor int64, admin bool, ids []int64, id, rev int64, hours int) error {
	if id < 1 || rev < 1 || actor < 1 || (hours != 1 && hours != 4 && hours != 24) {
		return ErrInvalid
	}
	scope, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	now := s.now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO notice_pause SELECT ?,i.id,i.revision,?
 FROM investigations i WHERE i.id=? AND i.revision=? AND i.parent=0 AND i.state IN ('new','in_progress')
 AND i.severity NOT IN ('critical','Критическая') AND i.stamp>=?`+caseScopeSQL+`
 ON CONFLICT(actor,incident) DO UPDATE SET revision=excluded.revision,until_ms=excluded.until_ms`,
		actor, now.Add(time.Duration(hours)*time.Hour).UnixMilli(), id, rev, now.Add(-RetentionDays*24*time.Hour).UnixMilli(),
		admin && ids == nil, ids == nil, string(scope), string(scope))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrFindingConflict
	}
	return nil
}

type TimelineEntry struct {
	At          time.Time
	Kind, Title string
	Case        int64
}

func (s *Store) DeviceTimeline(ctx context.Context, id int64, ids []int64) ([]TimelineEntry, error) {
	if ids != nil && !slices.Contains(ids, id) {
		return nil, nil
	}
	scope, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	since := s.now().Add(-7 * 24 * time.Hour).UnixMilli()
	rows, err := s.db.QueryContext(ctx, `WITH entries AS (
 SELECT i.stamp AS t,'Инцидент',i.title,i.id FROM investigations i
 WHERE i.parent=0 AND i.stamp>=? AND (i.device=? OR EXISTS(SELECT 1 FROM investigations child WHERE child.parent=i.id AND child.device=?))`+caseScopeSQL+`
 UNION ALL SELECT opened*1000,'Обнаружено совпадение',product||' '||version||' · '||cve,0 FROM remediation WHERE device_id=? AND opened>=?
 UNION ALL SELECT closed*1000,'Версия заменена',product||' '||version||' · '||cve,0 FROM remediation WHERE device_id=? AND closed>=?)
 SELECT * FROM entries ORDER BY t DESC LIMIT 50`, since, id, id, false, ids == nil, string(scope), string(scope), id, since/1000, id, since/1000)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []TimelineEntry
	for rows.Next() {
		var v TimelineEntry
		var stamp int64
		if err = rows.Scan(&stamp, &v.Kind, &v.Title, &v.Case); err != nil {
			return nil, err
		}
		v.At = time.UnixMilli(stamp).UTC()
		items = append(items, v)
	}
	return items, rows.Err()
}

// MapSignals aggregates memberships without loading incident text or inventory.
func (s *Store) MapSignals(ctx context.Context, admin bool) (map[int64][3]int, error) {
	rows, err := s.db.QueryContext(ctx, `WITH members AS (
 SELECT DISTINCT m.device,i.id,i.severity FROM investigations i JOIN investigations m ON m.id=i.id OR m.parent=i.id
 WHERE i.parent=0 AND i.state IN ('new','in_progress') AND m.device>0 AND i.stamp>=? AND (? OR i.finding IS NOT NULL)
 ), signals AS (
 SELECT device,count(*) AS opened,count(*) FILTER(WHERE severity IN ('high','critical','Высокая','Критическая')) AS urgent,0 AS patches FROM members GROUP BY device
 UNION ALL SELECT device_id,0,0,count(DISTINCT cve) FROM remediation WHERE closed=0 GROUP BY device_id
 ) SELECT device,sum(opened),sum(urgent),sum(patches) FROM signals GROUP BY device`, s.now().Add(-RetentionDays*24*time.Hour).UnixMilli(), admin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][3]int{}
	for rows.Next() {
		var id int64
		var v [3]int
		if err := rows.Scan(&id, &v[0], &v[1], &v[2]); err != nil {
			return nil, err
		}
		out[id] = v
	}
	return out, rows.Err()
}
