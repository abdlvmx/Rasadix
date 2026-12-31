//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const operationsSchema = `
CREATE TABLE IF NOT EXISTS response_keys(incident INTEGER PRIMARY KEY,token TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS notification_reads(
 actor INTEGER, incident INTEGER, revision INTEGER, PRIMARY KEY(actor,incident)) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS expire_notification AFTER DELETE ON investigations BEGIN
 DELETE FROM response_keys WHERE incident=OLD.id;
 DELETE FROM notification_reads WHERE incident=OLD.id; END;
CREATE TABLE IF NOT EXISTS patch_exclusions(
 device_id INTEGER, product TEXT, version TEXT, cve TEXT, reason TEXT NOT NULL, expires INTEGER NOT NULL,
 PRIMARY KEY(device_id,product,version,cve)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS patch_expiry ON patch_exclusions(expires);
CREATE TABLE IF NOT EXISTS patch_catalog(
 cve TEXT, product TEXT, version TEXT, score REAL NOT NULL, remedy TEXT NOT NULL,
 PRIMARY KEY(product,version,cve)) WITHOUT ROWID;`

func (s *Store) Inbox(ctx context.Context, actor int64, admin bool, devices []int64, high bool, ack, revision int64) ([]Investigation, error) {
	scope, err := json.Marshal(devices)
	if err != nil {
		return nil, err
	}
	q := ` FROM investigations i WHERE parent=0 AND state IN ('new','in_progress') AND stamp>=?` + caseScopeSQL + `
 AND (? OR i.severity IN ('high','critical','Высокая','Критическая'))`
	args := []any{s.now().Add(-RetentionDays * 24 * time.Hour).UnixMilli(), admin && devices == nil, devices == nil, string(scope), string(scope), !high}
	if ack != 0 {
		res, err := s.db.ExecContext(ctx, `INSERT INTO notification_reads SELECT ?,i.id,i.revision`+q+` AND i.id=? AND i.revision=? ON CONFLICT(actor,incident) DO UPDATE SET revision=excluded.revision`, append(append([]any{actor}, args...), ack, revision)...)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, ErrFindingConflict
		}
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT i.id,i.revision,i.title,i.severity,i.stamp,coalesce((SELECT event_count FROM events_findings WHERE id=i.finding),1)`+q+` AND NOT EXISTS(SELECT 1 FROM notification_reads n WHERE n.actor=? AND n.incident=i.id AND n.revision=i.revision)
 AND NOT EXISTS(SELECT 1 FROM notice_pause p WHERE p.actor=? AND p.incident=i.id AND p.revision=i.revision AND p.until_ms>?) ORDER BY i.stamp DESC,i.id DESC LIMIT 50`, append(args, actor, actor, s.now().UnixMilli())...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Investigation
	for rows.Next() {
		var v Investigation
		var ms int64
		if err = rows.Scan(&v.ID, &v.Revision, &v.Title, &v.Severity, &ms, &v.EventCount); err != nil {
			return nil, err
		}
		v.At = time.UnixMilli(ms).UTC()
		out = append(out, v)
	}
	return out, rows.Err()
}

type PatchMatch struct {
	KEV              bool
	EPSS, Deadline   string
	Owner            int64
	Probability      float64
	Priority         int
	Criteria, Bounds string
	Review, NoScore  bool
	Advisory
	Reason, Until string
}
type Advisory struct {
	CVE, Product, Version, Remedy string
	Score                         float64
}

func (s *Store) SaveCatalog(ctx context.Context, items []Advisory) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO patch_catalog VALUES(?,?,?,?,?) ON CONFLICT(product,version,cve) DO UPDATE SET score=excluded.score,remedy=excluded.remedy`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, v := range items {
		if _, err = stmt.ExecContext(ctx, v.CVE, v.Product, v.Version, v.Score, v.Remedy); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) Catalog(ctx context.Context, device int64, software [][2]string) ([]PatchMatch, error) {
	raw, err := json.Marshal(software)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `WITH installed AS (SELECT json_extract(value,'$[0]') product,json_extract(value,'$[1]') version FROM json_each(?)),
 matched AS (SELECT m.* FROM installed i CROSS JOIN patch_catalog m USING(product,version)
 UNION ALL SELECT f.cve,f.product,f.version,f.score,f.remedy FROM installed i CROSS JOIN feed_catalog f USING(product,version)
 WHERE NOT EXISTS(SELECT 1 FROM patch_catalog m WHERE m.product=f.product AND m.version=f.version AND m.cve=f.cve))
 SELECT DISTINCT c.cve,c.product,c.version,score,remedy,coalesce(x.reason,''),coalesce(datetime(x.expires,'unixepoch'),'')
 FROM matched c LEFT JOIN patch_exclusions x
 ON x.device_id=? AND x.product=c.product AND x.version=c.version AND x.cve=c.cve AND x.expires>?
 ORDER BY score DESC,c.cve`, string(raw), device, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PatchMatch
	for rows.Next() {
		var v PatchMatch
		if err = rows.Scan(&v.CVE, &v.Product, &v.Version, &v.Score, &v.Remedy, &v.Reason, &v.Until); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type Hour struct {
	Label          string
	Count, Percent int
}
type Activity struct {
	Hours                      [24]Hour
	End                        time.Time
	Total, Peak, Previous, MiB int
	EPS, Conclusion            string
}

func (s *Store) Activity(ctx context.Context, admin bool, devices []int64) (Activity, error) {
	var a Activity
	a.End = s.now().UTC().Truncate(time.Hour)
	start := a.End.Add(-7 * 24 * time.Hour).UnixMilli()
	// Count indexed ranges instead of sorting every timestamp into a temporary B-tree.
	count, args, err := appendDeviceScope("SELECT count(*) FROM events_records INDEXED BY events_records_received WHERE received_at>=h AND received_at<h+3600000", []any{start, a.End.UnixMilli()}, devices)
	if err != nil {
		return a, err
	}
	q := `WITH RECURSIVE hours(i,h) AS (
 VALUES(0,?) UNION ALL SELECT i+1,h+3600000 FROM hours WHERE h+3600000<?)
 SELECT i,(` + count + ")"
	if admin && devices == nil {
		q += " + (SELECT count(*) FROM external_events WHERE received_at>=h AND received_at<h+3600000)"
		if err = s.db.QueryRowContext(ctx, "SELECT (page_count*page_size+1048575)/1048576 FROM pragma_page_count,pragma_page_size").Scan(&a.MiB); err != nil {
			return a, err
		}
	}
	rows, err := s.db.QueryContext(ctx, q+" FROM hours", args...)
	if err != nil {
		return a, err
	}
	defer rows.Close()
	var series [168]int
	for rows.Next() {
		var i, n int
		if err = rows.Scan(&i, &n); err != nil {
			return a, err
		}
		series[i] = n
	}
	if err = rows.Err(); err != nil {
		return a, err
	}
	for i, n := range series[144:] {
		a.Total += n
		a.Peak = max(a.Peak, n)
		a.Previous += series[120+i]
		a.Hours[i] = Hour{Label: a.End.Add(time.Duration(i-24) * time.Hour).Format("02.01 15:04"), Count: n}
	}
	for i := range a.Hours {
		h := &a.Hours[i]
		h.Percent = h.Count * 100 / max(1, a.Peak)
	}
	a.EPS = fmt.Sprintf("%.3f", float64(a.Total)/86400)
	a.Conclusion = volumeSignal(series)
	return a, nil
}

// Compare the latest complete hour to the same UTC hour on preceding days.
func volumeSignal(series [168]int) string {
	var sum, days int
	for i := 23; i < 167; i += 24 {
		if series[i] > 0 {
			days++
			sum += series[i]
		}
	}
	if days < 3 {
		return "Недостаточно истории для сравнения. Нужно хотя бы три дня с событиями в этот час."
	}
	avg := float64(sum) / float64(days)
	n := series[167]
	label := "Обычный объём"
	if n >= 10 && float64(n) >= 3*avg {
		label = "Всплеск приёма. Проверьте источники с большим числом событий"
	} else if n == 0 {
		label = "Нет событий. Проверьте подключение источников"
	}
	return fmt.Sprintf("%s · за последний полный час %d, среднее за %d активных дней в тот же час %.1f.", label, n, days, avg)
}

func (s *Store) AssetCases(ctx context.Context, id int64, devices []int64) ([]Investigation, error) {
	scope, err := json.Marshal(devices)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT i.id,i.title,i.severity FROM investigations i WHERE parent=0 AND state IN ('new','in_progress') AND stamp>=?
 AND (i.device=? OR EXISTS(SELECT 1 FROM investigations child WHERE child.parent=i.id AND child.device=?))`+caseScopeSQL+` ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,stamp DESC LIMIT 20`, s.now().Add(-RetentionDays*24*time.Hour).UnixMilli(), id, id, false, devices == nil, string(scope), string(scope))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Investigation
	for rows.Next() {
		var v Investigation
		if err = rows.Scan(&v.ID, &v.Title, &v.Severity); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) CaseCode(ctx context.Context, id, rev int64) (string, error) {
	var key string
	err := s.db.QueryRowContext(ctx, `INSERT INTO response_keys SELECT id,hex(randomblob(16)) FROM investigations WHERE id=? AND revision=? AND parent=0 AND state IN ('new','in_progress')
 ON CONFLICT(incident) DO UPDATE SET incident=excluded.incident RETURNING token`, id, rev).Scan(&key)
	return key, err
}

func (s *Store) ResponseKey(ctx context.Context, id int64) (string, error) {
	var key string
	err := s.db.QueryRowContext(ctx, "SELECT coalesce((SELECT token FROM response_keys WHERE incident=?),'')", id).Scan(&key)
	return key, err
}

func (s *Store) ExcludePatch(ctx context.Context, device int64, v Advisory, reason string, days int, restore bool) error {
	if restore {
		_, err := s.db.ExecContext(ctx, "DELETE FROM patch_exclusions WHERE device_id=? AND product=? AND version=? AND cve=?", device, v.Product, v.Version, v.CVE)
		return err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || !boundedText(reason, 640, false) || days < 1 || days > 90 {
		return ErrInvalid
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO patch_exclusions VALUES(?,?,?,?,?,?)
 ON CONFLICT(device_id,product,version,cve) DO UPDATE SET reason=excluded.reason,expires=excluded.expires`, device, v.Product, v.Version, v.CVE, reason, s.now().Add(time.Duration(days)*24*time.Hour).Unix())
	return err
}
