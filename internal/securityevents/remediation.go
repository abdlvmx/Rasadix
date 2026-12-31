//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"
)

type Priorities struct {
	KEV   map[string]bool
	EPSS  map[string]float64
	Stamp string
}

func (s *Store) SetPriorities(p *Priorities) { s.priorities.Store(p) }
func (s *Store) PriorityStamp() string {
	if p := s.priorities.Load(); p != nil {
		return p.Stamp
	}
	return ""
}

func (s *Store) Prioritize(hits []PatchMatch) {
	p := s.priorities.Load()
	for i := range hits {
		h := &hits[i]
		if p != nil {
			h.KEV = p.KEV[h.CVE]
			if odds, ok := p.EPSS[h.CVE]; ok {
				h.EPSS = fmt.Sprintf("%.2f%%", 100*odds)
				h.Probability = odds
			}
		}
		switch {
		case h.Review || h.Reason != "":
			h.Priority = 0
		case h.KEV:
			h.Priority = 3
		case h.Probability >= 0.1 || h.Score >= 9:
			h.Priority = 2
		default:
			h.Priority = 1
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.Probability != b.Probability {
			return a.Probability > b.Probability
		}
		return a.Score > b.Score
	})
}

type Remediation struct {
	Product, Version, CVE, Opened, Closed, Deadline string
	Owner                                           int64
}

func (s *Store) Remediations(ctx context.Context, id int64) ([]Remediation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product,version,cve,datetime(opened,'unixepoch'),CASE WHEN closed=0 THEN '' ELSE datetime(closed,'unixepoch') END,owner,deadline FROM remediation WHERE device_id=? ORDER BY closed DESC,opened DESC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Remediation
	for rows.Next() {
		var v Remediation
		if err = rows.Scan(&v.Product, &v.Version, &v.CVE, &v.Opened, &v.Closed, &v.Owner, &v.Deadline); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *Store) AssignPatch(ctx context.Context, id int64, v Advisory, owner int64, date string) error {
	if date != "" {
		if _, err := time.Parse("2006-01-02", date); err != nil {
			return ErrInvalid
		}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO remediation(device_id,product,version,cve,opened,owner,deadline) VALUES(?,?,?,?,?,?,?)
 ON CONFLICT(device_id,product,version,cve) DO UPDATE SET owner=excluded.owner,deadline=excluded.deadline,closed=0`, id, v.Product, v.Version, v.CVE, s.now().Unix(), owner, date)
	return err
}

// Only mark a version replaced when another version of the same product is
// actually present. A missing inventory or a feed outage is not a resolution.
func (s *Store) TrackPatches(ctx context.Context, id int64, software [][2]string, hits []PatchMatch) error {
	if len(software) == 0 {
		return nil
	}
	pairs, err := json.Marshal(software)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := s.now().Unix()
	if _, err = tx.ExecContext(ctx, `WITH installed AS MATERIALIZED(SELECT json_extract(value,'$[0]') name,json_extract(value,'$[1]') ver FROM json_each(?))
 UPDATE remediation AS r SET closed=? WHERE device_id=? AND closed=0 AND product IN (SELECT name FROM installed)
 AND NOT EXISTS(SELECT 1 FROM installed WHERE name=r.product AND ver=r.version)`, string(pairs), now, id); err != nil {
		return err
	}
	var keys [][3]string
	for _, h := range hits {
		if !h.Review {
			keys = append(keys, [3]string{h.Product, h.Version, h.CVE})
		}
	}
	if len(keys) > 0 {
		data, err := json.Marshal(keys)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO remediation(device_id,product,version,cve,opened)
 SELECT ?,json_extract(value,'$[0]'),json_extract(value,'$[1]'),json_extract(value,'$[2]'),? FROM json_each(?) WHERE true
 ON CONFLICT(device_id,product,version,cve) DO UPDATE SET closed=0,opened=excluded.opened,owner=0,deadline='' WHERE closed<>0`, id, now, string(data)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type PatchDay struct {
	Day              string
	Opened, Replaced int
}

func (s *Store) PatchTrend(ctx context.Context, ids []int64) ([]PatchDay, error) {
	start := s.now().UTC().Truncate(24 * time.Hour).Add(-6 * 24 * time.Hour)
	data, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT (stamp-?)/86400, sum(replaced=0),sum(replaced=1)
 FROM patch_history WHERE stamp>=? AND stamp<? AND (? OR device_id IN (SELECT value FROM json_each(?))) GROUP BY 1`, start.Unix(), start.Unix(), start.Add(7*24*time.Hour).Unix(), ids == nil, string(data))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	days := make([]PatchDay, 7)
	for i := range days {
		days[i].Day = start.Add(time.Duration(i) * 24 * time.Hour).Format("02.01")
	}
	for rows.Next() {
		var index, opened, closed int
		if err = rows.Scan(&index, &opened, &closed); err != nil {
			return nil, err
		}
		days[index].Opened = opened
		days[index].Replaced = closed
	}
	return days, rows.Err()
}

type PatchTask struct {
	Device, Owner                   int64
	Product, Version, CVE, Deadline string
	Late                            bool
}

// Ignore explicit NVD rejections without counting them as software upgrades.
// Read only assigned CVEs, including after a restart with synchronization off.
func (s *Store) rejectedAssignments(ctx context.Context) (string, error) {
	if _, err := os.Stat(s.path + ".nvd.db"); errors.Is(err, os.ErrNotExist) {
		return "[]", nil
	}
	var ids string
	if err := s.db.QueryRowContext(ctx, "SELECT json_group_array(DISTINCT cve) FROM remediation WHERE closed=0 AND (owner>0 OR deadline<>'')").Scan(&ids); err != nil || ids == "[]" {
		return ids, err
	}
	db, err := s.mirrorDB(ctx)
	if err != nil {
		return "", err
	}
	var rejected string
	err = db.QueryRowContext(ctx, `SELECT json_group_array(id) FROM records WHERE id IN (SELECT value FROM json_each(?))
 AND json_extract(CAST(raw AS TEXT),'$.vulnStatus')='Rejected' COLLATE NOCASE`, ids).Scan(&rejected)
	return rejected, err
}

// Apply device visibility before ordering or limiting the queue.
func (s *Store) PatchTasks(ctx context.Context, ids []int64, owner int64, late bool, offset int) ([]PatchTask, error) {
	data, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rejected, err := s.rejectedAssignments(ctx)
	if err != nil {
		return nil, err
	}
	today := s.now().UTC().Format("2006-01-02")
	rows, err := s.db.QueryContext(ctx, `SELECT device_id,owner,product,version,cve,deadline,
 deadline<>'' AND deadline<? FROM remediation r
 WHERE closed=0 AND (owner>0 OR deadline<>'') AND (?=0 OR owner=?)
 AND (? OR device_id IN (SELECT value FROM json_each(?)))
 AND (? OR (deadline<>'' AND deadline<?))
 AND NOT EXISTS(SELECT 1 FROM patch_exclusions x WHERE x.device_id=r.device_id AND x.cve=r.cve AND x.product=r.product AND x.version=r.version AND x.expires>?)
 AND (r.cve NOT IN (SELECT value FROM json_each(?))
 OR EXISTS(SELECT 1 FROM patch_catalog p WHERE p.product=r.product AND p.version=r.version AND p.cve=r.cve)
 OR EXISTS(SELECT 1 FROM feed_catalog f WHERE f.product=r.product AND f.version=r.version AND f.cve=r.cve))
 ORDER BY deadline='',deadline,device_id,product,version,cve LIMIT 41 OFFSET ?`, today, owner, owner, ids == nil, string(data), !late, today, s.now().Unix(), rejected, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tasks []PatchTask
	for rows.Next() {
		var t PatchTask
		if err = rows.Scan(&t.Device, &t.Owner, &t.Product, &t.Version, &t.CVE, &t.Deadline, &t.Late); err != nil {
			return nil, err
		}
		tasks = append(tasks, t)
	}
	return tasks, rows.Err()
}
