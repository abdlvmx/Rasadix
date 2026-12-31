//go:build !standard

package securityevents

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// A finding keeps its own evidence and access scope even after grouping.
// Chain evidence can contain external sources and is restricted to admins.
const investigationSchema = `
CREATE TABLE IF NOT EXISTS investigations(
 id INTEGER PRIMARY KEY AUTOINCREMENT, finding INTEGER UNIQUE, device INTEGER NOT NULL DEFAULT 0,
 parent INTEGER NOT NULL DEFAULT 0, rule INTEGER, version INTEGER, anchor INTEGER, evidence TEXT,
 title TEXT NOT NULL, severity TEXT NOT NULL, stamp INTEGER NOT NULL,
 state TEXT NOT NULL DEFAULT 'new', owner INTEGER NOT NULL DEFAULT 0,
 revision INTEGER NOT NULL DEFAULT 1, deadline TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '',
 UNIQUE(rule,version,anchor));
CREATE INDEX IF NOT EXISTS investigation_queue ON investigations(parent,stamp DESC,id DESC);
CREATE INDEX IF NOT EXISTS signal_time ON chain_events(stamp);
CREATE INDEX IF NOT EXISTS investigation_time ON investigations(stamp);
CREATE TABLE IF NOT EXISTS investigation_devices(
 investigation INTEGER NOT NULL,device INTEGER NOT NULL,PRIMARY KEY(investigation,device)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS investigation_notes(
 id INTEGER PRIMARY KEY, investigation INTEGER NOT NULL, stamp INTEGER NOT NULL, author TEXT NOT NULL, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS investigation_history ON investigation_notes(investigation,id);
CREATE TABLE IF NOT EXISTS correlation_progress(rule INTEGER PRIMARY KEY,version INTEGER NOT NULL,seq INTEGER NOT NULL,stamp INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS investigation_new AFTER INSERT ON events_findings BEGIN
 INSERT INTO investigations(finding,device,title,severity,stamp,state,owner)
 VALUES(NEW.id,NEW.device_id,NEW.title,NEW.severity,NEW.observed_at,NEW.status,NEW.assignee_id);
END;
CREATE TRIGGER IF NOT EXISTS investigation_refresh AFTER UPDATE ON events_findings BEGIN
 UPDATE investigations SET stamp=NEW.observed_at,severity=NEW.severity,title=NEW.title,
 state=CASE WHEN OLD.status<>NEW.status THEN NEW.status ELSE state END,
 owner=CASE WHEN OLD.assignee_id<>NEW.assignee_id THEN NEW.assignee_id ELSE owner END,
 revision=revision+1 WHERE finding=NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS investigation_expire AFTER DELETE ON events_findings BEGIN
 DELETE FROM investigations WHERE finding=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS investigation_cleanup AFTER DELETE ON investigations BEGIN
 DELETE FROM investigation_notes WHERE investigation=OLD.id;
 DELETE FROM investigation_devices WHERE investigation=OLD.id;
 UPDATE investigations SET revision=revision+1 WHERE id=OLD.parent;
 UPDATE investigations SET parent=0,revision=revision+1 WHERE parent=OLD.id;
END;
INSERT INTO investigations(finding,device,title,severity,stamp,state,owner)
 SELECT id,device_id,title,severity,observed_at,status,assignee_id FROM events_findings f
 WHERE NOT EXISTS(SELECT 1 FROM investigations WHERE finding=f.id);
INSERT OR IGNORE INTO investigation_devices SELECT parent,device FROM investigations WHERE parent<>0;`

type Investigation struct {
	EventCount                                   int
	ID, Finding, Device, Owner, Revision, Parent int64
	Title, Severity, State, Deadline, Result     string
	At                                           time.Time
	Chain                                        *ChainIncident
}
type Note struct {
	At           time.Time
	Author, Body string
}

// Shared by the queue, summary and command palette. Keep access to every
// historical member mandatory, including after a linked finding expires.
const caseScopeSQL = ` AND (? OR i.finding IS NOT NULL)
 AND (? OR (i.device IN (SELECT value FROM json_each(?))
 AND NOT EXISTS(SELECT 1 FROM investigation_devices m WHERE m.investigation=i.id
 AND m.device NOT IN (SELECT value FROM json_each(?)))))`

type CaseFilter struct {
	Focus              string
	ID, Finding, Owner int64
	Open               bool
	Offset             int
}

func (s *Store) Investigations(ctx context.Context, admin bool, devices []int64, filter CaseFilter) ([]Investigation, error) {
	id, finding := filter.ID, filter.Finding
	scope, err := json.Marshal(devices)
	if err != nil {
		return nil, err
	}
	// Test every member before exposing the title, notes or even the existence of a case.
	rows, err := s.db.QueryContext(ctx, `WITH visible AS (
 SELECT i.id FROM investigations i WHERE i.parent=0 AND i.stamp>=?
`+caseScopeSQL+`
 AND (?=0 OR i.id=?) AND (?=0 OR i.id=(SELECT CASE WHEN parent=0 THEN id ELSE parent END FROM investigations WHERE finding=?))
 AND (?=0 OR i.owner=?) AND (? OR i.state IN ('new','in_progress'))
 AND (?<>'high' OR i.severity IN ('high','critical','Высокая','Критическая'))
 AND (?<>'free' OR i.owner=0) AND (?<>'late' OR (i.deadline<>'' AND i.deadline<?))
 ORDER BY i.stamp DESC,i.id DESC LIMIT 41 OFFSET ?)
 SELECT id,coalesce(finding,0),device,owner,revision,parent,title,severity,state,deadline,result,stamp,
 CASE WHEN ? THEN coalesce(evidence,'') ELSE '' END
 FROM investigations WHERE id IN visible OR (? AND parent IN visible)
 ORDER BY parent,stamp DESC,id DESC`, s.now().Add(-RetentionDays*24*time.Hour).UnixMilli(), admin, devices == nil, string(scope), string(scope), id, id, finding, finding, filter.Owner, filter.Owner, !filter.Open, filter.Focus, filter.Focus, filter.Focus, s.now().UTC().Format("2006-01-02T15:04"), filter.Offset, id != 0 || finding != 0, id != 0 || finding != 0)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Investigation
	for rows.Next() {
		var c Investigation
		var ms int64
		var raw string
		if err = rows.Scan(&c.ID, &c.Finding, &c.Device, &c.Owner, &c.Revision, &c.Parent, &c.Title, &c.Severity, &c.State, &c.Deadline, &c.Result, &ms, &raw); err != nil {
			return nil, err
		}
		c.At = time.UnixMilli(ms)
		if raw != "" {
			if err = json.Unmarshal([]byte(raw), &c.Chain); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) Notes(ctx context.Context, id int64) ([]Note, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT stamp,author,body FROM investigation_notes WHERE investigation=? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var notes []Note
	for rows.Next() {
		var n Note
		var ms int64
		if err = rows.Scan(&ms, &n.Author, &n.Body); err != nil {
			return nil, err
		}
		n.At = time.UnixMilli(ms)
		notes = append(notes, n)
	}
	return notes, rows.Err()
}

func (s *Store) SaveInvestigation(ctx context.Context, c Investigation, attach int64, author, body string) error {
	if c.ID <= 0 || c.Owner < 0 || !validFindingState(c.State) || !boundedText(body, 8000, true) || !boundedText(c.Result, 512, true) || (c.State == "closed" || c.State == "false_positive") && c.Result == "" {
		return ErrInvalid
	}
	if c.Deadline != "" {
		if _, err := time.Parse("2006-01-02T15:04", c.Deadline); err != nil {
			return ErrInvalid
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE investigations SET state=?,owner=?,deadline=?,result=?,revision=revision+1 WHERE id=? AND revision=? AND parent=0`, c.State, c.Owner, c.Deadline, c.Result, c.ID, c.Revision)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrFindingConflict
	}
	if attach != 0 {
		res, err = tx.ExecContext(ctx, `UPDATE investigations SET parent=?,revision=revision+1 WHERE finding=? AND parent=0 AND id<>? AND state='new'
 AND NOT EXISTS(SELECT 1 FROM investigations m WHERE m.parent=investigations.id)
 AND NOT EXISTS(SELECT 1 FROM investigation_notes n WHERE n.investigation=investigations.id)`, c.ID, attach, c.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrFindingConflict
		}
		if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO investigation_devices SELECT parent,device FROM investigations WHERE finding=?", attach); err != nil {
			return err
		}
		body = fmt.Sprintf("Добавлено обнаружение №%d. %s", attach, body)
	}
	if c.Finding != 0 {
		if _, err = tx.ExecContext(ctx, `UPDATE events_findings SET status=?,assignee_id=?,revision=revision+1 WHERE id IN (SELECT finding FROM investigations WHERE id=? OR parent=?)`, c.State, c.Owner, c.ID, c.ID); err != nil {
			return err
		}
	}
	summary := InvestigationLabel(c.State)
	if c.Owner != 0 {
		summary += fmt.Sprintf(" · ответственный №%d", c.Owner)
	} else {
		summary += " · без ответственного"
	}
	if c.Deadline != "" {
		summary += " · срок " + c.Deadline + " UTC"
	}
	if c.Result != "" {
		summary += " · " + c.Result
	}
	if body != "" {
		summary += " · " + body
	}
	body = summary
	if _, err = tx.ExecContext(ctx, "INSERT INTO investigation_notes(investigation,stamp,author,body) VALUES(?,?,?,?)", c.ID, s.now().UnixMilli(), author, body); err != nil {
		return err
	}
	return tx.Commit()
}
func InvestigationLabel(v string) string {
	return map[string]string{"new": "Новый", "in_progress": "В работе", "closed": "Закрыт", "false_positive": "Ложное срабатывание"}[v]
}

func (s *Store) StoredChains(ctx context.Context, from, to time.Time) ([]ChainIncident, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,evidence FROM investigations WHERE rule IS NOT NULL AND stamp BETWEEN ? AND ? ORDER BY stamp DESC,id DESC LIMIT 20`, from.UnixMilli(), to.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChainIncident
	for rows.Next() {
		var h ChainIncident
		var raw string
		var id int64
		if err = rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(raw), &h); err != nil {
			return nil, err
		}
		h.CaseID = id
		out = append(out, h)
	}
	return out, rows.Err()
}

// Commit the checkpoint and all matches together. Replaying a window after a
// crash or an out-of-order arrival never overwrites an analyst's work.
func (s *Store) Correlate(ctx context.Context) error {
	rules, err := s.ChainRules(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		var seq, stamp, high int64
		err = s.db.QueryRowContext(ctx, "SELECT seq,stamp FROM correlation_progress WHERE rule=? AND version=?", r.ID, r.Revision).Scan(&seq, &stamp)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		var oldest sql.NullInt64
		if err = s.db.QueryRowContext(ctx, `SELECT coalesce(max(id),0),min(stamp) FROM chain_events WHERE id>? OR (stamp>? AND stamp<=?)`, seq, stamp, now.UnixMilli()).Scan(&high, &oldest); err != nil {
			return err
		}
		if !oldest.Valid {
			continue
		}
		from := now.Add(-RetentionDays * 24 * time.Hour)
		if stamp != 0 {
			late := time.UnixMilli(oldest.Int64).Add(-time.Duration(r.After) * time.Minute)
			if late.After(from) {
				from = late
			}
		}
		hits, err := s.runChainLimit(ctx, r, from, now, -1)
		if err != nil {
			return err
		}
		if err = s.recordMatches(ctx, r, hits, max(seq, high), now); err != nil {
			return err
		}
	}
	return nil
}
func (s *Store) recordMatches(ctx context.Context, r ChainRule, hits []ChainIncident, seq int64, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int64
	if err = tx.QueryRowContext(ctx, "SELECT revision FROM chain_rules WHERE id=?", r.ID).Scan(&version); err != nil {
		return err
	}
	if version != r.Revision {
		return nil
	}
	insert, err := tx.PrepareContext(ctx, `INSERT INTO investigations(rule,version,anchor,evidence,title,severity,stamp,device)
 VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(rule,version,anchor) DO UPDATE SET evidence=excluded.evidence,severity=excluded.severity,revision=revision+1 WHERE excluded.evidence<>investigations.evidence`)
	if err != nil {
		return err
	}
	defer insert.Close()
	for _, h := range hits {
		h.Version = r.Revision
		raw, err := json.Marshal(h)
		if err != nil {
			return err
		}
		if _, err = insert.ExecContext(ctx, r.ID, r.Revision, h.ID, string(raw), h.RuleName, h.Severity, h.at.UnixMilli(), h.Device); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO correlation_progress(rule,version,seq,stamp) VALUES(?,?,?,?)", r.ID, r.Revision, seq, now.UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

func (c Investigation) Label() string      { return InvestigationLabel(c.State) }
func (c Investigation) Importance() string { return SeverityLabel(c.Severity) }

type QueueSummary struct {
	Open, Unassigned, Overdue, High, External, Reporting int
}

func (s *Store) QueueSummary(ctx context.Context, admin bool, devices []int64) (QueueSummary, error) {
	var q QueueSummary
	scope, err := json.Marshal(devices)
	if err != nil {
		return q, err
	}
	now := s.now().UTC()
	err = s.db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE owner=0),
 count(*) FILTER(WHERE deadline<>'' AND deadline<?),
 count(*) FILTER(WHERE severity IN ('high','critical','Высокая','Критическая'))
 FROM investigations i WHERE parent=0 AND state IN ('new','in_progress') AND stamp>=?
`+caseScopeSQL,
		now.Format("2006-01-02T15:04"), now.Add(-RetentionDays*24*time.Hour).UnixMilli(), admin, devices == nil, string(scope), string(scope)).Scan(&q.Open, &q.Unassigned, &q.Overdue, &q.High)
	if err == nil && admin && devices == nil {
		err = s.db.QueryRowContext(ctx, "SELECT count(*),count(*) FILTER(WHERE last_received>=?) FROM external_sources WHERE key_hash IS NOT NULL", now.Add(-24*time.Hour).UnixMilli()).Scan(&q.External, &q.Reporting)
	}
	return q, err
}

// SQLite lower() is ASCII-only. Match Cyrillic titles in Go after permission filtering.
func (s *Store) SearchCases(ctx context.Context, admin bool, devices []int64, query string, limit int) ([]Investigation, error) {
	scope, err := json.Marshal(devices)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT i.id,i.title,i.state FROM investigations i
 WHERE i.parent=0 AND i.stamp>=?`+caseScopeSQL+` ORDER BY i.stamp DESC,i.id DESC`,
		s.now().Add(-RetentionDays*24*time.Hour).UnixMilli(), admin, devices == nil, string(scope), string(scope))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var matches []Investigation
	for len(matches) < limit && rows.Next() {
		var c Investigation
		if err = rows.Scan(&c.ID, &c.Title, &c.State); err != nil {
			return nil, err
		}
		if strings.Contains(strings.ToLower(c.Title), query) || fmt.Sprintf("inc-%d", c.ID) == query {
			matches = append(matches, c)
		}
	}
	return matches, rows.Err()
}
