//go:build !standard

package securityevents

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

const automationSchema = `
CREATE TABLE IF NOT EXISTS nvd_snapshot(id INTEGER PRIMARY KEY,watch TEXT,attempt INTEGER,success INTEGER,data TEXT);
CREATE TABLE IF NOT EXISTS automation_policy(
 action TEXT PRIMARY KEY, level TEXT NOT NULL, since_id INTEGER NOT NULL, actor INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS automation_delivery(
 incident INTEGER, action TEXT, token TEXT NOT NULL, tries INTEGER DEFAULT 0,
 sent INTEGER DEFAULT 0, retry INTEGER DEFAULT 0, updated INTEGER DEFAULT 0, PRIMARY KEY(incident,action));
CREATE TRIGGER IF NOT EXISTS expire_delivery AFTER DELETE ON investigations BEGIN
 DELETE FROM automation_delivery WHERE incident=old.id; END;
CREATE TABLE IF NOT EXISTS feed_catalog(
 product TEXT,version TEXT,cve TEXT,score REAL NOT NULL,remedy TEXT NOT NULL,
 PRIMARY KEY(product,version,cve)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS feed_status(id INTEGER PRIMARY KEY,attempt INTEGER,success INTEGER,items INTEGER);`

type Automation struct {
	Ticket, Webhook, Jira, Telegram string
	FeedAttempt, FeedSuccess        string
	Items                           int
	History                         []Delivery
}
type Delivery struct {
	ID, Revision, Actor           int64
	Action, Token, Severity, When string
	Tries                         int
	Sent                          bool
}

func (s *Store) ConfigureActions(ctx context.Context, actor int64, ticket, hook string) error {
	return s.SetActions(ctx, actor, map[string]string{"ticket": ticket, "webhook": hook})
}
func (s *Store) SetActions(ctx context.Context, actor int64, levels map[string]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for action, level := range levels {
		if action != "jira" && action != "telegram" && action != "ticket" && action != "webhook" {
			return ErrInvalid
		}
		if level != "off" && level != "high" && level != "critical" {
			return ErrInvalid
		}
		// Keep the original cursor when the administrator saves unchanged settings.
		if _, err = tx.ExecContext(ctx, `INSERT INTO automation_policy VALUES(?,?,(SELECT coalesce(max(id),0) FROM investigations),?)
 ON CONFLICT(action) DO UPDATE SET level=excluded.level,since_id=excluded.since_id,actor=excluded.actor
 WHERE automation_policy.level<>excluded.level`, action, level, actor); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) Automation(ctx context.Context) (Automation, error) {
	var a Automation
	err := s.db.QueryRowContext(ctx, `SELECT coalesce((SELECT level FROM automation_policy WHERE action='ticket'),'off'),
 coalesce((SELECT level FROM automation_policy WHERE action='webhook'),'off'),
 coalesce((SELECT level FROM automation_policy WHERE action='jira'),'off'),
 coalesce((SELECT level FROM automation_policy WHERE action='telegram'),'off'),
 coalesce(datetime(attempt,'unixepoch'),''),coalesce(datetime(success,'unixepoch'),''),coalesce(items,0)
 FROM (SELECT 1) LEFT JOIN feed_status ON id=1`).Scan(&a.Ticket, &a.Webhook, &a.Jira, &a.Telegram, &a.FeedAttempt, &a.FeedSuccess, &a.Items)
	if err != nil {
		return a, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT incident,action,tries,sent,datetime(updated,'unixepoch') FROM automation_delivery ORDER BY updated DESC LIMIT 20`)
	if err != nil {
		return a, err
	}
	defer rows.Close()
	for rows.Next() {
		var d Delivery
		if err = rows.Scan(&d.ID, &d.Action, &d.Tries, &d.Sent, &d.When); err != nil {
			return a, err
		}
		a.History = append(a.History, d)
	}
	return a, rows.Err()
}

// One worker per open Store. Reserve before I/O, retry the same token after a crash.
func (s *Store) NextDelivery(ctx context.Context) (Delivery, error) {
	var d Delivery
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	now := s.now()
	err = tx.QueryRowContext(ctx, `WITH candidates AS (
 SELECT i.id,i.revision,i.severity,p.action,p.actor FROM automation_policy p
 CROSS JOIN investigations i
 WHERE p.level<>'off' AND i.id>p.since_id AND i.parent=0 AND i.stamp>=? AND i.state IN ('new','in_progress')
 AND (i.severity IN ('critical','Критическая') OR (p.level='high' AND i.severity IN ('high','Высокая')))
 UNION ALL
 SELECT i.id,i.revision,i.severity,'ticket',p.actor FROM play_runs r JOIN playbooks p ON p.id=r.play JOIN investigations i ON i.id=r.incident
 WHERE p.ticket=1 AND i.parent=0 AND i.state IN ('new','in_progress') AND i.stamp>=?1)
 SELECT p.id,p.revision,p.severity,p.action,p.actor FROM candidates p LEFT JOIN automation_delivery d ON d.incident=p.id AND d.action=p.action
 WHERE coalesce(d.sent,0)=0 AND coalesce(d.tries,0)<CASE WHEN p.action IN ('jira','telegram') THEN 1 ELSE 5 END AND coalesce(d.retry,0)<=?
 ORDER BY p.id LIMIT 1`, now.Add(-RetentionDays*24*time.Hour).UnixMilli(), now.Unix()).Scan(&d.ID, &d.Revision, &d.Severity, &d.Action, &d.Actor)
	if err != nil {
		return d, err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO automation_delivery(incident,action,token,tries,retry,updated) VALUES(?,?,hex(randomblob(16)),1,?,?)
 ON CONFLICT(incident,action) DO UPDATE SET tries=tries+1,retry=excluded.retry,updated=excluded.updated RETURNING token,tries`, d.ID, d.Action, now.Unix()+60, now.Unix()).Scan(&d.Token, &d.Tries)
	if err != nil {
		return d, err
	}
	return d, tx.Commit()
}
func (s *Store) FinishDelivery(ctx context.Context, d Delivery, success bool) error {
	now := s.now().Unix()
	_, err := s.db.ExecContext(ctx, "UPDATE automation_delivery SET sent=?,updated=?,retry=? WHERE incident=? AND action=? AND token=?", success, now, now+(30<<d.Tries), d.ID, d.Action, d.Token)
	return err
}
func (s *Store) FeedDue(ctx context.Context) (bool, error) {
	var last int64
	err := s.db.QueryRowContext(ctx, "SELECT coalesce(max(attempt),0) FROM feed_status").Scan(&last)
	return last <= s.now().Add(-6*time.Hour).Unix(), err
}
func (s *Store) ReplaceFeed(ctx context.Context, items []Advisory) error {
	if len(items) == 0 {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM feed_catalog"); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, "INSERT INTO feed_catalog VALUES(?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, v := range items {
		if _, err = stmt.ExecContext(ctx, v.Product, v.Version, v.CVE, v.Score, v.Remedy); err != nil {
			return err
		}
	}
	now := s.now().Unix()
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO feed_status VALUES(1,?,?,?)", now, now, len(items)); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) FeedFailed(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO feed_status(id,attempt) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET attempt=excluded.attempt", s.now().Unix())
	return err
}

type Bulletin struct{ ID, Status, Score, Description string }
type NVDState struct {
	Watch, Attempt, Success string
	Records                 []Bulletin
}

func (s *Store) NVD(ctx context.Context, watch string) (NVDState, bool, error) {
	var n NVDState
	var data string
	var due bool
	err := s.db.QueryRowContext(ctx, `SELECT watch,datetime(attempt,'unixepoch'),coalesce(datetime(success,'unixepoch'),''),data,attempt<=? FROM nvd_snapshot WHERE id=1`, s.now().Add(-6*time.Hour).Unix()).Scan(&n.Watch, &n.Attempt, &n.Success, &data, &due)
	if err == sql.ErrNoRows {
		return NVDState{}, true, nil
	}
	if err != nil {
		return NVDState{}, false, err
	}
	if n.Watch != watch {
		return NVDState{}, true, nil
	}
	err = json.Unmarshal([]byte(data), &n.Records)
	return n, due, err
}
func (s *Store) SaveNVD(ctx context.Context, watch string, items []Bulletin, success bool) error {
	data, err := json.Marshal(items)
	if err != nil {
		return err
	}
	now := s.now().Unix()
	_, err = s.db.ExecContext(ctx, `INSERT INTO nvd_snapshot VALUES(1,?,?,CASE WHEN ? THEN ? END,?)
 ON CONFLICT(id) DO UPDATE SET watch=excluded.watch,attempt=excluded.attempt,
 success=CASE WHEN excluded.success IS NULL AND watch=excluded.watch THEN success ELSE excluded.success END,
 data=CASE WHEN excluded.success IS NULL AND watch=excluded.watch THEN data ELSE excluded.data END`, watch, now, success, now, string(data))
	return err
}
