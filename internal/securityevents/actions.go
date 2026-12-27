//go:build securityevents

package securityevents

import (
	"context"
	"database/sql"
	"time"
)

// Action keys survive retries across the two independent SQLite databases.
// Neither the ticket nor the mail worker needs access to event payloads.
type Action struct {
	FindingID     int64
	Key, Severity string
	Ticket, Email bool
}

func queueAction(ctx context.Context, tx *sql.Tx, id int64, r Rule) error {
	key, err := randomGeneration()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO events_actions(finding_id,action_key,ticket,email) VALUES(?,?,?,?)`, id, key, r.AutoTicket, r.Email)
	return err
}

func (s *Store) PendingActions(ctx context.Context) ([]Action, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.finding_id,a.action_key,f.severity,a.ticket,a.email FROM events_actions a JOIN events_findings f ON f.id=a.finding_id
 WHERE a.done=0 AND f.status IN ('new','in_progress') AND f.observed_at>=? ORDER BY f.id LIMIT 50`, s.now().Add(-RetentionDays*24*time.Hour).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var actions []Action
	for rows.Next() {
		var a Action
		if err = rows.Scan(&a.FindingID, &a.Key, &a.Severity, &a.Ticket, &a.Email); err != nil {
			return nil, err
		}
		actions = append(actions, a)
	}
	return actions, rows.Err()
}

func (s *Store) CompleteAction(ctx context.Context, a Action) (bool, error) {
	r, err := s.db.ExecContext(ctx, `UPDATE events_actions SET done=1 WHERE finding_id=? AND action_key=? AND done=0`, a.FindingID, a.Key)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

func (s *Store) TicketKey(ctx context.Context, id int64) (string, error) {
	var key string
	err := s.db.QueryRowContext(ctx, `SELECT action_key FROM events_actions WHERE finding_id=? AND ticket=1`, id).Scan(&key)
	return key, err
}

func (s *Store) TicketFinding(ctx context.Context, key string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT a.finding_id FROM events_actions a JOIN events_findings f ON a.finding_id=f.id WHERE action_key=? AND ticket=1 AND f.observed_at>=?`, key, s.now().Add(-RetentionDays*24*time.Hour).UnixMilli()).Scan(&id)
	return id, err
}
