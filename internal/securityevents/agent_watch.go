//go:build !standard

package securityevents

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"rasadix/internal/eventlog"
)

// Only authenticated Events contact counts. Inventory last_seen can be updated
// by other sources, including a ping, even while the agent is not running.
// Wait a full interval after server startup, and never alert for a device
// which has not yet made contact under the current policy.
const silentAgentQuery = `SELECT p.device_id,p.consent_hash,p.generation,p.profile,MAX(d.last_poll,s.last_received)
 FROM events_policies p
 JOIN events_delivery d ON d.device_id=p.device_id AND d.generation=p.generation
 JOIN events_status s ON s.device_id=p.device_id
 JOIN events_rules r ON r.id=CASE WHEN p.profile GLOB 'linux_*' THEN 'linux_agent'
 WHEN p.profile='windows_extended' THEN 'windows_agent' END AND r.enabled=1
 WHERE p.enabled=1
 AND MAX(d.last_poll,s.last_received)>0
 AND MAX(d.last_poll,s.last_received,?)<=?-r.window_minutes*60000
 AND NOT EXISTS(SELECT 1 FROM events_agent_outages o WHERE o.device_id=p.device_id AND o.generation=p.generation)`

func (s *Store) SilentAgents(ctx context.Context, started time.Time) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, silentAgentQuery, started.UnixMilli(), s.now().UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id, contact int64
		var hash, generation, profile string
		if err = rows.Scan(&id, &hash, &generation, &profile, &contact); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Recheck contact, registration and policy after the inventory lookup. Do not
// hold a transaction on one SQLite database while querying the other.
func (s *Store) ConfirmAgentSilence(ctx context.Context, started time.Time, device int64, token, platform string) error {
	if !validIdentity(device, token) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := s.now().UTC()
	var id, contact int64
	var hash, generation, profile string
	err = tx.QueryRowContext(ctx, silentAgentQuery+" AND p.device_id=?", started.UnixMilli(), now.UnixMilli(), device).Scan(&id, &hash, &generation, &profile, &contact)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if hash != tokenHash(token) || !eventlog.SupportsProfile(platform, profile) {
		return nil
	}
	if err = recordAgentOutage(ctx, tx, device, generation, profile, eventlog.AgentSilent, time.UnixMilli(contact), now); err != nil {
		return err
	}
	return tx.Commit()
}

// One server-generated record per interruption, including after a restart,
// a closed finding or expiry of the evidence. A new contact re-arms detection.
func recordAgentOutage(ctx context.Context, tx *sql.Tx, device int64, generation, profile string, kind int, last, now time.Time) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO events_agent_outages(device_id,generation) VALUES(?,?)
 ON CONFLICT(device_id) DO UPDATE SET generation=excluded.generation WHERE generation<>excluded.generation`, device, generation)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	stream, err := randomGeneration()
	if err != nil {
		return err
	}
	spec, _ := eventlog.LinuxSpec(kind)
	e := Event{Channel: spec.Channel, Provider: spec.Provider, EventID: kind, StreamID: stream, Version: 1, RecordID: 1, TimeUTC: now, Fields: map[string]string{"LastContact": last.UTC().Format(time.RFC3339)}}
	payload, err := json.Marshal(e)
	if err != nil {
		return err
	}
	result, err = tx.ExecContext(ctx, `INSERT INTO events_records(device_id,channel,stream_id,record_id,event_time,received_at,payload,payload_hash)
 VALUES(?,?,?,?,?,?,?,?)`, device, e.Channel, e.StreamID, strconv.FormatUint(e.RecordID, 10), now.UnixMilli(), now.UnixMilli(), payload, tokenHash(string(payload)))
	if err != nil {
		return err
	}
	seq, err := result.LastInsertId()
	if err != nil {
		return err
	}
	if err = detectFindings(ctx, tx, device, profile, []observedEvent{{seq: seq, event: e}}, now); err != nil {
		return err
	}
	return cleanupTx(ctx, tx, now)
}

func clearAgentOutage(ctx context.Context, tx *sql.Tx, device int64) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM events_agent_outages WHERE device_id=?`, device)
	return err
}
