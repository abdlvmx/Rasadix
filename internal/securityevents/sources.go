//go:build !standard

package securityevents

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type Source struct {
	ID, Revision, Count, Recent int64
	EPS                         string
	Name                        string
	Enabled                     bool
	Last                        time.Time
}
type ExternalEvent struct {
	EventFields
	Format   string `json:"-"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}
type ExternalRecord struct {
	ExternalEvent
	Source   string
	Received time.Time
}

var ErrSourceKey = errors.New("invalid source key")

const sourceSchema = `CREATE TABLE IF NOT EXISTS external_sources(
 id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,name_key TEXT NOT NULL UNIQUE,
 key_hash TEXT UNIQUE,revision INTEGER NOT NULL DEFAULT 1,last_received INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS external_events(
 seq INTEGER PRIMARY KEY AUTOINCREMENT,source_id INTEGER NOT NULL REFERENCES external_sources(id),
 external_id TEXT NOT NULL,kind TEXT NOT NULL,severity TEXT NOT NULL,message TEXT NOT NULL,
 received_at INTEGER NOT NULL,UNIQUE(source_id,external_id));
 CREATE INDEX IF NOT EXISTS external_received ON external_events(received_at); CREATE INDEX IF NOT EXISTS external_source_time ON external_events(source_id,received_at)`

func (s *Store) CreateSource(ctx context.Context, name string) (int64, error) {
	name = strings.TrimSpace(name)
	if name == "" || !boundedText(name, 160, false) {
		return 0, ErrInvalid
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO external_sources(name,name_key) SELECT ?,? WHERE (SELECT COUNT(*) FROM external_sources)<200 ON CONFLICT(name_key) DO NOTHING`, name, strings.ToLower(name))
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return 0, ErrFindingConflict
	}
	return res.LastInsertId()
}

// Rotation and disabling both invalidate the previous key. A stale browser
// form cannot overwrite a key that another administrator just issued.
func (s *Store) ChangeSourceKey(ctx context.Context, id, rev int64, issue bool) (string, error) {
	var hash any
	key := ""
	if issue {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		key = hex.EncodeToString(b[:])
		hash = tokenHash(key)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE external_sources SET key_hash=?,revision=revision+1 WHERE id=? AND revision=?`, hash, id, rev)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return "", ErrFindingConflict
	}
	return key, nil
}

func (s *Store) AcceptExternal(ctx context.Context, key string, e ExternalEvent) (bool, error) {
	if len(key) != 64 {
		return false, ErrSourceKey
	}
	for _, field := range []struct {
		value string
		limit int
	}{{e.ID, 128}, {e.Type, 128}, {e.Message, 1024}} {
		val, limit := field.value, field.limit
		if strings.TrimSpace(val) == "" || !boundedText(val, limit, false) {
			return false, ErrInvalid
		}
	}
	if e.Format == "" {
		e.Format = "json"
	}
	original := e
	if err := e.EventFields.normalize(e.Format == "json"); err != nil {
		return false, err
	}
	e.Severity = strings.ToLower(strings.TrimSpace(e.Severity))
	fields := storedFields{e.Format, e.EventFields}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return false, err
	}
	switch e.Severity {
	case "info", "low", "medium", "high", "critical":
	default:
		return false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var source int64
	err = tx.QueryRowContext(ctx, "SELECT id FROM external_sources WHERE key_hash=?", tokenHash(key)).Scan(&source)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrSourceKey
	}
	if err != nil {
		return false, err
	}
	now := s.now().UnixMilli()
	var old ExternalEvent
	var previous string
	err = tx.QueryRowContext(ctx, "SELECT kind,severity,message,normalized FROM external_events WHERE source_id=? AND external_id=?", source, e.ID).Scan(&old.Type, &old.Severity, &old.Message, &previous)
	fresh := errors.Is(err, sql.ErrNoRows)
	if !fresh {
		if err != nil {
			return false, err
		}
		prior, err := decodeFields(previous)
		if err != nil {
			return false, err
		}
		if previous == "" {
			prior.Format = "json"
		} // Legacy HTTP retries have no structured fields.
		if old.Type != e.Type || old.Severity != e.Severity || old.Message != e.Message || prior != fields {
			return false, ErrFindingConflict
		}
	} else {
		result, err := tx.ExecContext(ctx, `INSERT INTO external_events(source_id,external_id,kind,severity,message,received_at,normalized) VALUES(?,?,?,?,?,?,?)`, source, e.ID, e.Type, e.Severity, e.Message, now, string(encoded))
		if err != nil {
			return false, err
		}
		// Retain at most 10,000 rows independently of the OS event store.
		seq, err := result.LastInsertId()
		if err != nil {
			return false, err
		}
		if e.Format == "json" {
			raw, err := json.Marshal(original)
			if err != nil {
				return false, err
			}
			if _, err = tx.ExecContext(ctx, "INSERT INTO explorer_original(seq,body) VALUES(?,?)", seq, string(raw)); err != nil {
				return false, err
			}
		}
		fallback := "type:" + strings.ToLower(e.Type)
		if !actionCode.MatchString(fallback) {
			fallback = "type:" + tokenHash(e.Type)[:24]
		}
		if err = recordSignal(ctx, tx, source, seq, 0, now, e.EventFields, e.Message, fallback); err != nil {
			return false, err
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM external_events WHERE seq<=?", seq-10000); err != nil {
			return false, err
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE external_sources SET last_received=? WHERE id=?", now, source); err != nil {
		return false, err
	}
	return fresh, tx.Commit()
}

func (s *Store) Sources(ctx context.Context) ([]Source, []ExternalRecord, error) {
	cutoff := s.now().Add(-RetentionDays * 24 * time.Hour).UnixMilli()
	rows, err := s.db.QueryContext(ctx, `SELECT s.id,s.name,s.revision,s.key_hash IS NOT NULL,s.last_received,
 (SELECT count(*) FROM external_events WHERE source_id=s.id AND received_at>=?), (SELECT count(*) FROM external_events WHERE source_id=s.id AND received_at>=?) FROM external_sources s ORDER BY s.id DESC`, cutoff, s.now().Add(-time.Hour).UnixMilli())
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var sources []Source
	for rows.Next() {
		var src Source
		var last int64
		if err = rows.Scan(&src.ID, &src.Name, &src.Revision, &src.Enabled, &last, &src.Count, &src.Recent); err != nil {
			return nil, nil, err
		}
		src.EPS = fmt.Sprintf("%.4f", float64(src.Recent)/3600)
		if last != 0 {
			src.Last = time.UnixMilli(last).UTC()
		}
		sources = append(sources, src)
	}
	if err = rows.Err(); err != nil {
		return nil, nil, err
	}
	rows, err = s.db.QueryContext(ctx, `SELECT s.name,e.received_at,e.external_id,e.kind,e.severity,e.message,e.normalized FROM external_events e JOIN external_sources s ON s.id=e.source_id WHERE e.received_at>=? ORDER BY e.seq DESC LIMIT 50`, cutoff)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var records []ExternalRecord
	for rows.Next() {
		var row ExternalRecord
		var normalized string
		var ms int64
		if err = rows.Scan(&row.Source, &ms, &row.ID, &row.Type, &row.Severity, &row.Message, &normalized); err != nil {
			return nil, nil, err
		}
		stored, err := decodeFields(normalized)
		if err != nil {
			return nil, nil, err
		}
		row.Format, row.EventFields = stored.Format, stored.EventFields
		row.Received = time.UnixMilli(ms).UTC()
		records = append(records, row)
	}
	return sources, records, rows.Err()
}

type storedFields struct {
	Format string `json:"format"`
	EventFields
}

func decodeFields(raw string) (storedFields, error) {
	var f storedFields
	if raw == "" {
		return f, nil
	}
	err := json.Unmarshal([]byte(raw), &f)
	return f, err
}
