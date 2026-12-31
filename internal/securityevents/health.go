//go:build !standard

package securityevents

import (
	"context"
	"os"
	"time"
)

const healthSchema = `
CREATE TABLE IF NOT EXISTS raw_policy(id INTEGER PRIMARY KEY, days INTEGER NOT NULL CHECK(days IN (1,3,7)));
CREATE TABLE IF NOT EXISTS volume_samples(hour INTEGER PRIMARY KEY, bytes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS remediation(
 device_id INTEGER,product TEXT,version TEXT,cve TEXT,opened INTEGER,closed INTEGER DEFAULT 0,
 owner INTEGER DEFAULT 0,deadline TEXT DEFAULT '',PRIMARY KEY(device_id,product,version,cve));
CREATE INDEX IF NOT EXISTS remediation_timeline ON remediation(device_id,closed DESC,opened DESC);
DROP INDEX IF EXISTS remediation_closed;
CREATE TABLE IF NOT EXISTS patch_history(device_id INTEGER,stamp INTEGER,replaced INTEGER);
CREATE INDEX IF NOT EXISTS patch_history_stamp ON patch_history(stamp,device_id);
CREATE TRIGGER IF NOT EXISTS patch_found AFTER INSERT ON remediation BEGIN
 INSERT INTO patch_history VALUES(new.device_id,new.opened,0);END;
CREATE TRIGGER IF NOT EXISTS patch_replaced AFTER UPDATE OF closed ON remediation WHEN old.closed<>new.closed BEGIN
 INSERT INTO patch_history VALUES(new.device_id,CASE WHEN new.closed=0 THEN new.opened ELSE new.closed END,new.closed<>0);END;`

type StoreHealth struct {
	Days, Agents, Silent, Gaps, Failures            int
	Free, EventBytes, MirrorBytes, Daily, Remaining int64
}

func (s *Store) SetRawDays(ctx context.Context, days int) error {
	if days != 1 && days != 3 && days != 7 {
		return ErrInvalid
	}
	_, err := s.db.ExecContext(ctx, "INSERT OR REPLACE INTO raw_policy VALUES(1,?)", days)
	return err
}
func dbBytes(path string) int64 {
	var total int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if f, e := os.Stat(path + suffix); e == nil {
			total += f.Size()
		}
	}
	return total
}
func (s *Store) SampleVolume(ctx context.Context) error {
	hour := s.now().Unix() / 3600
	_, err := s.db.ExecContext(ctx, "INSERT OR IGNORE INTO volume_samples VALUES(?,?)", hour, dbBytes(s.path)+dbBytes(s.path+".nvd.db"))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM volume_samples WHERE hour<?", hour-168)
	return err
}
func (s *Store) Health(ctx context.Context) (StoreHealth, error) {
	h := StoreHealth{Remaining: -1, Free: freeBytes(s.path), EventBytes: dbBytes(s.path), MirrorBytes: dbBytes(s.path + ".nvd.db")}
	day := s.now().Add(-24 * time.Hour).UnixMilli()
	var elapsed, delta int64
	err := s.db.QueryRowContext(ctx, `SELECT coalesce((SELECT days FROM raw_policy WHERE id=1),7),
 (SELECT count(*) FROM events_status),(SELECT count(*) FROM events_status WHERE last_received<?),
 (SELECT count(*) FROM events_gaps WHERE received_at>=?),
 (SELECT count(*) FROM automation_delivery WHERE sent=0 AND tries>=CASE WHEN action IN ('jira','telegram') THEN 1 ELSE 5 END),
 coalesce(max(hour)-min(hour),0),
 coalesce((SELECT bytes FROM volume_samples ORDER BY hour DESC LIMIT 1)-(SELECT bytes FROM volume_samples ORDER BY hour LIMIT 1),0)
 FROM volume_samples`, day, day).Scan(&h.Days, &h.Agents, &h.Silent, &h.Gaps, &h.Failures, &elapsed, &delta)
	if elapsed >= 24 && delta > 0 {
		h.Daily = 24 * delta / elapsed
		if h.Daily > 0 && h.Free > 0 {
			h.Remaining = h.Free / h.Daily
		}
	}
	const mib = 1 << 20
	h.EventBytes /= mib
	h.MirrorBytes /= mib
	h.Free /= mib
	h.Daily /= mib
	return h, err
}
