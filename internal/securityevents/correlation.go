//go:build !standard

package securityevents

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"time"
)

func (r Rule) Linux() bool { return strings.HasPrefix(r.ID, "linux_") }
func (r Rule) LoginSuccess() bool {
	return r.ID == "linux_ssh_success" || r.ID == "windows_logon_success"
}
func (r Rule) Agent() bool { return r.ID == "linux_agent" || r.ID == "windows_agent" }
func (r Rule) Series() bool {
	return r.ID == "failed_logons" || r.ID == "linux_sudo" || r.ID == "linux_ssh_failures" || r.LoginSuccess()
}

func normalizedIP(v string) string {
	addr, err := netip.ParseAddr(v)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.Unmap().String()
}

// A single login failure can contribute to two independently versioned rules.
// Upgrade the old single-rule key atomically, retaining Windows sample windows.
func (s *Store) initSamples() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var legacy bool
	if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('events_rule_samples')) AND NOT EXISTS(SELECT 1 FROM pragma_table_info('events_rule_samples') WHERE name='kind')`).Scan(&legacy); err != nil {
		return err
	}
	if legacy {
		if _, err = tx.Exec(`DROP TRIGGER IF EXISTS events_sample_cleanup; ALTER TABLE events_rule_samples RENAME TO events_old_samples`); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS events_rule_samples(event_seq INTEGER NOT NULL,device_id INTEGER NOT NULL,rule_id TEXT NOT NULL,rule_revision INTEGER NOT NULL,group_key TEXT NOT NULL,event_time INTEGER NOT NULL,kind INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(event_seq,rule_id)) WITHOUT ROWID`); err != nil {
		return err
	}
	if legacy {
		if _, err = tx.Exec(`INSERT INTO events_rule_samples SELECT event_seq,device_id,rule_id,rule_revision,group_key,event_time,0 FROM events_old_samples; DROP TABLE events_old_samples`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type ruleMatch struct {
	id, key, summary, severity string
	kind                       int
}

const (
	started  = -2
	marker   = -1 // systemd announced a stop
	accepted = 1
	stopped  = 2
)

// Share the exact same criteria between threshold, counter and evidence queries.
func sampleCondition(id string) string {
	if id == "linux_service" {
		return ` AND s.kind>=0 AND (s.kind<>2 OR COALESCE((
   SELECT p.kind FROM events_rule_samples p WHERE p.device_id=s.device_id AND p.rule_id=s.rule_id AND p.rule_revision=s.rule_revision AND p.group_key=s.group_key
   AND p.kind<0 AND p.event_time BETWEEN s.event_time-120000 AND s.event_time
   AND (p.event_time<s.event_time OR p.event_seq<s.event_seq)
   ORDER BY p.event_time DESC,p.event_seq DESC LIMIT 1),0)<>-1)`
	}
	return ""
}

// Scan in event time, including late arrivals on either side of the new samples.
// A successful login ends its run even if it did not reach the threshold.
func correlateEventWindows(ctx context.Context, tx *sql.Tx, device int64, g ruleGroup, now time.Time, cutoff int64) error {
	span := int64(g.rule.WindowMinutes) * time.Minute.Milliseconds()
	rows, err := tx.QueryContext(ctx, `SELECT event_time,kind FROM events_rule_samples s WHERE device_id=? AND rule_id=? AND rule_revision=? AND group_key=? AND event_time BETWEEN ? AND ? AND event_seq>?`+sampleCondition(g.rule.ID)+` ORDER BY event_time,event_seq`, device, g.rule.ID, g.rule.Revision, g.key, g.earliest-span, g.anchor+span, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	windows, add := windowCollector(g.rule, g.earliest, span)
	for rows.Next() {
		var stamp int64
		var kind int
		if err = rows.Scan(&stamp, &kind); err != nil {
			return err
		}
		add(stamp, kind)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, w := range *windows {
		g.anchor = w.to
		if err = saveWindow(ctx, tx, device, g, now, cutoff, w.from); err != nil {
			return err
		}
	}
	return nil
}

type eventWindow struct{ from, to int64 }

// Feed in ascending event time and sequence order in both live and read-only runs.
func windowCollector(r Rule, earliest, span int64) (*[]eventWindow, func(int64, int)) {
	var windows []eventWindow
	var attempts []int64
	previousSuccess := earliest - span - 1
	return &windows, func(stamp int64, kind int) {
		from := stamp - span
		if r.LoginSuccess() {
			if kind != accepted {
				if stamp > previousSuccess {
					attempts = append(attempts, stamp)
				}
				return
			}
			from = max(from, previousSuccess+1)
			previousSuccess = stamp
			// Millisecond ties cannot establish a failure strictly before a success.
			n, _ := slices.BinarySearch(attempts, stamp)
			ok := n >= r.Threshold && attempts[n-r.Threshold] >= from
			attempts = attempts[:0]
			if !ok || stamp < earliest {
				return
			}
		} else {
			attempts = append(attempts, stamp)
			if stamp < earliest || len(attempts) < r.Threshold || attempts[len(attempts)-r.Threshold] < from {
				return
			}
			// Merge overlapping qualifying intervals without dropping the first
			// samples in a burst. Ignore later isolated records in the same batch.
			if n := len(windows); n > 0 && windows[n-1].to >= from && stamp-windows[n-1].from <= 2*span {
				windows[n-1].to = stamp
				return
			}
		}
		windows = append(windows, eventWindow{from, stamp})
	}
}
