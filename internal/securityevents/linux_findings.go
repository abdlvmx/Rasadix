//go:build securityevents

package securityevents

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"time"

	"rasadix/internal/eventlog"
)

func (r Rule) Linux() bool { return strings.HasPrefix(r.ID, "linux_") }
func (r Rule) Series() bool {
	return r.ID == "failed_logons" || r.ID == "linux_sudo" || r.ID == "linux_ssh_failures" || r.ID == "linux_ssh_success"
}

func normalizeUnits(value string) (string, error) {
	units := strings.Fields(strings.ReplaceAll(value, ",", " "))
	if len(units) == 0 || len(units) > 64 || len(value) > 4096 {
		return "", ErrInvalid
	}
	for _, u := range units {
		if !eventlog.ValidLinuxFields("systemd", map[string]string{"Unit": u}) {
			return "", ErrInvalid
		}
	}
	return strings.Join(units, " "), nil
}

func linuxIP(v string) string {
	addr, err := netip.ParseAddr(v)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.Unmap().String()
}

// A single SSH failure can contribute to two independently versioned rules.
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

func eventMatches(e Event, rules map[string]Rule) []ruleMatch {
	user := e.Fields["User"]
	switch e.EventID {
	case eventlog.SSHFailed, eventlog.SSHAccepted:
		ip := linuxIP(e.Fields["IpAddress"])
		if user == "" || ip == "" {
			return nil
		}
		key := tokenHash(user + "\x00" + ip)
		summary := user + " · " + ip
		m := ruleMatch{"linux_ssh_success", key, summary, "high", 0}
		if e.EventID == eventlog.SSHAccepted {
			m.kind = accepted
			return []ruleMatch{m}
		}
		return []ruleMatch{m, {"linux_ssh_failures", key, summary, "medium", 0}}
	case eventlog.SudoFailed, eventlog.SudoDenied:
		if user != "" {
			return []ruleMatch{{"linux_sudo", tokenHash(user), "sudo · " + user, "medium", 0}}
		}
	case eventlog.UnitFailed, eventlog.UnitStopping, eventlog.UnitStopped, eventlog.UnitStarted:
		unit := e.Fields["Unit"]
		if !slices.Contains(strings.Fields(rules["linux_service"].Units), unit) {
			return nil
		}
		m := ruleMatch{"linux_service", tokenHash(unit), unit, "high", 0}
		if e.EventID == eventlog.UnitStarted {
			m.kind = started
		}
		if e.EventID == eventlog.UnitStopping {
			m.kind = marker
		}
		if e.EventID == eventlog.UnitStopped {
			m.kind = stopped
		}
		return []ruleMatch{m}
	default:
		id, key, summary, severity := ruleEvent(e)
		if id != "" {
			return []ruleMatch{{id, key, summary, severity, 0}}
		}
	}
	return nil
}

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
func correlateLinux(ctx context.Context, tx *sql.Tx, device int64, g ruleGroup, now time.Time, cutoff int64) error {
	span := int64(g.rule.WindowMinutes) * time.Minute.Milliseconds()
	rows, err := tx.QueryContext(ctx, `SELECT event_time,kind FROM events_rule_samples s WHERE device_id=? AND rule_id=? AND rule_revision=? AND group_key=? AND event_time BETWEEN ? AND ? AND event_seq>?`+sampleCondition(g.rule.ID)+` ORDER BY event_time,event_seq`, device, g.rule.ID, g.rule.Revision, g.key, g.earliest-span, g.anchor+span, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	type window struct{ from, to int64 }
	var windows []window
	var attempts []int64
	previousSuccess := g.earliest - span - 1
	for rows.Next() {
		var stamp int64
		var kind int
		if err = rows.Scan(&stamp, &kind); err != nil {
			return err
		}
		from := stamp - span
		if g.rule.ID == "linux_ssh_success" {
			if kind != accepted {
				if stamp > previousSuccess {
					attempts = append(attempts, stamp)
				}
				continue
			}
			from = max(from, previousSuccess+1)
			previousSuccess = stamp
			// Millisecond ties cannot establish a failure strictly before a success.
			n, _ := slices.BinarySearch(attempts, stamp)
			ok := n >= g.rule.Threshold && attempts[n-g.rule.Threshold] >= from
			attempts = attempts[:0]
			if !ok || stamp < g.earliest {
				continue
			}
		} else {
			attempts = append(attempts, stamp)
			if stamp < g.earliest || len(attempts) < g.rule.Threshold || attempts[len(attempts)-g.rule.Threshold] < from {
				continue
			}
			// Merge overlapping qualifying intervals without dropping the first
			// samples in a burst. Ignore later isolated records in the same batch.
			if n := len(windows); n > 0 && windows[n-1].to >= from && stamp-windows[n-1].from <= 2*span {
				windows[n-1].to = stamp
				continue
			}
		}
		windows = append(windows, window{from, stamp})
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, w := range windows {
		g.anchor = w.to
		if err = saveWindow(ctx, tx, device, g, now, cutoff, w.from); err != nil {
			return err
		}
	}
	return nil
}
