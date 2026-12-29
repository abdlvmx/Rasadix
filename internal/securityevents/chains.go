//go:build !standard

package securityevents

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"rasadix/internal/eventlog"
)

// Each successful login anchors one incident. The query handles out-of-order
// delivery and automatically retracts matches when evidence expires.
const chainSchema = `
CREATE TABLE IF NOT EXISTS chain_events(
 id INTEGER PRIMARY KEY AUTOINCREMENT, source INTEGER NOT NULL, seq INTEGER NOT NULL,
 device INTEGER NOT NULL, host TEXT NOT NULL, account TEXT NOT NULL, ip TEXT NOT NULL,
 kind TEXT NOT NULL, stamp INTEGER NOT NULL, label TEXT NOT NULL, UNIQUE(source,seq));
CREATE INDEX IF NOT EXISTS chain_login ON chain_events(kind,stamp);
CREATE INDEX IF NOT EXISTS chain_identity ON chain_events(device,host,account,ip,kind,stamp);
CREATE INDEX IF NOT EXISTS chain_account ON chain_events(kind,account,ip,stamp);
CREATE INDEX IF NOT EXISTS chain_network ON chain_events(kind,ip,stamp);
CREATE INDEX IF NOT EXISTS chain_priv ON chain_events(device,host,account,kind,stamp);
CREATE TRIGGER IF NOT EXISTS chain_os_cleanup AFTER DELETE ON events_records BEGIN
 DELETE FROM chain_events WHERE source=0 AND seq=OLD.seq; END;
CREATE TRIGGER IF NOT EXISTS chain_ext_cleanup AFTER DELETE ON external_events BEGIN
 DELETE FROM chain_events WHERE source=OLD.source_id AND seq=OLD.seq; END;
DROP VIEW IF EXISTS chain_incidents;
CREATE TABLE IF NOT EXISTS chain_rules(id INTEGER PRIMARY KEY,revision INTEGER NOT NULL DEFAULT 1,config TEXT NOT NULL);
INSERT OR IGNORE INTO chain_rules(id,config) VALUES(1,'{"Name":"Вход после серии отказов","Threshold":5,"Minutes":10,"After":5,"Match":"strict","Severity":"Высокая","Enabled":true}');`

func recordAgentSignal(ctx context.Context, tx *sql.Tx, device, seq int64, e Event) error {
	f := EventFields{User: e.Fields["User"], SrcIP: normalizedIP(e.Fields["IpAddress"]), Action: "login", Outcome: "failure"}
	fallback := fmt.Sprintf("agent:%d", e.EventID)
	switch e.Channel {
	case "Accounts":
		switch e.EventID {
		case eventlog.AccountCreated:
			f.Action = "account_create"
		case eventlog.PrivilegedGroupAdded:
			f.Action = "admin_grant"
		default:
			f.Action = fallback
			break
		}
		f.Outcome = "success"
	case "Security":
		if e.EventID == 4720 || e.EventID == 4728 || e.EventID == 4732 || e.EventID == 4756 {
			f.Action = "admin_grant"
			f.User = e.Fields["MemberSid"]
			if e.EventID == 4720 {
				f.Action = "account_create"
				f.User = e.Fields["TargetSid"]
			}
			f.Outcome = "success"
			break
		}
		if e.EventID != 4624 && e.EventID != 4625 {
			f.Action = fallback
			break
		}
		if e.Fields["TargetUserName"] == "" || e.Fields["TargetUserName"] == "-" {
			f.Action = fallback
			break
		}
		f.User = AccountName(e)
		f.Host = e.StreamID
		if e.EventID == 4624 {
			f.Outcome = "success"
		}
	case "SSH":
		if e.EventID != eventlog.SSHFailed && e.EventID != eventlog.SSHAccepted {
			f.Action = fallback
			break
		}
		if e.EventID == eventlog.SSHAccepted {
			f.Outcome = "success"
		}
	case "sudo":
		if e.EventID != eventlog.SudoAllowed {
			f.Action = fallback
			break
		}
		f.Action = "sudo"
		f.Outcome = "success"
	default:
		f.Action = fallback
		break
	}
	return recordSignal(ctx, tx, 0, seq, device, e.TimeUTC.UnixMilli(), f, DescribeEvent(e).Title, fallback)
}

func recordSignal(ctx context.Context, tx *sql.Tx, source, seq, device, stamp int64, f EventFields, label, fallback string) error {
	if source != 0 && f.Timestamp == "" {
		label = "По времени приёма · " + label
	}
	if f.Timestamp != "" {
		t, err := time.Parse(time.RFC3339Nano, f.Timestamp)
		if err != nil {
			return nil
		}
		stamp = t.UnixMilli()
	}
	user := f.User
	if user == "" {
		user = f.TargetUser
	}
	host := strings.ToLower(f.Host)
	kind := f.Action
	switch kind {
	case "block":
	case "login":
		if f.Outcome == "failure" {
			kind = "failure"
		} else if f.Outcome != "success" {
			kind = fallback
		}
	case "sudo", "privilege_escalation":
		if f.Outcome != "success" {
			kind = fallback
		}
		kind = "privilege"
	case "account_create", "admin_grant":
		if f.Outcome == "failure" {
			kind = fallback
		}
		if f.TargetUser != "" {
			user = f.TargetUser
		}
	case "malware_detected", "threat_detected", "virus_detected":
		kind = "threat"
	case "failure", "privilege":
		kind = fallback
	default:
		if !actionCode.MatchString(kind) {
			kind = fallback
		}
	}
	if user == "-" {
		user = ""
	}
	if host == "-" {
		host = ""
	}
	if f.SrcIP == "0.0.0.0" || f.SrcIP == "::" {
		f.SrcIP = ""
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO chain_events(source,seq,device,host,account,ip,kind,stamp,label) VALUES(?,?,?,?,?,?,?,?,?)", source, seq, device, host, user, f.SrcIP, kind, stamp, label)
	return err
}

type ChainStep struct {
	SourceID                  int64
	Time, Source, Label, Kind string
	Seq                       int64
}
type ChainIncident struct {
	CaseID, Version          int64
	RuleName                 string
	RuleID                   int64
	at                       time.Time
	ID, Device               int64
	Host, User, IP, Severity string
	Steps                    []ChainStep
}

// runChain is restricted to the unrestricted admin view because it includes
// evidence from external sources outside individual device permissions.
func (s *Store) runChain(ctx context.Context, r ChainRule, from, to time.Time) ([]ChainIncident, error) {
	return s.runChainLimit(ctx, r, from, to, 20)
}
func (s *Store) runChainLimit(ctx context.Context, r ChainRule, from, to time.Time, limit int) ([]ChainIncident, error) {
	if r.Match == "scenario" {
		return s.runScenario(ctx, r, from, to, limit)
	}
	// Only fixed predicates are interpolated. Form values remain bound parameters.
	match := map[string]string{
		"strict":    "x.device=l.device AND x.host=l.host AND x.account=l.account AND x.ip=l.ip",
		"user_ip":   "x.account=l.account AND x.ip=l.ip",
		"user_host": "x.device=l.device AND x.host=l.host AND x.account=l.account",
		"ip":        "x.ip=l.ip",
		"block_ip":  "x.ip=l.ip",
	}[r.Match]
	if match == "" {
		return nil, ErrInvalid
	}
	sources, _ := json.Marshal(r.Sources)
	filter := ""
	if len(r.Sources) > 0 {
		filter = " AND source IN (SELECT value FROM json_each(?1))"
	}
	privilege := `x.kind='privilege' AND x.device=l.device AND x.host=l.host AND x.account=l.account
 AND x.stamp>l.stamp AND x.stamp<=min(l.stamp+?2,?3) AND (x.ip='' OR x.ip=l.ip)
 AND NOT EXISTS (SELECT 1 FROM signals n WHERE n.device=l.device AND n.host=l.host
 AND n.account=l.account AND n.kind='login' AND n.stamp>l.stamp AND n.stamp<=x.stamp)`
	required := ""
	if r.RequirePrivilege {
		required = " AND EXISTS(SELECT 1 FROM signals x WHERE " + privilege + ")"
	}
	kind := "x.kind='failure'"
	if r.Match == "block_ip" {
		kind = "x.kind='block'"
	}
	preceding := kind + " AND " + match + " AND x.stamp>=l.start_at AND x.stamp<l.stamp"
	rows, err := s.db.QueryContext(ctx, `
 WITH signals AS NOT MATERIALIZED (SELECT * FROM chain_events WHERE (kind='block' AND ip<>'' OR kind<>'block' AND account<>'' AND (device<>0 OR host<>'') AND (kind='privilege' OR ip<>'')) AND (?4='' OR ip<>?4)
 AND (?5='' OR account<>?5) AND (?6='' OR (CASE WHEN device=0 THEN host ELSE '#'||device END)<>?6)`+filter+`),
 candidates AS (SELECT l.*,max(l.stamp-?7,coalesce((
 SELECT max(x.stamp)+1 FROM signals x WHERE x.kind='login' AND `+match+` AND x.stamp>=l.stamp-?7 AND x.stamp<l.stamp),0)) AS start_at
 FROM signals l WHERE l.kind='login' AND l.stamp BETWEEN ?8 AND ?3),
 hits AS (SELECT * FROM candidates l WHERE EXISTS(SELECT 1 FROM signals x WHERE `+preceding+` LIMIT 1 OFFSET ?9)`+required+`
 ORDER BY stamp DESC,id DESC LIMIT ?10)
 SELECT l.id,l.device,l.host,l.account,l.ip,x.stamp,x.source,s.name,x.seq,x.kind,x.label,l.stamp,x.device,x.host,x.account,x.ip
 FROM hits l JOIN signals x ON x.id=l.id
 OR (`+preceding+`)
 OR (x.kind='block' AND x.ip=l.ip AND x.stamp>=l.start_at AND x.stamp<l.stamp)
 OR (`+privilege+`)
 LEFT JOIN external_sources s ON s.id=x.source
 ORDER BY l.stamp DESC,l.id DESC,x.stamp,x.id`, string(sources), r.After*60000, to.UnixMilli(), r.ExceptIP, r.ExceptUser, r.ExceptHost, r.Minutes*60000, from.UnixMilli(), r.Threshold-1, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChainIncident
	for rows.Next() {
		var h ChainIncident
		var step ChainStep
		var stamp, source, login, device int64
		var host, user, ip string
		var name sql.NullString
		if err = rows.Scan(&h.ID, &h.Device, &h.Host, &h.User, &h.IP, &stamp, &source, &name, &step.Seq, &step.Kind, &step.Label, &login, &device, &host, &user, &ip); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != h.ID {
			h.Severity = r.Severity
			h.RuleID = r.ID
			h.RuleName = r.Name
			h.at = time.UnixMilli(login)
			out = append(out, h)
		}
		c := &out[len(out)-1]
		step.Time = time.UnixMilli(stamp).UTC().Format("2006-01-02 15:04:05.000")
		step.SourceID = source
		step.Source = name.String
		if source == 0 {
			step.Source = fmt.Sprintf("Агент №%d", device)
		} else if host != "" {
			step.Source += " · " + host
		}
		if user != "" && user != h.User {
			step.Source += " · " + user
		}
		if ip != "" && ip != h.IP {
			step.Source += " · " + ip
		}
		switch step.Kind {
		case "block":
			step.Kind = "Блокировка по IP"
		case "failure":
			step.Kind = "Отказ во входе"
		case "login":
			step.Kind = "Успешный вход"
		case "privilege":
			step.Kind = "Привилегированное действие"
			c.Severity = "Критическая"
		}
		c.Steps = append(c.Steps, step)
	}
	return out, rows.Err()
}
