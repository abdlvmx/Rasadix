//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// Shared by the preview and the insert trigger. Rules run in creation order.
const playCondition = `i.parent=0 AND i.state='new'
 AND (p.origin='any' OR (p.origin='agent' AND i.finding IS NOT NULL) OR (p.origin='chain' AND i.rule IS NOT NULL))
 AND (p.level='any' OR i.severity IN ('critical','Критическая') OR (p.level='high' AND i.severity IN ('high','Высокая')))
 AND (p.free=0 OR i.owner=0)`

const workspaceSchema = `
CREATE TABLE IF NOT EXISTS playbooks(
 id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,origin TEXT NOT NULL,level TEXT NOT NULL,free INTEGER NOT NULL,
 hours INTEGER NOT NULL,ticket INTEGER NOT NULL,note TEXT NOT NULL,actor INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS play_runs(incident INTEGER PRIMARY KEY,play INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS expire_play AFTER DELETE ON investigations BEGIN DELETE FROM play_runs WHERE incident=old.id; END;
CREATE TRIGGER IF NOT EXISTS launch_play AFTER INSERT ON investigations WHEN EXISTS(SELECT 1 FROM playbooks) BEGIN
 INSERT INTO play_runs SELECT i.id,p.id FROM investigations i CROSS JOIN playbooks p
 WHERE i.id=new.id AND ` + playCondition + ` ORDER BY p.id LIMIT 1;
 INSERT INTO investigation_notes(investigation,stamp,author,body)
 SELECT new.id,unixepoch()*1000,'SOAR',p.name||' · '||p.note||CASE WHEN p.ticket THEN ' · Заявка в очереди' ELSE '' END
 FROM play_runs r JOIN playbooks p ON p.id=r.play WHERE r.incident=new.id;
 UPDATE investigations SET deadline=strftime('%Y-%m-%dT%H:%M','now','+'||p.hours||' hours')
 FROM play_runs r JOIN playbooks p ON p.id=r.play WHERE investigations.id=new.id AND r.incident=new.id AND p.hours>0 AND investigations.deadline='';
END;
CREATE TABLE IF NOT EXISTS knowledge(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS branch_config(group_id INTEGER PRIMARY KEY,organization TEXT NOT NULL,scheduled INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS branch_snapshots(group_id INTEGER,day TEXT,devices INTEGER,opened INTEGER,urgent INTEGER,late INTEGER,PRIMARY KEY(group_id,day));
`

type Play struct {
	ID, Actor                 int64
	Name, Origin, Level, Note string
	Free, Ticket              bool
	Hours, Matches, Runs      int
}

func (s *Store) PreviewPlay(ctx context.Context, p *Play) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Note = strings.TrimSpace(p.Note)
	if p.Name == "" || p.Note == "" || !boundedText(p.Name, 240, false) || !boundedText(p.Note, 1600, true) || p.Hours < 0 || p.Hours > 720 ||
		(p.Origin != "agent" && p.Origin != "chain" && p.Origin != "any") || (p.Level != "high" && p.Level != "critical" && p.Level != "any") {
		return ErrInvalid
	}
	return s.db.QueryRowContext(ctx, `WITH p(origin,level,free) AS (VALUES(?,?,?)) SELECT count(*) FROM investigations i CROSS JOIN p WHERE i.stamp>=? AND `+playCondition, p.Origin, p.Level, p.Free, s.now().Add(-7*24*time.Hour).UnixMilli()).Scan(&p.Matches)
}
func (s *Store) AddPlay(ctx context.Context, p Play) error {
	if err := s.PreviewPlay(ctx, &p); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, "INSERT INTO playbooks(name,origin,level,free,hours,ticket,note,actor) SELECT ?,?,?,?,?,?,?,? WHERE (SELECT count(*) FROM playbooks)<50", p.Name, p.Origin, p.Level, p.Free, p.Hours, p.Ticket, p.Note, p.Actor)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrInvalid
	}
	return nil
}
func (s *Store) Plays(ctx context.Context) ([]Play, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.id,name,origin,level,free,hours,ticket,note,count(r.incident) FROM playbooks p LEFT JOIN play_runs r ON r.play=p.id GROUP BY p.id ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Play
	for rows.Next() {
		var p Play
		if err = rows.Scan(&p.ID, &p.Name, &p.Origin, &p.Level, &p.Free, &p.Hours, &p.Ticket, &p.Note, &p.Runs); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func (s *Store) RemovePlay(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM playbooks WHERE id=?", id)
	return err
}

type Deviation struct {
	Device                 int64
	User, IP, Time         string
	Events, Days, Previous int
	NewIP, OddHour, Spike  bool
}

func (s *Store) Deviations(ctx context.Context, ids []int64) ([]Deviation, error) {
	now := s.now().UTC()
	start := now.Add(-7 * 24 * time.Hour).UnixMilli()
	cut := now.Add(-24 * time.Hour).UnixMilli()
	scope, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	// Aggregate per account and device. An empty scope never falls back to all devices.
	rows, err := s.db.QueryContext(ctx, `WITH observed AS MATERIALIZED(
 SELECT device,account,ip,stamp,stamp/3600000%24 AS hour FROM chain_events
 WHERE source=0 AND kind='login' AND account NOT IN ('','-') AND stamp BETWEEN ?1 AND ?2
 AND (?3 OR device IN (SELECT value FROM json_each(?4)))),
 history AS (SELECT device,account,count(*) previous,count(distinct stamp/86400000) days
 FROM observed WHERE stamp<?5 GROUP BY device,account HAVING days>=3),
 recent AS (SELECT device,account,ip,hour,count(*) events,max(stamp) last FROM observed WHERE stamp>=?5 GROUP BY device,account,ip,hour),
 addresses AS (SELECT DISTINCT device,account,ip FROM observed WHERE stamp<?5),
 hours AS (SELECT DISTINCT device,account,hour FROM observed WHERE stamp<?5)
 SELECT r.device,r.account,r.ip,datetime(last/1000,'unixepoch'),events,days,previous,
 (r.ip NOT IN ('','-') AND a.ip IS NULL) AS fresh,h.hour IS NULL AS unusual,
 (events>=10 AND events*days>=3*previous) AS spike
 FROM recent r JOIN history USING(device,account)
 LEFT JOIN addresses a USING(device,account,ip)
 LEFT JOIN hours h USING(device,account,hour)
 WHERE fresh OR unusual OR spike ORDER BY spike DESC,fresh DESC,last DESC LIMIT 100`, start, now.UnixMilli(), ids == nil, string(scope), cut)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Deviation
	for rows.Next() {
		var d Deviation
		if err = rows.Scan(&d.Device, &d.User, &d.IP, &d.Time, &d.Events, &d.Days, &d.Previous, &d.NewIP, &d.OddHour, &d.Spike); err != nil {
			return nil, err
		}
		list = append(list, d)
	}
	return list, rows.Err()
}
