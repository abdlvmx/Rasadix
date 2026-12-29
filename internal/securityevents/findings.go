//go:build !standard

package securityevents

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrFindingConflict = errors.New("карточка изменилась; обновите страницу")

const MaxFindingEvidence = 50
const maxFindings = 1000

type Rule struct {
	ID, Title, Explanation   string
	Enabled                  bool
	Threshold, WindowMinutes int
	Revision                 int64
	Units                    string
	AutoTicket, Email        bool
}

var builtinRules = []Rule{
	{ID: "linux_user_created", Title: "Linux · Создан локальный пользователь", Explanation: "Новое имя в /etc/passwd. Учитываются также служебные учётные записи.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, AutoTicket: true},
	{ID: "linux_group_added", Title: "Linux · Расширены права пользователя", Explanation: "Новый участник основной или дополнительной группы root, sudo, wheel, admin, docker, lxd, disk или libvirt.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, AutoTicket: true},
	{ID: "linux_ssh_config", Title: "Linux · Изменена конфигурация SSH", Explanation: "Создание, изменение или удаление sshd_config и файлов sshd_config.d/*.conf.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, AutoTicket: true},
	{ID: "linux_system_file", Title: "Linux · Изменён системный файл", Explanation: "Изменения выбранных файлов sudo, PAM, cron, hosts и ld.so.preload. Содержимое остаётся на устройстве.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, AutoTicket: true},
	{ID: "linux_agent", Title: "Linux · Остановка агента или потеря связи", Explanation: "Сигнал при сообщении об остановке или по истечении времени без подписанных запросов Events. Потеря связи возможна и при сбое сети.", Enabled: true, Threshold: 1, WindowMinutes: 3, Revision: 1, AutoTicket: true},
	{ID: "linux_ssh_failures", Title: "Linux · Серия отказов SSH", Explanation: "Отказы SSH для одного имени и IP на одном сервере.", Enabled: true, Threshold: 5, WindowMinutes: 5, Revision: 1, AutoTicket: true},
	{ID: "linux_ssh_success", Title: "Linux · Вход по SSH после отказов", Explanation: "Успешный вход после серии отказов для того же имени и IP на сервере. Порог задаёт число отказов с последнего входа.", Enabled: true, Threshold: 5, WindowMinutes: 5, Revision: 1, AutoTicket: true},
	{ID: "linux_sudo", Title: "Linux · Повторные отказы sudo", Explanation: "Ошибки аутентификации и запреты sudo для одного пользователя на сервере.", Enabled: true, Threshold: 3, WindowMinutes: 5, Revision: 1, AutoTicket: true},
	{ID: "linux_service", Title: "Linux · Сбой или неожиданная остановка службы", Explanation: "Сбой systemd или остановка без сообщения о начале остановки за предыдущие две минуты. Проверьте плановые работы.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, Units: "ssh.service sshd.service nginx.service postgresql.service docker.service", AutoTicket: true},
	{ID: "failed_logons", Title: "Windows · Серия неудачных входов", Explanation: "Неудачные входы на одном ПК с одинаковыми учётной записью и IP за выбранный интервал.", Enabled: true, Threshold: 5, WindowMinutes: 5, Revision: 1, AutoTicket: true},
	{ID: "log_cleared", Title: "Windows · Очищен журнал", Explanation: "Событие очистки журнала. Повторы для одного канала объединяются за выбранный интервал.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, AutoTicket: true},
	{ID: "service_installed", Title: "Windows · Установлена служба", Explanation: "Установка службы. Повторы с одинаковым именем службы объединяются за выбранный интервал.", Enabled: true, Threshold: 1, WindowMinutes: 30, Revision: 1, AutoTicket: true},
	{ID: "windows_logon_success", Title: "Windows · Вход после серии отказов", Explanation: "Профиль «Расширенный Windows». Сетевой вход или RDP после отказов с теми же учётной записью и IP на устройстве. Порог задаёт число отказов с предыдущего входа.", Enabled: true, Threshold: 5, WindowMinutes: 5, Revision: 1, AutoTicket: true},
	{ID: "windows_user_created", Title: "Windows · Создана учётная запись", Explanation: "Профиль «Расширенный Windows». Новая локальная или доменная учётная запись по событию Security 4720.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, AutoTicket: true},
	{ID: "windows_group_added", Title: "Windows · Добавлен участник привилегированной группы", Explanation: "Профиль «Расширенный Windows». Встроенные администраторы, администраторы домена, схемы и предприятия. Группа определяется по SID.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, AutoTicket: true},
	{ID: "windows_locked", Title: "Windows · Заблокирована учётная запись", Explanation: "Профиль «Расширенный Windows». Блокировка учётной записи по событию Security 4740.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, AutoTicket: true},
	{ID: "windows_shutdown", Title: "Windows · Неожиданное выключение", Explanation: "Событие System 6008 о предыдущем аварийном завершении работы. Проверьте питание и журнал системы.", Enabled: true, Threshold: 1, WindowMinutes: 10, Revision: 1, AutoTicket: true},
	{ID: "windows_agent", Title: "Windows · Остановка агента или потеря связи", Explanation: "Профиль «Расширенный Windows». Сигнал при остановке агента или отсутствии подписанных запросов Events. Учитывайте сон и плановое выключение ПК.", Enabled: true, Threshold: 1, WindowMinutes: 3, Revision: 1, AutoTicket: true},
}

func ruleDefinition(id string) (Rule, bool) {
	for _, r := range builtinRules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

type Finding struct {
	ID, DeviceID, Revision, AssigneeID       int64
	RuleID, Title, Summary, Severity, Status string
	Threshold, WindowMinutes, EventCount     int
	FirstEvent, LastEvent, ObservedAt        time.Time
	groupKey                                 string
	ruleRevision, lastSeq                    int64
}
type FindingComment struct {
	Author, Text string
	CreatedAt    time.Time
}
type FindingDetails struct {
	Finding
	Evidence []Event
	Comments []FindingComment
}
type FindingFilter struct {
	DeviceIDs      []int64 // nil is unrestricted; a non-nil empty list matches none.
	DeviceID       int64
	RuleID, Status string
	Limit          int
}
type Exception struct {
	ID, DeviceID                 int64
	RuleID, Scope, Value, Reason string
	ExpiresAt                    time.Time
}

func (s *Store) initFindings() error {
	if err := s.initSamples(); err != nil {
		return err
	}
	for _, statement := range []string{
		`CREATE TABLE IF NOT EXISTS events_rules(id TEXT PRIMARY KEY,enabled INTEGER NOT NULL,threshold INTEGER NOT NULL,window_minutes INTEGER NOT NULL,revision INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS events_linux_options(rule_id TEXT PRIMARY KEY,units TEXT NOT NULL,ticket INTEGER NOT NULL,email INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS events_actions(finding_id INTEGER PRIMARY KEY,action_key TEXT UNIQUE NOT NULL,ticket INTEGER NOT NULL,email INTEGER NOT NULL,done INTEGER NOT NULL DEFAULT 0)`,
		`CREATE INDEX IF NOT EXISTS events_samples_group ON events_rule_samples(device_id,rule_id,rule_revision,group_key,event_time,event_seq)`,
		`CREATE TRIGGER IF NOT EXISTS events_sample_cleanup AFTER DELETE ON events_records BEGIN DELETE FROM events_rule_samples WHERE event_seq=old.seq; END`,
		`CREATE TABLE IF NOT EXISTS events_findings(id INTEGER PRIMARY KEY AUTOINCREMENT,device_id INTEGER NOT NULL,rule_id TEXT NOT NULL,rule_revision INTEGER NOT NULL,group_key TEXT NOT NULL,title TEXT NOT NULL,summary TEXT NOT NULL,severity TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'new',assignee_id INTEGER NOT NULL DEFAULT 0,revision INTEGER NOT NULL DEFAULT 1,threshold INTEGER NOT NULL,window_minutes INTEGER NOT NULL,event_count INTEGER NOT NULL,last_seq INTEGER NOT NULL,first_event INTEGER NOT NULL,last_event INTEGER NOT NULL,observed_at INTEGER NOT NULL)`,
		`CREATE TRIGGER IF NOT EXISTS events_actions_cleanup AFTER DELETE ON events_findings BEGIN DELETE FROM events_actions WHERE finding_id=old.id; END`,
		`CREATE INDEX IF NOT EXISTS events_findings_group ON events_findings(device_id,rule_id,rule_revision,group_key,status,last_event)`,
		`CREATE INDEX IF NOT EXISTS events_findings_observed ON events_findings(observed_at,id)`,
		`CREATE TABLE IF NOT EXISTS events_finding_evidence(finding_id INTEGER NOT NULL,device_id INTEGER NOT NULL,event_seq INTEGER NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(finding_id,event_seq))`,
		`CREATE TABLE IF NOT EXISTS events_finding_comments(id INTEGER PRIMARY KEY AUTOINCREMENT,finding_id INTEGER NOT NULL,device_id INTEGER NOT NULL,author TEXT NOT NULL,body TEXT NOT NULL,created_at INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS events_comments_finding ON events_finding_comments(finding_id,id)`,
		`CREATE TABLE IF NOT EXISTS events_rule_exceptions(id INTEGER PRIMARY KEY AUTOINCREMENT,device_id INTEGER NOT NULL,rule_id TEXT NOT NULL,scope TEXT NOT NULL,value TEXT NOT NULL,reason TEXT NOT NULL,expires_at INTEGER NOT NULL)`,
	} {
		if _, err := s.db.Exec(statement); err != nil {
			return err
		}
	}
	for _, r := range builtinRules {
		// Keep the historical table name to preserve settings and old backups.
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO events_linux_options VALUES(?,?,?,?)`, r.ID, r.Units, r.AutoTicket, r.Email); err != nil {
			return err
		}
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO events_rules(id,enabled,threshold,window_minutes,revision)VALUES(?,?,?,?,?)`, r.ID, r.Enabled, r.Threshold, r.WindowMinutes, r.Revision); err != nil {
			return err
		}
	}
	return nil
}

func readRules(ctx context.Context, tx *sql.Tx) ([]Rule, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,enabled,threshold,window_minutes,revision,COALESCE(units,''),COALESCE(ticket,0),COALESCE(email,0) FROM events_rules LEFT JOIN events_linux_options ON rule_id=id ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []Rule
	for rows.Next() {
		var r Rule
		if err = rows.Scan(&r.ID, &r.Enabled, &r.Threshold, &r.WindowMinutes, &r.Revision, &r.Units, &r.AutoTicket, &r.Email); err != nil {
			return nil, err
		}
		d, ok := ruleDefinition(r.ID)
		if !ok {
			return nil, ErrInvalid
		}
		r.Title, r.Explanation = d.Title, d.Explanation
		result = append(result, r)
	}
	return result, rows.Err()
}

func (s *Store) Rules(ctx context.Context) ([]Rule, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return readRules(ctx, tx)
}

// Changing a rule starts a fresh sample window; saved findings keep their rule
// snapshot. Existing raw history is never reinterpreted on enable or upgrade.
func (s *Store) SetRule(ctx context.Context, r Rule) error {
	_, ok := ruleDefinition(r.ID)
	if !ok || r.WindowMinutes < 1 || r.WindowMinutes > 120 || r.Threshold < 1 || r.Threshold > 100 || !r.Series() && r.Threshold != 1 {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old Rule
	if err = tx.QueryRowContext(ctx, `SELECT enabled,threshold,window_minutes,revision FROM events_rules WHERE id=?`, r.ID).Scan(&old.Enabled, &old.Threshold, &old.WindowMinutes, &old.Revision); err != nil {
		return err
	}
	if old.Revision != r.Revision {
		return ErrFindingConflict
	}
	if err = tx.QueryRowContext(ctx, `SELECT units,ticket,email FROM events_linux_options WHERE rule_id=?`, r.ID).Scan(&old.Units, &old.AutoTicket, &old.Email); err != nil {
		return err
	}
	if r.ID == "linux_service" {
		r.Units, err = normalizeUnits(r.Units)
		if err != nil {
			return err
		}
	} else if r.Units != "" {
		return ErrInvalid
	}
	if _, err = tx.ExecContext(ctx, `UPDATE events_linux_options SET units=?,ticket=?,email=? WHERE rule_id=?`, r.Units, r.AutoTicket, r.Email, r.ID); err != nil {
		return err
	}
	if old.Units == r.Units && old.AutoTicket == r.AutoTicket && old.Email == r.Email && old.Enabled == r.Enabled && old.Threshold == r.Threshold && old.WindowMinutes == r.WindowMinutes {
		return nil
	}
	if _, err = tx.ExecContext(ctx, `UPDATE events_rules SET enabled=?,threshold=?,window_minutes=?,revision=revision+1 WHERE id=?`, r.Enabled, r.Threshold, r.WindowMinutes, r.ID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM events_rule_samples WHERE rule_id=?`, r.ID); err != nil {
		return err
	}
	return tx.Commit()
}

func readExceptions(ctx context.Context, tx *sql.Tx, now time.Time) ([]Exception, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,device_id,rule_id,scope,value,reason,expires_at FROM events_rule_exceptions WHERE expires_at>? ORDER BY id DESC LIMIT 200`, now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []Exception
	for rows.Next() {
		var e Exception
		var stamp int64
		if err = rows.Scan(&e.ID, &e.DeviceID, &e.RuleID, &e.Scope, &e.Value, &e.Reason, &stamp); err != nil {
			return nil, err
		}
		e.ExpiresAt = time.UnixMilli(stamp).UTC()
		result = append(result, e)
	}
	return result, rows.Err()
}
func (s *Store) Exceptions(ctx context.Context) ([]Exception, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return readExceptions(ctx, tx, s.now())
}
func (s *Store) AddException(ctx context.Context, e Exception) error {
	validScope := false
	switch e.RuleID {
	case "linux_group_added":
		validScope = e.Scope == "group" || e.Scope == "account"
	case "windows_group_added":
		validScope = e.Scope == "member_sid" || e.Scope == "group_sid"
	case "linux_user_created", "linux_sudo", "windows_user_created", "windows_locked":
		validScope = e.Scope == "account"
	case "windows_shutdown":
		validScope = e.Scope == "device" && e.DeviceID > 0
		e.Value = "System 6008"
	case "linux_agent", "windows_agent":
		validScope = e.Scope == "device" && e.DeviceID > 0
		e.Value = "rasadix-agent"
	case "linux_ssh_config", "linux_system_file":
		validScope = e.Scope == "path"
	case "linux_service", "service_installed":
		validScope = e.Scope == "service"
	case "linux_ssh_failures", "linux_ssh_success", "failed_logons", "windows_logon_success":
		validScope = e.Scope == "account" || e.Scope == "ip"
	case "log_cleared":
		validScope = e.Scope == "channel"
	}
	e.Value = strings.TrimSpace(e.Value)
	if e.Scope == "ip" && (strings.HasPrefix(e.RuleID, "linux_") || e.RuleID == "windows_logon_success") {
		e.Value = normalizedIP(e.Value)
	}
	e.Reason = strings.TrimSpace(e.Reason)
	if !validScope || e.DeviceID < 0 || e.Value == "" || !boundedText(e.Value, 2048, false) || utf8.RuneCountInString(e.Value) > 512 || e.Reason == "" || !boundedText(e.Reason, 2000, true) || utf8.RuneCountInString(e.Reason) > 500 || !e.ExpiresAt.After(s.now()) || e.ExpiresAt.After(s.now().Add(7*24*time.Hour)) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM events_rule_exceptions WHERE expires_at<=?`, s.now().UnixMilli()); err != nil {
		return err
	}
	var n int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM events_rule_exceptions`).Scan(&n); err != nil {
		return err
	}
	if n >= 200 {
		return fmt.Errorf("%w: предел 200 исключений", ErrInvalid)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO events_rule_exceptions(device_id,rule_id,scope,value,reason,expires_at)VALUES(?,?,?,?,?,?)`, e.DeviceID, e.RuleID, e.Scope, e.Value, e.Reason, e.ExpiresAt.UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) DeleteException(ctx context.Context, id int64) error {
	if id <= 0 {
		return ErrInvalid
	}
	r, err := s.db.ExecContext(ctx, `DELETE FROM events_rule_exceptions WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := r.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

type observedEvent struct {
	seq   int64
	event Event
}
type ruleGroup struct {
	rule                   Rule
	key, summary, severity string
	anchor, earliest       int64
}

func matchesException(ex Exception, device int64, e Event, rule string) bool {
	if ex.RuleID != rule || ex.DeviceID != 0 && ex.DeviceID != device {
		return false
	}
	if strings.HasPrefix(rule, "linux_") {
		switch ex.Scope {
		case "group":
			return e.Fields["Group"] == ex.Value
		case "path":
			return e.Fields["Path"] == ex.Value
		case "device":
			return ex.DeviceID > 0 && ex.DeviceID == device
		case "account":
			return e.Fields["User"] == ex.Value
		case "ip":
			return normalizedIP(e.Fields["IpAddress"]) == ex.Value
		case "service":
			return e.Fields["Unit"] == ex.Value
		}
		return false
	}
	value := ""
	switch ex.Scope {
	case "device":
		return ex.DeviceID > 0 && ex.DeviceID == device
	case "member_sid":
		value = e.Fields["MemberSid"]
	case "group_sid":
		value = e.Fields["TargetSid"]
	case "account":
		value = AccountName(e)
	case "ip":
		value = e.Fields["IpAddress"]
		if rule == "windows_logon_success" {
			value = normalizedIP(value)
		}
	case "service":
		value = e.Fields["ServiceName"]
	case "channel":
		value = ClearedChannel(e)
	}
	return value != "" && strings.EqualFold(strings.TrimSpace(value), ex.Value)
}

// Events, rule samples, findings and evidence commit together. A lost ACK or a
// duplicate event therefore cannot increment a finding or rerun correlation.
func detectFindings(ctx context.Context, tx *sql.Tx, device int64, profile string, fresh []observedEvent, now time.Time) error {
	if len(fresh) == 0 {
		return nil
	}
	rules, err := readRules(ctx, tx)
	if err != nil {
		return err
	}
	exceptions, err := readExceptions(ctx, tx, now)
	if err != nil {
		return err
	}
	byID := map[string]Rule{}
	for _, r := range rules {
		byID[r.ID] = r
	}
	groups := map[string]ruleGroup{}
	for _, item := range fresh {
		for _, m := range eventMatches(item.event, byID, profile) {
			id, key, summary, severity := m.id, m.key, m.summary, m.severity
			r, ok := byID[id]
			if !ok || !r.Enabled {
				continue
			}
			excluded := false
			for _, ex := range exceptions {
				if matchesException(ex, device, item.event, id) {
					excluded = true
					break
				}
			}
			if excluded {
				continue
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO events_rule_samples(event_seq,device_id,rule_id,rule_revision,group_key,event_time,kind)VALUES(?,?,?,?,?,?,?)`, item.seq, device, id, r.Revision, key, item.event.TimeUTC.UnixMilli(), m.kind); err != nil {
				return err
			}
			if m.kind < 0 {
				continue
			}
			groupID := id + key
			g, exists := groups[groupID]
			g.rule, g.key, g.summary, g.severity = r, key, summary, severity
			stamp := item.event.TimeUTC.UnixMilli()
			if !exists {
				g.earliest, g.anchor = stamp, stamp
			}
			g.anchor = max(g.anchor, stamp)
			g.earliest = min(g.earliest, stamp)
			groups[groupID] = g
		}
	}
	for _, g := range groups {
		if err = correlateGroup(ctx, tx, device, g, now); err != nil {
			return err
		}
	}
	return nil
}

const findingColumns = `id,device_id,rule_id,rule_revision,group_key,title,summary,severity,status,assignee_id,revision,threshold,window_minutes,event_count,last_seq,first_event,last_event,observed_at`

func scanFinding(row interface{ Scan(...any) error }) (Finding, error) {
	var f Finding
	var first, last, observed int64
	err := row.Scan(&f.ID, &f.DeviceID, &f.RuleID, &f.ruleRevision, &f.groupKey, &f.Title, &f.Summary, &f.Severity, &f.Status, &f.AssigneeID, &f.Revision, &f.Threshold, &f.WindowMinutes, &f.EventCount, &f.lastSeq, &first, &last, &observed)
	f.FirstEvent, f.LastEvent, f.ObservedAt = time.UnixMilli(first).UTC(), time.UnixMilli(last).UTC(), time.UnixMilli(observed).UTC()
	return f, err
}

func correlateGroup(ctx context.Context, tx *sql.Tx, device int64, g ruleGroup, now time.Time) error {
	var cutoff int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(last_seq),0) FROM events_findings WHERE device_id=? AND rule_id=? AND rule_revision=? AND group_key=? AND status IN('closed','false_positive')`, device, g.rule.ID, g.rule.Revision, g.key).Scan(&cutoff); err != nil {
		return err
	}
	return correlateEventWindows(ctx, tx, device, g, now, cutoff)
}

func saveWindow(ctx context.Context, tx *sql.Tx, device int64, g ruleGroup, now time.Time, cutoff, from int64) error {
	args := []any{device, g.rule.ID, g.rule.Revision, g.key, from, g.anchor, cutoff}
	where := ` FROM events_rule_samples s WHERE s.device_id=? AND s.rule_id=? AND s.rule_revision=? AND s.group_key=? AND s.event_time>=? AND s.event_time<=? AND s.event_seq>?` + sampleCondition(g.rule.ID)
	if g.rule.LoginSuccess() {
		// Include only preceding failures and the login which ended this window.
		where += ` AND ((s.kind=0 AND s.event_time<?) OR (s.kind=1 AND s.event_time=?))`
		args = append(args, g.anchor, g.anchor)
	}
	var count int
	var first, last, maxSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(MIN(event_time),0),COALESCE(MAX(event_time),0),COALESCE(MAX(event_seq),0)`+where, args...).Scan(&count, &first, &last, &maxSeq); err != nil {
		return err
	}
	required := g.rule.Threshold
	if g.rule.LoginSuccess() {
		required++
	}
	if count < required {
		return nil
	}
	f, err := scanFinding(tx.QueryRowContext(ctx, `SELECT `+findingColumns+` FROM events_findings WHERE device_id=? AND rule_id=? AND rule_revision=? AND group_key=? AND status IN('new','in_progress') AND last_event>=? AND first_event<=? ORDER BY id DESC LIMIT 1`, device, g.rule.ID, g.rule.Revision, g.key, from, g.anchor+int64(g.rule.WindowMinutes)*60000))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	previousSeq := int64(0)
	if errors.Is(err, sql.ErrNoRows) {
		result, insertErr := tx.ExecContext(ctx, `INSERT INTO events_findings(device_id,rule_id,rule_revision,group_key,title,summary,severity,threshold,window_minutes,event_count,last_seq,first_event,last_event,observed_at)VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, device, g.rule.ID, g.rule.Revision, g.key, g.rule.Title, g.summary, g.severity, g.rule.Threshold, g.rule.WindowMinutes, count, maxSeq, first, last, now.UnixMilli())
		if insertErr != nil {
			return insertErr
		}
		f.ID, err = result.LastInsertId()
		if err == nil && (g.rule.AutoTicket || g.rule.Email) {
			err = queueAction(ctx, tx, f.ID, g.rule)
		}
		if err != nil {
			return err
		}
	} else {
		previousSeq = f.lastSeq
		newArgs := append([]any{}, args...)
		newArgs[6] = max(cutoff, previousSeq)
		var added int
		if err = tx.QueryRowContext(ctx, `SELECT COUNT(*)`+where, newArgs...).Scan(&added); err != nil {
			return err
		}
		if added == 0 {
			return nil
		}
		if _, err = tx.ExecContext(ctx, `UPDATE events_findings SET event_count=event_count+?,last_seq=?,first_event=?,last_event=?,observed_at=?,revision=revision+1 WHERE id=?`, added, maxSeq, min(first, f.FirstEvent.UnixMilli()), max(last, f.LastEvent.UnixMilli()), now.UnixMilli(), f.ID); err != nil {
			return err
		}
	}
	var saved int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM events_finding_evidence WHERE finding_id=?`, f.ID).Scan(&saved); err != nil {
		return err
	}
	if saved >= MaxFindingEvidence {
		return nil
	}
	query := `SELECT r.seq,r.payload FROM events_records r JOIN (SELECT s.event_seq,s.kind` + where + `) samples ON samples.event_seq=r.seq ORDER BY samples.kind DESC,r.seq LIMIT ?`
	evidenceArgs := append([]any{}, args...)
	evidenceArgs[6] = max(previousSeq, cutoff)
	evidenceArgs = append(evidenceArgs, MaxFindingEvidence-saved)
	rows, err := tx.QueryContext(ctx, query, evidenceArgs...)
	if err != nil {
		return err
	}
	type evidence struct {
		seq     int64
		payload []byte
	}
	var pending []evidence
	for rows.Next() {
		var e evidence
		if err = rows.Scan(&e.seq, &e.payload); err != nil {
			break
		}
		pending = append(pending, e)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	for _, e := range pending {
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO events_finding_evidence(finding_id,device_id,event_seq,payload)VALUES(?,?,?,?)`, f.ID, device, e.seq, e.payload); err != nil {
			return err
		}
	}
	return nil
}

func validFindingState(state string) bool {
	return state == "new" || state == "in_progress" || state == "closed" || state == "false_positive"
}
func (s *Store) Findings(ctx context.Context, filter FindingFilter) ([]Finding, error) {
	if filter.DeviceID < 0 || filter.Status != "" && filter.Status != "all" && filter.Status != "active" && !validFindingState(filter.Status) {
		return nil, ErrInvalid
	}
	if filter.RuleID != "" {
		if _, ok := ruleDefinition(filter.RuleID); !ok {
			return nil, ErrInvalid
		}
	}
	query := `SELECT ` + findingColumns + ` FROM events_findings WHERE observed_at>=?`
	args := []any{s.now().Add(-RetentionDays * 24 * time.Hour).UnixMilli()}
	if filter.DeviceID > 0 {
		query += ` AND device_id=?`
		args = append(args, filter.DeviceID)
	}
	if filter.RuleID != "" {
		query += ` AND rule_id=?`
		args = append(args, filter.RuleID)
	}
	if filter.Status == "" || filter.Status == "active" {
		query += ` AND status IN('new','in_progress')`
	} else if filter.Status != "all" {
		query += ` AND status=?`
		args = append(args, filter.Status)
	}
	query, args, err := appendDeviceScope(query, args, filter.DeviceIDs)
	if err != nil {
		return nil, err
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, maxFindings)
	query += ` ORDER BY observed_at DESC,id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []Finding
	for rows.Next() {
		f, scanErr := scanFinding(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, f)
	}
	return result, rows.Err()
}

func (s *Store) Finding(ctx context.Context, id int64) (FindingDetails, error) {
	if id <= 0 {
		return FindingDetails{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return FindingDetails{}, err
	}
	defer tx.Rollback()
	f, err := scanFinding(tx.QueryRowContext(ctx, `SELECT `+findingColumns+` FROM events_findings WHERE id=? AND observed_at>=?`, id, s.now().Add(-RetentionDays*24*time.Hour).UnixMilli()))
	result := FindingDetails{Finding: f}
	if err != nil {
		return result, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT payload FROM events_finding_evidence WHERE finding_id=? ORDER BY event_seq LIMIT ?`, id, MaxFindingEvidence)
	if err != nil {
		return result, err
	}
	for rows.Next() {
		var b []byte
		var e Event
		if err = rows.Scan(&b); err != nil {
			break
		}
		if len(b) > 4096 || json.Unmarshal(b, &e) != nil {
			err = ErrInvalid
			break
		}
		result.Evidence = append(result.Evidence, e)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return result, err
	}
	rows, err = tx.QueryContext(ctx, `SELECT author,body,created_at FROM events_finding_comments WHERE finding_id=? ORDER BY id LIMIT 20`, id)
	if err != nil {
		return result, err
	}
	for rows.Next() {
		var c FindingComment
		var stamp int64
		if err = rows.Scan(&c.Author, &c.Text, &stamp); err != nil {
			break
		}
		c.CreatedAt = time.UnixMilli(stamp).UTC()
		result.Comments = append(result.Comments, c)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	return result, err
}

func (s *Store) UpdateFinding(ctx context.Context, id, revision int64, state string, assignee int64, comment, author string) error {
	comment = strings.TrimSpace(comment)
	if id <= 0 || revision <= 0 || assignee < 0 || !validFindingState(state) || !boundedText(comment, 8000, true) || utf8.RuneCountInString(comment) > 2000 || author == "" || !boundedText(author, 256, false) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	f, err := scanFinding(tx.QueryRowContext(ctx, `SELECT `+findingColumns+` FROM events_findings WHERE id=? AND observed_at>=?`, id, s.now().Add(-RetentionDays*24*time.Hour).UnixMilli()))
	if err != nil {
		return err
	}
	if f.Revision != revision {
		return ErrFindingConflict
	}
	if comment != "" {
		var n int
		if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM events_finding_comments WHERE finding_id=?`, id).Scan(&n); err != nil {
			return err
		}
		if n >= 20 {
			return fmt.Errorf("%w: предел 20 комментариев", ErrInvalid)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO events_finding_comments(finding_id,device_id,author,body,created_at)VALUES(?,?,?,?,?)`, id, f.DeviceID, author, comment, s.now().UnixMilli()); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE events_findings SET status=?,assignee_id=?,revision=revision+1 WHERE id=?`, state, assignee, id); err != nil {
		return err
	}
	return tx.Commit()
}

func cleanupFindings(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM events_findings WHERE observed_at<?`, now.Add(-RetentionDays*24*time.Hour).UnixMilli()); err != nil {
		return err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM events_findings`).Scan(&n); err != nil {
		return err
	}
	if n > maxFindings {
		if _, err := tx.ExecContext(ctx, `DELETE FROM events_findings WHERE id IN(SELECT id FROM events_findings ORDER BY observed_at,id LIMIT ?)`, n-maxFindings); err != nil {
			return err
		}
	}
	for _, table := range []string{"events_finding_evidence", "events_finding_comments"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE finding_id NOT IN(SELECT id FROM events_findings)`); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM events_rule_exceptions WHERE expires_at<=?`, now.UnixMilli())
	return err
}
