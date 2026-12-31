package handlers

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"math"
	"net/http"
	"rasadix/internal/edition"
	"sort"
	"strings"

	"rasadix/internal/auth"
	"rasadix/internal/config"
	"rasadix/internal/tz"
	"rasadix/internal/web"
)

type dashStats struct {
	UsersTotal, UsersActive                     int
	DevicesTotal, DevicesOnline, DevicesOffline int
	DevicesOnlinePct                            int
	EmployeesTotal                              int
	AlertsTotal                                 int
	// Покрытие агентами. Отфильтровать машины без агента страница устройств
	// умела и раньше, а ответить «сколько их всего и сколько осталось» —
	// только счётом строк глазами.
	DevicesWithAgent, DevicesNoAgent int
	AgentCoveragePct                 int
	// Найденные в сети хосты, ещё не заведённые устройствами: для раскатки
	// это такая же цель, но живут они на другой странице.
	DiscoveredNew int
}

type donutData struct {
	Online, Offline, Unknown          int
	OnlinePct, OfflinePct, UnknownPct int
	Gradient                          template.CSS
}

type deviceLoad struct {
	Department, Seen, SeenAt string
	Samples                  []int

	ID                  int
	IP                  string
	Hostname            string
	CPU, RAM, Disk, Max int
	Class               string
}

type fleetOverview struct {
	Tickets, Urgent, Reporting int
	Availability               string
	Trend                      string
}

// Показатели первого экрана нужны только для полного обзора, не для
// фонового опроса статусов и не для пользователей с ограниченным парком.
func (a *App) fleetOverview() fleetOverview {
	var f fleetOverview
	if err := a.DB.QueryRow(`SELECT count(*), count(*) FILTER (WHERE priority='high')
 FROM tickets WHERE status IN ('new','in_progress') AND (? OR `+standardTicketSQL+`)`, edition.Enabled()).Scan(&f.Tickets, &f.Urgent); err != nil {
		log.Printf("dashboard tickets: %v", err)
	}
	if err := a.DB.QueryRow(`SELECT count(*) FROM devices WHERE COALESCE(agent_token,'')<>''
 AND status='online' AND last_seen>=datetime('now','-15 minutes')`).Scan(&f.Reporting); err != nil {
		log.Printf("dashboard agents: %v", err)
	}
	rows, err := a.DB.Query(`SELECT unixepoch(ts)/7200 AS bucket, SUM(up), COUNT(*)
 FROM service_check_history WHERE ts>=datetime('now','-24 hours') GROUP BY bucket ORDER BY bucket`)
	if err != nil {
		log.Printf("dashboard availability: %v", err)
		return f
	}
	defer rows.Close()
	var checks, success int
	var values []float64
	for rows.Next() {
		var bucket, up, total int
		if err := rows.Scan(&bucket, &up, &total); err != nil {
			log.Printf("dashboard availability: %v", err)
			return f
		}
		checks += total
		success += up
		values = append(values, float64(up)/float64(total))
	}
	if err := rows.Err(); err != nil {
		log.Printf("dashboard availability: %v", err)
		return f
	}
	if checks > 0 {
		f.Availability = strings.Replace(fmt.Sprintf("%.1f%%", 100*float64(success)/float64(checks)), ".", ",", 1)
	}
	if len(values) > 1 {
		for i, v := range values {
			f.Trend += fmt.Sprintf("%d,%.1f ", i*90/(len(values)-1), 28-26*v)
		}
	}
	return f
}

type dashData struct {
	Overview fleetOverview

	User   *auth.User
	Active string
	// Onboarding — чек-лист первых шагов; nil, когда показывать нечего.
	Onboarding     *onboarding
	Stats          dashStats
	Donut          donutData
	TopDevices     []deviceLoad
	Issues         []issueGroup
	IssuesTotal    int
	IssuesRevision string
	Activity       []auditRow
	LastHeartbeat  string
}

// Dashboard — GET /dashboard.
// dashboardStats считает сводку для плиток. Вынесено из обработчика, чтобы
// счёт проверялся тестом, а не только глазами на живой базе.
func (a *App) dashboardStats() dashStats {
	var s dashStats
	q := func(dest *int, query string) { _ = a.DB.QueryRow(query).Scan(dest) }
	q(&s.UsersTotal, "SELECT COUNT(*) FROM users")
	q(&s.UsersActive, "SELECT COUNT(*) FROM users WHERE is_active=1")
	q(&s.DevicesTotal, "SELECT COUNT(*) FROM devices")
	q(&s.DevicesOnline, "SELECT COUNT(*) FROM devices WHERE status='online'")
	q(&s.DevicesOffline, "SELECT COUNT(*) FROM devices WHERE status='offline'")
	q(&s.EmployeesTotal, "SELECT COUNT(*) FROM employees")
	q(&s.AlertsTotal, alertCountSQL)
	q(&s.DevicesWithAgent, "SELECT COUNT(*) FROM devices WHERE COALESCE(agent_token,'')<>''")
	q(&s.DiscoveredNew, "SELECT COUNT(*) FROM discovery_queue WHERE status='new'")
	s.DevicesNoAgent = s.DevicesTotal - s.DevicesWithAgent
	s.AgentCoveragePct = pct(s.DevicesWithAgent, s.DevicesTotal)
	return s
}

func (a *App) Dashboard(w http.ResponseWriter, r *http.Request) {
	user := auth.CurrentUser(a.DB, r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if a.scope != nil {
		a.ScopedDashboard(w, r, user)
		return
	}

	s := a.dashboardStats()
	s.DevicesOnlinePct = pct(s.DevicesOnline, s.DevicesTotal)

	issues := a.issueGroups()
	issues = append(issues, a.eventsIssueGroups(r)...)
	data := dashData{
		Overview:       a.fleetOverview(),
		User:           user,
		Active:         "dashboard",
		Onboarding:     a.onboardingFor(user, config.Load()),
		Stats:          s,
		Donut:          buildDonut(s.DevicesOnline, s.DevicesOffline, s.DevicesTotal),
		TopDevices:     a.topDevices(),
		Issues:         issues,
		IssuesTotal:    issuesTotal(issues),
		IssuesRevision: issuesRevision(issues),
		Activity:       a.recentActivity(),
		LastHeartbeat:  a.lastHeartbeat(),
	}
	web.RenderPage(w, "dashboard", data)
}

// issuesRevision отражает содержимое сводки, исключая изменяющуюся давность.
// Порядок запросов или одинаково срочных строк не создаёт ложное обновление.
func issuesRevision(groups []issueGroup) string {
	stable := make([]issueGroup, len(groups))
	for i, g := range groups {
		stable[i] = g
		stable[i].Items = append([]issueItem(nil), g.Items...)
		for j := range stable[i].Items {
			item := &stable[i].Items[j]
			item.Age = ""
			// Резервные копии показывают давность и в Detail. Сохраняем
			// расписание, но не меняющийся текст «последняя — N ч назад».
			if g.Cause == "Резервное копирование" && item.Title == "Копии перестали сниматься" {
				if _, schedule, ok := strings.Cut(item.Detail, ", а расписание раз в "); ok {
					item.Detail = "расписание раз в " + schedule
				}
			}
		}
		sort.Slice(stable[i].Items, func(j, k int) bool {
			a, b := stable[i].Items[j], stable[i].Items[k]
			if a.Href != b.Href {
				return a.Href < b.Href
			}
			if a.Title != b.Title {
				return a.Title < b.Title
			}
			return a.Detail < b.Detail
		})
	}
	sort.Slice(stable, func(i, j int) bool { return stable[i].Cause < stable[j].Cause })
	raw, _ := json.Marshal(stable) // только строки, числа и bool; Marshal не может вернуть ошибку.
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func pct(part, total int) int {
	if total == 0 {
		return 0
	}
	return int(math.Round(float64(part) * 100 / float64(total)))
}

func buildDonut(online, offline, total int) donutData {
	d := donutData{Online: online, Offline: offline, Unknown: total - online - offline}
	d.OnlinePct, d.OfflinePct = pct(online, total), pct(offline, total)
	d.UnknownPct = pct(d.Unknown, total)
	if total == 0 {
		d.Gradient = template.CSS("var(--border)")
		return d
	}
	onPct := float64(online) / float64(total) * 100
	offPct := onPct + float64(offline)/float64(total)*100
	d.Gradient = template.CSS(fmt.Sprintf(
		"conic-gradient(var(--accent) 0 %.1f%%, var(--red) %.1f%% %.1f%%, var(--amber) %.1f%% 100%%)",
		onPct, onPct, offPct, offPct))
	return d
}

func (a *App) topDevices() []deviceLoad {
	rows, err := a.DB.Query(`
		WITH ranked AS (
            SELECT id, ip_address, hostname, cpu_usage, ram_usage, disk_usage, employee_id, last_seen
            FROM devices WHERE status='online' ORDER BY cpu_usage DESC, id LIMIT 5
        )
        SELECT d.id, COALESCE(d.ip_address,''), d.hostname, COALESCE(d.cpu_usage,0),
            COALESCE(d.ram_usage,0), COALESCE(d.disk_usage,0), COALESCE(dep.name,''), COALESCE(d.last_seen,''),
            (SELECT json_group_array(sample) FROM (
                SELECT CAST(round(cpu_usage) AS INTEGER) AS sample FROM metrics_history
                WHERE device_id=d.id AND cpu_usage IS NOT NULL ORDER BY ts DESC LIMIT 8))
        FROM ranked d LEFT JOIN employees e ON e.id=d.employee_id
        LEFT JOIN departments dep ON dep.id=e.department_id
        ORDER BY d.cpu_usage DESC,d.id`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []deviceLoad
	for rows.Next() {
		var id int
		var host, ip, department, seen, samples string
		var cpu, ram, disk float64
		if rows.Scan(&id, &ip, &host, &cpu, &ram, &disk, &department, &seen, &samples) != nil {
			continue
		}
		d := deviceLoad{
			ID: id, IP: ip, Department: department, Seen: humanAgo(seen), SeenAt: tz.DateTime(seen),
			Hostname: host,
			CPU:      int(math.Round(cpu)),
			RAM:      int(math.Round(ram)),
			Disk:     int(math.Round(disk)),
		}
		var recent []int
		if json.Unmarshal([]byte(samples), &recent) == nil {
			for i := len(recent) - 1; i >= 0; i-- {
				d.Samples = append(d.Samples, min(100, max(0, recent[i])))
			}
		}
		d.Max = d.CPU
		switch {
		case d.CPU >= 90:
			d.Class = "crit"
		case d.CPU >= 70:
			d.Class = "warn"
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		log.Printf("topDevices: %v", err)
	}
	return out
}

func (a *App) recentActivity() []auditRow {
	rows, err := a.DB.Query(`
		SELECT COALESCE(a.created_at,''), COALESCE(u.username,'система'),
		       a.action, COALESCE(a.target,''), COALESCE(a.detail,'')
		FROM audit_log a LEFT JOIN users u ON a.user_id=u.id
		ORDER BY a.created_at DESC LIMIT 5`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var l auditRow
		if rows.Scan(&l.CreatedAt, &l.Username, &l.Action, &l.Target, &l.Detail) == nil {
			l.CreatedAt = tz.Time(l.CreatedAt)
			out = append(out, l)
		}
	}
	if err := rows.Err(); err != nil {
		log.Printf("recentActivity: %v", err)
	}
	return out
}

func (a *App) lastHeartbeat() string {
	var mins sql.NullInt64
	a.DB.QueryRow(`SELECT CAST((julianday('now')-julianday(MAX(last_seen)))*1440 AS INTEGER)
		FROM devices WHERE last_seen IS NOT NULL`).Scan(&mins)
	if !mins.Valid {
		return "нет данных"
	}
	m := mins.Int64
	switch {
	case m < 1:
		return "только что"
	case m < 60:
		return fmt.Sprintf("%d мин назад", m)
	case m < 1440:
		return fmt.Sprintf("%d ч назад", m/60)
	default:
		return fmt.Sprintf("%d дн назад", m/1440)
	}
}

const alertCountSQL = `SELECT COUNT(*) FROM devices
		WHERE status='offline' OR cpu_usage>=90 OR ram_usage>=90 OR disk_usage>=90
		   OR (last_seen IS NOT NULL AND last_seen < datetime('now','-10 minutes'))`

func (a *App) navigationCounts(w http.ResponseWriter, r *http.Request) {
	user := auth.CurrentUser(a.DB, r)
	if user == nil || user.DeviceRestricted {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var devices, tickets int
	err := a.DB.QueryRowContext(r.Context(), `SELECT (`+alertCountSQL+`),
 (SELECT count(*) FROM tickets WHERE status IN ('new','in_progress') AND (? OR `+standardTicketSQL+`))`, edition.Enabled()).Scan(&devices, &tickets)
	if err != nil {
		http.Error(w, "Не удалось получить сводку", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]int{"devices": devices, "tickets": tickets})
}
