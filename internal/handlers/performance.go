package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"rasadix/internal/auth"
	"rasadix/internal/tz"
	"rasadix/internal/web"
)

type loadSnapshot struct {
	Count                  int
	CPU, RAM, Disk         float64
	Choices, Top, Problems []perfHost
}

func (h perfHost) Peak() float64 { return max(h.CPU, h.RAM, h.Disk) }

type perfHost struct {
	ID             int64
	Name           string
	CPU, RAM, Disk float64
	Heat           [24]*float64
}

func (a *App) PerformancePage(w http.ResponseWriter, r *http.Request) {
	user := auth.CurrentUser(a.DB, r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	q := r.URL.Query()
	hours, _ := strconv.Atoi(q.Get("hours"))
	switch hours {
	case 1, 6, 24, 168:
	default:
		hours = 24
	}
	id, _ := strconv.ParseInt(q.Get("device"), 10, 64)
	data := struct {
		User                    *auth.User
		Active, Series, Latency string
		*loadSnapshot
		Periods []int
		Hours   int
		ID      int64

		Labels [24]string
	}{Periods: []int{1, 6, 24, 168}, User: user, Active: "monitoring", Hours: hours, ID: id, Latency: "Нет данных"}
	snapshot, err := a.deviceLoad(id)
	if err != nil {
		http.Error(w, "Ошибка загрузки устройств", 500)
		return
	}
	data.loadSnapshot = snapshot
	if id != 0 && data.Count == 0 {
		http.Redirect(w, r, "/performance", http.StatusFound)
		return
	}
	var latency float64
	if a.DB.QueryRow("SELECT avg(last_latency_ms) FROM service_checks WHERE enabled=1 AND last_status='up'").Scan(&latency) == nil {
		data.Latency = fmt.Sprintf("%.0f мс", latency)
	}
	points, _ := json.Marshal(a.metricSeries(id, hours, metricsBucketSeconds(hours)))
	data.Series = string(points)
	start := time.Now().UTC().Truncate(time.Hour).Add(-23 * time.Hour)
	for i := range data.Labels {
		data.Labels[i] = tz.Full(start.Add(time.Duration(i) * time.Hour).Format(time.DateTime))
	}
	for i, h := range data.Top {
		samples, err := a.DB.Query(`SELECT (unixepoch(ts)-?)/3600 AS slot,avg(cpu_usage) FROM metrics_history
 WHERE device_id=? AND ts>=? GROUP BY slot`, start.Unix(), h.ID, start.Format(time.DateTime))
		if err != nil {
			continue
		}
		for samples.Next() {
			var slot int
			var value float64
			if samples.Scan(&slot, &value) == nil && slot >= 0 && slot < 24 {
				data.Top[i].Heat[slot] = &value
			}
		}
		samples.Close()
	}
	web.RenderPage(w, "performance", data)
}

func (a *App) deviceLoad(id int64) (*loadSnapshot, error) {
	data := new(loadSnapshot)
	rows, err := a.DB.Query(`SELECT id,coalesce(hostname,''),cpu_usage,ram_usage,disk_usage FROM devices
 WHERE status='online' AND cpu_usage IS NOT NULL AND ram_usage IS NOT NULL AND disk_usage IS NOT NULL
 AND ` + a.deviceScopeSQL("devices.id") + ` ORDER BY cpu_usage DESC, hostname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h perfHost
		if rows.Scan(&h.ID, &h.Name, &h.CPU, &h.RAM, &h.Disk) != nil {
			continue
		}
		data.Choices = append(data.Choices, h)
		if id != 0 && h.ID != id {
			continue
		}
		if h.Peak() >= 85 {
			data.Problems = append(data.Problems, h)
		}
		data.Count++
		data.CPU += h.CPU
		data.RAM += h.RAM
		data.Disk += h.Disk
		if len(data.Top) < 6 {
			data.Top = append(data.Top, h)
		}
	}
	if rows.Err() != nil {
		return nil, rows.Err()
	}
	if data.Count > 0 {
		n := float64(data.Count)
		data.CPU /= n
		data.RAM /= n
		data.Disk /= n
	}
	sort.SliceStable(data.Problems, func(i, j int) bool { return data.Problems[i].Peak() > data.Problems[j].Peak() })
	return data, nil
}
