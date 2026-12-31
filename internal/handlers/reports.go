package handlers

import (
	"context"
	"log"
	"net/http"
	"time"

	"rasadix/internal/auth"
	"rasadix/internal/tz"
	"rasadix/internal/web"
)

type reportDevice struct {
	ID               int64
	Name, IP, Status string
	CPU, RAM, Disk   float64
	Changes          int
}
type reportDay struct {
	Date          string
	Count, Height int
}
type reportData struct {
	User                                     *auth.User
	Active, Generated, EndDate               string
	Days, Online, Offline, Changes, Previous int
	Devices                                  []reportDevice
	Timeline                                 []reportDay
}

func (a *App) ReportsPage(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(a.DB, r)
	if u == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	days := 14
	switch r.URL.Query().Get("days") {
	case "7":
		days = 7
	case "30":
		days = 30
	}
	d := reportData{User: u, Active: "reports", Days: days}
	w.Header().Set("Cache-Control", "no-store")
	if err := a.buildReport(r.Context(), time.Now().In(tz.Loc()), &d); err != nil {
		log.Printf("reports: %v", err)
		http.Error(w, "Не удалось получить данные отчёта", 503)
		return
	}
	if r.URL.Query().Get("format") == "xlsx" {
		data, err := reportWorkbook(&d)
		if err != nil {
			http.Error(w, "Не удалось создать файл", 500)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
		w.Header().Set("Content-Disposition", "attachment; filename=Rasadix-report.xlsx")
		w.Write(data)
		return
	}
	web.RenderPage(w, "reports", d)
}

func (a *App) buildReport(ctx context.Context, now time.Time, d *reportData) error {
	d.Generated = now.Format("02.01.2006 15:04 MST")
	d.EndDate = now.Format("02.01.2006")
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	start := today.AddDate(0, 0, 1-d.Days)
	indices := map[string]int{}
	for i := 0; i < d.Days; i++ {
		day := start.AddDate(0, 0, i)
		indices[day.Format(time.DateOnly)] = i
		d.Timeline = append(d.Timeline, reportDay{Date: day.Format("02.01.2006")})
	}
	// Keep devices without changes. SQL timestamps are UTC, calendar days use the server zone.
	rows, err := a.DB.QueryContext(ctx, `SELECT d.id,d.hostname,coalesce(d.ip_address,''),coalesce(d.status,''),
 coalesce(d.cpu_usage,0),coalesce(d.ram_usage,0),coalesce(d.disk_usage,0),coalesce(c.ts,'')
 FROM devices d LEFT JOIN device_changes c ON c.device_id=d.id AND c.ts BETWEEN ? AND ?
 WHERE `+a.deviceScopeSQL("d.id")+` ORDER BY d.id`, start.AddDate(0, 0, -d.Days).UTC().Format(time.DateTime), now.UTC().Format(time.DateTime))
	if err != nil {
		return err
	}
	defer rows.Close()
	peak := 1
	for rows.Next() {
		var item reportDevice
		var stamp string
		if err := rows.Scan(&item.ID, &item.Name, &item.IP, &item.Status, &item.CPU, &item.RAM, &item.Disk, &stamp); err != nil {
			return err
		}
		if len(d.Devices) == 0 || d.Devices[len(d.Devices)-1].ID != item.ID {
			switch item.Status {
			case "online":
				d.Online++
			case "offline":
				d.Offline++
			}
			item.Status = statusRU(item.Status)
			d.Devices = append(d.Devices, item)
		}
		if stamp == "" {
			continue
		}
		t, err := time.Parse(time.DateTime, stamp)
		if err != nil {
			return err
		}
		if t.Before(start) {
			d.Previous++
			continue
		}
		index := indices[t.In(now.Location()).Format(time.DateOnly)]
		d.Timeline[index].Count++
		peak = max(peak, d.Timeline[index].Count)
		d.Changes++
		d.Devices[len(d.Devices)-1].Changes++
	}
	for i := range d.Timeline {
		d.Timeline[i].Height = d.Timeline[i].Count * 100 / peak
	}
	return rows.Err()
}
