package handlers

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"sync"

	"github.com/shirou/gopsutil/v3/mem"
	"rasadix/internal/auth"
	"rasadix/internal/backup"
	"rasadix/internal/capacity"
	"rasadix/internal/config"
	"rasadix/internal/maintenance"
	"rasadix/internal/version"
)

type releaseFeedback struct{ Note, Candidate string }
type maintenancePanel struct {
	releaseFeedback
	System, Pending         string
	Low, Configured, Active bool
	Snapshots               []string
}

func resources() (string, bool) {
	free, err := capacity.Free(config.DataDir())
	text := fmt.Sprintf("%s/%s · CPU %d", runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0))
	if ram, e := mem.VirtualMemory(); e == nil {
		text += fmt.Sprintf(" · ОЗУ %.1f ГиБ", float64(ram.Total)/(1<<30))
	}
	if err != nil {
		return text + " · Диск недоступен", true
	}
	return text + fmt.Sprintf(" · Свободно %.1f ГиБ", float64(free)/(1<<30)), free < capacity.Reserve
}
func panel(r *http.Request) maintenancePanel {
	dir := config.DataDir()
	sys, low := resources()
	feedback, _ := r.Context().Value(releaseFeedback{}).(releaseFeedback)
	return maintenancePanel{releaseFeedback: feedback, System: sys, Low: low, Configured: maintenance.Configured(), Active: maintenance.Active(dir), Pending: maintenance.Pending(dir), Snapshots: backup.Snapshots(dir)}
}

var maintenanceMu sync.Mutex

func (a *App) Maintenance(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(a.DB, r)
	if !u.IsAdmin() || a.Demo {
		http.Error(w, "Недостаточно прав", 403)
		return
	}
	op := r.PostFormValue("operation")
	if !maintenanceMu.TryLock() {
		http.Error(w, "Операция уже выполняется", 409)
		return
	}
	defer maintenanceMu.Unlock()
	var f releaseFeedback
	dir := config.DataDir()
	switch op {
	case "latest":
		v, err := maintenance.Latest(r.Context())
		if err != nil {
			f.Note = "GitHub недоступен. Повторите проверку позже."
		} else {
			f.Note = "Последний стабильный выпуск на GitHub · " + v
			if n, ok := maintenance.Compare(v, version.Value); ok && n > 0 {
				f.Note += " · доступно обновление"
			}
		}
	case "verify":
		if err := backup.CheckSnapshot(dir, r.PostFormValue("name")); err != nil {
			f.Note = "Снимок не прошёл проверку. Проверьте файлы, ключи и контрольные суммы."
		} else {
			f.Note = "Снимок проверен · " + r.PostFormValue("name")
		}
	case "inspect":
		v, err := maintenance.Candidate(r.Context())
		if err != nil {
			f.Note = err.Error()
		} else {
			f.Candidate = v
			f.Note = "Редакция и SHA-256 проверены"
		}
	default:
		if r.PostFormValue("confirm") != "yes" {
			http.Error(w, "Требуется подтверждение", 400)
			return
		}
		name := r.PostFormValue("name")
		var err error
		if op == "cancel" {
			err = maintenance.Cancel(dir)
		} else {
			err = maintenance.Schedule(r.Context(), dir, op, name)
		}
		if err != nil {
			settingsError(w, r, "Операция не назначена. Проверьте снимок, версию и отложенные операции.")
			return
		}
		auth.LogAction(a.DB, u.ID, "maintenance_"+op, "server", maintenance.Pending(dir))
		http.Redirect(w, r, "/settings#settings-maintenance", 303)
		return
	}
	a.SettingsPage(w, r.WithContext(context.WithValue(r.Context(), releaseFeedback{}, f)))
}
