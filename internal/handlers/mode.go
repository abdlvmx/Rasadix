package handlers

import (
	"errors"
	"net/http"
	"sync"

	"rasadix/internal/auth"
)

type serverMode struct {
	sync.RWMutex
	dir  string
	stop func()
}

// Device-scoped handlers copy App. Drain readers before replacing the store,
// so neither a copied receiver nor an in-flight batch can use a closed DB.
func (a *App) modeHandler(mux *http.ServeMux) http.Handler {
	if a.mode == nil {
		return mux
	}
	mux.HandleFunc("POST /settings/mode", a.changeMode)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		if pattern == "POST /settings/mode" || pattern == "POST /setup" {
			a.mode.Lock()
			defer a.mode.Unlock()
		} else {
			a.mode.RLock()
			defer a.mode.RUnlock()
		}
		if a.mode.stop == nil && a.disabledRoute(w, r, pattern) {
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *App) changeMode(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(a.DB, r)
	if !u.IsAdmin() || a.Demo {
		http.Error(w, "Недостаточно прав", 403)
		return
	}
	target := r.PostFormValue("mode")
	if (target != "standard" && target != "siem") || r.PostFormValue("confirm") != "1" {
		http.Error(w, "Подтвердите смену режима", 400)
		return
	}
	previous := "standard"
	if a.mode != nil && a.mode.stop != nil {
		previous = "siem"
	}
	if err := a.switchMode(target); err != nil {
		http.Error(w, "Не удалось переключить режим. Проверьте конфигурацию и журнал сервера.", 503)
		return
	}
	auth.LogAction(a.DB, u.ID, "server_mode", target, previous+" → "+target)
	http.Redirect(w, r, "/settings#server-mode", 303)
}

var errNoMode = errors.New("режим недоступен")

// StartServerMode leaves a new installation idle until the administrator
// chooses a mode. A broken Syslog config must not block Standard setup.
func (a *App) StartServerMode(dir string) (func(), error) {
	return a.startEvents(dir, true)
}

// StartEvents initializes an already provisioned environment without a setup page.
func (a *App) StartEvents(dir string) (func(), error) { return a.startEvents(dir, false) }
