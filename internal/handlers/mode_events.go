//go:build !standard

package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"rasadix/internal/edition"
)

func (a *App) startEvents(dir string, waitForSetup bool) (func(), error) {
	a.mode = &serverMode{dir: dir}
	if _, err := a.DB.Exec("CREATE TABLE IF NOT EXISTS server_mode(id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL CHECK(mode IN ('standard','siem')))"); err != nil {
		return nil, err
	}
	var existing bool
	if err := a.DB.QueryRow("SELECT EXISTS(SELECT 1 FROM users)").Scan(&existing); err != nil {
		return nil, err
	}
	if waitForSetup && !existing && !a.Demo {
		return a.stopEvents, nil
	}
	var target string
	err := a.DB.QueryRow("SELECT mode FROM server_mode WHERE id=1").Scan(&target)
	if errors.Is(err, sql.ErrNoRows) {
		target = "siem"
		if _, err = os.Stat(filepath.Join(dir, "security-events.db")); existing && !a.Demo && os.IsNotExist(err) {
			target = "standard"
		} else if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err = a.switchMode(target); err != nil {
		return nil, err
	}
	return a.stopEvents, nil
}

func (a *App) stopEvents() {
	a.mode.Lock()
	defer a.mode.Unlock()
	if a.mode.stop != nil {
		a.mode.stop()
		a.mode.stop = nil
		a.Events = nil
	}
	edition.SetStandard(false)
}

func (a *App) switchMode(target string) error {
	if a.mode == nil {
		return errNoMode
	}
	if target == "standard" && a.Events != nil {
		if err := a.Events.PauseCollection(context.Background()); err != nil {
			return err
		}
	}
	start := target == "siem" && a.mode.stop == nil
	if start {
		stop, err := a.openEvents(a.mode.dir)
		if err != nil {
			log.Printf("SIEM: %v", err)
			return err
		}
		a.mode.stop = stop
	}
	if _, err := a.DB.Exec("INSERT INTO server_mode(id,mode) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET mode=excluded.mode", target); err != nil {
		if start {
			a.mode.stop()
			a.mode.stop = nil
			a.Events = nil
		}
		return err
	}
	if target == "standard" && a.mode.stop != nil {
		a.mode.stop()
		a.mode.stop = nil
		a.Events = nil
	}
	edition.SetStandard(target == "standard")
	return nil
}

func (a *App) disabledRoute(w http.ResponseWriter, r *http.Request, pattern string) bool {
	if strings.Contains(pattern, " /events") || strings.Contains(pattern, " /api/agent-events/") {
		http.NotFound(w, r)
		return true
	}
	return false
}
