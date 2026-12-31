//go:build !standard

package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"rasadix/internal/config"
	"rasadix/internal/notify"
	"rasadix/internal/securityevents"
)

type eventsStore = *securityevents.Store

func (a *App) openEvents(dir string) (func(), error) {
	if err := migrateConnectors(); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "security-events.db")
	work, finish := context.WithTimeout(context.Background(), 2*time.Minute)
	saved, err := securityevents.ApplyRestore(work, path)
	finish()
	if err != nil {
		return nil, err
	}
	if saved != "" {
		log.Printf("Events восстановлен; прежняя база: %s; сбор выключен", saved)
	}
	store, err := securityevents.Open(path)
	if err != nil {
		return nil, err
	}
	var stopSyslog = func() {}
	if !a.Demo {
		stopSyslog, err = store.StartSyslog(os.Getenv("RASADIX_SYSLOG_CONFIG"))
		if err != nil {
			store.Close()
			return nil, err
		}
	}
	a.Events = store
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	if !a.Demo {
		workers.Go(func() {
			if err := store.SampleVolume(ctx); err != nil {
				log.Print("SIEM: нет замера хранилища")
			}
			ticker := time.NewTicker(10 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := store.SampleVolume(ctx); err != nil {
						log.Print("SIEM: нет замера хранилища")
					}
					if err := a.branchReport(ctx, nil, true); err != nil && ctx.Err() == nil {
						log.Print("SIEM: ошибка отчёта по филиалам")
					}
					if err := a.trackFleet(ctx); err != nil && ctx.Err() == nil {
						log.Print("SIEM: ошибка учёта исправлений")
					}

				}
			}
		})
		workers.Go(func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			var next time.Time
			for ctx.Err() == nil {
				c, err := loadConnectors()
				if err == nil && !c.Priorities {
					store.SetPriorities(nil)
					next = time.Time{}
				}
				if err == nil && c.Priorities && time.Now().After(next) {
					next = time.Now().Add(time.Hour)
					data, e := priorityData(ctx, automationClient)
					if e == nil {
						if current, e := loadConnectors(); e == nil && current.Priorities {
							store.SetPriorities(data)
							next = time.Now().Add(24 * time.Hour)
						}
					} else if ctx.Err() == nil {
						log.Print("SIEM: обновление KEV/EPSS не выполнено")
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		})
		workers.Go(func() { store.RunMirror(ctx, automationClient, mirrorEnabled) })
		workers.Go(func() { a.automationLoop(ctx, true) })
		workers.Go(func() { a.automationLoop(ctx, false) })
		workers.Go(func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for ctx.Err() == nil {
				started := time.Now()
				if err := store.Correlate(ctx); err != nil && ctx.Err() == nil {
					log.Printf("Корреляция SIEM: %v", err)
				}
				if time.Since(started) > 10*time.Second {
					log.Printf("Задержка корреляции SIEM: %v", time.Since(started))
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		})
		workers.Go(func() {
			ticker := time.NewTicker(10 * time.Minute)
			defer ticker.Stop()
			started := time.Now()
			watchdog := time.NewTicker(30 * time.Second)
			defer watchdog.Stop()
			actions := time.NewTicker(5 * time.Second)
			defer actions.Stop()
			a.eventsBackupTick(ctx, dir)
			for {
				if ctx.Err() != nil {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					a.eventsBackupTick(ctx, dir)
				case <-watchdog.C:
					if err := a.checkEventsAgents(ctx, started); err != nil && ctx.Err() == nil {
						log.Printf("связь с агентами Events: %v", err)
					}
				case <-actions.C:
					if err := a.processIncidentActions(ctx, notify.Incident); err != nil && ctx.Err() == nil {
						log.Printf("заявки Events: %v", err)
					}
				}
			}
		})
	}
	var once sync.Once
	return func() { once.Do(func() { cancel(); stopSyslog(); workers.Wait(); store.Close() }) }, nil
}

func (a *App) eventsBackupTick(ctx context.Context, dataDir string) {
	cfg := config.Load()
	if cfg.BackupIntervalHours <= 0 {
		return
	}
	dir := eventsBackupDirectory(dataDir, cfg)
	list, err := securityevents.ListBackups(dir)
	if err != nil {
		log.Printf("копии Events: %v", err)
		return
	}
	if len(list) > 0 && time.Since(list[0].Created) < time.Duration(cfg.BackupIntervalHours)*time.Hour {
		return
	}
	work, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	info, err := a.Events.CreateBackup(work, dir, cfg.BackupKeep)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("резервная копия Events: %v", err)
		}
		return
	}
	log.Printf("резервная копия Events проверена: %s", info.Name)
}

func (a *App) checkEventsAgents(ctx context.Context, started time.Time) error {
	ids, err := a.Events.SilentAgents(ctx, started)
	if err != nil {
		return err
	}
	for _, id := range ids {
		var token, platform string
		err = a.DB.QueryRowContext(ctx, `SELECT agent_token,lower(trim(COALESCE(os_type,''))) FROM devices WHERE id=? AND COALESCE(agent_token,'')<>''`, id).Scan(&token, &platform)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if (eventsDevice{OS: platform}).windows() {
			platform = "windows"
		}
		if err = a.Events.ConfirmAgentSilence(ctx, started, id, token, platform); err != nil {
			return err
		}
	}
	return nil
}
