//go:build linux || darwin

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"rasadix/internal/config"
	"rasadix/internal/hostservice"
)

func nativeService(action string) error {
	s, err := hostservice.New(false)
	if err != nil {
		return err
	}
	if action == "install" {
		return s.Install(nil)
	}
	return s.Manage(action)
}

// Проверка выполняется от пользователя службы. Чужой процесс на том же
// порту или старый файл состояния не должны подтвердить запуск.
func verifyNativeServer(stamp string) error {
	since, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return err
	}
	dir := config.DataDir()
	path := filepath.Join(dir, "server_runtime.json")
	deadline := time.Now().Add(20 * time.Second)
	last := fmt.Errorf("нет новых данных о запуске")
	for time.Now().Before(deadline) {
		if st, err := os.Stat(path); err == nil && !st.ModTime().Before(since) {
			var address string
			address, last = probeRunningServer(dir)
			if last == nil {
				fmt.Println("Сервер готов:", address)
				return nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("сервер не подтвердил готовность: %w", last)
}

func setInstalledDataDir() {
	if os.Getenv("NETADMIN_DATA_DIR") != "" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if svc, err := hostservice.New(false); err == nil && exe == svc.Binary {
		os.Setenv("NETADMIN_DATA_DIR", svc.Data)
	}
}
