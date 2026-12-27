//go:build linux || darwin

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"rasadix/internal/agentstatus"
	"rasadix/internal/hostservice"
	"rasadix/internal/installtxn"
	"rasadix/internal/wincon"
)

const agentServiceName = "rasadix-agent"

func startServiceLog() {}

func registerNativeFlags() func(string, string, bool, bool) (bool, error) {
	configure := flag.Bool("configure", false, "настроить агент без установки службы, код читается со стандартного ввода")
	status := flag.Bool("status", false, "показать состояние службы агента")
	restart := flag.Bool("restart", false, "перезапустить службу агента")
	wait := flag.String("wait-service", "", "проверить запуск агента после указанного времени UTC")
	return func(server, code string, transfer, keep bool) (bool, error) {
		switch {
		case *configure:
			return true, configureAgent(server, code, transfer, keep)
		case *wait != "":
			since, err := time.Parse(time.RFC3339Nano, *wait)
			if err != nil {
				return true, err
			}
			return true, agentstatus.Wait(exeDir(), serverURL, agentVersion, since, 22*time.Second)
		case *status:
			return true, manageAgent("status")
		case *restart:
			return true, manageAgent("restart")
		}
		return false, nil
	}
}

func configureAgent(server, code string, transfer, keep bool) error {
	dir := exeDir()
	if !filepath.IsAbs(dir) {
		return errors.New("RASADIX_AGENT_DIR должен быть абсолютным путём")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	_, st, err := readInstallIdentity(dir)
	if err != nil {
		return err
	}
	if code == "" && (st.DeviceID == 0 || transfer) {
		code, _ = wincon.AskSecret("Код регистрации: ")
	}
	plan, err := planAgentInstall(dir, "", server, strings.TrimSpace(code), transfer, keep, time.Now())
	if err != nil {
		return err
	}
	if err = checkInstallServer(plan.Config.ServerURL); err != nil {
		return err
	}
	return installtxn.Apply(plan.Files, installtxn.Hooks{})
}

func installAgent(server, code string, transfer, keep bool) error {
	if transfer || keep {
		return errors.New("для смены адреса остановите службу и выполните -configure в её каталоге данных от пользователя службы")
	}
	s, err := hostservice.New(true)
	if err != nil {
		return err
	}
	if server != "" {
		if _, err := installServerURL(server); err != nil {
			return err
		}
		if code == "" {
			code, _ = wincon.AskSecret("Код регистрации (Enter при обновлении): ")
		}
	}
	return s.Install(func(installed hostservice.Service) error {
		return installed.Child(code, "-configure", "-server="+server)
	})
}

func manageAgent(action string) error {
	s, err := hostservice.New(true)
	if err != nil {
		return err
	}
	if action == "status" {
		fmt.Println("Для проверки связи используйте -check с RASADIX_AGENT_DIR=" + s.Data)
	}
	return s.Manage(action)
}
func uninstallAgent() error { return manageAgent("uninstall") }

func setInstalledDataDir() {
	if os.Getenv("RASADIX_AGENT_DIR") != "" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if svc, err := hostservice.New(true); err == nil && exe == svc.Binary {
		os.Setenv("RASADIX_AGENT_DIR", svc.Data)
	}
}
