//go:build linux || darwin

// Package hostservice installs either Rasadix executable under the native
// service manager. Executables, state and credentials are kept separate.
package hostservice

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"rasadix/internal/installtxn"
)

type Service struct {
	Name, Binary, Data, Unit string
	domain                   string
	uid, gid                 uint32
}

func New(agent bool) (Service, error) {
	name := "rasadix-server"
	if agent {
		name = "rasadix-agent"
	}
	return layout(name)
}

func (s Service) env() map[string]string {
	env := map[string]string{"RASADIX_SERVICE": "1", "NETADMIN_NO_BROWSER": "1", "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"}
	if s.Name == "rasadix-server" {
		env["NETADMIN_DATA_DIR"] = s.Data
	} else {
		env["RASADIX_AGENT_DIR"] = s.Data
	}
	return env
}

func command(path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w %s", path, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// Child runs configuration and readiness checks as the service user, never
// parsing files in the agent's writable directory with the installer's rights.
func (s Service) Child(input string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Binary, args...)
	cmd.Dir = s.Data
	cmd.Stdin = strings.NewReader(input + "\n")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.Env = []string{"HOME=" + s.Data}
	for k, v := range s.env() {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	s.credentials(cmd)
	return cmd.Run()
}

func (s Service) Install(configure func(Service) error) error {
	if err := s.prepare(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	unit, err := s.definition()
	if err != nil {
		return err
	}
	files := []installtxn.File{{Path: s.Binary, Source: exe, Mode: 0755}, {Path: s.Unit, Data: unit, Mode: 0644}}
	var old, active, started bool
	var since string
	err = installtxn.Apply(files, installtxn.Hooks{
		Stop: func() error {
			if !started {
				_, err := os.Stat(s.Unit)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				old = err == nil
				active = s.loaded()
				if !active {
					return nil
				}
			}
			return s.stop()
		},
		Start: func() error {
			if configure != nil {
				if err := configure(s); err != nil {
					return err
				}
			}
			since = time.Now().UTC().Format(time.RFC3339Nano)
			started = true
			return s.start()
		},
		Verify: func() error { return s.Child("", "-wait-service="+since) },
		Recover: func() error {
			if old && active {
				return s.start()
			}
			return s.reload()
		},
	})
	if err == nil {
		fmt.Printf("Служба %s запущена. Данные: %s\n", s.Name, s.Data)
	}
	return err
}

func (s Service) Manage(action string) error {
	if action == "status" {
		fmt.Printf("Служба: %s\nПрограмма: %s\nДанные: %s\n", s.Name, s.Binary, s.Data)
		if !s.active() {
			return errors.New("служба не запущена")
		}
		fmt.Println("Служба работает")
		return nil
	}
	if action != "uninstall" && action != "restart" {
		return errors.New("неизвестное действие")
	}
	if err := s.manageAllowed(); err != nil {
		return err
	}
	if _, err := os.Stat(s.Unit); err != nil {
		return err
	}
	if err := s.stop(); err != nil {
		return err
	}
	if action == "restart" {
		return s.start()
	}
	if err := os.Remove(s.Unit); err != nil {
		return err
	}
	if err := s.reload(); err != nil {
		return err
	}
	if err := os.Remove(s.Binary); err != nil && !os.IsNotExist(err) {
		return err
	}
	fmt.Println("Служба удалена. Данные сохранены:", s.Data)
	return nil
}

func prepareDirs(s Service) error {
	for _, path := range []string{filepath.Dir(s.Binary), filepath.Dir(s.Unit), s.Data} {
		if err := os.MkdirAll(path, 0755); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("ожидался каталог: %s", path)
		}
	}
	return os.Chmod(s.Data, 0700)
}
