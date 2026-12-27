package hostservice

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"howett.net/plist"
)

const launchctl = "/bin/launchctl"

func layout(name string) (Service, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Service{}, err
	}
	root := filepath.Join(home, "Library", "Application Support", "Rasadix")
	return Service{Name: name, Binary: filepath.Join(root, "bin", name), Unit: filepath.Join(home, "Library/LaunchAgents", "io.rasadix."+name+".plist"), Data: filepath.Join(root, name), domain: fmt.Sprintf("gui/%d", os.Getuid())}, nil
}

func (s Service) definition() ([]byte, error) {
	return plist.Marshal(map[string]any{
		"Label": "io.rasadix." + s.Name, "ProgramArguments": []string{s.Binary},
		"WorkingDirectory": s.Data, "EnvironmentVariables": s.env(),
		"RunAtLoad": true, "KeepAlive": map[string]bool{"SuccessfulExit": false},
		"ThrottleInterval": 10, "Umask": 63,
	}, plist.XMLFormat)
}
func (s Service) manageAllowed() error {
	if os.Geteuid() == 0 {
		return errors.New("установите LaunchAgent из учётной записи пользователя без sudo")
	}
	return nil
}
func (s *Service) prepare() error {
	if err := s.manageAllowed(); err != nil {
		return err
	}
	return prepareDirs(*s)
}
func (s Service) credentials(cmd *exec.Cmd) {}
func (s Service) target() string            { return s.domain + "/io.rasadix." + s.Name }
func (s Service) loaded() bool              { _, err := command(launchctl, "print", s.target()); return err == nil }
func (s Service) reload() error             { return nil }
func (s Service) start() error {
	_, err := command(launchctl, "bootstrap", s.domain, s.Unit)
	return err
}
func (s Service) stop() error {
	if !s.loaded() {
		return nil
	}
	_, err := command(launchctl, "bootout", s.target())
	return err
}

func (s Service) active() bool {
	output, err := command(launchctl, "print", s.target())
	return err == nil && strings.Contains(output, "state = running")
}
