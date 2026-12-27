package hostservice

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const systemctl = "/usr/bin/systemctl"

func layout(name string) (Service, error) {
	return Service{Name: name, Binary: "/usr/local/lib/rasadix/" + name, Unit: "/etc/systemd/system/" + name + ".service", Data: "/var/lib/" + name}, nil
}

func (s Service) definition() ([]byte, error) {
	var env []string
	for k, v := range s.env() {
		env = append(env, "Environment="+k+"="+v+"\n")
	}
	sort.Strings(env)
	unit := fmt.Sprintf(`[Unit]
Description=%s
After=network.target

[Service]
Type=simple
User=%s
WorkingDirectory=%s
ExecStart=%s
%sUMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=%s
Restart=on-failure
RestartSec=10
TimeoutStopSec=45

[Install]
WantedBy=multi-user.target
`, s.Name, s.Name, s.Data, s.Binary, strings.Join(env, ""), s.Data)
	return []byte(unit), nil
}

func (s Service) manageAllowed() error {
	if os.Geteuid() != 0 {
		return errors.New("для управления systemd запустите команду через sudo")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("systemd не запущен. Для контейнера используйте запуск без -install")
	}
	return nil
}

func (s *Service) prepare() error {
	if err := s.manageAllowed(); err != nil {
		return err
	}
	u, err := user.Lookup(s.Name)
	var missing user.UnknownUserError
	if errors.As(err, &missing) {
		if _, err = command("/usr/sbin/useradd", "--system", "--user-group", "--home-dir", s.Data, "--no-create-home", "--shell", "/usr/sbin/nologin", s.Name); err != nil {
			return err
		}
		u, err = user.Lookup(s.Name)
	}
	if err != nil {
		return err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil || uid == 0 || u.HomeDir != s.Data {
		return fmt.Errorf("проверьте системную учётную запись %s", s.Name)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil || gid == 0 {
		return errors.New("нужна отдельная группа службы")
	}
	s.uid, s.gid = uint32(uid), uint32(gid)
	if err := prepareDirs(*s); err != nil {
		return err
	}
	return os.Chown(s.Data, int(uid), int(gid))
}

func (s Service) credentials(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: s.uid, Gid: s.gid}}
}
func (s Service) active() bool {
	_, err := command(systemctl, "is-active", "--quiet", s.Name+".service")
	return err == nil
}
func (s Service) reload() error { _, err := command(systemctl, "daemon-reload"); return err }
func (s Service) start() error {
	if err := s.reload(); err != nil {
		return err
	}
	_, err := command(systemctl, "enable", "--now", s.Name+".service")
	return err
}
func (s Service) stop() error {
	_, err := command(systemctl, "disable", "--now", s.Name+".service")
	return err
}

func (s Service) loaded() bool { return s.active() }
