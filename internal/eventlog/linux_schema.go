//go:build securityevents

package eventlog

import (
	"net/netip"
	"regexp"
	"strings"
)

const (
	AuthOpen = 10001 + iota
	AuthClose
	AuthFailed
	SSHAccepted
	SSHFailed
	SSHInvalid
	SSHClosed
	SudoAllowed
	SudoDenied
	SudoFailed
	UnitStarting
	UnitStarted
	UnitStopping
	UnitStopped
	UnitFailed
	UnitWarning
	UnitError
	UnitReloaded
)

type LinuxEventSpec struct {
	Channel, Provider, Title string
	Fields                   map[string]bool
}

func spec(channel, provider, title, fields string) LinuxEventSpec {
	s := LinuxEventSpec{channel, provider, title, map[string]bool{}}
	for _, k := range strings.Fields(fields) {
		s.Fields[k] = true
	}
	return s
}

// IDs are specific to Rasadix, not Windows Event IDs or journald priorities.
var linuxSpecs = map[int]LinuxEventSpec{
	AuthOpen:     spec("Auth", "PAM", "Открыт сеанс", "User Service"),
	AuthClose:    spec("Auth", "PAM", "Закрыт сеанс", "User Service"),
	AuthFailed:   spec("Auth", "PAM", "Ошибка аутентификации", "User Service IpAddress"),
	SSHAccepted:  spec("SSH", "sshd", "Успешный вход по SSH", "User IpAddress Method"),
	SSHFailed:    spec("SSH", "sshd", "Отказ во входе по SSH", "User IpAddress Method"),
	SSHInvalid:   spec("SSH", "sshd", "Неизвестный пользователь SSH", "User IpAddress"),
	SSHClosed:    spec("SSH", "sshd", "Соединение SSH закрыто", "User IpAddress"),
	SudoAllowed:  spec("sudo", "sudo", "Вызов sudo разрешён", "User RunAs"),
	SudoDenied:   spec("sudo", "sudo", "Вызов sudo отклонён", "User RunAs"),
	SudoFailed:   spec("sudo", "sudo", "Ошибка аутентификации sudo", "User RunAs"),
	UnitStarting: spec("systemd", "systemd", "Служба запускается", "Unit Priority"),
	UnitStarted:  spec("systemd", "systemd", "Служба запущена", "Unit Priority"),
	UnitStopping: spec("systemd", "systemd", "Служба останавливается", "Unit Priority"),
	UnitStopped:  spec("systemd", "systemd", "Служба остановлена", "Unit Priority"),
	UnitFailed:   spec("systemd", "systemd", "Сбой службы", "Unit Priority"),
	UnitWarning:  spec("systemd", "journald", "Предупреждение службы", "Unit Priority"),
	UnitError:    spec("systemd", "journald", "Ошибка службы", "Unit Priority"),
	UnitReloaded: spec("systemd", "systemd", "Настройки службы перечитаны", "Unit Priority"),
}

func LinuxSpec(id int) (LinuxEventSpec, bool) { s, ok := linuxSpecs[id]; return s, ok }

var accountPattern = regexp.MustCompile(`^[\pL\pN_.@+$\\-]{1,96}$`)
var unitPattern = regexp.MustCompile(`^[a-zA-Z0-9_:@.\\-]{1,240}\.service$`)

func validLinuxField(k, v string) bool {
	switch k {
	case "User", "RunAs":
		return accountPattern.MatchString(v) && len(v) <= maxFieldBytes
	case "IpAddress":
		a, err := netip.ParseAddr(v)
		return err == nil && a.Zone() == ""
	case "Unit":
		return unitPattern.MatchString(v)
	case "Method":
		switch v {
		case "password", "publickey", "keyboard-interactive", "gssapi-with-mic", "hostbased", "none":
			return true
		}
	case "Service":
		switch v {
		case "login", "su", "su-l", "gdm-password", "lightdm", "sddm", "systemd-user", "polkit-1", "passwd", "sshd", "sudo", "sudo-i":
			return true
		}
	case "Priority":
		return len(v) == 1 && v[0] >= '0' && v[0] <= '7'
	}
	return false
}
func ValidLinuxFields(channel string, fields map[string]string) bool {
	if channel == "systemd" && fields["Unit"] == "" {
		return false
	}
	for k, v := range fields {
		if !validLinuxField(k, v) {
			return false
		}
	}
	return true
}
