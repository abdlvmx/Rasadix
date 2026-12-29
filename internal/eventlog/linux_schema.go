//go:build !standard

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
	AccountCreated
	PrivilegedGroupAdded
	SSHConfigChanged
	SystemFileChanged
	AgentStopping
	AgentSilent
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
	AccountCreated:       spec("Accounts", "Rasadix", "Создана локальная учётная запись", "User"),
	PrivilegedGroupAdded: spec("Accounts", "Rasadix", "Добавлен участник привилегированной группы", "User Group"),
	SSHConfigChanged:     spec("SSHConfig", "Rasadix", "Изменена конфигурация сервера SSH", "Path Change"),
	SystemFileChanged:    spec("SystemFiles", "Rasadix", "Изменён системный файл", "Path Change"),
	AgentStopping:        spec("Agent", "Rasadix Server", "Агент сообщил об остановке", "LastContact"),
	AgentSilent:          spec("Agent", "Rasadix Server", "Пропала связь с агентом Events", "LastContact"),
	AuthOpen:             spec("Auth", "PAM", "Открыт сеанс", "User Service"),
	AuthClose:            spec("Auth", "PAM", "Закрыт сеанс", "User Service"),
	AuthFailed:           spec("Auth", "PAM", "Ошибка аутентификации", "User Service IpAddress"),
	SSHAccepted:          spec("SSH", "sshd", "Успешный вход по SSH", "User IpAddress Method"),
	SSHFailed:            spec("SSH", "sshd", "Отказ во входе по SSH", "User IpAddress Method"),
	SSHInvalid:           spec("SSH", "sshd", "Неизвестный пользователь SSH", "User IpAddress"),
	SSHClosed:            spec("SSH", "sshd", "Соединение SSH закрыто", "User IpAddress"),
	SudoAllowed:          spec("sudo", "sudo", "Вызов sudo разрешён", "User RunAs"),
	SudoDenied:           spec("sudo", "sudo", "Вызов sudo отклонён", "User RunAs"),
	SudoFailed:           spec("sudo", "sudo", "Ошибка аутентификации sudo", "User RunAs"),
	UnitStarting:         spec("systemd", "systemd", "Служба запускается", "Unit Priority"),
	UnitStarted:          spec("systemd", "systemd", "Служба запущена", "Unit Priority"),
	UnitStopping:         spec("systemd", "systemd", "Служба останавливается", "Unit Priority"),
	UnitStopped:          spec("systemd", "systemd", "Служба остановлена", "Unit Priority"),
	UnitFailed:           spec("systemd", "systemd", "Сбой службы", "Unit Priority"),
	UnitWarning:          spec("systemd", "journald", "Предупреждение службы", "Unit Priority"),
	UnitError:            spec("systemd", "journald", "Ошибка службы", "Unit Priority"),
	UnitReloaded:         spec("systemd", "systemd", "Настройки службы перечитаны", "Unit Priority"),
}

func LinuxSpec(id int) (LinuxEventSpec, bool) { s, ok := linuxSpecs[id]; return s, ok }

var accountPattern = regexp.MustCompile(`^[\pL\pN_.@+$\\-]{1,96}$`)
var unitPattern = regexp.MustCompile(`^[a-zA-Z0-9_:@.\\-]{1,240}\.service$`)

func validLinuxField(k, v string) bool {
	switch k {
	case "Group":
		return privilegedGroup(v)
	case "Path":
		return fileChannel(v) != ""
	case "Change":
		return v == "created" || v == "modified" || v == "removed"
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
	switch channel {
	case "Agent":
		return false // only the server can produce lifecycle evidence
	case "Accounts":
		if fields["User"] == "" {
			return false
		}
	case "SystemFiles", "SSHConfig":
		if fields["Change"] == "" || fileChannel(fields["Path"]) != channel {
			return false
		}
	}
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

// Both sides use this fixed list. A policy cannot specify paths, group names
// or expressions for the agent to read.
func privilegedGroup(name string) bool {
	switch name {
	case "root", "sudo", "wheel", "admin", "docker", "lxd", "disk", "libvirt":
		return true
	}
	return false
}

var fixedFiles = map[string][]string{
	"SSHConfig":   {"/etc/ssh/sshd_config"},
	"SystemFiles": {"/etc/hosts", "/etc/sudoers", "/etc/crontab", "/etc/ld.so.preload", "/etc/pam.d/sudo", "/etc/pam.d/sshd", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth"},
}
var configDirs = map[string][]string{
	"SSHConfig":   {"/etc/ssh/sshd_config.d/"},
	"SystemFiles": {"/etc/sudoers.d/", "/etc/cron.d/"},
}
var configName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}$`)

func fileChannel(path string) string {
	for channel, files := range fixedFiles {
		for _, f := range files {
			if f == path {
				return channel
			}
		}
		for _, dir := range configDirs[channel] {
			name, ok := strings.CutPrefix(path, dir)
			if !ok || !configName.MatchString(name) {
				continue
			}
			if (channel == "SSHConfig" && strings.HasSuffix(name, ".conf")) || (channel == "SystemFiles" && !strings.Contains(name, ".")) {
				return channel
			}
		}
	}
	return ""
}
