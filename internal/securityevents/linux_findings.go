//go:build !standard

package securityevents

import (
	"rasadix/internal/eventlog"
	"slices"
	"strings"
)

func normalizeUnits(value string) (string, error) {
	units := strings.Fields(strings.ReplaceAll(value, ",", " "))
	if len(units) == 0 || len(units) > 64 || len(value) > 4096 {
		return "", ErrInvalid
	}
	for _, u := range units {
		if !eventlog.ValidLinuxFields("systemd", map[string]string{"Unit": u}) {
			return "", ErrInvalid
		}
	}
	return strings.Join(units, " "), nil
}

func eventMatches(e Event, rules map[string]Rule, profile string) []ruleMatch {
	if e.Channel == "System" || e.Channel == "Security" {
		return windowsMatches(e, profile)
	}
	user := e.Fields["User"]
	switch e.EventID {
	case eventlog.AccountCreated:
		return []ruleMatch{{"linux_user_created", tokenHash(user), "Пользователь · " + user, "medium", 0}}
	case eventlog.PrivilegedGroupAdded:
		group := e.Fields["Group"]
		return []ruleMatch{{"linux_group_added", tokenHash(user + "\x00" + group), user + " → " + group, "high", 0}}
	case eventlog.SSHConfigChanged, eventlog.SystemFileChanged:
		rule := "linux_system_file"
		if e.EventID == eventlog.SSHConfigChanged {
			rule = "linux_ssh_config"
		}
		return []ruleMatch{{rule, tokenHash(e.Fields["Path"]), e.Fields["Path"], "high", 0}}
	case eventlog.AgentStopping, eventlog.AgentSilent:
		id := "linux_agent"
		if profile == eventlog.WindowsExtended {
			id = "windows_agent"
		}
		return []ruleMatch{{id, tokenHash(e.StreamID), DescribeEvent(e).Title, "high", 0}}
	case eventlog.SSHFailed, eventlog.SSHAccepted:
		ip := normalizedIP(e.Fields["IpAddress"])
		if user == "" || ip == "" {
			return nil
		}
		key := tokenHash(user + "\x00" + ip)
		summary := user + " · " + ip
		m := ruleMatch{"linux_ssh_success", key, summary, "high", 0}
		if e.EventID == eventlog.SSHAccepted {
			m.kind = accepted
			return []ruleMatch{m}
		}
		return []ruleMatch{m, {"linux_ssh_failures", key, summary, "medium", 0}}
	case eventlog.SudoFailed, eventlog.SudoDenied:
		if user != "" {
			return []ruleMatch{{"linux_sudo", tokenHash(user), "sudo · " + user, "medium", 0}}
		}
	case eventlog.UnitFailed, eventlog.UnitStopping, eventlog.UnitStopped, eventlog.UnitStarted:
		unit := e.Fields["Unit"]
		if !slices.Contains(strings.Fields(rules["linux_service"].Units), unit) {
			return nil
		}
		m := ruleMatch{"linux_service", tokenHash(unit), unit, "high", 0}
		if e.EventID == eventlog.UnitStarted {
			m.kind = started
		}
		if e.EventID == eventlog.UnitStopping {
			m.kind = marker
		}
		if e.EventID == eventlog.UnitStopped {
			m.kind = stopped
		}
		return []ruleMatch{m}

	}
	return nil
}
