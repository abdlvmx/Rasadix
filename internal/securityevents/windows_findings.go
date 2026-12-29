//go:build !standard

package securityevents

import (
	"strings"

	"rasadix/internal/eventlog"
)

func windowsMatches(e Event, profile string) []ruleMatch {
	fields := e.Fields
	match := func(id, key, summary, severity string) ruleMatch {
		return ruleMatch{id, tokenHash(strings.ToLower(key)), summary, severity, 0}
	}
	switch e.EventID {
	case 4624, 4625:
		account := AccountName(e)
		var matches []ruleMatch
		if e.EventID == 4625 {
			// Preserve the key for open cards and samples from previous releases.
			matches = append(matches, match("failed_logons", account+"\x00"+fields["IpAddress"], DescribeEvent(e).Summary, "medium"))
		}
		ip := eventlog.WindowsLoginIP(fields["IpAddress"])
		if profile != eventlog.WindowsExtended || ip == "" || fields["TargetUserName"] == "" || fields["TargetUserName"] == "-" {
			return matches
		}
		// Do not correlate across a cleared log or a lost bookmark. A type 3
		// failure can precede a type 10 success, so the type is not part of the key.
		m := match("windows_logon_success", e.StreamID+"\x00"+account+"\x00"+ip, account+" · "+ip, "high")
		if e.EventID == 4624 {
			m.kind = accepted
		}
		return append(matches, m)
	case 1102, 104:
		channel := ClearedChannel(e)
		return []ruleMatch{match("log_cleared", channel, "Очищен канал: "+channel, "high")}
	case 7045:
		return []ruleMatch{match("service_installed", fields["ServiceName"], DescribeEvent(e).Summary, "info")}
	case 6008:
		return []ruleMatch{match("windows_shutdown", "6008", "System · 6008", "medium")}
	case 4720, 4740:
		id := "windows_user_created"
		if e.EventID == 4740 {
			id = "windows_locked"
		}
		key := fields["TargetSid"]
		if key == "" {
			key = AccountName(e)
		}
		return []ruleMatch{match(id, key, AccountName(e), "medium")}
	case 4728, 4732, 4756:
		return []ruleMatch{match("windows_group_added", fields["TargetSid"]+"\x00"+fields["MemberSid"], DescribeEvent(e).Summary, "high")}
	}
	return nil
}
