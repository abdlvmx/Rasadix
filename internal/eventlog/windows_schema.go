//go:build !standard

package eventlog

import (
	"net/netip"
	"regexp"
	"strings"
)

const WindowsExtended = "windows_extended"

// WindowsFields is shared by the native reader and the server. An expanded
// Security allowlist requires an explicit policy even on an updated agent.
func WindowsFields(channel, provider string, id int, extended bool) ([]string, bool) {
	var source string
	var names []string
	switch channel {
	case "System":
		switch id {
		case 7045:
			source = "Service Control Manager"
			names = []string{"ServiceName", "ServiceType", "StartType"}
		case 6005, 6006, 6008:
			source = "EventLog"
		case 104:
			source = "Microsoft-Windows-Eventlog"
			names = []string{"Channel"}
		}
	case "Security":
		source = "Microsoft-Windows-Security-Auditing"
		switch id {
		case 1102:
			source = "Microsoft-Windows-Eventlog"
		case 4625:
			names = []string{"TargetUserName", "TargetDomainName", "IpAddress", "LogonType", "Status", "SubStatus", "FailureReason"}
		default:
			if !extended {
				return nil, false
			}
			switch id {
			case 4624:
				names = []string{"TargetUserName", "TargetDomainName", "IpAddress", "LogonType"}
			case 4720:
				names = []string{"TargetUserName", "TargetDomainName", "TargetSid"}
			case 4740:
				// TargetDomainName in 4740 can be the caller computer, not the domain.
				names = []string{"TargetUserName", "TargetSid"}
			case 4728, 4732, 4756:
				names = []string{"TargetUserName", "TargetDomainName", "TargetSid", "MemberSid"}
			default:
				return nil, false
			}
		}
	}
	return names, source != "" && strings.EqualFold(provider, source)
}

// Use well-known identifiers, independent of OS language or renamed groups.
var adminDomainSID = regexp.MustCompile(`^S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-(512|518|519)$`)
var windowsSID = regexp.MustCompile(`^S-1-[0-9]{1,15}(-[0-9]{1,10}){1,15}$`)

func WindowsLoginIP(value string) string {
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" {
		return ""
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return ""
	}
	return ip.String()
}

// Ignore unrelated successful logins and changes to ordinary groups before
// enqueueing. Recheck the same conditions at the ingestion boundary.
func SelectedWindowsFields(id int, fields map[string]string) bool {
	name := strings.TrimSpace(fields["TargetUserName"])
	sid := fields["TargetSid"]
	switch id {
	case 4624:
		typ := fields["LogonType"]
		return (typ == "3" || typ == "10") && name != "" && name != "-" && WindowsLoginIP(fields["IpAddress"]) != ""
	case 4720, 4740:
		return name != "" && name != "-" && (sid == "" || windowsSID.MatchString(sid))
	case 4732, 4728, 4756:
		return (sid == "S-1-5-32-544" || adminDomainSID.MatchString(sid)) && windowsSID.MatchString(fields["MemberSid"])
	}
	return true
}
