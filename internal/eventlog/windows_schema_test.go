//go:build !standard

package eventlog

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsExtendedSelectionAndPrivacy(t *testing.T) {
	const base = `<Data Name="TargetUserName">alex</Data><Data Name="TargetDomainName">OFFICE</Data>`
	const login = `<Data Name="IpAddress">::ffff:192.0.2.1</Data><Data Name="LogonType">10</Data>`
	const group = `<Data Name="MemberSid">S-1-5-21-3-4-5-1000</Data><Data Name="TargetSid">S-1-5-32-544</Data>`
	for _, tc := range []struct {
		id   int
		data string
		want bool
	}{
		{4624, login, true}, {4624, strings.Replace(login, ">10<", ">3<", 1), true}, {4624, strings.Replace(login, ">10<", ">5<", 1), false}, {4624, strings.Replace(login, "192.0.2.1", "127.0.0.1", 1), false},
		{4624, "", false}, {4720, "", true}, {4740, "", true}, {4732, group, true},
		{4728, strings.Replace(group, "32-544", "21-1-2-3-512", 1), true},
		{4756, strings.Replace(group, "32-544", "21-1-2-3-519", 1), true},
		{4756, strings.Replace(group, "32-544", "21-1-2-3-518", 1), true},
		{4732, strings.Replace(group, "544", "545", 1), false},
		{4732, strings.Replace(group, "32-544", "32-512", 1), false},
		{4732, strings.Replace(group, "MemberSid", "MemberName", 1), false},
		{4688, group, false},
	} {
		data := "<EventData>" + base + tc.data + `<Data Name="SubjectUserName">PRIVATE</Data><Data Name="MemberName">PRIVATE</Data><Data Name="ProcessName">PRIVATE</Data><Data Name="Password">PRIVATE</Data><Data Name="CommandLine">PRIVATE</Data></EventData>`
		for _, provider := range []string{"Microsoft-Windows-Security-Auditing", "Other"} {
			raw := eventXML("Security", provider, tc.id, data)
			for _, extended := range []bool{false, true} {
				fp, e, err := parseWindowsEvent(raw, "Security", strings.Repeat("a", 32), extended)
				want := tc.want && extended && provider != "Other"
				if err != nil || fp.RecordID != 123 || (e != nil) != want {
					t.Fatalf("%d %v %v %v", tc.id, extended, e, err)
				}
				if e != nil {
					enc, _ := json.Marshal(e)
					if strings.Contains(string(enc), "PRIVATE") || tc.id == 4740 && e.Fields["TargetDomainName"] != "" {
						t.Fatal(string(enc))
					}
				}
			}
		}
	}
	if !SupportsProfile("windows", WindowsExtended) || SupportsProfile("linux", WindowsExtended) || len(Channels(WindowsExtended)) != 2 {
		t.Fatal("incorrect platform profile")
	}
}
