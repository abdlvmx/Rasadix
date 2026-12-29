//go:build !standard

package securityevents

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"rasadix/internal/eventlog"
)

func TestWindowsLogonCorrelation(t *testing.T) {
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour)
	for _, tc := range []struct {
		change string
		want   bool
	}{
		{"late", true}, {"same millisecond", false}, {"expired", false}, {"different domain", false}, {"different IP", false}, {"different host", false}, {"different stream", false}, {"intervening success", false}, {"except IP", false}, {"except account", false},
	} {
		t.Run(tc.change, func(t *testing.T) {
			s := openTestStore(t)
			p := enabledStorePolicy(t, s, 1, eventlog.WindowsExtended)
			success := failedEvent(9, base.Add(6*time.Second), "::ffff:192.0.2.1")
			success.EventID = 4624
			success.Fields["TargetUserName"] = "Alice"
			target, policy := int64(1), p
			switch tc.change {
			case "same millisecond":
				success.TimeUTC = base.Add(5*time.Second + time.Microsecond)
			case "expired":
				success.TimeUTC = base.Add(6 * time.Minute)
			case "different domain":
				success.Fields["TargetDomainName"] = "Other"
			case "different stream":
				success.StreamID = strings.Repeat("b", 32)
			case "different IP":
				success.Fields["IpAddress"] = "192.0.2.2"
			case "different host":
				target = 2
				policy = enabledStorePolicy(t, s, 2, eventlog.WindowsExtended)
			case "intervening success":
				other := success
				other.RecordID = 8
				other.TimeUTC = base.Add(4 * time.Second)
				acceptFindingEvents(t, s, p, 1, 8, other)
			case "except IP", "except account":
				scope, value := "ip", "192.0.2.1"
				if tc.change == "except account" {
					scope, value = "account", "org\\ALICE"
				}
				if err := s.AddException(ctx, Exception{DeviceID: 1, RuleID: "windows_logon_success", Scope: scope, Value: value, Reason: "maintenance", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
			acceptFindingEvents(t, s, policy, target, 9, success)
			for i := 1; i <= 5; i++ {
				f := failedEvent(uint64(i), base.Add(time.Duration(i)*time.Second), "192.0.2.1")
				f.Fields["LogonType"] = "3"
				acceptFindingEvents(t, s, p, 1, int64(i), f)
			}
			findings, err := s.Findings(ctx, FindingFilter{RuleID: "windows_logon_success"})
			if err != nil || len(findings) > 1 || (len(findings) == 1) != tc.want {
				t.Fatal(findings, err)
			}
			if tc.want {
				card, err := s.Finding(ctx, findings[0].ID)
				if err != nil || len(card.Evidence) != 6 || card.Severity != "high" || card.EventCount != 6 {
					t.Fatal(card, err)
				}
				_, list, err := s.IncidentSnapshot(ctx, []int64{1}, 0)
				if err != nil || len(list) != 2 || list[0].Source != "192.0.2.1" || list[1].Source != "192.0.2.1" {
					t.Fatal(list, err)
				}
			}
		})
	}
}

func TestWindowsConsentFieldValidationAndExceptions(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	p := enabledStorePolicy(t, s, 1, "security")
	e := failedEvent(1, now, "192.0.2.1")
	e.EventID = 4624
	submit := func(ev Event) error {
		return s.AcceptBatch(ctx, 1, "personal-token", Batch{ID: strings.Repeat("a", 32), Generation: p.Generation, Events: []Event{ev}})
	}
	if !errors.Is(submit(e), ErrInvalid) {
		t.Fatal("legacy profile accepted a successful logon")
	}
	p = enabledStorePolicy(t, s, 1, eventlog.WindowsExtended)
	e.Fields["CommandLine"] = "private"
	if !errors.Is(submit(e), ErrInvalid) {
		t.Fatal("unexpected field accepted")
	}
	delete(e.Fields, "CommandLine")
	e.Fields["LogonType"] = "5"
	if !errors.Is(submit(e), ErrInvalid) {
		t.Fatal("service logon accepted")
	}
	e.EventID = 4732
	e.Fields = map[string]string{"TargetUserName": "Administrators", "TargetSid": "S-1-5-32-545", "MemberSid": "S-1-5-21-11-22-33-1001"}
	if !errors.Is(submit(e), ErrInvalid) {
		t.Fatal("group selected by name")
	}
	e.Fields["TargetSid"] = "S-1-5-32-544"
	if err := s.AddException(ctx, Exception{DeviceID: 1, RuleID: "windows_group_added", Scope: "member_sid", Value: e.Fields["MemberSid"], Reason: "maintenance", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := submit(e); err != nil {
		t.Fatal(err)
	}
	if len(allFindings(t, s)) != 0 || tableCount(t, s, "events_records") != 1 {
		t.Fatal("exception failed")
	}
	e.RecordID++
	e.Fields["MemberSid"] = "S-1-5-21-11-22-33-1002"
	acceptFindingEvents(t, s, p, 1, 2, e)
	if cards := allFindings(t, s); len(cards) != 1 || cards[0].Severity != "high" {
		t.Fatal(cards)
	}
}

func TestWindowsAgentWatch(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	started := now
	s.now = func() time.Time { return now }
	p := enabledStorePolicy(t, s, 1, eventlog.WindowsExtended)
	for _, state := range []string{"collecting", "stopping", "stopping", "collecting"} {
		if err := s.UpdateStatus(ctx, 1, "personal-token", Status{Generation: p.Generation, State: state}); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(3 * time.Minute)
	list, err := s.SilentAgents(ctx, started)
	if err != nil || fmt.Sprint(list) != "[1]" {
		t.Fatal(list, err)
	}
	for _, os := range []string{"linux", "windows", "windows"} {
		if err := s.ConfirmAgentSilence(ctx, started, 1, "personal-token", os); err != nil {
			t.Fatal(err)
		}
		if os == "linux" && len(allFindings(t, s)) != 1 {
			t.Fatal("wrong platform")
		}
	}
	cards := allFindings(t, s)
	if len(cards) != 2 || cards[0].RuleID != "windows_agent" || cards[1].RuleID != "windows_agent" {
		t.Fatal(cards)
	}
	if err := s.AddException(ctx, Exception{RuleID: "windows_agent", Scope: "device", Reason: "planned", ExpiresAt: now.Add(time.Hour)}); !errors.Is(err, ErrInvalid) {
		t.Fatal("allowed global outage exception")
	}
}
