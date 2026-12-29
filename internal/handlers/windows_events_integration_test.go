//go:build integration && !standard

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rasadix/internal/config"
	"rasadix/internal/eventlog"
	"rasadix/internal/securityevents"
)

func TestWindowsXMLToIncidentCenter(t *testing.T) {
	ctx := context.Background()
	a := newTestApp(t)
	eventsConfigureTLS(t)
	var err error
	a.Events, err = securityevents.Open(filepath.Join(config.DataDir(), "win-xml.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Events.Close()
	cookie := sessionFor(t, a, "events-win-admin", "admin")
	id := eventsTestPC(t, a, "windows-fixture-token")
	if _, err = a.DB.Exec(`UPDATE devices SET device_type='Сервер',hostname='TEST-WIN-SRV' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"enabled": {"1"}, "consent": {"1"}, "profile": {eventlog.WindowsExtended}, "security_privacy": {"1"}}
	save := func(want int) {
		t.Helper()
		if w := eventsPolicyCall(t, a, id, cookie, form, true); w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	save(409)
	caps := []string{securityevents.Capability, securityevents.WindowsExtendedCapability}
	poll := func(status securityevents.Status) {
		t.Helper()
		w := eventsSignedCall(t, a, id, "windows-fixture-token", "/api/agent-events/poll", map[string]any{"capabilities": caps, "status": status}, true)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	poll(securityevents.Status{})
	form.Del("security_privacy")
	save(400)
	form.Set("security_privacy", "1")
	save(303)
	p, err := a.Events.Policy(ctx, id, "windows-fixture-token")
	if err != nil || p.Profile != eventlog.WindowsExtended || !p.Enabled {
		t.Fatal(p, err)
	}
	poll(securityevents.Status{Generation: p.Generation, State: "collecting"})
	page := func(path string) string {
		t.Helper()
		w := mfaRequest(a, "GET", path, nil, cookie)
		if w.Code != 200 || strings.Contains(w.Body.String(), "template error") {
			t.Fatalf("%s %d", path, w.Code)
		}
		return w.Body.String()
	}
	if !strings.Contains(page("/events?tab=collection"), `value="windows_extended" selected`) {
		t.Fatal("missing collection profile")
	}
	rules := page("/events?tab=rules")
	if !strings.Contains(rules, `value="member_sid"`) || strings.Count(rules, `name="ticket"`) != 18 {
		t.Fatal("rule options")
	}
	rule := "windows_group_added"
	if w := findingFormCall(a, cookie, "/events/rules/"+rule, rule, url.Values{"revision": {"1"}, "enabled": {"1"}, "window": {"10"}, "threshold": {"1"}, "ticket": {"1"}, "email": {"1"}}, a.UpdateSecurityRule); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	batch := securityevents.Batch{Generation: p.Generation, ID: strings.Repeat("c", 32)}
	stamp := time.Now().UTC().Add(-time.Minute)
	add := func(channel, provider string, eventID int, fields string) {
		t.Helper()
		seq := len(batch.Events) + 1
		xml := fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="%s"/><EventID>%d</EventID><EventRecordID>%d</EventRecordID><TimeCreated SystemTime="%s"/><Channel>%s</Channel><Computer>PRIVATE</Computer></System><EventData>%s<Data Name="Password">PRIVATE</Data><Data Name="MemberName">PRIVATE</Data><Data Name="ImagePath">PRIVATE</Data></EventData></Event>`, provider, eventID, seq, stamp.Add(time.Duration(seq)*time.Second).Format(time.RFC3339Nano), channel, fields)
		e, err := eventlog.WindowsXMLFixture(p.Profile, channel, strings.Repeat("a", 32), xml)
		if err != nil || e == nil {
			t.Fatal(eventID, err)
		}
		wire, _ := json.Marshal(e)
		var parsed securityevents.Event
		if strings.Contains(string(wire), "PRIVATE") || json.Unmarshal(wire, &parsed) != nil {
			t.Fatal(string(wire))
		}
		batch.Events = append(batch.Events, parsed)
	}
	const audit = "Microsoft-Windows-Security-Auditing"
	const name = `<Data Name="TargetUserName">testwin</Data><Data Name="TargetDomainName">OFFICE</Data>`
	const login = name + `<Data Name="IpAddress">192.0.2.7</Data><Data Name="LogonType">10</Data>`
	for range 5 {
		add("Security", audit, 4625, login)
	}
	add("Security", audit, 4624, login)
	add("Security", audit, 4720, name)
	add("Security", audit, 4740, name)
	add("Security", audit, 4732, `<Data Name="MemberSid">S-1-5-21-1-2-3-1000</Data><Data Name="TargetUserName">Администраторы</Data><Data Name="TargetSid">S-1-5-32-544</Data>`)
	add("Security", "Microsoft-Windows-Eventlog", 1102, "")
	add("System", "Service Control Manager", 7045, `<Data Name="ServiceName">SampleService</Data>`)
	add("System", "EventLog", 6008, "")
	for range 2 {
		if w := eventsSignedCall(t, a, id, "windows-fixture-token", "/api/agent-events/batch", map[string]any{"batch": batch}, true); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	for range 2 {
		poll(securityevents.Status{Generation: p.Generation, State: "stopping"})
	}
	var mail []string
	for range 2 {
		if err = a.processIncidentActions(ctx, func(msg string) { mail = append(mail, msg) }); err != nil {
			t.Fatal(err)
		}
	}
	var n, high int
	var tickets string
	if err = a.DB.QueryRow(`SELECT COUNT(*),sum(priority='high'),group_concat(title||description) FROM tickets WHERE reporter_name='Rasadix Events'`).Scan(&n, &high, &tickets); err != nil || n != 9 || high != 4 || len(mail) != 1 {
		t.Fatal(n, high, mail, err)
	}
	center := page("/events?tab=center&platform=windows")
	cards, err := a.Events.Findings(ctx, securityevents.FindingFilter{Status: "all"})
	if err != nil || len(cards) != 9 || strings.Count(center, `href="/events/findings/`) != 9 {
		t.Fatal(len(cards), err)
	}
	for _, card := range cards {
		if !strings.Contains(center, card.Title) || !strings.Contains(card.Title, "Windows") {
			t.Fatal(card.Title)
		}
		detail := page(fmt.Sprintf("/events/findings/%d", card.ID))
		if !strings.Contains(detail, "Внутренняя заявка") || strings.Contains(detail, "PRIVATE") {
			t.Fatal(card.ID)
		}
	}
	for _, name := range []string{"TEST-WIN-SRV", "testwin", "Администраторы", "192.0.2.7", "SampleService"} {
		if !strings.Contains(center, name) || strings.Contains(tickets+mail[0], name) {
			t.Fatal(name)
		}
	}
	if strings.Contains(tickets+mail[0], "Linux") || strings.Contains(page("/events?tab=center&platform=linux"), `href="/events/findings/`) {
		t.Fatal("OS mixup")
	}
	if !strings.Contains(page("/dashboard"), "Windows · ") || !strings.Contains(page("/events?tab=logs"), "Успешный вход по RDP") {
		t.Fatal("dashboard or journal")
	}
	t.Log("9 Windows incidents, 9 private tickets, 1 opt-in mail, signed retries and OS filters verified")
}
