//go:build !standard

package handlers

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"rasadix/internal/securityevents"
)

func TestIncidentCenterPeriodsAndLinks(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	var cards []securityevents.Incident
	add := func(id int64, age time.Duration, severity, status, ip string) {
		cards = append(cards, securityevents.Incident{DeviceID: id, ObservedAt: now.Add(-age), Severity: severity, Status: status, Source: ip})
	}
	add(1, 0, "high", "closed", "2001:db8::2")
	add(2, 2*time.Hour, "info", "new", "")
	add(1, 23*time.Hour, "medium", "in_progress", "2001:db8::2")
	add(2, 24*time.Hour, "high", "new", "192.0.2.1")
	add(2, 167*time.Hour, "high", "closed", "192.0.2.1")
	view := func(href string) incidentCenter {
		t.Helper()
		u, err := url.Parse(href)
		if err != nil {
			t.Fatal(err)
		}
		c, err := buildCenter(u.Query(), 0, now, cards, map[int64]string{1: "alpha", 2: "beta"})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	week := view("/events?tab=center")
	if week.Week != 5 || week.Day != 3 || week.Open != 3 || week.High != 1 || week.Tone != "high" || len(week.Bars) != 7 || week.Bars[6].Count != 3 || week.Bars[0].Count != 1 || week.Hosts[0].Label != "beta" || week.Hosts[0].Count != 3 || week.Sources[0].Label != "192.0.2.1" {
		t.Fatal(week)
	}
	day := view(week.DayLink)
	if day.Total != 3 || day.High != 0 || day.Tone != "medium" || len(day.Bars) != 12 || day.Bars[10].Count != 1 || day.Bars[11].Count != 1 || day.Bars[0].Count != 1 {
		t.Fatal(day)
	}
	for link, want := range map[string]int{week.Sources[1].Link: 2, week.OpenLink: 3, day.HighLink: 0, week.HighLink: 1, day.Bars[10].Link: 1, day.Bars[5].Link: 0, week.ResetLink: 5} {
		if c := view(link); len(c.Rows) != want {
			t.Fatalf("%s: %+v", link, c)
		}
	}
	// Crossing a two-hour boundary must not change the bucket selected above.
	now = now.Add(90 * time.Minute)
	if c := view(day.Bars[0].Link); c.Matches != 1 || c.Total != 3 {
		t.Fatal("interval shifted", c)
	}
	cards = nil
	if c := view(day.DayLink); c.Risk != "Нет данных" || c.Total != 0 {
		t.Fatal(c)
	}
	for n := 0; n < 45; n++ {
		add(int64(n), time.Minute, "info", "new", "")
	}
	first := view(week.WeekLink)
	second := view(first.Next)
	third := view(second.Next)
	if len(first.Rows) != 20 || len(third.Rows) != 5 || third.Next != "" || view(second.Prev).End != 20 || len(first.Hosts) != 5 || first.Tone != "low" {
		t.Fatal("paging or top five")
	}
}

func TestIncidentCenterAccessAndPresentation(t *testing.T) {
	a := newEventsTestApp(t)
	f := findingFixture(t, a)
	analyst := sessionFor(t, a, "center-analyst", "analyst")
	for _, role := range []string{"user", "viewer"} {
		cookie := sessionFor(t, a, "center-"+role, role)
		w := mfaRequest(a, "GET", "/events?tab=center", nil, cookie)
		if w.Code == 200 || strings.Contains(w.Body.String(), "ic-plot") {
			t.Fatal("overview exposed", role)
		}
	}
	for _, raw := range []string{"at=bogus", "at=9999999999999", "period=bad", "page=0", "focus=bin-7", "focus=ip-foo", "focus=bogus"} {
		if w := mfaRequest(a, "GET", "/events?tab=center&"+raw, nil, analyst); w.Code != 400 {
			t.Fatal(raw, w.Code)
		}
	}
	w := mfaRequest(a, "GET", "/events?tab=center&period=24h", nil, analyst)
	html := w.Body.String()
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(html, "ZgotmplZ") || strings.Contains(html, "template error") || strings.Count(html, `class="ic-bin`) != 12 {
		t.Fatalf("overview response: %d %s", w.Code, html[max(0, len(html)-500):])
	}
	for _, text := range []string{"Центр инцидентов", "Events-PC", "Установлена служба", fmt.Sprintf("/events/findings/%d", f.ID), `id="incident-list"`, "1–1 из 1"} {
		if !strings.Contains(html, text) {
			t.Fatal("missing", text)
		}
	}
	if strings.Contains(html, "<script>alert(1)</script>") || strings.Contains(html, "Правила и исключения</a>") {
		t.Fatal("evidence or admin settings leaked")
	}
}

func TestIncidentPlatformNarrowing(t *testing.T) {
 now:=time.Now().UTC().Truncate(time.Millisecond)
 rows:=[]securityevents.Incident{
 {DeviceID:1,Platform:"linux",Severity:"high",Status:"new",ObservedAt:now,Source:"192.0.2.1"},
 {DeviceID:2,Platform:"windows",Severity:"medium",Status:"new",ObservedAt:now,Source:"192.0.2.2"},
 }
 c,err:=buildCenter(url.Values{"platform":{"windows"}},0,now,rows,nil)
 if err!=nil || c.Week!=1 || c.Total!=1 || c.High!=0 || c.Open!=1 || len(c.Hosts)!=1 || len(c.Rows)!=1 || len(c.Sources)!=1 || c.Sources[0].Label!="192.0.2.2" {t.Fatal(c,err)}
 for _,link:=range []string{c.DayLink,c.WeekLink,c.RefreshLink,c.Hosts[0].Link,c.Sources[0].Link,c.Bars[0].Link,c.ResetLink,c.OpenLink,c.HighLink} {
  if !strings.Contains(link,"platform=windows"){t.Fatal(link)}
 }
 if _,err=buildCenter(url.Values{"platform":{"unknown"}},0,now,rows,nil);err==nil{t.Fatal("unrecognized OS filter")}
}
