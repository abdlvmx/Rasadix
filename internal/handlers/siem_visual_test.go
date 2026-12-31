//go:build !standard

package handlers

import (
	"net/url"
	"testing"
	"time"

	"rasadix/internal/securityevents"
)

func TestOpenSeverityDistribution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	rows := []securityevents.Incident{
		{DeviceID: 1, ObservedAt: now, Severity: "medium", Status: "new"},
		{DeviceID: 1, ObservedAt: now, Severity: "medium", Status: "in_progress"},
		{DeviceID: 1, ObservedAt: now, Severity: "high", Status: "closed"},
		{DeviceID: 1, ObservedAt: now, Severity: "critical", Status: "new"},
	}
	c, err := buildCenter(url.Values{}, 0, now, rows, nil)
	if err != nil || c.Tone != "critical" || c.Open != 3 || len(c.Distribution) != 2 || c.Distribution[0].Code != "critical" || c.Distribution[1].Count != 2 {
		t.Fatalf("distribution=%v risk=%s open=%d err=%v", c.Distribution, c.Tone, c.Open, err)
	}
}
