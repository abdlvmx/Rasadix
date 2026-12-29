//go:build !standard

package handlers

import (
	"testing"

	"rasadix/internal/config"
	"rasadix/internal/demo"
	"rasadix/internal/securityevents"
)

func TestDemoEvents(t *testing.T) {
	a := newTestApp(t)
	if err := demo.Seed(a.DB); err != nil {
		t.Fatal(err)
	}
	a.Demo = true
	stop, err := a.StartServerMode(config.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, enabled := range []bool{false, true} {
		a.Demo = enabled
		if err := a.SeedDemoEvents(); err != nil {
			t.Fatal(err)
		}
		findings, err := a.Events.Findings(t.Context(), securityevents.FindingFilter{Status: "all"})
		if err != nil || (!enabled && len(findings) != 0) || (enabled && len(findings) != 4) {
			t.Fatalf("demo=%v findings=%d err=%v", enabled, len(findings), err)
		}
	}
}
