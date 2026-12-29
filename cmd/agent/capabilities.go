package main

import (
	"runtime"

	"rasadix/internal/edition"
)

func agentCapabilities() []string {
	caps := []string{"task_protocol_2"}
	if runtime.GOOS != "windows" {
		caps = append(caps, "unix_inventory_v1")
	}
	if edition.Events && runtime.GOOS == "windows" {
		caps = append(caps, "security_events_v1", "windows_extended_v1")
	}
	if edition.Events && runtime.GOOS == "linux" {
		caps = append(caps, "linux_events_v1", "linux_integrity_v1")
	}
	return caps
}
