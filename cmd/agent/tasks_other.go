//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
)

// Диагностика ограничена уже собираемыми метриками и проверкой самого агента.
func runPlatformTask(ctx context.Context, kind, payload string) (string, string, int) {
	if kind == "check" {
		return runSelfCheckContext(ctx)
	}
	if kind == "command" && payload == "systeminfo" {
		host, _ := os.Hostname()
		hw := hardwareInfo()
		return "done", fmt.Sprintf("%s · %v (%s)\nCPU: %v\nRAM: %v ГБ\nДиск: %v ГБ", host, hw["os_version"], runtime.GOARCH, hw["cpu_model"], hw["ram_total_gb"], hw["disk_total_gb"]), 0
	}
	return "failed", "Задание недоступно для " + osName(), 1
}
