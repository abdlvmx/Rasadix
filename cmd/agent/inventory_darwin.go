package main

import (
	"howett.net/plist"
	"os"
	"path/filepath"
	"strings"
)

// Не запрашиваем полный профиль компьютера и данные других пользователей.
func collectSoftware() []map[string]any {
	dirs := []string{"/Applications", "/System/Applications", "/Applications/Utilities", "/System/Applications/Utilities"}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, "Applications"))
	}
	return applications(dirs)
}

func applications(dirs []string) []map[string]any {
	var rows []map[string]any
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || !strings.HasSuffix(e.Name(), ".app") {
				continue
			}
			var info struct{ CFBundleShortVersionString, CFBundleVersion string }
			data := readableFile(filepath.Join(dir, e.Name(), "Contents/Info.plist"), 2<<20)
			if data != nil {
				_, _ = plist.Unmarshal(data, &info)
			}
			version := info.CFBundleShortVersionString
			if version == "" {
				version = info.CFBundleVersion
			}
			rows = append(rows, map[string]any{"name": strings.TrimSuffix(e.Name(), ".app"), "version": version})
		}
	}
	return rows
}

func launchItems(group string) []map[string]any {
	dirs := []string{"/System/Library/LaunchDaemons", "/Library/LaunchDaemons", "/System/Library/LaunchAgents", "/Library/LaunchAgents"}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, "Library/LaunchAgents"))
	}
	return launchRows(dirs, group)
}

func launchRows(dirs []string, group string) []map[string]any {
	var rows []map[string]any
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".plist") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			var item struct {
				Label, Program                   string
				ProgramArguments                 []string
				RunAtLoad                        bool
				KeepAlive, StartCalendarInterval any
				StartInterval                    int
			}
			data := readableFile(path, 2<<20)
			if data == nil {
				continue
			}
			if _, err := plist.Unmarshal(data, &item); err != nil || item.Label == "" {
				continue
			}
			// Аргументы могут содержать секреты. Оставляем только исполняемый файл.
			executable := item.Program
			if executable == "" && len(item.ProgramArguments) > 0 {
				executable = item.ProgramArguments[0]
			}
			start := "по запросу"
			keep, conditional := item.KeepAlive.(map[string]any)
			if item.RunAtLoad || item.KeepAlive == true || (conditional && len(keep) > 0) {
				start = "автоматически"
			}
			switch group {
			case "services":
				rows = append(rows, map[string]any{"name": item.Label, "display_name": item.Label, "path": executable, "start_type": start})
			case "autoruns":
				if start == "автоматически" {
					rows = append(rows, map[string]any{"name": item.Label, "location": dir, "command": executable})
				}
			case "timers":
				if item.StartInterval > 0 || item.StartCalendarInterval != nil {
					rows = append(rows, map[string]any{"name": item.Label, "path": dir + "/", "action": executable, "state": "launchd"})
				}
			}
		}
	}
	return rows
}

func collectServices() []map[string]any       { return launchItems("services") }
func collectAutoruns() []map[string]any       { return launchItems("autoruns") }
func collectScheduledTasks() []map[string]any { return launchItems("timers") }

func collectDisks() []map[string]any {
	var disks struct{ WholeDisks []string }
	b := inventoryCommand("/usr/sbin/diskutil", "list", "-plist", "physical")
	if len(b) == 0 {
		return nil
	}
	if _, err := plist.Unmarshal(b, &disks); err != nil {
		return nil
	}
	var rows []map[string]any
	for _, name := range disks.WholeDisks {
		if !strings.HasPrefix(name, "disk") {
			continue
		}
		b = inventoryCommand("/usr/sbin/diskutil", "info", "-plist", name)
		var info struct {
			MediaName, SMARTStatus string
			TotalSize              uint64
			SolidState             bool
		}
		if len(b) == 0 {
			return nil
		}
		if _, err := plist.Unmarshal(b, &info); err != nil {
			return nil
		}
		health := map[string]string{"Verified": "Healthy", "Failing": "Unhealthy"}[info.SMARTStatus]
		if health == "" {
			health = "Unknown"
		}
		media := ""
		if info.SolidState {
			media = "SSD"
		}
		rows = append(rows, map[string]any{"model": info.MediaName, "size_gb": info.TotalSize >> 30, "media_type": media, "health": health})
	}
	return rows
}
