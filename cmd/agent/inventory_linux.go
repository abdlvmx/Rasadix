package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func collectSoftware() []map[string]any {
	// Не разбираем человекочитаемые таблицы dpkg -l / rpm -qa.
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil {
		return packageRows(inventoryCommand("/usr/bin/dpkg-query", "-W", "-f=${Status}\t${binary:Package}\t${Version}\n"), true)
	}
	for _, rpm := range []string{"/usr/bin/rpm", "/bin/rpm"} {
		if _, err := os.Stat(rpm); err == nil {
			return packageRows(inventoryCommand(rpm, "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"), false)
		}
	}
	return apkRows(readableFile("/lib/apk/db/installed", 32<<20))
}

func packageRows(data []byte, deb bool) []map[string]any {
	var rows []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Split(line, "\t")
		if deb {
			if len(fields) != 3 || !strings.HasSuffix(fields[0], " ok installed") {
				continue
			}
			fields = fields[1:]
		}
		if len(fields) == 2 && fields[0] != "" {
			rows = append(rows, map[string]any{"name": fields[0], "version": fields[1]})
		}
	}
	return rows
}

func apkRows(data []byte) []map[string]any {
	var rows []map[string]any
	for _, record := range strings.Split(string(data), "\n\n") {
		var name, version string
		for _, line := range strings.Split(record, "\n") {
			if strings.HasPrefix(line, "P:") {
				name = line[2:]
			}
			if strings.HasPrefix(line, "V:") {
				version = line[2:]
			}
		}
		if name != "" && version != "" {
			rows = append(rows, map[string]any{"name": name, "version": version})
		}
	}
	return rows
}

func units(kind string) []byte {
	return inventoryCommand("/usr/bin/systemctl", "list-unit-files", "--type="+kind, "--no-legend", "--no-pager", "--full")
}

func unitRows(data []byte, group string) []map[string]any {
	if data == nil {
		return nil
	}
	rows := []map[string]any{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 2 {
			return nil
		}
		name, state := f[0], f[1]
		if group == "timers" && strings.HasSuffix(name, ".timer") {
			rows = append(rows, map[string]any{"name": name, "path": "systemd/", "state": state})
		} else if strings.HasSuffix(name, ".service") {
			switch group {
			case "services":
				rows = append(rows, map[string]any{"name": name, "display_name": name, "start_type": state})
			case "autoruns":
				if state == "enabled" || state == "enabled-runtime" {
					rows = append(rows, map[string]any{"name": name, "location": "systemd", "command": name})
				}
			}
		}
	}
	return rows
}

func collectServices() []map[string]any       { return unitRows(units("service"), "services") }
func collectAutoruns() []map[string]any       { return unitRows(units("service"), "autoruns") }
func collectScheduledTasks() []map[string]any { return unitRows(units("timer"), "timers") }

func collectDisks() []map[string]any { return blockDevices("/sys/block") }
func blockDevices(root string) []map[string]any {
	var rows []map[string]any
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		dir := filepath.Join(root, entry.Name())
		if _, err := os.Stat(filepath.Join(dir, "device")); err != nil {
			continue
		}
		read := func(path string) string {
			return strings.TrimSpace(string(readableFile(filepath.Join(dir, path), 8192)))
		}
		sectors, err := strconv.ParseUint(read("size"), 10, 64)
		if err != nil || sectors == 0 {
			continue
		}
		model := read("device/model")
		if model == "" {
			model = entry.Name()
		}
		media := map[string]string{"0": "SSD", "1": "HDD"}[read("queue/rotational")]
		rows = append(rows, map[string]any{"model": model, "serial": read("device/serial"), "size_gb": sectors >> 21, "media_type": media, "health": "Unknown"})
	}
	return rows
}
