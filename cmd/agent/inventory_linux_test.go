package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPackageFormats(t *testing.T) {
	for _, rows := range [][]map[string]any{
		packageRows([]byte("install ok installed\tweb\t1.2\ndeinstall ok config-files\told\t1.1\n"), true),
		packageRows([]byte("web\t1.2\n"), false),
		apkRows([]byte("P:web\nV:1.2\n\n")),
	} {
		if len(rows) != 1 || rows[0]["name"] != "web" || rows[0]["version"] != "1.2" {
			t.Fatalf("bad package snapshot: %v", rows)
		}
	}
}
func TestSystemdInventory(t *testing.T) {
	units := []byte("cron.service enabled enabled\nlog.service static -\nfoo.service disabled enabled\nbackup.timer enabled enabled\n")
	if got := unitRows(units, "services"); len(got) != 3 || got[0]["start_type"] != "enabled" {
		t.Fatal(got)
	}
	if got := unitRows(units, "autoruns"); len(got) != 1 || got[0]["name"] != "cron.service" {
		t.Fatal(got)
	}
	if got := unitRows(units, "timers"); len(got) != 1 || got[0]["name"] != "backup.timer" {
		t.Fatal(got)
	}
	if unitRows(nil, "services") != nil {
		t.Fatal("failed command must not clear inventory")
	}
}
func TestLinuxBlockDevice(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "vda/device"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "vda/size"), []byte("4194304\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := blockDevices(root)
	if len(got) != 1 || got[0]["size_gb"] != uint64(2) || got[0]["health"] != "Unknown" {
		t.Fatal(got)
	}
}
