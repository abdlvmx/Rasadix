package main

import (
	"fmt"
	"howett.net/plist"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacInventory(t *testing.T) {
	dir := t.TempDir()
	write := func(path string, data map[string]any, format int) {
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		b, err := plist.Marshal(data, format)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("Example.app/Contents/Info.plist", map[string]any{"CFBundleShortVersionString": "2.1"}, plist.BinaryFormat)
	write("test.plist", map[string]any{"Label": "example", "StartInterval": 60, "KeepAlive": map[string]bool{"SuccessfulExit": false}, "ProgramArguments": []string{"/bin/test", "private-argument"}}, plist.XMLFormat)
	dirs := []string{dir}
	if got := applications(dirs); len(got) != 1 || got[0]["version"] != "2.1" {
		t.Fatal(got)
	}
	for _, group := range []string{"services", "autoruns", "timers"} {
		got := launchRows(dirs, group)
		if len(got) != 1 || got[0]["name"] != "example" || strings.Contains(fmt.Sprint(got), "private-argument") {
			t.Fatal(got)
		}
	}
}
