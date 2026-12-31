//go:build darwin || linux

package maintenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"rasadix/internal/backup"
	"rasadix/internal/db"
	"rasadix/internal/edition"
)

func TestReleaseSwitch(t *testing.T) {
	if os.Getenv("RASADIX_TEST_ACTIVATE") == "1" {
		os.Args = []string{"rasadix", "-version"}
		t.Fatal(Startup(os.Getenv("NETADMIN_DATA_DIR")))
	}
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "rasadix")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(os.WriteFile(target, []byte("#!/bin/sh\ncase \"$1\" in\n-version) echo '"+edition.Name+" 9.0.0';;\n-edition|-embedded-agent-edition) echo "+edition.ID+";;\n*) exit 1;;\nesac\n"), 0700))
	t.Setenv("NETADMIN_DATA_DIR", dir)
	t.Setenv("RASADIX_NEXT_SERVER", target)
	t.Setenv("RASADIX_CHILD_RELEASE", "")
	t.Setenv("RASADIX_NEXT_SHA256", strings.Repeat("0", 64))
	if _, err := Candidate(t.Context()); err == nil {
		t.Fatal("bad digest accepted")
	}
	sha, err := backup.Digest(target)
	check(err)
	t.Setenv("RASADIX_NEXT_SHA256", sha)
	d, err := db.Open(filepath.Join(dir, "netadmin.db"))
	check(err)
	check(db.InitSchema(d))
	_, err = d.Exec("INSERT INTO users(username,password_hash,role) VALUES('admin','x','admin')")
	check(err)
	check(d.Close())
	cfg := filepath.Join(dir, "config.json")
	check(os.WriteFile(cfg, []byte("{}"), 0600))
	check(Schedule(t.Context(), dir, "update", "9.0.0"))
	cmd := exec.Command(os.Args[0], "-test.run=^TestReleaseSwitch$")
	cmd.Env = append(os.Environ(), "RASADIX_TEST_ACTIVATE=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !Active(dir) || strings.TrimSpace(string(out)) != edition.Name+" 9.0.0" {
		t.Fatalf("%v %s", err, out)
	}
	check(os.WriteFile(cfg, []byte(`{"changed":true}`), 0600))
	check(Schedule(t.Context(), dir, "rollback", ""))
	// An unrelated request must never stand in for restoring the pre-update snapshot.
	check(backup.Schedule(dir, "snapshot"))
	if Startup(dir) == nil || !Active(dir) || backup.PendingOperation(dir) != "snapshot" {
		t.Fatal("rollback accepted a different pending operation")
	}
	check(backup.CancelOperation(dir))
	check(Startup(dir))
	config, err := os.ReadFile(cfg)
	check(err)
	if string(config) != "{}" || Active(dir) || len(backup.Snapshots(dir)) != 2 {
		t.Fatal("rollback incomplete")
	}
}
