package backup

import (
	"os"
	"path/filepath"
	"testing"

	"rasadix/internal/auth"
	"rasadix/internal/db"
)

func TestOfflineSnapshot(t *testing.T) {
	dir := t.TempDir()
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	d, e := db.Open(filepath.Join(dir, "netadmin.db"))
	check(e)
	check(db.InitSchema(d))
	_, e = d.Exec("INSERT INTO users(username,password_hash,role) VALUES('a','x','admin');INSERT INTO sessions(token,user_id,expires_at) VALUES('t',1,'2099-01-01')")
	check(e)
	check(d.Close())
	cfg := filepath.Join(dir, "config.json")
	check(os.WriteFile(cfg, []byte("{}"), 0600))
	check(os.Mkdir(filepath.Join(dir, "packages"), 0700))
	file := filepath.Join(dir, "packages", "item.bin")
	check(os.WriteFile(file, []byte("original"), 0600))
	check(Schedule(dir, "snapshot"))
	check(RunOffline(dir))
	names := Snapshots(dir)
	if len(names) != 1 {
		t.Fatal(names)
	}
	check(os.WriteFile(file, []byte("new"), 0600))
	check(Schedule(dir, names[0]))
	check(RunOffline(dir))
	b, e := os.ReadFile(file)
	check(e)
	if string(b) != "original" || len(Snapshots(dir)) != 2 {
		t.Fatal(string(b))
	}
	d, e = db.Open(filepath.Join(dir, "netadmin.db"))
	check(e)
	var count int
	check(d.QueryRow("SELECT count(*) FROM sessions").Scan(&count))
	check(d.Close())
	if count != 0 {
		t.Fatal("old session restored")
	}
	check(os.WriteFile(filepath.Join(dir, vault, names[0], "config.json"), []byte("{ }"), 0600))
	if RestoreSnapshot(dir, names[0]) == nil || RestoreSnapshot(dir, "../") == nil {
		t.Fatal("accepted invalid snapshot")
	}
}

func TestSnapshotConnectorKey(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "siem-connectors.key")
	box, err := auth.ConnectorCipher(key, true)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte("Rasadix connectors v1\n")
	data := box.Seal(header, nil, []byte("{}"), header)
	if err = os.WriteFile(filepath.Join(dir, "siem-connectors.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(filepath.Join(dir, "netadmin.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err = db.InitSchema(d); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec("INSERT INTO users(username,password_hash,role) VALUES('a','x','admin')"); err != nil {
		t.Fatal(err)
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Snapshot(dir); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Snapshot(dir); err == nil || len(Snapshots(dir)) != 1 {
		t.Fatal("snapshot with mismatched connector key accepted")
	}
}
