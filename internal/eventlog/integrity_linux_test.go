//go:build !standard && linux

package eventlog

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixture(t *testing.T, root, path, text string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}
func readFixture(t *testing.T, root, channel string, cursor Cursor, limit int) ReadResult {
	t.Helper()
	r, err := readIntegrity(context.Background(), root, channel, cursor, limit)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(r)
	if strings.Contains(string(data), "PRIVATE_TEST") {
		t.Fatal("file contents or unrelated private fields in cursor/event")
	}
	return r
}

func TestIntegrityPrimaryAndSupplementaryGroups(t *testing.T) {
	root := t.TempDir()
	const passwd = "root:x:0:0:PRIVATE_TEST:/root:/bin/sh\nalice:x:1000:100:alice:/home/alice:/bin/sh\n"
	const groups = "root:x:0:\nwheel:x:10:\nsudo:x:27:\nusers:x:100:\n"
	writeFixture(t, root, "passwd", passwd)
	writeFixture(t, root, "group", groups)
	first := readFixture(t, root, "Accounts", Cursor{}, 1)
	if len(first.Events) != 0 || strings.Contains(first.Cursor.Bookmark, "alice") {
		t.Fatal("initial baseline")
	}
	writeFixture(t, root, "passwd", passwd+"newuser:x:1001:10:PRIVATE_TEST:/home/private:/bin/sh\n")
	writeFixture(t, root, "group", "root:x:0:\nwheel:x:10:newuser\nsudo:x:27:alice\nusers:x:100:newuser\n")
	cursor := first.Cursor
	got := map[string]bool{}
	for n := 1; n <= 3; n++ {
		result := readFixture(t, root, "Accounts", cursor, 1)
		if len(result.Events) != 1 || result.Events[0].RecordID != uint64(n) {
			t.Fatal(result)
		}
		e := result.Events[0]
		got[e.Fields["User"]+":"+e.Fields["Group"]] = true
		if e.StreamID != first.Cursor.StreamID || !ValidLinuxFields(e.Channel, e.Fields) {
			t.Fatal(e)
		}
		cursor = result.Cursor
	}
	if !got["newuser:"] || !got["newuser:wheel"] || !got["alice:sudo"] {
		t.Fatal(got)
	}
	if len(readFixture(t, root, "Accounts", cursor, 5).Events) > 0 {
		t.Fatal("duplicate observation")
	}
	writeFixture(t, root, "group", groups)
	writeFixture(t, root, "passwd", passwd)
	removed := readFixture(t, root, "Accounts", cursor, 5)
	if len(removed.Events) != 0 {
		t.Fatal("removal triggered addition")
	}
	writeFixture(t, root, "group", "root:x:0:\nsudo:x:27:alice\n")
	added := readFixture(t, root, "Accounts", removed.Cursor, 5)
	if len(added.Events) != 1 || added.Events[0].EventID != PrivilegedGroupAdded {
		t.Fatal(added)
	}
	writeFixture(t, root, "passwd", "PRIVATE_TEST malformed\n")
	if _, err := readIntegrity(context.Background(), root, "Accounts", cursor, 10); err == nil || strings.Contains(err.Error(), "PRIVATE_TEST") {
		t.Fatal("malformed file accepted or leaked")
	}
}

func TestIntegrityConfigScopeAndReadFailures(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "ssh/sshd_config", "PRIVATE_TEST initial")
	writeFixture(t, root, "hosts", "PRIVATE_TEST hosts")
	a := readFixture(t, root, "SSHConfig", Cursor{}, 10)
	b := readFixture(t, root, "SystemFiles", Cursor{}, 10)
	if len(a.Events)+len(b.Events) != 0 {
		t.Fatal("initial events")
	}
	writeFixture(t, root, "ssh/sshd_config", "PRIVATE_TEST updated")
	writeFixture(t, root, "ssh/sshd_config.d/local.conf", "PRIVATE_TEST")
	writeFixture(t, root, "ssh/sshd_config.d/ignored.txt", "PRIVATE_TEST")
	writeFixture(t, root, "ssh/ssh_host_rsa_key", "PRIVATE_TEST")
	writeFixture(t, root, "sudoers.d/team", "PRIVATE_TEST")
	if err := os.Chmod(filepath.Join(root, "hosts"), 0644); err != nil {
		t.Fatal(err)
	}
	a = readFixture(t, root, "SSHConfig", a.Cursor, 10)
	b = readFixture(t, root, "SystemFiles", b.Cursor, 10)
	if len(a.Events) != 2 || len(b.Events) != 2 || a.Events[0].Fields["Change"] != "modified" || a.Events[1].Fields["Change"] != "created" || b.Events[0].Fields["Path"] != "/etc/hosts" {
		t.Fatal(a, b)
	}
	if err := os.Remove(filepath.Join(root, "ssh/sshd_config.d/local.conf")); err != nil {
		t.Fatal(err)
	}
	a = readFixture(t, root, "SSHConfig", a.Cursor, 10)
	if len(a.Events) != 1 || a.Events[0].Fields["Change"] != "removed" {
		t.Fatal(a)
	}
	writeFixture(t, root, "hosts", strings.Repeat("x", maxFileSize+1))
	writeFixture(t, root, "sudoers.d/team", "PRIVATE_TEST update")
	b = readFixture(t, root, "SystemFiles", b.Cursor, 10)
	if b.Warning == "" || len(b.Events) != 1 || b.Events[0].Fields["Path"] != "/etc/sudoers.d/team" {
		t.Fatal(b)
	}
	writeFixture(t, root, "hosts", "PRIVATE_TEST hosts")
	b = readFixture(t, root, "SystemFiles", b.Cursor, 10)
	if b.Warning != "" || len(b.Events) != 0 {
		t.Fatal("read failure discarded baseline")
	}
	if err := os.Remove(filepath.Join(root, "hosts")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "ssh/sshd_config"), filepath.Join(root, "hosts")); err != nil {
		t.Fatal(err)
	}
	b = readFixture(t, root, "SystemFiles", b.Cursor, 10)
	if b.Warning == "" || len(b.Events) != 1 {
		t.Fatal("symlink replacement not signalled", b)
	}
	writeFixture(t, root, "ssh/sshd_config", "PRIVATE_TEST unrelated")
	if len(readFixture(t, root, "SystemFiles", b.Cursor, 10).Events) != 0 {
		t.Fatal("followed symlink")
	}
	corrupt := a.Cursor
	corrupt.Bookmark = "invalid"
	recovered := readFixture(t, root, "SSHConfig", corrupt, 10)
	if recovered.Gap == nil || len(recovered.Events) > 0 || recovered.Cursor.StreamID == corrupt.StreamID {
		t.Fatal(recovered)
	}
}
