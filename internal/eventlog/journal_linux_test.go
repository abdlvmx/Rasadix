//go:build securityevents && linux

package eventlog

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func fixture(mark, comm, msg string) journalEntry {
	row := journalEntry{}
	for key, v := range map[string]string{"__CURSOR": mark, "_COMM": comm, "MESSAGE": msg, "__REALTIME_TIMESTAMP": strconv.FormatInt(time.Now().UnixMicro(), 10), "_SYSTEMD_UNIT": "sample.service", "PRIORITY": "3"} {
		row[key], _ = json.Marshal(v)
	}
	return row
}

func TestJournalAllowlist(t *testing.T) {
	for _, tt := range []struct {
		channel, comm, msg string
		id                 int
		field, value       string
	}{
		{"SSH", "sshd", "Failed password for invalid user bob from 2001:db8::1 port 41111 ssh2", SSHFailed, "IpAddress", "2001:db8::1"},
		{"SSH", "sshd-session", "Accepted publickey for alice from 192.0.2.50 port 22 ssh2: PRIVATE_MARKER", SSHAccepted, "Method", "publickey"},
		{"SSH", "sshd", "Invalid user guest from 192.0.2.5 port 22", SSHInvalid, "User", "guest"},
		{"SSH", "sshd", "Disconnected from user alice 192.0.2.2 port 2", SSHClosed, "User", "alice"},
		{"Auth", "login", "pam_unix(login:auth): authentication failure; logname= uid=0 rhost=192.0.2.1 user=demo", AuthFailed, "User", "demo"},
		{"Auth", "su", "pam_unix(su:session): session closed for user root", AuthClose, "Service", "su"},
		{"sudo", "sudo", "   alice : TTY=pts/0 ; PWD=/PRIVATE_MARKER ; USER=root ; COMMAND=/bin/PRIVATE_MARKER --password=PRIVATE_MARKER", SudoAllowed, "User", "alice"},
		{"sudo", "sudo", "bob : user NOT in sudoers ; TTY=pts/2 ; USER=root ; COMMAND=/bin/PRIVATE_MARKER", SudoDenied, "RunAs", "root"},
		{"sudo", "sudo", "amy : 3 incorrect password attempts ; TTY=pts/2 ; USER=root ; COMMAND=/bin/PRIVATE_MARKER", SudoFailed, "User", "amy"},
		{"systemd", "example", "PRIVATE_MARKER", UnitError, "Unit", "sample.service"},
	} {
		event, ok := journalEvent(tt.channel, strings.Repeat("a", 32), fixture("entry", tt.comm, tt.msg))
		if !ok || event.EventID != tt.id || event.Fields[tt.field] != tt.value {
			t.Errorf("%s: %+v", tt.msg, event)
		}
		b, _ := json.Marshal(event)
		if strings.Contains(string(b), "PRIVATE_MARKER") {
			t.Fatal("raw data leaked")
		}
	}
	if _, ok := journalEvent("SSH", "", fixture("id", "sshd", "unrecognized line")); ok {
		t.Fatal("unrecognized message accepted")
	}
}

func TestJournalCursorLimitsAndLoss(t *testing.T) {
	ctx := context.Background()
	rows := []journalEntry{fixture("old", "sshd", "Failed password for old from 192.0.2.1 port 22")}
	query := func(ctx context.Context, args []string, visit func(journalEntry) bool) error {
		for _, row := range rows {
			if !visit(row) {
				break
			}
		}
		return nil
	}
	res, err := readJournal(ctx, "SSH", Cursor{}, 1, query)
	if err != nil || len(res.Events) > 0 || res.Cursor.Bookmark != "old" {
		t.Fatal(res, err)
	}
	rows = append(rows, fixture("skip", "sshd", "unrelated"), fixture("a", "sshd", "Accepted publickey for bob from 192.0.2.1 port 22"), fixture("b", "sshd", "Failed password for olga from 192.0.2.4 port 22"))
	res, err = readJournal(ctx, "SSH", res.Cursor, 1, query)
	if err != nil || len(res.Events) != 1 || res.Cursor.Bookmark != "a" || res.Events[0].Fields["User"] != "bob" {
		t.Fatal(res, err)
	}
	old := res.Cursor
	rows = rows[3:]
	res, err = readJournal(ctx, "SSH", old, 5, query)
	if err != nil || res.Gap == nil || res.Cursor.StreamID == old.StreamID || len(res.Events) > 0 {
		t.Fatal(res, err)
	}
	failure := errors.New("access denied")
	_, err = readJournal(ctx, "SSH", old, 5, func(context.Context, []string, func(journalEntry) bool) error { return failure })
	if !errors.Is(err, failure) {
		t.Fatal("access failure treated as empty")
	}
}
