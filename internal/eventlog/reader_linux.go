//go:build !standard && linux

package eventlog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Each query is defined locally. A policy cannot supply arguments, paths or
// journal expressions. Match trusted journal metadata, not SYSLOG_IDENTIFIER.
var journalMatches = map[string][]string{
	"SSH":     {"_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"},
	"sudo":    {"_COMM=sudo", "_COMM=sudoedit"},
	"Auth":    {"_COMM=login", "_COMM=su", "_COMM=su-l", "_COMM=gdm-password", "_COMM=gdm-session-wor", "_COMM=lightdm", "_COMM=sddm-helper", "_COMM=polkitd", "_COMM=passwd", "_COMM=(systemd)"},
	"systemd": {"_PID=1", "+", "PRIORITY=0", "PRIORITY=1", "PRIORITY=2", "PRIORITY=3", "PRIORITY=4"},
}

type journalQuery func(context.Context, []string, func(journalEntry) bool) error

func journalctl(ctx context.Context, args []string, visit func(journalEntry) bool) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(child, "/usr/bin/journalctl", args...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0", "PATH=/usr/bin:/bin"}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return fmt.Errorf("запуск journalctl: %w", err)
	}
	scanner := bufio.NewScanner(pipe)
	scanner.Buffer(make([]byte, 8192), 128<<10)
	var parseErr error
	stopped := false
	for scanner.Scan() {
		var row journalEntry
		if json.Unmarshal(scanner.Bytes(), &row) != nil || !validJournalCursor(row.get("__CURSOR")) {
			parseErr = errors.New("journalctl вернул запись без корректного курсора")
			break
		}
		if !visit(row) {
			stopped = true
			break
		}
	}
	if parseErr == nil {
		parseErr = scanner.Err()
	}
	if stopped || parseErr != nil {
		cancel()
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if parseErr != nil {
		return parseErr
	}
	if !stopped && err != nil {
		return errors.New("не удалось прочитать системный журнал. Проверьте journalctl и права группы systemd-journal")
	}
	return nil
}

func validJournalCursor(s string) bool {
	return len(s) > 0 && len(s) <= 2048 && !strings.ContainsAny(s, "\x00\r\n") && !strings.HasPrefix(s, "since:")
}

func Read(ctx context.Context, profile, channel string, cursor Cursor, limit int) (ReadResult, error) {
	if err := ctx.Err(); err != nil {
		return ReadResult{}, err
	}
	if !SupportsProfile("linux", profile) || !slices.Contains(Channels(profile), channel) {
		return ReadResult{}, errors.New("event channel is not allowed")
	}
	if channel == "Accounts" || channel == "SystemFiles" || channel == "SSHConfig" {
		return readIntegrity(ctx, "/etc", channel, cursor, limit)
	}
	return readJournal(ctx, channel, cursor, limit, journalctl)
}

// First contact starts at the tail. A channel with no matches uses the
// observation time until its first event. A lost cursor never replays history.
func readJournal(ctx context.Context, channel string, cursor Cursor, limit int, query journalQuery) (ReadResult, error) {
	if err := ctx.Err(); err != nil {
		return ReadResult{}, err
	}
	matches, ok := journalMatches[channel]
	if !ok || limit < 1 {
		return ReadResult{}, errors.New("неподдерживаемый канал или лимит")
	}
	limit = min(limit, maxBatch)
	base := []string{"--system", "--no-pager", "--quiet", "--output=json"}
	tail := func(reason string) (ReadResult, error) {
		stream, err := newStreamID()
		if err != nil {
			return ReadResult{}, err
		}
		now := time.Now().UTC()
		next := Cursor{StreamID: stream, Bookmark: "since:" + strconv.FormatInt(now.UnixMicro(), 10)}
		args := append(base, "--lines=1", "--output-fields=_PID")
		found := false
		err = query(ctx, append(args, matches...), func(row journalEntry) bool {
			found = true
			next.Bookmark = row.get("__CURSOR")
			return true
		})
		if err != nil {
			return ReadResult{}, err
		}
		if !found {
			visible := false
			if err = query(ctx, args, func(journalEntry) bool { visible = true; return true }); err != nil {
				return ReadResult{}, err
			}
			if !visible {
				return ReadResult{}, errors.New("системный журнал пуст или недоступен. Проверьте права systemd-journal")
			}
		}
		result := ReadResult{Cursor: next}
		if reason != "" {
			result.Gap = &Gap{Channel: channel, Reason: reason}
		}
		return result, nil
	}
	if cursor == (Cursor{}) {
		return tail("")
	}
	if !validStreamID(cursor.StreamID) {
		return tail("invalid_cursor")
	}
	args := append(base, "--output-fields=_COMM,_PID,_SYSTEMD_UNIT,UNIT,JOB_RESULT,PRIORITY,MESSAGE")
	checkAnchor := true
	if micros, ok := strings.CutPrefix(cursor.Bookmark, "since:"); ok {
		stamp, err := strconv.ParseInt(micros, 10, 64)
		if err != nil || stamp <= 0 {
			return tail("invalid_cursor")
		}
		args = append(args, fmt.Sprintf("--since=@%d.%06d", stamp/1000000, stamp%1000000))
		checkAnchor = false
	} else if validJournalCursor(cursor.Bookmark) {
		args = append(args, "--cursor="+cursor.Bookmark)
	} else {
		return tail("invalid_cursor")
	}
	result := ReadResult{Cursor: cursor}
	scanned := 0
	var invalidTime bool
	err := query(ctx, append(args, matches...), func(row journalEntry) bool {
		mark := row.get("__CURSOR")
		if checkAnchor {
			if mark != cursor.Bookmark {
				return false
			}
			checkAnchor = false
			return true
		}
		if event, ok := journalEvent(channel, cursor.StreamID, row); ok {
			if event.TimeUTC.After(time.Now().Add(5 * time.Minute)) {
				invalidTime = true
				return false
			}
			result.Events = append(result.Events, event)
		}
		result.Cursor.Bookmark = mark
		scanned++
		return scanned < maxScan && len(result.Events) < limit
	})
	if err != nil {
		return ReadResult{}, err
	}
	if invalidTime {
		return ReadResult{}, errors.New("время записи опережает часы агента")
	}
	if checkAnchor {
		return tail("bookmark_unavailable")
	}
	return result, nil
}
