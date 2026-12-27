//go:build securityevents && linux

package eventlog

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Non-string journal fields (oversized, binary or repeated values) are
// deliberately ignored. No raw message or command line enters the queue.
type journalEntry map[string]json.RawMessage

func (j journalEntry) get(key string) string {
	raw := j[key]
	var v string
	if len(raw) > 0 && raw[0] == '"' {
		_ = json.Unmarshal(raw, &v)
	}
	return v
}

var (
	sshLogin      = regexp.MustCompile(`^(Accepted|Failed) ([^ /]+)(?:/[^ ]+)? for (?:invalid user )?([^ ]+) from ([^ ]+)`)
	sshInvalid    = regexp.MustCompile(`^Invalid user ([^ ]+) from ([^ ]+)`)
	sshDisconnect = regexp.MustCompile(`^(?:Disconnected from|Connection closed by) (?:authenticating |invalid )?user ([^ ]+) ([^ ]+)`)
	session       = regexp.MustCompile(`\(([^:()]+):session\): session (opened|closed) for user ([^ (]+)`)
	pamFailure    = regexp.MustCompile(`\(([^:()]+):auth\): authentication failure`)
	sudoTarget    = regexp.MustCompile(`(?:^|;[ ]*)USER=([^ ;]+)`)
)

func journalEvent(channel, stream string, j journalEntry) (Event, bool) {
	msg, comm := j.get("MESSAGE"), j.get("_COMM")
	fields := map[string]string{}
	put := func(k, v string) {
		if validLinuxField(k, v) {
			fields[k] = v
		}
	}
	id := 0
	switch channel {
	case "SSH":
		if !strings.HasPrefix(comm, "sshd") {
			return Event{}, false
		}
		if m := sshLogin.FindStringSubmatch(msg); m != nil {
			id = SSHAccepted
			if m[1] == "Failed" {
				id = SSHFailed
			}
			put("Method", m[2])
			put("User", m[3])
			put("IpAddress", m[4])
		} else if m := sshInvalid.FindStringSubmatch(msg); m != nil {
			id = SSHInvalid
			put("User", m[1])
			put("IpAddress", m[2])
		} else if m := sshDisconnect.FindStringSubmatch(msg); m != nil {
			id = SSHClosed
			put("User", m[1])
			put("IpAddress", m[2])
		}
	case "sudo":
		if comm != "sudo" && comm != "sudoedit" {
			return Event{}, false
		}
		header, _, command := strings.Cut(msg, "COMMAND=")
		actor, _, _ := strings.Cut(header, ":")
		put("User", strings.TrimSpace(actor))
		if m := sudoTarget.FindStringSubmatch(header); m != nil {
			put("RunAs", m[1])
		}
		lowerHeader := strings.ToLower(header)
		switch {
		case strings.Contains(lowerHeader, "incorrect password attempt"), strings.Contains(lowerHeader, "authentication failure"), strings.Contains(lowerHeader, "a password is required"):
			id = SudoFailed
		case strings.Contains(lowerHeader, "not in sudoers"), strings.Contains(lowerHeader, "not allowed"), strings.Contains(lowerHeader, "not authorized"), strings.Contains(lowerHeader, "command rejected"):
			id = SudoDenied
		case command && strings.Contains(lowerHeader, "tty=") && fields["RunAs"] != "":
			id = SudoAllowed
		}
		if id == SudoFailed && fields["User"] == "" {
			pamFields(header, put)
		}
	case "Auth":
		if m := session.FindStringSubmatch(msg); m != nil {
			id = AuthOpen
			if m[2] == "closed" {
				id = AuthClose
			}
			put("Service", m[1])
			put("User", m[3])
		} else if m := pamFailure.FindStringSubmatch(msg); m != nil {
			id = AuthFailed
			put("Service", m[1])
			pamFields(msg, put)
		}
		if fields["Service"] == "" {
			return Event{}, false
		}
	case "systemd":
		priority := j.get("PRIORITY")
		put("Priority", priority)
		if j.get("_PID") == "1" && comm == "systemd" {
			put("Unit", j.get("UNIT"))
			switch {
			case strings.HasPrefix(msg, "Failed to "), strings.Contains(msg, ": Failed with result"), j.get("JOB_RESULT") == "failed":
				id = UnitFailed
			case strings.HasPrefix(msg, "Starting "):
				id = UnitStarting
			case strings.HasPrefix(msg, "Started "):
				id = UnitStarted
			case strings.HasPrefix(msg, "Stopping "):
				id = UnitStopping
			case strings.HasPrefix(msg, "Stopped "):
				id = UnitStopped
			case strings.HasPrefix(msg, "Reloaded "):
				id = UnitReloaded
			}
		}
		if id == 0 && !strings.HasPrefix(comm, "sshd") && comm != "sudo" && comm != "sudoedit" {
			if fields["Unit"] == "" {
				put("Unit", j.get("_SYSTEMD_UNIT"))
			}
			switch priority {
			case "4":
				id = UnitWarning
			case "0", "1", "2", "3":
				id = UnitError
			}
		}
	}
	s, ok := LinuxSpec(id)
	if !ok || !ValidLinuxFields(channel, fields) {
		return Event{}, false
	}
	for name := range fields {
		if !s.Fields[name] {
			delete(fields, name)
		}
	}
	micros, err := strconv.ParseInt(j.get("__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil || micros <= 0 {
		return Event{}, false
	}
	hash := sha256.Sum256([]byte(j.get("__CURSOR")))
	return Event{Channel: channel, Provider: s.Provider, EventID: id, Version: 1, StreamID: stream,
		RecordID: binary.BigEndian.Uint64(hash[:8]) | 1, TimeUTC: time.UnixMicro(micros).UTC(), Fields: fields}, true
}
func pamFields(msg string, put func(string, string)) {
	for _, part := range strings.Fields(msg) {
		key, v, _ := strings.Cut(part, "=")
		switch key {
		case "user":
			put("User", v)
		case "rhost":
			put("IpAddress", v)
		}
	}
}
