//go:build !standard && linux

package eventlog

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxIdentities  = 8192
	maxConfigFiles = 512
	maxFileSize    = 2 << 20
	maxScanBytes   = 16 << 20
	unknownFile    = "?"
)

var errAccountData = errors.New("не удалось проверить локальные учётные записи и группы. Проверьте формат и доступ к /etc/passwd и /etc/group")
var errNotRegular = errors.New("объект не является обычным файлом")
var errScanLimit = errors.New("превышен лимит проверки файлов Linux")

// The bookmark is local to the agent. Account names are represented only
// by fingerprints. Configuration files never enter the event payload.
type integrityState struct {
	Channel  string
	Sequence uint64
	Values   map[string]string
}

type accountEntry struct{ user, group string }

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return base64.RawStdEncoding.EncodeToString(sum[:])
}

// A service account may be able to stat a root-owned configuration
// without being able to read it. Keep a local metadata fingerprint only.
type metadataOnly struct{ fingerprint string }

func (*metadataOnly) Error() string {
	return "доступны только атрибуты файла"
}

// Never follow symbolic links, even in intermediate path components.
// root is /etc in production and a private fixture directory in tests.
func openLocal(root, path string, directory bool) (*os.File, error) {
	if !strings.HasPrefix(path, "/etc/") {
		return nil, os.ErrInvalid
	}
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Open(root, flags|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(path, "/etc/"), "/"), "/")
	for n, part := range parts {
		if part == "" || part == ".." || part == "." {
			unix.Close(fd)
			return nil, os.ErrInvalid
		}
		mode := flags
		var st unix.Stat_t
		if n < len(parts)-1 || directory {
			mode |= unix.O_DIRECTORY
		} else {
			if err = unix.Fstatat(fd, part, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				unix.Close(fd)
				return nil, err
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG {
				unix.Close(fd)
				return nil, errNotRegular
			}
		}
		next, e := unix.Openat(fd, part, mode, 0)
		unix.Close(fd)
		if e == unix.EACCES && mode == flags {
			attributes := fmt.Sprintf("%d:%d:%d:%d:%o:%d:%d:%d", st.Dev, st.Ino, st.Size, st.Uid, st.Mode, st.Gid, st.Ctim.Sec, st.Ctim.Nsec)
			return nil, &metadataOnly{fingerprint: "stat:" + digest([]byte(attributes))}
		}
		if e != nil {
			return nil, e
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

func localFile(root, path string) ([]byte, string, error) {
	f, err := openLocal(root, path, false)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(int(f.Fd()), &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, "", os.ErrInvalid
	}
	if before.Size > maxFileSize {
		return nil, "", errScanLimit
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil || int64(len(data)) != before.Size || unix.Fstat(int(f.Fd()), &after) != nil || before.Ctim != after.Ctim {
		return nil, "", os.ErrInvalid
	}
	return data, fmt.Sprintf("%o:%d:%d:", before.Mode, before.Uid, before.Gid), nil
}

func readAccounts(root string) (map[string]accountEntry, error) {
	passwd, _, err := localFile(root, "/etc/passwd")
	if err != nil {
		return nil, errAccountData
	}
	group, _, err := localFile(root, "/etc/group")
	if err != nil {
		return nil, errAccountData
	}
	entries := map[string]accountEntry{}
	add := func(user, g string) error {
		if !validLinuxField("User", user) {
			return errAccountData
		}
		entries[digest([]byte(user+"\x00"+g))] = accountEntry{user, g}
		if len(entries) > maxIdentities {
			return errScanLimit
		}
		return nil
	}
	primary := map[uint64][]string{}
	users := 0
	for line := range strings.SplitSeq(string(passwd), "\n") {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		parts := strings.SplitN(line, ":", 7)
		if len(parts) != 7 {
			return nil, errAccountData
		}
		gid, err := strconv.ParseUint(parts[3], 10, 32)
		if err != nil {
			return nil, errAccountData
		}
		if err = add(parts[0], ""); err != nil {
			return nil, err
		}
		primary[gid] = append(primary[gid], parts[0])
		users++
	}
	groups := 0
	for line := range strings.SplitSeq(string(group), "\n") {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		parts := strings.SplitN(line, ":", 4)
		if len(parts) != 4 {
			return nil, errAccountData
		}
		groups++
		if !privilegedGroup(parts[0]) {
			continue
		}
		gid, err := strconv.ParseUint(parts[2], 10, 32)
		if err != nil {
			return nil, errAccountData
		}
		for _, user := range primary[gid] {
			if err = add(user, parts[0]); err != nil {
				return nil, err
			}
		}
		for user := range strings.SplitSeq(parts[3], ",") {
			if user != "" {
				if err = add(user, parts[0]); err != nil {
					return nil, err
				}
			}
		}
	}
	if users == 0 || groups == 0 {
		return nil, errAccountData
	}
	return entries, nil
}

// Preserve the last known fingerprint across permission errors. A first
// successful read after an inaccessible baseline is not a creation.
func fileSnapshot(ctx context.Context, root, channel string, old map[string]string) (map[string]string, string, error) {
	paths := map[string]bool{}
	for _, path := range fixedFiles[channel] {
		paths[path] = true
	}
	current := map[string]string{}
	warning := ""
	unavailable := func(path string) {
		warning = "Недоступен объект " + path + ". Проверьте права, тип и размер."
		if len(warning) > 255 {
			warning = "Часть файлов недоступна. Проверьте права, тип и размер файлов."
		}
		current[path] = old[path]
		if current[path] == "" {
			current[path] = unknownFile
		}
	}
	for _, dir := range configDirs[channel] {
		f, err := openLocal(root, dir, true)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		var names []string
		if err == nil {
			names, err = f.Readdirnames(maxConfigFiles + 1)
			f.Close()
		}
		if err != nil && !errors.Is(err, io.EOF) {
			unavailable(dir)
			for path, value := range old {
				if strings.HasPrefix(path, dir) {
					current[path] = value
				}
			}
			continue
		}
		if len(names) > maxConfigFiles {
			return nil, "", errScanLimit
		}
		for _, name := range names {
			path := dir + name
			if fileChannel(path) == channel {
				paths[path] = true
			}
		}
	}
	if len(paths) > maxConfigFiles {
		return nil, "", errScanLimit
	}
	total := 0
	for path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		data, mode, err := localFile(root, path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			var metadata *metadataOnly
			if errors.As(err, &metadata) {
				if warning == "" {
					warning = "Для части файлов доступны только атрибуты. Проверка содержимого ограничена."
				}
				current[path] = metadata.fingerprint
				continue
			}
			unavailable(path)
			if errors.Is(err, errNotRegular) {
				current[path] = "nonregular"
			}
			continue
		}
		total += len(data)
		if total > maxScanBytes {
			return nil, "", errScanLimit
		}
		current[path] = mode + digest(data)
	}
	return current, warning, nil
}

func readIntegrity(ctx context.Context, root, channel string, cursor Cursor, limit int) (ReadResult, error) {
	var result ReadResult
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if limit < 1 || channel != "Accounts" && fixedFiles[channel] == nil {
		return result, os.ErrInvalid
	}
	limit = min(limit, maxBatch)
	var previous integrityState
	initial := cursor == (Cursor{})
	if !initial && (!validStreamID(cursor.StreamID) || json.Unmarshal([]byte(cursor.Bookmark), &previous) != nil || previous.Channel != channel || previous.Values == nil) {
		result.Gap = &Gap{Channel: channel, Reason: "invalid_cursor"}
		initial = true
	}
	if initial {
		stream, err := newStreamID()
		if err != nil {
			return result, err
		}
		cursor.StreamID = stream
		previous = integrityState{Channel: channel, Values: map[string]string{}}
	}
	next := map[string]string{}
	var accounts map[string]accountEntry
	var err error
	if channel == "Accounts" {
		accounts, err = readAccounts(root)
		for key := range accounts {
			next[key] = "1"
		}
	} else {
		next, result.Warning, err = fileSnapshot(ctx, root, channel, previous.Values)
	}
	if err != nil {
		return result, err
	}
	if !initial {
		keys := make([]string, 0, len(next))
		for k := range next {
			keys = append(keys, k)
		}
		if channel != "Accounts" {
			for k := range previous.Values {
				if _, ok := next[k]; !ok && fileChannel(k) == channel {
					keys = append(keys, k)
				}
			}
		}
		slices.Sort(keys)
		now := time.Now().UTC()
		for _, key := range keys {
			old, value := previous.Values[key], next[key]
			if old == value || old == unknownFile || value == unknownFile {
				continue
			}
			var id int
			fields := map[string]string{}
			if channel == "Accounts" {
				entry := accounts[key]
				id = AccountCreated
				fields["User"] = entry.user
				if entry.group != "" {
					id = PrivilegedGroupAdded
					fields["Group"] = entry.group
				}
			} else {
				if fileChannel(key) != channel {
					continue
				}
				id = SystemFileChanged
				if channel == "SSHConfig" {
					id = SSHConfigChanged
				}
				fields["Path"] = key
				fields["Change"] = "modified"
				if old == "" {
					if previous.Values[key[:strings.LastIndexByte(key, '/')+1]] == unknownFile {
						continue
					}
					fields["Change"] = "created"
				} else if value == "" {
					fields["Change"] = "removed"
				}
			}
			if len(result.Events) >= limit {
				// Do not advance past unsent changes. The next pass will compare them again.
				if old == "" {
					delete(next, key)
				} else {
					next[key] = old
				}
				continue
			}
			previous.Sequence++
			spec, _ := LinuxSpec(id)
			result.Events = append(result.Events, Event{StreamID: cursor.StreamID, Channel: channel, Provider: spec.Provider, EventID: id, RecordID: previous.Sequence, Version: 1, TimeUTC: now, Fields: fields})
		}
	}
	previous.Values = next
	encoded, err := json.Marshal(previous)
	if err != nil {
		return ReadResult{}, err
	}
	cursor.Bookmark = string(encoded)
	result.Cursor = cursor
	return result, nil
}
