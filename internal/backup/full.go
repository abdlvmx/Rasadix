package backup

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"rasadix/internal/capacity"
	"rasadix/internal/config"
	"rasadix/internal/installtxn"
)

// Only server-owned data. Portable installations can share their directory
// with executables and unrelated files. Never restore executable paths.
var databases = []string{"netadmin.db", "security-events.db", "security-events.db.nvd.db"}
var managed = []string{"config.json", "config-secrets.key", "mfa.key", "siem-connectors.json", "siem-connectors.key", "server.crt", "server.key", "tls", "certs", "packages"}
var fullName = regexp.MustCompile(`^full-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z$`)

const vault = "server-snapshots"

func Snapshots(dir string) []string {
	var names []string
	entries, _ := os.ReadDir(filepath.Join(dir, vault))
	for _, e := range entries {
		if e.IsDir() && fullName.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	return names
}

func inventory(dir string) (map[string]uint64, uint64, error) {
	files := map[string]uint64{}
	var total uint64
	for _, name := range append(append([]string{}, managed...), databases...) {
		root := filepath.Join(dir, name)
		if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, 0, err
		}
		err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.IsDir() {
				if name != "tls" && name != "certs" && name != "packages" {
					return fmt.Errorf("неверный каталог %s", name)
				}
				return nil
			}
			info, err := e.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("недопустимый файл %s", p)
			}
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			files[rel] = uint64(info.Size())
			total += uint64(info.Size())
			return nil
		})
		if err != nil {
			return nil, 0, err
		}
	}
	return files, total, nil
}

func Digest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func sealDatabases(dir string) error {
	for _, name := range databases {
		p := filepath.Join(dir, name)
		info, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) && name != "netadmin.db" {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("недоступна база %s", name)
		}
		d, err := sql.Open("sqlite", p)
		if err != nil {
			return err
		}
		var busy, n, done int
		err = d.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &n, &done)
		closeErr := d.Close()
		if err != nil || busy != 0 || closeErr != nil {
			return fmt.Errorf("не удалось завершить WAL %s", name)
		}
	}
	return nil
}

func checkData(dir string) error {
	_, err := os.Stat(filepath.Join(dir, "config.json"))
	if err != nil {
		return err
	}
	if err = config.ValidateAt(dir); err != nil {
		return err
	}
	if _, err = config.ReadConnectorData(dir); err != nil {
		return err
	}
	if err = Verify(filepath.Join(dir, "netadmin.db")); err != nil {
		return err
	}
	for _, name := range databases[1:] {
		path := filepath.Join(dir, name)
		if _, err = os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		d, err := sql.Open("sqlite", path)
		if err != nil {
			return err
		}
		var result string
		err = d.QueryRow("PRAGMA quick_check").Scan(&result)
		d.Close()
		if err != nil || result != "ok" {
			return fmt.Errorf("повреждена база %s", name)
		}
	}
	return nil
}

func safeDir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() {
		return errors.New("недоступен каталог снимков")
	}
	return nil
}

// Snapshot runs only before the server opens any workers or database handles.
func Snapshot(dir string) (string, error) {
	if err := sealDatabases(dir); err != nil {
		return "", err
	}
	files, total, err := inventory(dir)
	if err != nil {
		return "", err
	}
	if err = capacity.Require(dir, total); err != nil {
		return "", err
	}
	root := filepath.Join(dir, vault)
	if err = safeDir(root); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(root, ".partial-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	sums := map[string]string{}
	for name := range files {
		dst := filepath.Join(stage, name)
		if err = os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return "", err
		}
		src := filepath.Join(dir, name)
		h := sha256.New()
		if err = copyWithDigest(src, dst, h); err != nil {
			return "", err
		}
		sums[name] = fmt.Sprintf("%x", h.Sum(nil))
	}
	manifest, err := json.Marshal(sums)
	if err != nil {
		return "", err
	}
	if err = os.WriteFile(filepath.Join(stage, "manifest.json"), manifest, 0600); err != nil {
		return "", err
	}
	if _, _, err = verifySnapshot(stage); err != nil {
		return "", err
	}
	name := time.Now().UTC().Format("full-20060102T150405.000000000Z")
	if err = os.Rename(stage, filepath.Join(root, name)); err != nil {
		return "", err
	}
	return name, nil
}

func verifySnapshot(dir string) (map[string]uint64, uint64, error) {
	files, total, err := inventory(dir)
	if err != nil {
		return nil, 0, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	var sums map[string]string
	if err != nil || json.Unmarshal(data, &sums) != nil || len(sums) != len(files) {
		return nil, 0, errors.New("неполный снимок")
	}
	for name := range files {
		digest, e := Digest(filepath.Join(dir, name))
		if e != nil || digest != sums[name] {
			return nil, 0, fmt.Errorf("контрольная сумма %s", name)
		}
	}
	return files, total, checkData(dir)
}

func snapshotSource(dir, name string) (string, error) {
	if !fullName.MatchString(name) {
		return "", errors.New("неверное имя снимка")
	}
	root := filepath.Join(dir, vault)
	if err := safeDir(root); err != nil {
		return "", err
	}
	src := filepath.Join(root, name)
	if fi, err := os.Lstat(src); err != nil || !fi.IsDir() {
		return "", errors.New("нет снимка")
	}
	return src, nil
}

func CheckSnapshot(dir, name string) error {
	src, err := snapshotSource(dir, name)
	if err != nil {
		return err
	}
	_, _, err = verifySnapshot(src)
	return err
}

func RestoreSnapshot(dir, name string) error {
	src, err := snapshotSource(dir, name)
	if err != nil {
		return err
	}
	files, total, err := verifySnapshot(src)
	if err != nil {
		return err
	}
	if err = capacity.Require(dir, total); err != nil {
		return err
	}
	old, _, err := inventory(dir)
	if err != nil {
		return err
	}
	var changes []installtxn.File
	for name := range files {
		dst := filepath.Join(dir, name)
		if err = os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return err
		}
		changes = append(changes, installtxn.File{Path: dst, Source: filepath.Join(src, name), Mode: 0600})
		delete(old, name)
	}
	for _, db := range databases {
		for _, suffix := range []string{"-shm", "-wal", "-journal"} {
			old[db+suffix] = 0
		}
	}
	for name := range old {
		changes = append(changes, installtxn.File{Path: filepath.Join(dir, name), Remove: true})
	}
	// installtxn locks the first destination directory. Keep that lock outside the package tree.
	sort.Slice(changes, func(i, j int) bool { return filepath.Dir(changes[i].Path) < filepath.Dir(changes[j].Path) })
	return installtxn.Apply(changes, installtxn.Hooks{Verify: func() error {
		if err := checkData(dir); err != nil {
			return err
		}
		db, err := sql.Open("sqlite", filepath.Join(dir, "netadmin.db"))
		if err != nil {
			return err
		}
		defer db.Close()
		_, err = db.Exec("DELETE FROM sessions; DELETE FROM mfa_challenges")
		return err
	}})
}

// A pending operation survives a power failure. After the safety snapshot
// exists, retries always restore the original target instead of copying a
// partially replaced data set.
const requestFile = ".server-maintenance"

func PendingOperation(dir string) string {
	if _, err := os.Lstat(filepath.Join(dir, requestFile+".active")); err == nil {
		return "restoring"
	}
	data, _ := os.ReadFile(filepath.Join(dir, requestFile))
	return strings.TrimSpace(string(data))
}
func Schedule(dir, op string) error {
	if op != "snapshot" && !fullName.MatchString(op) {
		return errors.New("неверная операция")
	}
	if Pending(filepath.Join(dir, "netadmin.db")) || Pending(filepath.Join(dir, "security-events.db")) {
		return errors.New("уже запланировано восстановление")
	}
	f, err := os.OpenFile(filepath.Join(dir, requestFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.WriteString(op); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	return errors.Join(err, closeErr)
}
func CancelOperation(dir string) error { return os.Remove(filepath.Join(dir, requestFile)) }
func RunOffline(dir string) error      { return runOffline(dir, "") }

// Rollback resumes only the snapshot associated with the active release.
func Rollback(dir, snapshot string) error {
	if !fullName.MatchString(snapshot) {
		return errors.New("неверное имя снимка отката")
	}
	if PendingOperation(dir) == "" {
		if err := Schedule(dir, snapshot); err != nil {
			return err
		}
	}
	return runOffline(dir, snapshot)
}

func runOffline(dir, expected string) error {
	request := filepath.Join(dir, requestFile)
	active := request + ".active"
	data, err := os.ReadFile(active)
	fresh := errors.Is(err, fs.ErrNotExist)
	if fresh {
		data, err = os.ReadFile(request)
		if errors.Is(err, fs.ErrNotExist) && expected == "" {
			return nil
		}
	}
	if err != nil {
		return err
	}
	if expected != "" && string(data) != expected {
		return errors.New("отложенная операция не соответствует снимку отката")
	}
	if fresh {
		if Pending(filepath.Join(dir, "netadmin.db")) || Pending(filepath.Join(dir, "security-events.db")) {
			return errors.New("конфликт восстановления")
		}
		if string(data) != "snapshot" {
			if err = CheckSnapshot(dir, string(data)); err != nil {
				return err
			}
		}
		if _, err = Snapshot(dir); err != nil {
			return err
		}
		if string(data) == "snapshot" {
			return os.Remove(request)
		}
		if err = os.Rename(request, active); err != nil {
			return err
		}
	}
	if err = RestoreSnapshot(dir, string(data)); err != nil {
		return err
	}
	return os.Remove(active)
}
