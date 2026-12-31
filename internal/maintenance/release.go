// Package maintenance switches between two operator-provisioned releases.
// The panel never accepts executable paths, commands or hashes from a client.
package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"rasadix/internal/backup"
	"rasadix/internal/edition"
	"rasadix/internal/version"
)

func numbers(v string) ([3]int, bool) {
	var parts [3]int
	fields := strings.Split(v, ".")
	if len(fields) != 3 {
		return parts, false
	}
	for i, s := range fields {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || strconv.Itoa(n) != s {
			return parts, false
		}
		parts[i] = n
	}
	return parts, true
}
func Compare(v, current string) (int, bool) {
	a, ok := numbers(v)
	if !ok {
		return 0, false
	}
	b, ok := numbers(current)
	if !ok {
		return 0, false
	}
	for i := range a {
		if a[i] > b[i] {
			return 1, true
		}
		if a[i] < b[i] {
			return -1, true
		}
	}
	return 0, true
}

func Latest(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/abdlvmx/Rasadix/releases/latest", nil)
	if err != nil {
		return "", err
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var release struct {
		Tag string `json:"tag_name"`
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&release) != nil {
		return "", errors.New("нет ответа GitHub")
	}
	v := strings.TrimPrefix(release.Tag, "v")
	if _, ok := numbers(v); !ok {
		return "", errors.New("неизвестная версия")
	}
	return v, nil
}

const state = ".release-active"
const update = ".release-request"

func Configured() bool {
	return (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && filepath.IsAbs(os.Getenv("NETADMIN_DATA_DIR")) && filepath.IsAbs(os.Getenv("RASADIX_NEXT_SERVER")) && len(os.Getenv("RASADIX_NEXT_SHA256")) == 64
}
func Pending(dir string) string {
	data, _ := os.ReadFile(filepath.Join(dir, update))
	if string(data) == "rollback" {
		return "rollback"
	}
	if len(data) > 0 {
		return "update"
	}
	return backup.PendingOperation(dir)
}
func Active(dir string) bool { _, err := os.Lstat(filepath.Join(dir, state)); return err == nil }
func Cancel(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, update)); err == nil {
		return os.Remove(filepath.Join(dir, update))
	}
	return backup.CancelOperation(dir)
}

func verify(ctx context.Context, sha string) (string, error) {
	path := os.Getenv("RASADIX_NEXT_SERVER")
	if !Configured() || sha != os.Getenv("RASADIX_NEXT_SHA256") {
		return "", errors.New("проверьте параметры обновления службы")
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 {
		return "", errors.New("файл обновления недоступен или имеет небезопасные права")
	}
	got, err := backup.Digest(path)
	if err != nil || got != sha {
		return "", errors.New("не совпала SHA-256 сервера")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	probe := func(flag string) string {
		b, e := exec.CommandContext(ctx, path, flag).Output()
		if e != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	if probe("-edition") != edition.ID || probe("-embedded-agent-edition") != edition.ID {
		return "", errors.New("редакции сервера и встроенного агента должны совпадать")
	}
	label := strings.TrimPrefix(probe("-version"), edition.Name+" ")
	v, _, _ := strings.Cut(label, " ")
	if _, ok := numbers(v); !ok {
		return "", errors.New("некорректная версия")
	}
	return v, nil
}

func Candidate(ctx context.Context) (string, error) {
	v, err := verify(ctx, os.Getenv("RASADIX_NEXT_SHA256"))
	if err != nil {
		return "", err
	}
	if n, ok := Compare(v, version.Value); !ok || n <= 0 {
		return "", errors.New("нужна более новая стабильная версия")
	}
	return v, nil
}

func Schedule(ctx context.Context, dir, op, name string) error {
	if Pending(dir) != "" || backup.Pending(filepath.Join(dir, "netadmin.db")) || backup.Pending(filepath.Join(dir, "security-events.db")) {
		return errors.New("сначала отмените другую операцию")
	}
	var data string
	switch op {
	case "update":
		if Active(dir) {
			return errors.New("обновление уже активно")
		}
		v, err := Candidate(ctx)
		if err != nil {
			return err
		}
		if v != name {
			return errors.New("повторите проверку версии")
		}
		data = os.Getenv("RASADIX_NEXT_SHA256")
	case "rollback":
		if !Active(dir) {
			return errors.New("нет предыдущей версии")
		}
		data = "rollback"
	case "restore":
		if Active(dir) {
			return errors.New("сначала завершите переход на новую версию")
		}
		for _, s := range backup.Snapshots(dir) {
			if s == name {
				return backup.Schedule(dir, name)
			}
		}
		return errors.New("снимок не найден")
	case "snapshot":
		return backup.Schedule(dir, "snapshot")
	default:
		return errors.New("неизвестная операция")
	}
	f, err := os.OpenFile(filepath.Join(dir, update), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// Startup is called by the original service executable before config.Load.
// Keep starting it until the operator promotes the new release.
func Startup(dir string) error {
	if os.Getenv("RASADIX_CHILD_RELEASE") == "1" {
		return nil
	}
	active := filepath.Join(dir, state)
	request := filepath.Join(dir, update)
	data, e := os.ReadFile(active)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	req, err := os.ReadFile(request)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil && (len(req) == 0 || backup.Pending(filepath.Join(dir, "netadmin.db")) || backup.Pending(filepath.Join(dir, "security-events.db"))) {
		return errors.New("проверьте запрос обновления и отложенные восстановления")
	}
	if e == nil {
		sha, snapshot, ok := strings.Cut(string(data), " ")
		if !ok {
			return errors.New("неверное состояние обновления")
		}
		if string(req) == "rollback" {
			if err = backup.Rollback(dir, snapshot); err != nil {
				return err
			}
			if err = os.Remove(active); err != nil {
				return err
			}
			return os.Remove(request)
		}
		if len(req) > 0 {
			if string(req) != sha {
				return errors.New("конфликт обновлений")
			}
			if err = os.Remove(request); err != nil {
				return err
			}
		}
		if _, err = verify(context.Background(), sha); err != nil {
			return err
		}
		if err = backup.RunOffline(dir); err != nil {
			return err
		}
		return launch()
	}
	if string(req) == "rollback" {
		return os.Remove(request)
	}
	if err = backup.RunOffline(dir); err != nil {
		return err
	}
	if len(req) == 0 {
		return nil
	}
	if string(req) != os.Getenv("RASADIX_NEXT_SHA256") {
		return errors.New("изменился файл обновления")
	}
	if _, err = Candidate(context.Background()); err != nil {
		return err
	}
	name, err := backup.Snapshot(dir)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".release-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = fmt.Fprintf(tmp, "%s %s", req, name)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), active); err != nil {
		return err
	}
	if err = os.Remove(request); err != nil {
		return err
	}
	return launch()
}
