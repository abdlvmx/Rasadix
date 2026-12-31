//go:build !standard

package securityevents

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"rasadix/internal/capacity"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The mirror has its own WAL and lifetime. It is reproducible and is not part
// of incident backups. No inventory or authentication data is sent to NIST.
type nvdMirror struct {
	cache                  map[[2]string][]PatchMatch
	generation, cachedHits int
	mu                     sync.Mutex
	db                     *sql.DB
	status                 MirrorStatus
	wake                   chan struct{}
	cancel                 context.CancelFunc
}
type MirrorStatus struct {
	Phase, Problem, Last string
	Count, Years, Total  int
	Running              bool
}

const mirrorSchema = `
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS batches(name TEXT PRIMARY KEY,digest TEXT,checked INTEGER);
CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY,modified TEXT NOT NULL,raw BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mirror_count(id INTEGER PRIMARY KEY,n INTEGER NOT NULL);
INSERT INTO mirror_count SELECT 1,(SELECT count(*) FROM records) WHERE NOT EXISTS(SELECT 1 FROM mirror_count);
CREATE TRIGGER IF NOT EXISTS nvd_new AFTER INSERT ON records BEGIN UPDATE mirror_count SET n=n+1 WHERE id=1; END;
CREATE TABLE IF NOT EXISTS affected(name TEXT NOT NULL,cve TEXT NOT NULL,score REAL,criteria TEXT NOT NULL,
 lo TEXT,hi TEXT,include_lo INTEGER,include_hi INTEGER,conditional INTEGER);
CREATE INDEX IF NOT EXISTS affected_product ON affected(name);
CREATE INDEX IF NOT EXISTS affected_cve ON affected(cve);
`

func (s *Store) mirrorDB(ctx context.Context) (*sql.DB, error) {
	m := &s.mirror
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.db != nil {
		return m.db, nil
	}
	path := s.path + ".nvd.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(1)
	if _, err = db.ExecContext(ctx, mirrorSchema); err != nil {
		db.Close()
		return nil, err
	}
	_ = os.Chmod(path, 0600)
	m.db = db
	return db, nil
}

func (s *Store) MirrorStatus(ctx context.Context) MirrorStatus {
	m := &s.mirror
	m.mu.Lock()
	v := m.status
	m.mu.Unlock()
	v.Total = s.now().UTC().Year() - 2001
	db, err := s.mirrorDB(ctx)
	if err == nil {
		err = db.QueryRowContext(ctx, `SELECT (SELECT n FROM mirror_count WHERE id=1),
 count(*) FILTER(WHERE name GLOB '[0-9][0-9][0-9][0-9]'),
 coalesce(datetime(max(checked) FILTER(WHERE name='modified'),'unixepoch'),'') FROM batches`).Scan(&v.Count, &v.Years, &v.Last)
	}
	if err != nil {
		v.Problem = "Не удалось прочитать локальный каталог"
	}
	return v
}

func (s *Store) WakeMirror() {
	m := &s.mirror
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Reconcile the annual files on initial load and after a gap longer than
// the incremental window. Recheck hashes weekly even when updates succeeded.
func (s *Store) RunMirror(ctx context.Context, client *http.Client, enabled func() bool) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	m := &s.mirror
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-m.wake:
		}
		if ctx.Err() != nil {
			return
		}
		delay := 2 * time.Hour
		if enabled() {
			work, cancel := context.WithCancel(ctx)
			m.mu.Lock()
			m.status = MirrorStatus{Running: true}
			m.cancel = cancel
			m.mu.Unlock()
			err := s.syncMirror(work, client)
			m.mu.Lock()
			m.cancel = nil
			m.status.Running = false
			if err != nil && work.Err() == nil {
				log.Printf("NVD %s: %v", m.status.Phase, err)
				m.status.Problem = "Ошибка обновления. Повтор через 30 минут"
				delay = 30 * time.Minute
			} else {
				m.status.Phase = ""
			}
			m.mu.Unlock()
			cancel()
		}
		timer.Reset(delay)
	}
}

var errMissingMeta = errors.New("NVD metadata: HTTP 404")

func (s *Store) syncMirror(ctx context.Context, client *http.Client) error {
	db, err := s.mirrorDB(ctx)
	if err != nil {
		return err
	}
	var last int64
	if err = db.QueryRowContext(ctx, "SELECT coalesce(max(checked),0) FROM batches WHERE name='modified'").Scan(&last); err != nil {
		return err
	}
	now := s.now().UTC()
	var pending error
	var pendingYear string
	for y := now.Year(); y >= 2002; y-- {
		var checked int64
		name := strconv.Itoa(y)
		if err = db.QueryRowContext(ctx, "SELECT coalesce(max(checked),0) FROM batches WHERE name=?", name).Scan(&checked); err != nil {
			return err
		}
		// A failed bootstrap can resume individual files for up to one day.
		if checked > now.Add(-24*time.Hour).Unix() || last > now.Add(-6*24*time.Hour).Unix() && checked > now.Add(-7*24*time.Hour).Unix() {
			continue
		}
		if err = s.syncBatch(ctx, client, db, name); err != nil {
			// The new annual feed can appear later than the modified feed.
			if errors.Is(err, errMissingMeta) {
				if pending == nil {
					pending = err
					pendingYear = name
				}
				continue
			}
			return err
		}
	}
	if err := s.syncBatch(ctx, client, db, "modified"); err != nil {
		return err
	}
	if pending != nil {
		s.mirror.mu.Lock()
		s.mirror.status.Phase = pendingYear
		s.mirror.mu.Unlock()
	}
	return pending
}

func (s *Store) syncBatch(ctx context.Context, client *http.Client, db *sql.DB, name string) error {
	m := &s.mirror
	m.mu.Lock()
	m.status.Phase = name
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 25*time.Minute)
	defer cancel()
	get := func(ext string) (io.ReadCloser, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-"+name+ext, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			if ext == ".meta" && resp.StatusCode == http.StatusNotFound {
				return nil, errMissingMeta
			}
			return nil, fmt.Errorf("NVD %s: HTTP %d", name, resp.StatusCode)
		}
		return resp.Body, nil
	}
	meta, err := get(".meta")
	if err != nil {
		return err
	}
	body, err := io.ReadAll(io.LimitReader(meta, 8192))
	meta.Close()
	if err != nil {
		return err
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		key, val, _ := strings.Cut(line, ":")
		values[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(val)
	}
	size, err := strconv.ParseInt(values["size"], 10, 64)
	digest := strings.ToLower(values["sha256"])
	if err != nil || size < 1 || size > 4<<30 || len(digest) != 64 {
		return ErrInvalid
	}
	now := s.now().Unix()
	res, err := db.ExecContext(ctx, "UPDATE batches SET checked=? WHERE name=? AND digest=?", now, name, digest)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	if err := capacity.Require(filepath.Dir(s.path), uint64(size)); err != nil {
		return err
	}
	bodyStream, err := get(".json.gz")
	if err != nil {
		return err
	}
	defer bodyStream.Close()
	gz, err := gzip.NewReader(io.LimitReader(bodyStream, 512<<20))
	if err != nil {
		return err
	}
	defer gz.Close()
	hash := sha256.New()
	limited := &io.LimitedReader{R: gz, N: size + 1}
	decoder := json.NewDecoder(io.TeeReader(limited, hash))
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = importNVD(ctx, tx, decoder); err != nil {
		return err
	}
	if limited.N != 1 || fmt.Sprintf("%x", hash.Sum(nil)) != digest {
		return fmt.Errorf("NVD %s: checksum mismatch", name)
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO batches VALUES(?,?,?)", name, digest, now); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	m.mu.Lock()
	m.generation++
	m.cache = nil
	m.cachedHits = 0
	m.mu.Unlock()
	return nil
}

func importNVD(ctx context.Context, tx *sql.Tx, d *json.Decoder) error {
	save, err := tx.PrepareContext(ctx, `INSERT INTO records VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET modified=excluded.modified,raw=excluded.raw WHERE excluded.modified>=records.modified AND excluded.raw<>records.raw`)
	if err != nil {
		return err
	}
	defer save.Close()
	clear, err := tx.PrepareContext(ctx, "DELETE FROM affected WHERE cve=?")
	if err != nil {
		return err
	}
	defer clear.Close()
	add, err := tx.PrepareContext(ctx, "INSERT INTO affected VALUES(?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer add.Close()
	if tok, e := d.Token(); e != nil || tok != json.Delim('{') {
		return ErrInvalid
	}
	count, total := 0, -1
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return e
		}
		switch key {
		case "totalResults":
			if e = d.Decode(&total); e != nil {
				return e
			}
		case "vulnerabilities":
			if tok, e := d.Token(); e != nil || tok != json.Delim('[') {
				return ErrInvalid
			}
			for d.More() {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				var row struct{ CVE json.RawMessage }
				if e = d.Decode(&row); e != nil {
					return e
				}
				var c nvdRecord
				if json.Unmarshal(row.CVE, &c) != nil || !nvdID.MatchString(c.ID) || c.LastModified == "" {
					return ErrInvalid
				}
				count++
				res, e := save.ExecContext(ctx, c.ID, c.LastModified, []byte(row.CVE))
				if e != nil {
					return e
				}
				if n, _ := res.RowsAffected(); n == 0 {
					continue
				}
				if _, e = clear.ExecContext(ctx, c.ID); e != nil {
					return e
				}
				if e = c.index(ctx, add); e != nil {
					return e
				}
			}
			if _, e = d.Token(); e != nil {
				return e
			}
		default:
			var skip json.RawMessage
			if e = d.Decode(&skip); e != nil {
				return e
			}
		}
	}
	if _, err = d.Token(); err != nil {
		return err
	}
	if _, err = d.Token(); err != io.EOF || count == 0 || total >= 0 && count != total {
		return ErrInvalid
	}
	return nil
}
