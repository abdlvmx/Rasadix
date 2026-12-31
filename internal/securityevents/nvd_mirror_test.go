//go:build !standard

package securityevents

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type mirrorTransport func(*http.Request) (*http.Response, error)

func (f mirrorTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNVDBatchAndInventory(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	db, err := s.mirrorDB(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-0001","lastModified":"2025-02-01","vulnStatus":"Analyzed","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":8.3}}]},"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*","versionStartIncluding":"1.9","versionEndExcluding":"2.0"},{"vulnerable":false,"criteria":"cpe:2.3:a:example:other:1.9:*:*:*:*:*:*:*"}]}]}]}}]}`
	bad := false
	client := &http.Client{Transport: mirrorTransport(func(r *http.Request) (*http.Response, error) {
		var buf bytes.Buffer
		if strings.HasSuffix(r.URL.Path, ".meta") {
			digest := sha256.Sum256([]byte(raw))
			if bad {
				digest[0] ^= 1
			}
			fmt.Fprintf(&buf, "size:%d\r\nsha256:%X\r\n", len(raw), digest)
		} else {
			w := gzip.NewWriter(&buf)
			w.Write([]byte(raw))
			w.Close()
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(&buf)}, nil
	})}
	if err = s.syncBatch(ctx, client, db, "2025"); err != nil {
		t.Fatal(err)
	}
	list := [][2]string{{"Example Widget", "1.9"}, {"Example Widget", "1.10"}, {"Example Widget", "2.0"}, {"Example Widget", "1.8"}, {"Example Widget", "1.9beta"}, {"Widget", "1.9"}, {"Example Other", "1.9"}, {"Different Widget", "1.9"}}
	verify := func(count int) {
		t.Helper()
		matches, err := s.DeviceCatalog(ctx, 17, list, true)
		if err != nil || len(matches) != count {
			t.Fatal(matches, err)
		}
		if count == 0 {
			return
		}
		if !matches[2].Review || matches[0].Review || matches[0].Score != 8.3 {
			t.Fatal(matches)
		}
	}
	verify(3)
	if status := s.MirrorStatus(ctx); status.Count != 1 || status.Years != 1 {
		t.Fatal(status)
	}
	if err = s.ExcludePatch(ctx, 17, Advisory{CVE: "CVE-2025-0001", Product: "Example Widget", Version: "1.9"}, "approved", 7, false); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{17, 18} {
		result, e := s.DeviceCatalog(ctx, id, list[:1], true)
		if e != nil || len(result) != 1 || (result[0].Reason != "") != (id == 17) {
			t.Fatal(id, result, e)
		}
	}
	assigned := Advisory{Product: "Example Widget", Version: "1.9", CVE: "CVE-2025-0001", Score: 8, Remedy: "review"}
	if err = s.AssignPatch(ctx, 18, assigned, 5, "2027-01-03"); err != nil {
		t.Fatal(err)
	}
	checkTasks := func(n int) {
		t.Helper()
		tasks, e := s.PatchTasks(ctx, []int64{18}, 5, false, 0)
		if e != nil || len(tasks) != n {
			t.Fatalf("expected %d tasks, got %+v: %v", n, tasks, e)
		}
	}
	raw = strings.ReplaceAll(strings.ReplaceAll(raw, "2025-02-01", "2025-03-01"), "Analyzed", "Rejected")
	bad = true
	if err = s.syncBatch(ctx, client, db, "modified"); err == nil {
		t.Fatal("accepted bad digest")
	}
	verify(3)
	checkTasks(1)
	bad = false
	if err = s.syncBatch(ctx, client, db, "modified"); err != nil {
		t.Fatal(err)
	}
	verify(0)
	checkTasks(0)
	if err = s.SaveCatalog(ctx, []Advisory{assigned}); err != nil {
		t.Fatal(err)
	}
	checkTasks(1)
}

func TestMirrorNewYear(t *testing.T) {
	s := openTestStore(t)
	s.now = func() time.Time { return time.Date(2003, 1, 1, 0, 0, 0, 0, time.UTC) }
	var paths []string
	client := &http.Client{Transport: mirrorTransport(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "2003.meta") {
			return &http.Response{StatusCode: 404, Body: http.NoBody}, nil
		}
		raw := []byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2002-1000","lastModified":"2002-01-01","vulnStatus":"Analyzed"}}]}`)
		var buf bytes.Buffer
		if strings.HasSuffix(r.URL.Path, ".meta") {
			fmt.Fprintf(&buf, "size:%d\nsha256:%x\n", len(raw), sha256.Sum256(raw))
		} else {
			w := gzip.NewWriter(&buf)
			w.Write(raw)
			w.Close()
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(&buf)}, nil
	})}
	err := s.syncMirror(t.Context(), client)
	if err == nil || len(paths) != 5 || !strings.Contains(paths[4], "modified") || s.MirrorStatus(t.Context()).Years != 1 {
		t.Fatal(paths, err)
	}
}
