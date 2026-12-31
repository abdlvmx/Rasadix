package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func uploadTestPackage(t *testing.T, app *App, session *http.Cookie, name string, data []byte, extra ...string) *http.Response {
	t.Helper()
	var body bytes.Buffer
	m := multipart.NewWriter(&body)
	part, err := m.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatal(err)
	}
	for _, other := range extra {
		if _, err := m.CreateFormFile("file", other); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/packages/upload", &body)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Content-Type", m.FormDataContentType())
	req.Header.Set("X-CSRF-Token", "test-token")
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: "test-token"})
	req.AddCookie(session)
	w := httptest.NewRecorder()
	app.Routes().ServeHTTP(w, req)
	return w.Result()
}

func TestPackageUploadRejected(t *testing.T) {
	app := newTestApp(t)
	admin := sessionFor(t, app, "uploader", "admin")
	for _, tc := range []struct{ name, data string }{
		{"empty.cmd", ""}, {"space.bat", " \r\n"}, {"data.zip", "data"},
		{"setup.exe", "MZ"}, {"noext", "text"}, {"file.msi", "not an installer"},
		{"script.ps1", "abc\x00def"}, {"bad.cmd", "a\x01b"},
		{"bad.ps1", "\xff\xfeX"}, {"bad.ps1", "text" + string(bytes.Repeat([]byte{'a'}, 65536)) + "\x00"},
	} {
		res := uploadTestPackage(t, app, admin, tc.name, []byte(tc.data))
		if res.StatusCode != 303 || !strings.HasPrefix(res.Header.Get("Location"), "/packages?error=") {
			t.Errorf("%s: %d %s", tc.name, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if res := uploadTestPackage(t, app, admin, "a.cmd", []byte("rem sample"), "b.cmd"); !strings.HasPrefix(res.Header.Get("Location"), "/packages?error=") {
		t.Error("multiple files accepted")
	}
	viewer := sessionFor(t, app, "reader", "viewer")
	if res := uploadTestPackage(t, app, viewer, "a.cmd", []byte("rem sample")); res.StatusCode != http.StatusForbidden {
		t.Errorf("viewer status %d", res.StatusCode)
	}
	assertEmptyPackageStore(t, app)
}

func assertEmptyPackageStore(t *testing.T, app *App) {
	t.Helper()
	var count int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM packages").Scan(&count); err != nil || count != 0 {
		t.Errorf("rows=%d err=%v", count, err)
	}
	if files, err := os.ReadDir(packagesDir()); err != nil || len(files) != 0 {
		t.Errorf("files=%d err=%v", len(files), err)
	}
}

func TestPackageUploadFormats(t *testing.T) {
	app := newTestApp(t)
	admin := sessionFor(t, app, "uploader", "admin")
	pe := make([]byte, 1024)
	copy(pe, "MZ")
	binary.LittleEndian.PutUint32(pe[60:], 128)
	copy(pe[128:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(pe[132:], 0x8664)
	pe[134], pe[148], pe[150] = 1, 240, 2
	binary.LittleEndian.PutUint16(pe[152:], 0x20b)
	msi := make([]byte, 1536)
	copy(msi, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
	msi[26], msi[28], msi[29], msi[30] = 3, 0xfe, 0xff, 9
	msi[512+66] = 5
	copy(msi[512+80:], "\x84\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46")
	for _, tc := range []struct {
		name, kind string
		data       []byte
	}{
		{"setup.EXE", "exe", pe}, {"installer", "exe", pe}, {"tool.msi", "msi", msi},
		{"a.ps1", "script", []byte("\xff\xfe#\x00x\x00")}, {"b.CMD", "script", []byte("rem \xef\xf0\r\n")},
		{"тест.bat", "script", []byte("rem проверка\r\n")},
	} {
		res := uploadTestPackage(t, app, admin, tc.name, tc.data)
		if res.StatusCode != 303 || !strings.HasPrefix(res.Header.Get("Location"), "/packages?message=") {
			t.Fatalf("%s: %d %s", tc.name, res.StatusCode, res.Header.Get("Location"))
		}
		var file, kind, sum string
		var size int
		if err := app.DB.QueryRow("SELECT filename, kind, sha256, size FROM packages WHERE original_name=?", tc.name).Scan(&file, &kind, &sum, &size); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(packagesDir(), file))
		if err != nil || !bytes.Equal(got, tc.data) || kind != tc.kind || size != len(tc.data) || sum != fmt.Sprintf("%x", sha256.Sum256(tc.data)) {
			t.Fatalf("stored package %s: kind=%s size=%d err=%v", tc.name, kind, size, err)
		}
	}
}

func TestPackageUploadDBFailure(t *testing.T) {
	app := newTestApp(t)
	admin := sessionFor(t, app, "uploader", "admin")
	if _, err := app.DB.Exec("CREATE TRIGGER reject_test_package BEFORE INSERT ON packages BEGIN SELECT RAISE(ABORT, 'test'); END"); err != nil {
		t.Fatal(err)
	}
	res := uploadTestPackage(t, app, admin, "a.cmd", []byte("rem test"))
	if !strings.HasPrefix(res.Header.Get("Location"), "/packages?error=") {
		t.Error("unexpected success")
	}
	assertEmptyPackageStore(t, app)
}

func TestPackageUploadBoundsAndExistingFiles(t *testing.T) {
	if validPackageFormat(bytes.NewReader([]byte("rem text")), packageUploadLimit+1, "script") {
		t.Fatal("oversized package accepted")
	}
	if packageUploadLimit != 1<<30 {
		t.Fatal("existing 1 GiB limit changed")
	}
	app := newTestApp(t)
	admin := sessionFor(t, app, "uploader", "admin")
	legacy := filepath.Join(packagesDir(), "old.bin")
	if err := os.WriteFile(legacy, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB.Exec("INSERT INTO packages (name, filename, kind) VALUES ('old','old.bin','exe')"); err != nil {
		t.Fatal(err)
	}
	uploadTestPackage(t, app, admin, "old.bin", []byte("new"))
	var count int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM packages WHERE filename='old.bin'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("legacy rows=%d err=%v", count, err)
	}
	if got, err := os.ReadFile(legacy); err != nil || string(got) != "previous" {
		t.Fatal("legacy package changed")
	}
}
