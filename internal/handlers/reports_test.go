package handlers

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestReportsScopedWorkbook(t *testing.T) {
	a, limited, _, _, _, _, _ := scopeFixture(t)
	for _, path := range []string{"/reports?days=7", "/reports?days=30&format=xlsx"} {
		w := mfaRequest(a, "GET", path, nil, limited)
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		body := w.Body.String()
		if strings.Contains(path, "xlsx") {
			z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
			if err != nil {
				t.Fatal(err)
			}
			f, err := z.Open("xl/worksheets/sheet1.xml")
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(f)
			f.Close()
			if err != nil {
				t.Fatal(err)
			}
			body = string(b)
		}
		if !strings.Contains(body, "PRIVATE-A") || strings.Contains(body, "PRIVATE-B") {
			t.Fatal("wrong scope", path)
		}
	}
}

func TestReportDays(t *testing.T) {
	a := newTestApp(t)
	_, err := a.DB.Exec(`INSERT INTO devices(id,hostname) VALUES(1,'PC'),(2,'other');
 INSERT INTO device_changes(device_id,ts) VALUES(1,'2026-03-01 20:59:59'),(1,'2026-03-01 21:00:00'),(1,'2026-03-08 01:00:00')`)
	if err != nil {
		t.Fatal(err)
	}
	d := reportData{Days: 7}
	if err := a.buildReport(context.Background(), time.Date(2026, 3, 8, 7, 0, 0, 0, time.FixedZone("MSK", 10800)), &d); err != nil {
		t.Fatal(err)
	}
	if d.Previous != 1 || d.Changes != 2 || d.Timeline[0].Count != 1 || d.Timeline[6].Count != 1 || len(d.Devices) != 2 {
		t.Fatalf("%+v", d)
	}
}
