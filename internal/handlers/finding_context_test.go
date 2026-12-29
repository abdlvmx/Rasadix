//go:build !standard

package handlers

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"rasadix/internal/securityevents"
)

func TestFindingContext(t *testing.T) {
	a := newEventsTestApp(t)
	ctx := context.Background()
	rules, err := a.Events.Rules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if len(investigationChecks(rule.ID)) < 2 {
			t.Fatalf("missing specific checks for %s", rule.ID)
		}
	}
	f := findingFixture(t, a)
	admin := sessionFor(t, a, "case-admin", "admin")
	analyst := sessionFor(t, a, "case-reader", "analyst")
	get := func(id int64, reader bool) string {
		t.Helper()
		user := admin
		if reader {
			user = analyst
		}
		w := mfaRequest(a, "GET", fmt.Sprintf("/events/findings/%d", id), nil, user)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	if !strings.Contains(get(f.ID, false), "Нет данных о защите") {
		t.Fatal("missing explicit unknown protection state")
	}
	exec := func(q string, v ...any) int64 {
		t.Helper()
		r, err := a.DB.Exec(q, v...)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := r.LastInsertId()
		return id
	}
	dep := exec("INSERT INTO departments(name) VALUES('Бухгалтерия')")
	emp := exec("INSERT INTO employees(full_name,department_id,email) VALUES('Иванова <Анна>',?,'PRIVATE_MAIL')", dep)
	exec(`UPDATE devices SET ip_address='192.0.2.19',mac_address='AA:BB:CC:DD:EE:FF',os_version='Windows 11 Pro',location='Каб. 214',employee_id=? WHERE id=?`, emp, f.DeviceID)
	exec("INSERT INTO software(device_id,name,version) VALUES(?,'Kaspersky Endpoint Security for Windows','12.4')", f.DeviceID)
	exec("INSERT INTO services(device_id,name,start_type,path) VALUES(?,'AVP','Auto','PRIVATE_PATH')", f.DeviceID)
	exec("INSERT INTO tickets(device_id,title) VALUES(?,'Проверка ПК')", f.DeviceID)
	other := eventsTestPC(t, a, "other-token")
	exec("INSERT INTO tickets(device_id,title) VALUES(?,'PRIVATE_OTHER')", other)
	exec("INSERT INTO services(device_id,name) VALUES(?,'WinDefend')", other)
	p, err := a.Events.Policy(ctx, f.DeviceID, "event-token")
	if err != nil {
		t.Fatal(err)
	}
	batch := eventsTestBatch(p)
	batch.ID = strings.Repeat("c", 32)
	batch.Events[0].RecordID++
	batch.Events[0].Fields = map[string]string{"ServiceName": "Example"}
	batch.Events[0].TimeUTC = time.Now().UTC()
	if err = a.Events.AcceptBatch(ctx, f.DeviceID, "event-token", batch); err != nil {
		t.Fatal(err)
	}
	if err = a.processIncidentActions(ctx, func(string) {}); err != nil {
		t.Fatal(err)
	}
	cards, err := a.Events.Findings(ctx, securityevents.FindingFilter{DeviceID: f.DeviceID})
	if err != nil || len(cards) != 2 {
		t.Fatal(cards, err)
	}
	for _, reader := range []bool{false, true} {
		body := get(cards[0].ID, reader)
		for _, v := range []string{"192.0.2.19", "AA:BB:CC:DD:EE:FF", "Каб. 214", "Windows 11 Pro", "Иванова &lt;Анна&gt;", "Бухгалтерия", "Kaspersky Endpoint Security for Windows", "12.4", "AVP", "Auto", "Что проверить", fmt.Sprintf(`href="/events/findings/%d"`, f.ID)} {
			if !strings.Contains(body, v) {
				t.Fatal("missing", v)
			}
		}
		for _, v := range []string{"PRIVATE_", "WinDefend", "<Анна>", fmt.Sprintf(`href="/events/findings/%d"`, cards[0].ID)} {
			if strings.Contains(body, v) {
				t.Fatal(v)
			}
		}
		if strings.Contains(body, "Проверка ПК") == reader || strings.Contains(body, "Внутренняя заявка №") == reader {
			t.Fatal("ticket visibility", reader)
		}
	}
	exec("UPDATE devices SET location='Каб. 507',employee_id=NULL WHERE id=?", f.DeviceID)
	if b := get(f.ID, false); !strings.Contains(b, "Каб. 507") || strings.Contains(b, "Иванова") || strings.Contains(b, "Бухгалтерия") {
		t.Fatal("stale inventory")
	}
	exec("DELETE FROM devices WHERE id=?", f.DeviceID)
	if b := get(f.ID, false); !strings.Contains(b, "Устройство удалено") || strings.Contains(b, "Каб. 507") {
		t.Fatal("deleted device")
	}
}
