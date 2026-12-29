package handlers

import (
	"net/http/httptest"
	"strings"
	"testing"

	"rasadix/internal/auth"
	"rasadix/internal/web"
)

// Фильтры на странице устройств работают на клиенте по data-атрибутам строки:
// разметка обязана их проставлять, иначе выбор в списке ничего не отфильтрует.
func TestDevicesPageFilterAttributes(t *testing.T) {
	rec := httptest.NewRecorder()
	web.RenderPage(rec, "devices", devicesData{
		User: &auth.User{ID: 1, Username: "admin", Role: "admin"}, Active: "devices",
		Devices: []deviceRow{
			{ID: 1, Hostname: "WS-1", IP: "192.168.1.10", Status: "online", HasToken: true, Alert: false},
			{ID: 2, Hostname: "SW-1", IP: "192.168.1.2", Status: "offline", HasToken: false, Alert: true},
		},
	})
	body := rec.Body.String()
	if strings.Contains(body, "template error") {
		t.Fatalf("ошибка шаблона: %s", body)
	}
	for _, want := range []string{
		`data-status="online"`, `data-agent="yes"`, `data-alert="0"`,
		`data-status="offline"`, `data-agent="no"`, `data-alert="1"`,
		`data-col="agent"`, `data-col="alert"`, `data-col="status"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("в разметке нет %s", want)
		}
	}
}

func TestDevicePreviewReadOnly(t *testing.T) {
	rec := httptest.NewRecorder()
	web.RenderPage(rec, "devices", devicesData{
		User:   &auth.User{ID: 2, Username: "viewer", Role: "viewer", DeviceRestricted: true},
		Active: "devices",
		Devices: []deviceRow{{ID: 7, Hostname: "PC-7", SerialNumber: "SN-7",
			EmployeeName: "Иван", OwnerName: "old", Notes: `"><img src=x>`}},
	})
	body := rec.Body.String()
	for _, want := range []string{`id="device-preview"`, `href="/devices/7"`, `data-owner="Иван"`, `data-serial="SN-7"`, `&lt;img src=x&gt;`} {
		if !strings.Contains(body, want) {
			t.Errorf("отсутствует %s", want)
		}
	}
	for _, unexpected := range []string{`<img src=x>`, `data-act="ping"`, `data-act="ports"`, `id="bulk-form"`} {
		if strings.Contains(body, unexpected) {
			t.Errorf("лишняя разметка %s", unexpected)
		}
	}
}
