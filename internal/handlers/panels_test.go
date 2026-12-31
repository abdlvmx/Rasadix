package handlers

import (
	"strings"
	"testing"
)

func TestPanelRoutes(t *testing.T) {
	a := newTestApp(t)
	for _, sql := range []string{
		`INSERT INTO devices(id,hostname,status,cpu_usage,ram_usage,disk_usage) VALUES(101,'node-a','online',91,53,60),(102,'node-b','online',25,71,16)`,
		`INSERT INTO metrics_history(device_id,ts,cpu_usage,ram_usage,disk_usage) VALUES(101,datetime('now'),91,53,60)`,
		`INSERT INTO snmp_devices(id,name,kind,ip) VALUES(102,'sw','switch','192.0.2.8')`,
		`UPDATE devices SET ip_address='192.0.2.8' WHERE id=101`,
		`INSERT INTO topology_links(parent_device_id,child_device_id,port) VALUES(101,102,' Uplink ')`,
		`INSERT INTO snmp_ports(snmp_device_id,if_index,name,oper,speed,in_rate_bps,out_rate_bps) VALUES(102,'45','uplink',1,1000,51,870),(102,'9','unknown',1,0,10,20)`,
	} {
		if _, err := a.DB.Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string][]string{
		"/monitoring":                     {"58.0%", "node-a", "Проблемные устройства"},
		"/performance?hours=6&device=101": {"91.0%", `data-load="91"`, "CPU · порог 85%"},
		"/snmp/102/ports":                 {`data-index="45"`, `data-load="87"`, `data-load="-1"`, "uplink", `href="/devices/102">node-b</a>`},
		"/settings?tab=integrations":      {"Сервисы и подключения", "/settings#settings-notifications", "/settings/diagnostics"},
	} {
		rec := adminRequest(t, a, "GET", path)
		for _, v := range want {
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), v) {
				t.Errorf("%s: status=%d, missing %q", path, rec.Code, v)
			}
		}
	}

	if _, err := a.DB.Exec("UPDATE devices SET ip_address='192.0.2.8' WHERE id=102"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(adminRequest(t, a, "GET", "/snmp/102/ports").Body.String(), "node-b") {
		t.Error("ambiguous switch IP must not produce a peer")
	}
}

func TestDeviceLoadRanking(t *testing.T) {
	a := newTestApp(t)
	_, err := a.DB.Exec(`INSERT INTO devices(id,hostname,status,cpu_usage,ram_usage,disk_usage) VALUES
 (101,'alpha','online',85,88,0),(102,'beta','online',22,50,96),
 (103,'missing','online',100,NULL,0),(104,'offline','offline',100,100,100)`)
	if err != nil {
		t.Fatal(err)
	}
	s, err := a.deviceLoad(0)
	if err != nil {
		t.Fatal(err)
	}
	if s.Count != 2 || len(s.Problems) != 2 || s.Problems[0].ID != 102 || s.Problems[1].ID != 101 {
		t.Fatalf("unexpected snapshot: %+v", s)
	}
}
