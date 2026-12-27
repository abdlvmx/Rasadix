package hostservice

import (
	"strings"
	"testing"
)

func TestSystemdUnits(t *testing.T) {
	for _, agent := range []bool{false, true} {
		s, _ := New(agent)
		data, err := s.definition()
		if err != nil {
			t.Fatal(err)
		}
		dir := "NETADMIN_DATA_DIR"
		if agent {
			dir = "RASADIX_AGENT_DIR"
		}
		for _, want := range []string{"User=" + s.Name + "\n", "ExecStart=" + s.Binary + "\n", "Environment=" + dir + "=" + s.Data + "\n", "NoNewPrivileges=yes", "WantedBy=multi-user.target", "ReadWritePaths=" + s.Data} {
			if !strings.Contains(string(data), want) {
				t.Fatalf("missing %s", want)
			}
		}
		if strings.Contains(string(data), "TOKEN") {
			t.Fatal("credentials in unit")
		}
	}
}
