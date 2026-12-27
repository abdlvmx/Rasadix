package hostservice

import (
	"howett.net/plist"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLaunchAgentDefinition(t *testing.T) {
	t.Setenv("HOME", filepath.Join(t.TempDir(), "Test & User"))
	for _, agent := range []bool{false, true} {
		s, err := New(agent)
		if err != nil {
			t.Fatal(err)
		}
		b, err := s.definition()
		if err != nil {
			t.Fatal(err)
		}
		var def struct {
			Label                string
			ProgramArguments     []string
			EnvironmentVariables map[string]string
			RunAtLoad            bool
		}
		if _, err = plist.Unmarshal(b, &def); err != nil {
			t.Fatal(err)
		}
		if len(def.ProgramArguments) != 1 || def.ProgramArguments[0] != s.Binary || def.Label != "io.rasadix."+s.Name || !def.RunAtLoad || def.EnvironmentVariables["NETADMIN_NO_BROWSER"] != "1" {
			t.Fatal(def)
		}
		path := filepath.Join(t.TempDir(), "agent.plist")
		if err = os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/usr/bin/plutil", "-lint", path).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
}
