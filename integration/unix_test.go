//go:build integration && (linux || darwin)

package integration

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"
	"rasadix/internal/agentstatus"
	"rasadix/internal/edition"
)

// Run the actual binaries with a disposable database, never a service install.
func TestNativePair(t *testing.T) {
	root := t.TempDir()
	serverDir, agentDir := filepath.Join(root, "server"), filepath.Join(root, "agent-data")
	if err := os.Mkdir(serverDir, 0700); err != nil {
		t.Fatal(err)
	}
	build := func(name string) string {
		if dir := os.Getenv("RASADIX_TEST_BUNDLE"); dir != "" {
			if name == "agent" {
				name = "rasadix-agent"
			}
			return filepath.Join(dir, name)
		}
		path := filepath.Join(root, name)
		args := []string{"build", "-o", path}
		if edition.Events {
			args = append(args, "-tags", "securityevents")
		} else {
			args = append(args, "-tags", "standard")
		}
		cmd := exec.Command("go", append(args, "../cmd/"+name)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return path
	}
	server, agent := build("rasadix"), build("agent")
	if os.Getenv("RASADIX_TEST_BUNDLE") != "" {
		for _, probe := range [][]string{{server, "-edition"}, {agent, "-edition"}, {server, "-embedded-agent-edition"}} {
			b, err := exec.Command(probe[0], probe[1]).Output()
			if err != nil || strings.TrimSpace(string(b)) != edition.ID {
				t.Fatalf("edition mismatch: %v %v %s", probe, err, b)
			}
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	url := "http://" + addr
	command := func(path string, args ...string) *exec.Cmd {
		cmd := exec.Command(path, args...)
		cmd.Dir = root
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + root, "RASADIX_SERVICE=1", "NETADMIN_NO_BROWSER=1", "NETADMIN_DATA_DIR=" + serverDir, "NETADMIN_ADDR=" + addr, "RASADIX_AGENT_DIR=" + agentDir}
		return cmd
	}
	// The service may be absent. Asking for status must be read-only.
	probe := command(server, "-status")
	if err := probe.Run(); err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(serverDir, "config.json")); !os.IsNotExist(err) {
		t.Fatal("status initialized a new server configuration")
	}
	start := func(path string) func() {
		cmd := command(path)
		var log bytes.Buffer
		cmd.Stdout = &log
		cmd.Stderr = &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := false
		stop := func() {
			if done {
				return
			}
			done = true
			_ = cmd.Process.Signal(syscall.SIGTERM)
			timeout := time.AfterFunc(15*time.Second, func() { _ = cmd.Process.Kill() })
			defer timeout.Stop()
			if err := cmd.Wait(); err != nil {
				t.Errorf("%v: %s", err, log.String())
			}
		}
		t.Cleanup(stop)
		return stop
	}
	since := time.Now().UTC().Format(time.RFC3339Nano)
	start(server)
	if out, err := command(server, "-wait-service="+since).CombinedOutput(); err != nil {
		t.Fatalf("startup: %v %s", err, out)
	}
	res, err := http.Get(url + "/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	db, err := sql.Open("sqlite", filepath.Join(serverDir, "netadmin.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	const code = "native-pair-test-only"
	if _, err = db.Exec("INSERT INTO enroll_codes (code,expires_at,max_uses) VALUES (?,datetime('now','+5 minutes'),1)", code); err != nil {
		t.Fatal(err)
	}
	configure := command(agent, "-configure", "-server="+url)
	configure.Stdin = strings.NewReader(code + "\n")
	if out, err := configure.CombinedOutput(); err != nil {
		t.Fatalf("configure: %v %s", err, out)
	}
	var id int64
	for round := 0; round < 2; round++ {
		stamp := time.Now()
		stop := start(agent)
		deadline := time.Now().Add(35 * time.Second)
		for {
			status, err := agentstatus.Read(agentDir)
			if err == nil && status.HeartbeatAt.After(stamp) && status.DeviceID > 0 {
				if id != 0 && status.DeviceID != id {
					t.Fatal("registration changed after restart")
				}
				id = status.DeviceID
				var count int
				if err = db.QueryRow("SELECT COUNT(*) FROM software WHERE device_id=?", id).Scan(&count); err == nil && count > 0 {
					t.Logf("%s: device %d, software %d", runtime.GOOS, id, count)
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("missing heartbeat or inventory: %v %v", err, status.LastError)
			}
			time.Sleep(150 * time.Millisecond)
		}
		stop()
	}
	var osName, version string
	var uses int
	if err = db.QueryRow("SELECT os_type,os_version FROM devices WHERE id=?", id).Scan(&osName, &version); err != nil || version == "" || osName != map[string]string{"darwin": "macOS", "linux": "Linux"}[runtime.GOOS] {
		t.Fatalf("bad OS: %q %q %v", osName, version, err)
	}
	if err = db.QueryRow("SELECT used_count FROM enroll_codes WHERE code=?", code).Scan(&uses); err != nil || uses != 1 {
		t.Fatalf("enrollment: %v, uses %d", err, uses)
	}
	for _, name := range []string{"agent_config.json", "agent_state.json"} {
		path := filepath.Join(agentDir, name)
		b, err := os.ReadFile(path)
		if err != nil || !json.Valid(b) || bytes.Contains(b, []byte(code)) {
			t.Fatalf("bad saved credentials: %s", name)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("insecure file: %s", name)
		}
	}
}
