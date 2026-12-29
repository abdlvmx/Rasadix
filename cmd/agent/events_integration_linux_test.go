//go:build integration && !standard && linux

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rasadix/internal/auth"
	"rasadix/internal/db"
	"rasadix/internal/eventlog"
	"rasadix/internal/handlers"
)

func TestJournalToPanel(t *testing.T) {
	const remote = "/usr/lib/systemd/systemd-journal-remote"
	if _, err := os.Stat(remote); err != nil {
		t.Skip("requires systemd-journal-remote")
	}
	dir := t.TempDir()
	t.Setenv("NETADMIN_DATA_DIR", dir)
	ctx := context.Background()
	d, err := db.Open(filepath.Join(dir, "main.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = db.InitSchema(d); err != nil {
		t.Fatal(err)
	}
	app := &handlers.App{DB: d}
	closeEvents, err := app.StartEvents(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeEvents()
	_, err = d.Exec(`INSERT INTO devices(id,hostname,os_type,device_type,agent_token) VALUES(17,'test-linux','Linux','Сервер','fixture-token');
 INSERT INTO users(id,username,role,password_hash) VALUES (9,'viewer','analyst','disabled')`)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := auth.CreateSession(d, 9)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(app.Routes())
	defer server.Close()
	oldURL, oldClient, oldRead := serverURL, httpClient, readEventLog
	oldKey, oldID := agentIdentity()
	defer func() {
		serverURL, httpClient, readEventLog = oldURL, oldClient, oldRead
		setAgentIdentity(oldKey, oldID)
	}()
	serverURL, httpClient = server.URL, server.Client()
	setAgentIdentity("fixture-token", 17)
	journal := filepath.Join(dir, "fixture.journal")
	appendRecords := func(entries ...string) {
		var input strings.Builder
		for _, e := range entries {
			fmt.Fprintf(&input, "__REALTIME_TIMESTAMP=%d\n_BOOT_ID=11111111111111111111111111111111\n%s\n\n", time.Now().UnixMicro(), e)
		}
		cmd := exec.Command(remote, "-o", journal, "-")
		cmd.Stdin = strings.NewReader(input.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("journal fixture: %v %s", err, out)
		}
	}
	appendRecords("_COMM=sshd\nMESSAGE=Failed password for olduser from 192.0.2.1 port 2222 ssh2")
	readEventLog = eventlog.FixtureReader(journal)
	worker := &eventsWorker{path: filepath.Join(dir, "queue.db")}
	defer func() {
		if worker.queue != nil {
			worker.queue.Close()
		}
	}()
	worker.step(ctx)
	if worker.queue != nil || worker.status.State != "disabled" {
		t.Fatalf("unexpected collection: %#v", worker.status)
	}
	if _, err = app.Events.SetPolicy(ctx, 17, "fixture-token", true, "linux_all"); err != nil {
		t.Fatal(err)
	}
	step := func() {
		worker.step(ctx)
		if worker.status.State != "collecting" || len(worker.status.Channels) != 4 {
			t.Fatalf("worker: %+v", worker.status)
		}
	}
	step()
	appendRecords(
		"_COMM=sshd-session\nMESSAGE=Accepted publickey for olga from 192.0.2.5 port 5555 ssh2: ED25519 PRIVATE_TEST",
		"_COMM=login\nMESSAGE=pam_unix(login:session): session opened for user alice(uid=1001) by LOGIN(uid=0)",
		"_COMM=sudo\nMESSAGE= bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/example PRIVATE_TEST",
		"_COMM=systemd\n_PID=1\nUNIT=demo.service\nPRIORITY=6\nMESSAGE=Started Demo.",
	)
	step()
	if n, _ := worker.queue.Bytes(); n == 0 {
		t.Fatal("no pending batch")
	}
	worker.queue.Close()
	worker = &eventsWorker{path: worker.path}
	step()
	step()
	if n, _ := worker.queue.Bytes(); n != 0 {
		t.Fatal("unacknowledged or repeated batch")
	}
	for channel, want := range map[string]string{"SSH": "192.0.2.5", "Auth": "alice", "sudo": "bob", "systemd": "demo.service"} {
		req, _ := http.NewRequest("GET", server.URL+"/events?tab=logs&channel="+channel, nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: cookie})
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		page := string(b)
		if err != nil || resp.StatusCode != 200 || !strings.Contains(page, want) || strings.Contains(page, "PRIVATE_TEST") || strings.Contains(page, "olduser") || strings.Count(page, "<summary>Технические данные</summary>") != 1 {
			t.Fatalf("journal page %s status %d, want %s, worker %+v", channel, resp.StatusCode, want, worker.status)
		}
	}
	for i := 0; i < 5; i++ {
		appendRecords(fmt.Sprintf("_COMM=sshd\nMESSAGE=Failed password for olga from 192.0.2.5 port %d ssh2", 6000+i))
	}
	appendRecords("_COMM=sshd\nMESSAGE=Accepted password for olga from 192.0.2.5 port 6666 ssh2",
		"_COMM=sudo\nMESSAGE= bob : user NOT in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=PRIVATE_TEST",
		"_COMM=sudo\nMESSAGE= bob : user NOT in sudoers ; TTY=pts/1 ; USER=root ; COMMAND=PRIVATE_TEST",
		"_COMM=sudo\nMESSAGE= bob : user NOT in sudoers ; TTY=pts/2 ; USER=root ; COMMAND=PRIVATE_TEST",
		"_COMM=systemd\n_PID=1\nUNIT=nginx.service\nPRIORITY=3\nMESSAGE=nginx.service: Failed with result 'exit-code'.")
	step()
	step()
	req, _ := http.NewRequest("GET", server.URL+"/events?tab=findings", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: cookie})
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	html := string(body)
	if err != nil || resp.StatusCode != 200 || strings.Count(html, `href="/events/findings/`) != 4 || !strings.Contains(html, "nginx.service") || !strings.Contains(html, "olga") || !strings.Contains(html, "bob") || strings.Contains(html, "PRIVATE_TEST") {
		t.Fatalf("expected four Linux findings, got %d links, HTTP %d", strings.Count(html, `href="/events/findings/`), resp.StatusCode)
	}
	for _, check := range []struct {
		filter string
		count  int
	}{{"", 4}, {"&focus=high", 2}, {"&focus=ip-192.0.2.5", 2}} {
		req, _ = http.NewRequest("GET", server.URL+"/events?tab=center&period=24h"+check.filter, nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: cookie})
		resp, err = server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		html = string(body)
		if err != nil || resp.StatusCode != 200 || strings.Count(html, `href="/events/findings/`) != check.count || !strings.Contains(html, "192.0.2.5") || !strings.Contains(html, "Высокий") || strings.Contains(html, "PRIVATE_TEST") {
			t.Fatalf("unexpected incident center %q, HTTP %d, links %d", check.filter, resp.StatusCode, strings.Count(html, `href="/events/findings/`))
		}
	}
	if _, err = app.Events.SetPolicy(ctx, 17, "fixture-token", false, "linux_all"); err != nil {
		t.Fatal(err)
	}
	worker.step(ctx)
	if worker.status.State != "disabled" || len(worker.state.Cursors) != 0 {
		t.Fatal("revocation did not reset reader")
	}

	// Use a private /etc tree and the same HTTPS agent, server, journal and
	// analyst session to exercise every new rule, including clean shutdown.
	root := filepath.Join(dir, "fixture-etc")
	if err = os.MkdirAll(filepath.Join(root, "ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("passwd", "root:x:0:0:root:/root:/bin/sh\n")
	write("group", "root:x:0:\nsudo:x:27:\n")
	write("ssh/sshd_config", "PRIVATE_TEST initial\n")
	write("hosts", "127.0.0.1 localhost\n")
	readEventLog = eventlog.ExtendedFixtureReader(journal, root)
	if _, err = app.Events.SetPolicy(ctx, 17, "fixture-token", true, "linux_extended"); err != nil {
		t.Fatal(err)
	}
	worker.step(ctx)
	if len(worker.state.Cursors) != 7 || worker.status.State != "collecting" {
		t.Fatalf("extended baseline: %+v", worker.status)
	}
	if n, _ := worker.queue.Bytes(); n != 0 {
		t.Fatal("baseline created events")
	}
	write("passwd", "root:x:0:0:root:/root:/bin/sh\nnewaccount:x:1010:100:PRIVATE_TEST:/private:/bin/sh\n")
	write("group", "root:x:0:\nsudo:x:27:newaccount\n")
	write("ssh/sshd_config", "PRIVATE_TEST updated\n")
	write("hosts", "127.0.0.1 localhost PRIVATE_TEST\n")
	worker.step(ctx)
	if n, _ := worker.queue.Bytes(); n == 0 {
		t.Fatalf("no integrity events: %+v", worker.status)
	}
	worker.queue.Close()
	worker = &eventsWorker{path: worker.path}
	worker.step(ctx)
	worker.step(ctx)
	if n, _ := worker.queue.Bytes(); n != 0 {
		t.Fatalf("events not acknowledged: %+v", worker.status)
	}
	worker.reportStop()
	worker.reportStop()
	for _, tab := range []string{"center", "logs"} {
		req, _ = http.NewRequest("GET", server.URL+"/events?tab="+tab, nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: cookie})
		resp, err = server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		html = string(body)
		if err != nil || resp.StatusCode != 200 || strings.Contains(html, "PRIVATE_TEST") {
			t.Fatalf("%s leaked file content or failed, HTTP %d", tab, resp.StatusCode)
		}
		if tab == "center" && strings.Count(html, `href="/events/findings/`) != 9 {
			t.Fatalf("expected 9 total incidents, got %d", strings.Count(html, `href="/events/findings/`))
		}
		for _, expected := range []string{"newaccount", "sudo", "/etc/ssh/sshd_config", "/etc/hosts", "Агент сообщил об остановке"} {
			if !strings.Contains(html, expected) {
				t.Fatalf("missing %q on %s", expected, tab)
			}
		}
	}
}
