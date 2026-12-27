package handlers

import (
	"context"
	"errors"
	"testing"
)

func TestMixedFleetJobs(t *testing.T) {
	a := newTestApp(t)
	var ids []int64
	for _, system := range []string{"Windows", "Linux", "macOS"} {
		res, err := a.DB.Exec("INSERT INTO devices(hostname,os_type,status,agent_token) VALUES(?,?,'online','test')", system, system)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		ids = append(ids, id)
		detail, ok := a.deviceDetailByID(id)
		if !ok || detail.UnixAgent != (system != "Windows") {
			t.Fatalf("device OS %s: %v %v", system, ok, detail.UnixAgent)
		}
	}
	if got := a.compatibleAgentIDs(false); len(got) != 1 || got[0] != ids[0] {
		t.Fatalf("package targets: %v", got)
	}
	for _, spec := range []taskSpec{{Kind: "install"}, {Kind: "selfupdate"}, {Kind: "reboot"}, {Kind: "command", Payload: "gpupdate"}} {
		if _, err := a.enqueueJob(context.Background(), ids, spec, 0); !errors.Is(err, errUnsupportedTask) {
			t.Fatalf("%v: %v", spec, err)
		}
	}
	var count int
	if err := a.DB.QueryRow("SELECT count(*) FROM agent_jobs").Scan(&count); err != nil || count != 0 {
		t.Fatal("partial job created")
	}
	if job, err := a.enqueueJob(context.Background(), ids, taskSpec{Kind: "command", Payload: "systeminfo"}, 0); err != nil || len(job.Tasks) != 3 {
		t.Fatalf("portable job: %+v %v", job, err)
	}
}
