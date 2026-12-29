//go:build !standard

package handlers

import (
	"context"
	"fmt"
	"time"

	"rasadix/internal/eventlog"
	"rasadix/internal/securityevents"
)

// SeedDemoEvents runs only on the fresh, temporary demo database.
func (a *App) SeedDemoEvents() error {
	if !a.Demo || a.Events == nil {
		return nil
	}
	ctx := context.Background()
	now := time.Now().UTC()
	for i, host := range []string{"BUH-01", "KADR-01", "PROIZV-01"} {
		var id int64
		var token string
		if err := a.DB.QueryRow("SELECT id, agent_token FROM devices WHERE hostname=?", host).Scan(&id, &token); err != nil {
			return err
		}
		policy, err := a.Events.SetPolicy(ctx, id, token, true, eventlog.WindowsExtended)
		if err != nil {
			return err
		}
		batch := securityevents.Batch{ID: fmt.Sprintf("%032x", id), Generation: policy.Generation}
		start := now.Add(-[]time.Duration{12 * time.Minute, 3 * time.Hour, 9 * time.Hour}[i])
		for n := 1; n <= 6; n++ {
			code := 4625
			if n == 6 {
				if i != 0 {
					break
				}
				code = 4624
			}
			batch.Events = append(batch.Events, securityevents.Event{
				StreamID: batch.ID, Channel: "Security", Provider: "Microsoft-Windows-Security-Auditing",
				EventID: code, RecordID: uint64(n), TimeUTC: start.Add(time.Duration(n) * 10 * time.Second),
				Fields: map[string]string{"TargetUserName": fmt.Sprintf("demo%02d", i+1), "TargetDomainName": "DEMO", "IpAddress": fmt.Sprintf("192.0.2.%d", i+10), "LogonType": "10"},
			})
		}
		if err := a.Events.AcceptBatch(ctx, id, token, batch); err != nil {
			return err
		}
	}
	return nil
}
