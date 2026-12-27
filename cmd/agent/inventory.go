package main

import (
	"log"
	"os"
	"time"
)

type inventorySource struct {
	path, field, label string
	interval           time.Duration
	stamp              *string
	due                func(string) bool
	collect            func() []map[string]any
}

func inventorySources(s *agentState) []inventorySource {
	return []inventorySource{
		{"software", "software", "программы", 24 * time.Hour, &s.LastSoftware, dueSoftware, collectSoftware},
		{"services", "services", "службы", 6 * time.Hour, &s.LastServices, dueServices, collectServices},
		{"autoruns", "autoruns", "автозагрузка", time.Hour, &s.LastAutoruns, dueAutoruns, collectAutoruns},
		{"schtasks", "tasks", "планировщик", 6 * time.Hour, &s.LastSchTasks, dueSchTasks, collectScheduledTasks},
		{"disks", "disks", "диски", 6 * time.Hour, &s.LastDisks, dueDisks, collectDisks},
	}
}

func reportInventory(st *agentState, stop <-chan struct{}) {
	host, _ := os.Hostname()
	for _, src := range inventorySources(st) {
		if !src.due(*src.stamp) {
			continue
		}
		select {
		case <-stop:
			return
		default:
		}
		rows := src.collect()
		// nil означает, что источник недоступен. Полный пустой снимок
		// (например, после удаления последнего таймера) передаём как [].
		ok := rows != nil && sendInventory("/api/agent-"+src.path, src.label, map[string]any{"hostname": host, src.field: rows}, len(rows))
		*src.stamp = attemptStamp(ok, src.interval)
		if err := saveState(*st); err != nil {
			log.Printf("сохранение отметки инвентаря: %v", err)
		}
	}
}
