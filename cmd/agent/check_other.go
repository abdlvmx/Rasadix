//go:build !windows

package main

import "fmt"

func checkInventory() int {
	fmt.Println("\nИнвентарь", osName())
	for _, src := range inventorySources(&agentState{}) {
		rows := src.collect()
		if rows == nil {
			fmt.Printf("  %-20s нет данных или нет доступа\n", src.label)
		} else {
			fmt.Printf("  %-20s %d\n", src.label, len(rows))
		}
	}
	return 0
}

func holdWindow() {}
