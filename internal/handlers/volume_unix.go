//go:build linux || darwin

package handlers

import (
	"os"
	"syscall"
)

// Сравниваем файловые системы, следуя символическим ссылкам.
// Если путь недоступен, не делаем выводов о томе.
func sameVolume(dir, dbPath string) bool {
	folder, err := os.Stat(dir)
	if err != nil || !folder.IsDir() {
		return false
	}
	file, err := os.Stat(dbPath)
	if err != nil {
		return false
	}
	a, okA := folder.Sys().(*syscall.Stat_t)
	b, okB := file.Sys().(*syscall.Stat_t)
	return okA && okB && a.Dev == b.Dev
}
