//go:build !linux && !darwin

package handlers

import (
	"path/filepath"
	"strings"
)

func sameVolume(dir, dbPath string) bool {
	a := strings.ToLower(filepath.VolumeName(mustAbs(dir)))
	b := strings.ToLower(filepath.VolumeName(mustAbs(dbPath)))
	// Пустое имя тома — путь без буквы диска: судить не о чем.
	return a != "" && a == b
}

func mustAbs(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}
