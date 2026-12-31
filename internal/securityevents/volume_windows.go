//go:build !standard && windows

package securityevents

import (
	"golang.org/x/sys/windows"
	"path/filepath"
)

func freeBytes(path string) int64 {
	dir, err := windows.UTF16PtrFromString(filepath.Dir(path))
	if err != nil {
		return 0
	}
	var available uint64
	if windows.GetDiskFreeSpaceEx(dir, &available, nil, nil) != nil {
		return 0
	}
	return int64(available)
}
