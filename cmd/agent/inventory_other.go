//go:build !windows

package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"time"
)

// Только локальные программы и фиксированные аргументы. Обрезанный вывод
// нельзя принимать за полный снимок: сервер удалит отсутствующие записи.
func inventoryCommand(path string, args ...string) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	out := &limitedOutput{limit: 8 << 20}
	cmd.Stdout = out
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil || out.truncated {
		return nil
	}
	if out.b == nil {
		return []byte{}
	}
	return out.b
}

func readableFile(path string, limit int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil
	}
	return data
}
