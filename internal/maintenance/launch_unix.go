//go:build linux || darwin

package maintenance

import (
	"golang.org/x/sys/unix"
	"os"
)

func launch() error {
	path := os.Getenv("RASADIX_NEXT_SERVER")
	if err := os.Setenv("RASADIX_CHILD_RELEASE", "1"); err != nil {
		return err
	}
	return unix.Exec(path, append([]string{path}, os.Args[1:]...), os.Environ())
}
