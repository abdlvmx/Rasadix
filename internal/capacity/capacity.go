// Package capacity keeps free space for SQLite journals and normal writes.
package capacity

import (
	"fmt"
	"github.com/shirou/gopsutil/v3/disk"
)

const Reserve = 512 << 20

func Free(dir string) (uint64, error) {
	u, err := disk.Usage(dir)
	if err != nil {
		return 0, err
	}
	return u.Free, nil
}

func Require(dir string, bytes uint64) error {
	free, err := Free(dir)
	if err != nil {
		return err
	}
	if free < Reserve || free-Reserve < bytes {
		return fmt.Errorf("недостаточно места: свободно %d МиБ, требуется %d МиБ с учётом резерва", free>>20, (bytes+Reserve)>>20)
	}
	return nil
}
