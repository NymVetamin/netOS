//go:build !windows

package system

import (
	"os"

	"golang.org/x/sys/unix"
)

func TryLockFile(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
