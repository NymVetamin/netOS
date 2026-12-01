//go:build !windows

package manage

import "syscall"

// privateUmask действует на весь процесс: restore выполняется отдельной командой.
func privateUmask() func() {
	old := syscall.Umask(0o077)
	return func() { syscall.Umask(old) }
}
