//go:build !linux

package policydns

import (
	"errors"
	"net/netip"
)

// Netlink exists only on Linux; the build for other systems serves tests.
type Netlink struct{}

func (Netlink) Flush(string) error {
	return errors.New("ipset доступен только в Linux")
}

func (Netlink) Add(string, netip.Addr, uint32) error {
	return errors.New("ipset доступен только в Linux")
}
