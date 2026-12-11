package policydns

import (
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
)

// Netlink adds through the kernel's ipset netlink interface: one message per
// address, no process to start. Keeping one socket open measured within the
// noise of a 1-vCPU VM (about 0.1 ms per answer), so none is kept.
type Netlink struct{}

func (Netlink) Flush(set string) error { return netlink.IpsetFlush(set) }

func (Netlink) Add(set string, ip netip.Addr, timeout uint32) error {
	return netlink.IpsetAdd(set, &netlink.IPSetEntry{IP: net.IP(ip.AsSlice()), Timeout: &timeout, Replace: true})
}
