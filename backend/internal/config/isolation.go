package config

import (
	"fmt"
	"net/netip"
	"sort"
)

// InternetBlockChannel is a per-client restriction, not an exit interface.
const InternetBlockChannel = "block"

// InternalSegment is a routed client subnet, not an Internet exit channel.
type InternalSegment struct {
	ID, Name, Zone, Subnet string
	Isolated, VPN, Proxy   bool
}

func (c *Config) InternalSegments() []InternalSegment {
	var result []InternalSegment
	add := func(s InternalSegment, address string) {
		p, err := netip.ParsePrefix(address)
		if err != nil || !p.Addr().Is4() {
			return
		}
		s.Subnet = p.Masked().String()
		result = append(result, s)
	}
	for _, n := range c.Networks {
		if n.Enabled {
			add(InternalSegment{ID: "lan:" + n.ID, Name: n.Name, Zone: n.Zone, Isolated: n.Isolated}, n.RouterAddress)
		}
	}
	for _, s := range c.VPNServers {
		if s.Enabled {
			add(InternalSegment{ID: "vpn:" + s.ID, Name: s.Name, Zone: "vpn", Isolated: s.Isolated, VPN: true, Proxy: s.Type == "xray"}, s.Subnet)
		}
	}
	return result
}

// IsolationDestinations is also enforced on proxy outbounds, whose packets
// originate in OUTPUT and do not retain the VPN client's source address.
func (c *Config) IsolationDestinations(server VPNServer) []string {
	var result []string
	if !c.Firewall.Enabled {
		return result
	}
	add := func(address string) {
		p, err := netip.ParsePrefix(address)
		if err == nil && p.Addr().Is4() {
			result = append(result, p.Masked().String())
		}
	}
	for _, network := range c.Networks {
		if network.Enabled && (server.Isolated || network.Isolated) {
			add(network.RouterAddress)
		}
	}
	for _, destination := range c.VPNServers {
		if destination.Enabled && destination.ID != server.ID && (server.Isolated || destination.Isolated) {
			add(destination.Subnet)
		}
	}
	return result
}

// OwnNetworks lists the segments, VPN server subnets, tunnels and statically
// routed private networks. A public static destination stays in the channel: once its
// route disappears, the traffic would leak past the kill-switch to the uplink.
// For the same reason a route through a disabled interface does not count.
func (c *Config) OwnNetworks() []string {
	seen := map[string]bool{}
	for _, segment := range c.InternalSegments() {
		seen[segment.Subnet] = true
	}
	for _, t := range c.Tunnels {
		if prefix, err := netip.ParsePrefix(t.Address); t.Enabled && err == nil {
			seen[prefix.Masked().String()] = true
		}
	}
	owners := c.RouteOwners()
	for _, route := range c.Routing.Static {
		if active, owned := owners[route.Interface]; owned && !active {
			continue
		}
		if !route.Enabled || (route.Table != "" && route.Table != "main") || (route.Type != "" && route.Type != "unicast") {
			continue
		}
		destination, err := netip.ParsePrefix(route.Destination)
		if err != nil {
			address, err := netip.ParseAddr(route.Destination)
			if err != nil {
				continue // "default"
			}
			destination = netip.PrefixFrom(address, address.BitLen())
		}
		for _, private := range privateNetworks {
			if private.Bits() <= destination.Bits() && private.Contains(destination.Addr()) {
				seen[destination.Masked().String()] = true
			}
		}
	}
	subnets := make([]string, 0, len(seen))
	for subnet := range seen {
		subnets = append(subnets, subnet)
	}
	sort.Strings(subnets)
	return subnets
}

// RouteOwners maps each interface netOS creates for a channel, tunnel or
// WireGuard server to whether it is enabled. Static routes follow that state.
func (c *Config) RouteOwners() map[string]bool {
	owners := map[string]bool{}
	for _, ch := range c.Channels {
		if name := ChannelInterface(ch); name != "" {
			owners[name] = ch.Enabled
		}
	}
	for _, t := range c.Tunnels {
		owners[TunnelInterface(t)] = t.Enabled
	}
	// A WG peer used as an exit shares the server's interface. Only the
	// server switch controls the lifetime of that device.
	for _, s := range c.VPNServers {
		if s.Type == "wireguard" {
			owners[fmt.Sprintf("wg-srv%d", s.Index)] = s.Enabled
		}
	}
	return owners
}

var privateNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
}
