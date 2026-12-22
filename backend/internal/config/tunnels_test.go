package config

import (
	"strings"
	"testing"
)

func tunnelConfig() *Config {
	c := Default()
	c.Interfaces = []Interface{{ID: "lan", Name: "eth1", Type: "physical", Enabled: true}, {ID: "wan", Name: "eth0", Type: "physical", Enabled: true}}
	c.Networks = []Network{{ID: "lan", Name: "LAN", Interface: "lan", Enabled: true, Zone: "lan", RouterAddress: "192.168.1.1/24"}}
	c.WANs = []WAN{{ID: "isp", Index: 1, Name: "ISP", Interface: "wan", Enabled: true, Proto: "dhcp", Metric: 100, Weight: 1}}
	c.Tunnels = []Tunnel{{ID: "a", Index: 1, Name: "A", Enabled: true, Type: "gre", Remote: "203.0.113.5", Address: "10.255.0.1/30", Zone: "wan"}}
	return c
}

func tunnelProblems(c *Config) (errors, warnings []string) {
	r := &ValidationResult{}
	c.validateTunnels(r)
	for _, p := range r.Problems {
		if p.Severity == "error" {
			errors = append(errors, p.Path)
		} else {
			warnings = append(warnings, p.Path)
		}
	}
	return
}

func TestValidateTunnels(t *testing.T) {
	second := Tunnel{ID: "b", Index: 2, Name: "B", Enabled: true, Type: "gre", Remote: "203.0.113.6", Address: "10.255.0.5/30", Zone: "lan"}
	for _, tc := range []struct {
		name, want string
		change     func(*Config)
	}{
		{"valid", "", func(c *Config) {}},
		{"two tunnels", "", func(c *Config) { c.Tunnels = append(c.Tunnels, second) }},
		{"point to point /31", "", func(c *Config) { c.Tunnels[0].Address = "10.255.0.0/31" }},
		{"empty disabled draft", "", func(c *Config) { c.Tunnels[0] = Tunnel{ID: "a", Index: 1, Name: "A", Type: "gre", Zone: "wan"} }},
		{"new tunnel from the panel", "", func(c *Config) { c.Tunnels[0].Enabled, c.Tunnels[0].Remote = false, "" }},
		{"disabled without an address", "", func(c *Config) { c.Tunnels[0].Enabled, c.Tunnels[0].Address = false, "" }},
		{"disabled with a wrong remote", "tunnels[0].remote", func(c *Config) { c.Tunnels[0].Enabled, c.Tunnels[0].Remote = false, "vps" }},
		{"enabled without a remote", "tunnels[0].remote", func(c *Config) { c.Tunnels[0].Remote = "" }},
		{"same remote, other type", "", func(c *Config) {
			b := second
			b.Remote, b.Type = "203.0.113.5", "ipip"
			c.Tunnels = append(c.Tunnels, b)
		}},
		{"same remote and type", "tunnels[1].remote", func(c *Config) { b := second; b.Remote = "203.0.113.5"; c.Tunnels = append(c.Tunnels, b) }},
		{"duplicate index", "tunnels[1].index", func(c *Config) { b := second; b.Index = 1; c.Tunnels = append(c.Tunnels, b) }},
		{"overlapping tunnels", "tunnels[1].address", func(c *Config) { b := second; b.Address = "10.255.0.2/29"; c.Tunnels = append(c.Tunnels, b) }},
		{"name taken by a port", "tunnels[0].index", func(c *Config) { c.Interfaces[0].Name = "tnl1" }},
		{"unknown type", "tunnels[0].type", func(c *Config) { c.Tunnels[0].Type = "sit" }},
		{"unknown zone", "tunnels[0].zone", func(c *Config) { c.Tunnels[0].Zone = "global" }},
		{"host name", "tunnels[0].remote", func(c *Config) { c.Tunnels[0].Remote = "vps.example.org" }},
		{"option injection", "tunnels[0].remote", func(c *Config) { c.Tunnels[0].Remote = "203.0.113.5 local 1.1.1.1" }},
		{"loopback", "tunnels[0].remote", func(c *Config) { c.Tunnels[0].Remote = "127.0.0.1" }},
		{"IPv6 remote", "tunnels[0].remote", func(c *Config) { c.Tunnels[0].Remote = "2001:db8::1" }},
		{"remote inside the tunnel", "tunnels[0].remote", func(c *Config) { c.Tunnels[0].Remote = "10.255.0.2" }},
		{"no mask", "tunnels[0].address", func(c *Config) { c.Tunnels[0].Address = "10.255.0.1" }},
		{"network address", "tunnels[0].address", func(c *Config) { c.Tunnels[0].Address = "10.255.0.0/30" }},
		{"overlaps a segment", "tunnels[0].address", func(c *Config) { c.Tunnels[0].Address = "192.168.1.9/30" }},
		{"MTU", "tunnels[0].mtu", func(c *Config) { c.Tunnels[0].MTU = 100 }},
		{"uplink without Multi-WAN", "tunnels[0].wan", func(c *Config) { c.Tunnels[0].WAN = "isp" }},
		{"missing uplink", "tunnels[0].wan", func(c *Config) { c.Tunnels[0].WAN = "gone" }},
		{"uplink with Multi-WAN", "", func(c *Config) { c.Tunnels[0].WAN = "isp"; c.MultiWAN.Enabled = true }},
	} {
		c := tunnelConfig()
		tc.change(c)
		if got, _ := tunnelProblems(c); strings.Join(got, " ") != tc.want {
			t.Errorf("%s: errors %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestTunnelUseWarnings(t *testing.T) {
	c := tunnelConfig()
	wg := func(mtu int) {
		c.Channels = []Channel{{ID: "wg", Index: 1, Name: "WG", Enabled: true, Type: "wireguard", Config: map[string]any{"endpoint": "10.255.0.2:51820", "mtu": mtu}}}
	}
	for mtu, want := range map[int]string{0: "channels[0].config.mtu", 1417: "channels[0].config.mtu", 1416: ""} {
		wg(mtu)
		if _, got := tunnelProblems(c); strings.Join(got, " ") != want {
			t.Errorf("WireGuard MTU %d: %q, want %q", mtu, got, want)
		}
	}
	c.Channels = nil
	c.Routing.Static = []StaticRoute{{Enabled: true, Destination: "default", Gateway: "10.255.0.2"}, {Enabled: true, Destination: "10.50.0.0/16", Interface: "tnl1"},
		{Enabled: true, Destination: "203.0.113.5", Interface: "tnl1"}, {Enabled: true, Destination: "203.0.113.5/32", Interface: "tnl1", Metric: 5}, {Enabled: true, Destination: "203.0.113.6", Interface: "tnl1"}}
	if _, got := tunnelProblems(c); strings.Join(got, " ") != "routing.static[0].destination routing.static[2].destination routing.static[3].destination" {
		t.Errorf("tunnel routed into itself: %q", got)
	}
}

func TestTunnelBelongsToItsZone(t *testing.T) {
	c := tunnelConfig()
	if !c.FirewallInterfaceInZone("tnl1", "wan") || c.FirewallInterfaceInZone("tnl1", "lan") || c.FirewallInterfaceInZone("tnl2", "wan") {
		t.Fatal("wrong tunnel zone")
	}
}
