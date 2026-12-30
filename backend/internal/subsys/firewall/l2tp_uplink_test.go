package firewall

import (
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestL2TPUplinkAcceptsOnlyItsServer(t *testing.T) {
	c := config.Default()
	c.Interfaces = []config.Interface{{ID: "wan", Name: "eth4", Enabled: true}, {ID: "lan", Name: "eth1", Enabled: true}}
	c.WANs = []config.WAN{{ID: "w4", Name: "L2TP", Interface: "wan", Enabled: true, Proto: "l2tp", Server: "lns.example.net"}}
	c.Firewall.Rules = append(c.Firewall.Rules, config.FirewallRule{ID: "deny", Name: "deny-lns", Enabled: true, Zone: "global", Flow: "in", Protocol: "udp", DstPort: "1701", Action: "drop"})
	s := &Subsystem{LNSAddresses: func() func(config.WAN, string) []string {
		return func(_ config.WAN, iface string) []string {
			return map[string][]string{"eth4": {"192.0.2.1/32", "192.0.2.2/32"}, "eth1": {"192.0.2.9/32"}}[iface]
		}
	}}
	accepts := func() (out []string, text string) {
		rs, err := s.Build(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(rs.IPv4, "\n") {
			if strings.Contains(line, "--dport 1701") && strings.HasSuffix(line, "-j ACCEPT") {
				out = append(out, line)
			}
		}
		return out, rs.IPv4
	}

	got, text := accepts()
	if len(got) != 2 || !strings.HasPrefix(got[0], "-A INPUT -i eth4 -s 192.0.2.1/32 -p udp ") || !strings.HasPrefix(got[1], "-A INPUT -i eth4 -s 192.0.2.2/32 -p udp ") {
		t.Fatalf("%q", got)
	}
	// Явный запрет администратора остаётся сильнее.
	if deny := strings.Index(text, "deny-lns"); deny < 0 || deny > strings.Index(text, got[0]) {
		t.Fatal("правило аплинка стоит раньше запрета администратора")
	}
	c.WANs[0].Enabled = false
	if got, _ := accepts(); len(got) != 0 {
		t.Fatalf("выключенный аплинк: %q", got)
	}
	c.WANs[0].Enabled, c.WANs[0].Proto = true, "dhcp"
	if got, _ := accepts(); len(got) != 0 {
		t.Fatalf("не L2TP: %q", got)
	}
}

func TestL2TPChannelAcceptsOnlyItsServer(t *testing.T) {
	c := config.Default()
	c.Channels = append(c.Channels, config.Channel{ID: "ch", Index: 6, Name: "L2TP", Enabled: true, Type: "l2tp", Config: map[string]any{"server": "vpn.example.net", "username": "u", "password": "p"}})
	s := &Subsystem{L2TPChannelServers: func(ch config.Channel) []string { return []string{"192.0.2.7"} }}
	for _, enabled := range []bool{true, false} {
		c.Channels[len(c.Channels)-1].Enabled = enabled
		rs, err := s.Build(c)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(rs.IPv4, "-A INPUT -s 192.0.2.7/32 -p udp --dport 20006 "); got != enabled || strings.Count(rs.IPv4, "--dport 20006") > 1 {
			t.Fatalf("включён=%v, правило=%v", enabled, got)
		}
	}
}
