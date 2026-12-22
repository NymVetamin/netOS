package firewall

import (
	"context"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/multiwan"
)

func TestDynamicClassifierStillDetectsForeignChanges(t *testing.T) {
	cfg := config.Default()
	cfg.MultiWAN = config.MultiWAN{Enabled: true, Mode: "balance", StickyConnections: true}
	cfg.WANs = []config.WAN{{ID: "one", Index: 1, Enabled: true, Weight: 1}, {ID: "two", Index: 2, Enabled: true, Weight: 1}}
	rs, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dynamic := "-A NETOS-MULTIWAN -m addrtype --dst-type LOCAL -j RETURN\n-A NETOS-MULTIWAN -j MARK --set-mark 0x3002\n-A NETOS-MULTIWAN -j CONNMARK --save-mark"
	s := New(nil, t.TempDir())
	s.MultiWANClassifier = func(*config.Config) string { return dynamic }
	s.runtimeRules(cfg, rs)
	r := cleanFirewallRunner(rs)
	s.Runner = r
	actions, err := s.Plan(cfg, cfg)
	if err != nil || len(actions) != 0 {
		t.Fatalf("healthy dynamic rules: %v %v", actions, err)
	}
	r.outputs["iptables-save"] = strings.Replace(rs.IPv4, "-A NETOS-MULTIWAN -j MARK --set-mark 0x3002", "-A NETOS-MULTIWAN -j ACCEPT", 1)
	if err := s.Health(context.Background(), cfg); err == nil {
		t.Fatal("foreign rule in dynamic chain ignored")
	}
}

// The controller rewrites the chain after the firewall. If the two disagree,
// every apply with balancing enabled fails its health check and is rolled back.
func TestControllerWritesTheClassifierFirewallBuilt(t *testing.T) {
	cfg := config.Default()
	cfg.MultiWAN = config.MultiWAN{Enabled: true, Mode: "balance"}
	cfg.WANs = []config.WAN{{ID: "one", Index: 1, Enabled: true, Weight: 1}, {ID: "two", Index: 2, Enabled: true, Weight: 3}}
	cfg.Networks = []config.Network{{ID: "lan", Enabled: true, RouterAddress: "192.168.9.1/24"}}
	cfg.VPNServers = []config.VPNServer{{ID: "wg", Index: 1, Type: "wireguard", Enabled: true, Subnet: "10.9.0.1/24"}}
	cfg.Tunnels = []config.Tunnel{{ID: "t", Index: 1, Type: "gre", Enabled: true, Zone: "wan", Remote: "203.0.113.1", Address: "10.255.0.1/30"}}
	cfg.Routing.Static = []config.StaticRoute{{Enabled: true, Destination: "10.50.0.0/24", Interface: "tnl1"}}
	rs, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	before := rs.IPv4
	s := New(nil, t.TempDir())
	s.MultiWANClassifier = (&multiwan.Controller{}).ClassifierRules
	s.runtimeRules(cfg, rs)
	if rs.IPv4 != before || !strings.Contains(before, "-A NETOS-MULTIWAN -d 10.50.0.0/24 -j RETURN") {
		t.Fatalf("firewall built:\n%s\ncontroller writes:\n%s", before, rs.IPv4)
	}
}
