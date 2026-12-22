package vpnservers

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestXrayServerKeepsOwnNetworksOutOfChannel(t *testing.T) {
	routes := func(cfg *config.Config, server config.VPNServer) (string, []string) {
		t.Helper()
		data, err := RenderXray(server, cfg)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Routing struct {
				DomainStrategy string
				Rules          []struct {
					IP          []string
					Port        string
					OutboundTag string
				}
			}
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range doc.Routing.Rules {
			got = append(got, strings.TrimSpace(fmt.Sprintf("%s %s %s", r.OutboundTag, strings.Join(r.IP, ","), r.Port)))
		}
		return doc.Routing.DomainStrategy, got
	}
	check := func(cfg *config.Config, server config.VPNServer, strategy string, want ...string) {
		t.Helper()
		if s, got := routes(cfg, server); s != strategy || !reflect.DeepEqual(got, want) {
			t.Errorf("got %s %q\nwant %s %q", s, got, strategy, want)
		}
	}
	cfg, server := xrayServerConfig()
	cfg.Networks = []config.Network{{ID: "lan", Enabled: true, RouterAddress: "10.20.0.1/24"}}
	cfg.VPNServers = nil
	policy := func(id, dst, port, channel string) config.Policy {
		return config.Policy{ID: id, Enabled: true, VPNServer: server.ID, DstIP: dst, DstPort: port, Channel: channel}
	}
	server.DefaultChannel, server.Peers[0].Channel = "vpn", ""
	check(cfg, server, "IPOnDemand", "direct 10.20.0.0/24", "channel-vpn")
	cfg.Policies = []config.Policy{
		policy("a", "", "22", "block"),
		policy("b", "", "", "vpn"),
		policy("c", "10.0.0.0/8", "80", "block"),
		policy("d", "10.20.0.7", "", "vpn"),
		policy("e", "203.0.113.1", "", "block"),
		policy("f", "", "443", "vpn"),
	}
	check(cfg, server, "IPOnDemand",
		"policy-block  22",
		"channel-vpn !::/0,!10.20.0.0/24", "policy-block 10.0.0.0/8 80", "channel-vpn 10.20.0.7", "policy-block 203.0.113.1",
		"direct 10.20.0.0/24", "channel-vpn", "channel-vpn  443",
		"channel-vpn")
	// A geoip list is applied as written, even when our own network is public.
	cfg.Networks[0].RouterAddress = "8.8.8.1/24"
	cfg.Policies = []config.Policy{policy("a", "", "22", "vpn"), policy("b", "", "", "block")}
	cfg.Policies[1].Domains = []string{"geoip:private"}
	check(cfg, server, "IPOnDemand",
		"channel-vpn !::/0,!8.8.8.0/24 22", "policy-block geoip:private",
		"direct 8.8.8.0/24", "channel-vpn  22", "channel-vpn")
	// Neighbouring ports share one copy of the network list; a rule for every
	// port absorbs them, and other clients or protocols stay separate.
	udp := policy("d", "", "53", "vpn")
	udp.Protocol = "udp"
	cfg.Policies = []config.Policy{policy("a", "", "22", "vpn"), policy("b", "", "80,8000-8010", "vpn"), policy("c", "", "443", "vpn"), udp, policy("e", "", "25", "block"),
		policy("f", "", "1", "vpn"), policy("g", "", "", "vpn"), policy("h", "", "2", "block")}
	check(cfg, server, "IPOnDemand",
		"channel-vpn !::/0,!8.8.8.0/24 22,80,8000-8010,443", "channel-vpn !::/0,!8.8.8.0/24 53", "policy-block  25",
		"channel-vpn !::/0,!8.8.8.0/24", "policy-block  2",
		"direct 8.8.8.0/24", "channel-vpn  22,80,8000-8010,443", "channel-vpn  53", "channel-vpn", "channel-vpn")
	server.DefaultChannel = "direct"
	cfg.Policies = []config.Policy{policy("a", "", "22", "block")}
	check(cfg, server, "IPIfNonMatch", "policy-block  22", "direct")
}

// The size must grow with policies plus networks, not with their product.
func TestXrayOwnNetworksConfigGrowsLinearly(t *testing.T) {
	size := func(n int) int {
		cfg, server := xrayServerConfig()
		for i := range n {
			cfg.Policies = append(cfg.Policies, config.Policy{ID: fmt.Sprintf("p%04d", i), Enabled: true, VPNServer: server.ID, DstPort: fmt.Sprint(1000 + i), Channel: "vpn"})
			cfg.Routing.Static = append(cfg.Routing.Static, config.StaticRoute{Enabled: true, Destination: fmt.Sprintf("10.%d.%d.0/24", 20+i/250, i%250)})
		}
		cfg.Policies = append(cfg.Policies, config.Policy{ID: "z", Priority: 1, Enabled: true, VPNServer: server.ID, DstPort: "80", Channel: "block"})
		data, err := RenderXray(server, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return len(data)
	}
	if small, large := size(100), size(1000); large > 12*small {
		t.Fatalf("100 policies and networks take %d bytes, 1000 take %d", small, large)
	}
}

func BenchmarkRenderXrayPolicies(b *testing.B) {
	for _, n := range []int{10, 200, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			cfg, server := xrayServerConfig()
			cfg.Policies = []config.Policy{{ID: "0", Enabled: true, VPNServer: server.ID, Channel: "vpn"}}
			for i := range n {
				cfg.Policies = append(cfg.Policies, config.Policy{ID: fmt.Sprint("p", i), Priority: 1, Enabled: true, VPNServer: server.ID, DstIP: fmt.Sprintf("10.%d.%d.9", i/250, i%250), Channel: "block"})
				cfg.Routing.Static = append(cfg.Routing.Static, config.StaticRoute{Enabled: true, Destination: fmt.Sprintf("10.%d.%d.0/24", i/250, i%250)})
			}
			for b.Loop() {
				if _, err := RenderXray(server, cfg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
