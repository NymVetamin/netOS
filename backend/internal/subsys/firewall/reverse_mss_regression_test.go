package firewall

import (
	"fmt"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestL2TPChannelMSS(t *testing.T) {
	cfg := config.Default()
	for i, mtu := range []any{576, float64(1200), 1239, 1240, 1280, 0} {
		cfg.Channels = append(cfg.Channels, config.Channel{
			Enabled: true, Index: i + 1, Type: "l2tp",
			Config: map[string]any{"mtu": mtu, "ipsec": i%2 == 1},
		})
	}
	var b builder
	b.reducedPathMSS(cfg)
	for i, limit := range []int{536, 1160, 1199, 1200, 1200, 1200} {
		for _, dir := range []string{"-i", "-o"} {
			prefix := fmt.Sprintf("-A FORWARD %s ppp-ch%d ", dir, i+1)
			want := fmt.Sprintf("%s-p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss %d:65535 -j TCPMSS --set-mss %d\n", prefix, limit+1, limit)
			if strings.Count(b.String(), prefix) != 1 || !strings.Contains(b.String(), want) {
				t.Fatalf("missing unique rule %s", want)
			}
		}
	}
	for i := range cfg.Firewall.Zones {
		cfg.Firewall.Zones[i].MSSClamp = false
	}
	var off builder
	off.reducedPathMSS(cfg)
	if off.String() != "" {
		t.Fatal("MSS clamping is disabled")
	}
}

func BenchmarkL2TPChannelMSS(b *testing.B) {
	for _, n := range []int{2, 128} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			cfg := config.Default()
			for i := range n {
				cfg.Channels = append(cfg.Channels, config.Channel{Type: "l2tp", Enabled: true, Index: i + 1, Config: map[string]any{"mtu": float64(1200)}})
			}
			for b.Loop() {
				var rules builder
				rules.reducedPathMSS(cfg)
			}
		})
	}
}

func TestReducedMTUPathClampsBothTCPHandshakeDirections(t *testing.T) {
	cfg := config.Default()
	cfg.Channels = append(cfg.Channels, config.Channel{ID: "qa-wg", Index: 1, Name: "WG", Enabled: true, Type: "wireguard"})
	cfg.WANs = append(cfg.WANs, config.WAN{ID: "qa-ppp", Enabled: true, Proto: "pppoe"})
	set, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"wg-ch1", "ppp-qa-ppp"} {
		for _, direction := range []string{"-o", "-i"} {
			want := "-A FORWARD " + direction + " " + iface + " -p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1201:65535 -j TCPMSS --set-mss 1200"
			if !strings.Contains(set.IPv4, want) {
				t.Fatalf("missing %q", want)
			}
		}
	}
}

func TestIKEv2ServerClampsForwardedTCPInBothDirections(t *testing.T) {
	cfg := config.Default()
	cfg.VPNServers = []config.VPNServer{{ID: "qa-ike", Index: 4, Enabled: true, Type: "ikev2"}}
	set, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, direction := range []string{"-i", "-o"} {
		want := "-A FORWARD " + direction + " xfrm-srv4 -p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1201:65535 -j TCPMSS --set-mss 1200"
		if !strings.Contains(set.IPv4, want) {
			t.Fatalf("IKEv2 server path does not clamp SYN %s: %s", direction, set.IPv4)
		}
	}
}
