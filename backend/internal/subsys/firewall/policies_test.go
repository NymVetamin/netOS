package firewall

import (
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/policy"
)

func TestChannelPoliciesMarkConnectionsInPriorityOrder(t *testing.T) {
	cfg := config.Default()
	cfg.Channels = append(cfg.Channels, config.Channel{
		ID: "wg-home", Index: 7, Name: "VPN", Enabled: true, Type: "wireguard",
	})
	cfg.Policies = []config.Policy{
		{ID: "later", Name: "HTTPS", Enabled: true, Priority: 200, Channel: "wg-home", Protocol: "tcp", DstPort: "443"},
		{ID: "first", Name: "Без VPN", Enabled: true, Priority: 100, Channel: "direct", DstIP: "192.0.2.0/24"},
	}

	rules, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		":NETOS-POLICY - [0:0]",
		"-A PREROUTING -m conntrack --ctdir ORIGINAL -j CONNMARK --restore-mark",
		"-p tcp -m multiport --dports 443",
		"-j MARK --set-mark 0x1007",
		"-m mark --mark 0x1007 -j CONNMARK --save-mark",
		"-A POSTROUTING -o wg-ch7",
	} {
		if !strings.Contains(rules.IPv4, want) {
			t.Errorf("нет %q:\n%s", want, rules.IPv4)
		}
	}
	if direct, vpn := strings.Index(rules.IPv4, "Без VPN"), strings.Index(rules.IPv4, "HTTPS"); direct < 0 || vpn < 0 || direct > vpn {
		t.Fatalf("политики стоят не по приоритету:\n%s", rules.IPv4)
	}
}

func TestClientChannelOverridesNetworkDefault(t *testing.T) {
	cfg := config.Default()
	cfg.Channels = append(cfg.Channels, config.Channel{ID: "wg-home", Index: 1, Enabled: true, Type: "wireguard"})
	cfg.Clients = []config.Client{{ID: "phone", Name: "Телефон", MAC: "AA:BB:CC:DD:EE:FF", Channel: "wg-home"}}
	cfg.Networks = []config.Network{{ID: "lan", Name: "LAN", Enabled: true, RouterAddress: "192.168.7.1/24", DefaultChannel: "wg-home"}}

	rules, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client := strings.Index(rules.IPv4, "канал клиента")
	network := strings.Index(rules.IPv4, "канал сегмента")
	if client < 0 || network < 0 || client > network {
		t.Fatalf("настройка клиента не предшествует настройке сегмента:\n%s", rules.IPv4)
	}
}

func TestOpenConnectUsesTheSamePolicyEngine(t *testing.T) {
	cfg := config.Default()
	cfg.Channels = append(cfg.Channels, config.Channel{ID: "office", Index: 2, Name: "Office", Enabled: true, Type: "openconnect"})
	cfg.Policies = []config.Policy{{ID: "office-web", Name: "Office web", Enabled: true, Priority: 10, Channel: "office", Protocol: "tcp", DstPort: "443"}}
	rules, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--set-mark 0x1002", "POSTROUTING -o tun-ch2", "MASQUERADE"} {
		if !strings.Contains(rules.IPv4, want) {
			t.Errorf("missing %q:\n%s", want, rules.IPv4)
		}
	}
}

func TestWireGuardServerPortAndPeerChannel(t *testing.T) {
	cfg := config.Default()
	cfg.Interfaces = []config.Interface{{ID: "wan0", Name: "eth0", Type: "physical", Enabled: true}}
	cfg.WANs = []config.WAN{{ID: "wan", Index: 1, Name: "Internet", Interface: "wan0", Enabled: true, Proto: "dhcp"}}
	cfg.Channels = append(cfg.Channels, config.Channel{ID: "privacy", Index: 4, Name: "Privacy", Enabled: true, Type: "wireguard"})
	cfg.VPNServers = []config.VPNServer{{
		ID: "remote", Index: 3, Name: "Remote access", Enabled: true, Type: "wireguard", Port: 51823,
		DefaultChannel: "direct",
		Peers:          []config.VPNPeer{{ID: "phone", Name: "Phone", Enabled: true, Address: "10.23.0.2", Channel: "privacy"}},
	}}
	rules, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"-p udp --dport 51823", "VPN-сервер «Remote access»",
		"-i wg-srv3 -s 10.23.0.2/32", "--set-mark 0x1004", "канал VPN-пира «Phone»",
	} {
		if !strings.Contains(rules.IPv4, want) {
			t.Errorf("нет %q:\n%s", want, rules.IPv4)
		}
	}
}

func TestOpenConnectAndIKEv2ServerPorts(t *testing.T) {
	cfg := config.Default()
	cfg.Interfaces = []config.Interface{{ID: "wan0", Name: "eth0", Type: "physical", Enabled: true}}
	cfg.WANs = []config.WAN{{ID: "wan", Index: 1, Name: "Internet", Interface: "wan0", Enabled: true, Proto: "dhcp"}}
	cfg.VPNServers = []config.VPNServer{
		{ID: "oc", Index: 2, Name: "OC", Enabled: true, Type: "ocserv", Port: 4443},
		{ID: "ike", Index: 3, Name: "IKE", Enabled: true, Type: "ikev2", Port: 500},
	}
	rules, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-p tcp --dport 4443", "-p udp --dport 4443", "-p udp --dport 500", "-p udp --dport 4500", "-p esp"} {
		if !strings.Contains(rules.IPv4, want) {
			t.Errorf("нет %q:\n%s", want, rules.IPv4)
		}
	}
}

func TestPortRangesUseIptablesSyntax(t *testing.T) {
	if got := iptablesPortSpec("53,8000-8010"); got != "53,8000:8010" {
		t.Fatal(got)
	}
}

func TestDomainPolicyMatchesOwnedDestinationIPSet(t *testing.T) {
	cfg := config.Default()
	cfg.Channels = append(cfg.Channels, config.Channel{ID: "wg", Index: 3, Name: "WG", Enabled: true, Type: "wireguard"})
	cfg.Policies = []config.Policy{{ID: "domains", Name: "Domains", Enabled: true, Priority: 10, Channel: "wg", Domains: []string{"example.com"}}}
	rules, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := "-m set --match-set " + policy.IPv4SetName("domains") + " dst"
	if !strings.Contains(rules.IPv4, want) {
		t.Fatalf("missing %q:\n%s", want, rules.IPv4)
	}
}

func TestLocalTunnelRepliesKeepIncomingChannel(t *testing.T) {
	cfg := config.Default()
	cfg.Channels = append(cfg.Channels,
		config.Channel{ID: "wg", Index: 1, Enabled: true, Type: "wireguard"},
		config.Channel{ID: "oc", Index: 2, Enabled: true, Type: "openconnect"},
		config.Channel{ID: "off", Index: 3, Enabled: false, Type: "wireguard"},
	)
	rules, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"-A INPUT -i wg-ch1 -m conntrack --ctdir ORIGINAL -j CONNMARK --set-mark 0x80001001",
		"-A INPUT -i tun-ch2 -m conntrack --ctdir ORIGINAL -j CONNMARK --set-mark 0x80001002",
		"-A OUTPUT -m conntrack --ctdir REPLY -m connmark --mark 0x80000000/0x80000000 -j CONNMARK --restore-mark --nfmask 0x7fffffff --ctmask 0x7fffffff",
	} {
		if !strings.Contains(rules.IPv4, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, line := range strings.Split(rules.IPv4, "\n") {
		if strings.Contains(line, "-i wg-ch3") {
			t.Fatal("disabled channel owns reply route")
		}
		if strings.Contains(line, "--set-mark") && strings.Contains(line, "-i wg-ch1") && !strings.HasPrefix(line, "-A INPUT ") {
			t.Fatal("incoming tunnel mark can loop forwarded traffic")
		}
	}
}

func TestGeoPolicyMatchesNameSetOrGeoIPSet(t *testing.T) {
	cfg := config.Default()
	cfg.Channels = append(cfg.Channels, config.Channel{ID: "wg-home", Index: 7, Name: "VPN", Enabled: true, Type: "wireguard"})
	cfg.Policies = []config.Policy{
		{ID: "both", Name: "YouTube", Enabled: true, Priority: 100, Channel: "wg-home", Domains: []string{"youtube.com", "geoip:google"}},
		{ID: "ips", Name: "Russia", Enabled: true, Priority: 200, Channel: "direct", Domains: []string{"geoip:ru"}},
	}
	rules, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"-m set --match-set " + policy.IPv4SetName("both") + " dst -m comment --comment \"YouTube\" -j MARK --set-mark 0x1007",
		"-m set --match-set " + policy.GeoSetName("both") + " dst -m comment --comment \"YouTube\" -j MARK --set-mark 0x1007",
		"-m set --match-set " + policy.GeoSetName("ips") + " dst -m comment --comment \"Russia\" -j RETURN",
	} {
		if !strings.Contains(rules.IPv4, want) {
			t.Errorf("нет %q:\n%s", want, rules.IPv4)
		}
	}
	if strings.Contains(rules.IPv4, policy.IPv4SetName("ips")) {
		t.Fatalf("geoip-only policy references a DNS set:\n%s", rules.IPv4)
	}
}

func TestChannelMarkSkipsOwnNetworksOnly(t *testing.T) {
	cfg := config.Default()
	cfg.Networks = []config.Network{{ID: "lan", Enabled: true, RouterAddress: "192.168.7.1/24", DefaultChannel: "vpn"}, {ID: "off", RouterAddress: "192.168.8.1/24"}}
	cfg.VPNServers = []config.VPNServer{{ID: "wg", Index: 1, Type: "wireguard", Enabled: true, Subnet: "10.9.0.1/24"}}
	cfg.Channels = append(cfg.Channels, config.Channel{ID: "vpn", Index: 7, Enabled: true, Type: "wireguard"})
	cfg.Policies = []config.Policy{{ID: "named", Enabled: true, Channel: "vpn", DstIP: "10.50.0.0/24"}}
	cfg.Routing.Static = []config.StaticRoute{
		{Enabled: true, Destination: "10.50.0.7/24"},
		{Enabled: true, Destination: "172.16.5.5"},
		{Enabled: true, Destination: "10.50.0.0/24", Metric: 5}, // duplicate destination
		// Clearing the mark for any of these would open a way around the VPN.
		{Enabled: true, Destination: "default"},
		{Enabled: true, Destination: "0.0.0.0/1"},
		{Enabled: true, Destination: "192.168.0.0/15"},
		{Enabled: true, Destination: "203.0.113.0/24"},
		{Enabled: true, Destination: "10.60.0.0/24", Type: "blackhole"},
		{Enabled: true, Destination: "10.61.0.0/24", Table: "other"},
		{Destination: "10.62.0.0/24"},
	}
	rules, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var own []string
	for _, line := range strings.Split(rules.IPv4, "\n") {
		if rest, ok := strings.CutPrefix(line, "-A NETOS-POLICY-OWN -d "); ok {
			own = append(own, strings.TrimSuffix(rest, " -j MARK --set-mark 0"))
		}
	}
	if got, want := strings.Join(own, " "), "10.50.0.0/24 10.9.0.0/24 172.16.5.5/32 192.168.7.0/24"; got != want {
		t.Fatalf("own networks %q, want %q", got, want)
	}
	// The policy that names its destination stays in the channel; the segment does not.
	if got := strings.Count(rules.IPv4, "-j NETOS-POLICY-OWN"); got != 1 {
		t.Fatalf("jumps to own networks: %d\n%s", got, rules.IPv4)
	}
}
