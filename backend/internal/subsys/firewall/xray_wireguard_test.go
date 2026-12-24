package firewall

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

// Xray answers WireGuard clients from the main uplink's address, so the port is
// translated to an internal address and the reply is marked with its uplink.
func TestXrayWireGuardRepliesThroughTheIncomingUplink(t *testing.T) {
	cfg, _ := configuredFirewall(t)
	cfg.Interfaces = append(cfg.Interfaces, config.Interface{ID: "a", Name: "eth0", Enabled: true}, config.Interface{ID: "b", Name: "eth1", Enabled: true})
	cfg.WANs = []config.WAN{
		{ID: "one", Index: 1, Interface: "a", Enabled: true, Proto: "dhcp", Metric: 100},
		{ID: "two", Index: 2, Interface: "b", Enabled: true, Proto: "pppoe", Metric: 200},
		{ID: "off", Index: 3, Interface: "b", Proto: "dhcp", Metric: 300},
	}
	server := config.VPNServer{ID: "x", Index: 300, Name: "X", Type: "xray", Enabled: true, Port: 51999, Config: map[string]any{"protocol": "wireguard"}}
	build := func(s config.VPNServer) string {
		cfg.VPNServers = []config.VPNServer{s}
		rules, err := Build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return rules.IPv4
	}
	wireguard := build(server)
	for _, want := range []string{
		"-A PREROUTING -p udp --dport 51999 -m addrtype --dst-type LOCAL -m comment --comment \"VPN-сервер «X»\" -j DNAT --to-destination 198.19.1.44\n",
		"-A INPUT -d 198.19.1.44/32 -i eth0 -m conntrack --ctdir ORIGINAL -j CONNMARK --set-mark 0x80003001\n",
		"-A INPUT -d 198.19.1.44/32 -i ppp-two -m conntrack --ctdir ORIGINAL -j CONNMARK --set-mark 0x80003002\n",
	} {
		if !strings.Contains(wireguard, want) {
			t.Errorf("no rule %s", want)
		}
	}
	if strings.Contains(wireguard, "0x80003003") {
		t.Error("a disabled uplink is marked")
	}
	disabled, tcp := server, server
	disabled.Enabled = false
	tcp.Config = map[string]any{"protocol": "vless"}
	for _, other := range []config.VPNServer{disabled, tcp} {
		if strings.Contains(build(other), "198.19.") {
			t.Errorf("rules for a server that does not need them: %+v", other)
		}
	}

	// A flow keeps the NAT decision of its first packet: it is dropped only when
	// the translation appears, disappears or moves. iptables-save adds "-m udp".
	live := strings.ReplaceAll(wireguard, "-p udp --dport 51999", "-p udp -m udp --dport 51999")
	server.Port = 52000
	moved := build(server)
	// Transit flows to the same port are left alone: every filter names an
	// address of the router.
	appeared, gone := "51999 --orig-dst 203.0.113.5 --reply-src 203.0.113.5", "51999 --reply-src 198.19.1.44"
	for _, tc := range []struct {
		before, after string
		want          []string
	}{
		{"", wireguard, []string{appeared}}, {live, "", []string{gone}}, {live, wireguard, nil}, {"", "", nil},
		{live, moved, []string{gone, strings.Replace(appeared, "51999", "52000", 1)}},
	} {
		runner := &firewallRunner{outputs: map[string]string{"ip": "2: eth0    inet 203.0.113.5/24 brd 203.0.113.255 scope global eth0\n"}}
		New(runner, t.TempDir()).dropRetargetedXrayFlows(context.Background(), tc.before, tc.after)
		var got []string
		for _, call := range runner.calls {
			if call.name == "conntrack" {
				got = append(got, strings.TrimPrefix(strings.Join(call.args, " "), "-D -f ipv4 -p udp --orig-port-dst "))
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("flows dropped: %q, want %q", got, tc.want)
		}
	}
}
