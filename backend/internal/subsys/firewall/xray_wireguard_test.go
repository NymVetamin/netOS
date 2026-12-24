package firewall

import (
	"context"
	"fmt"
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

// DNAT hides the address the client used, so a rule naming it needs a twin that
// asks the connection; otherwise the administrator's DROP silently stops working.
func TestRulesForRouterAddressSeeTranslatedXrayTraffic(t *testing.T) {
	cfg, _ := configuredFirewall(t)
	cfg.Interfaces = append(cfg.Interfaces, config.Interface{ID: "a", Name: "eth0", Enabled: true})
	cfg.WANs = []config.WAN{{ID: "one", Index: 1, Interface: "a", Enabled: true, Proto: "dhcp"}}
	cfg.VPNServers = []config.VPNServer{{ID: "x", Index: 1, Name: "X", Type: "xray", Enabled: true, Port: 51999, Config: map[string]any{"protocol": "wireguard"}}}
	big := make([]string, 257)
	for i := range big {
		big[i] = "203.0.113.9"
	}
	cfg.Firewall.IPSets = []config.FirewallIPSet{{ID: "s", Name: "S", Entries: []string{"203.0.113.6", "198.51.100.7/24"}}, {ID: "big", Name: "B", Entries: big}, {ID: "wide", Name: "W", Entries: []string{"198.0.0.0/8"}}}
	rule := func(r config.FirewallRule) string {
		r.ID, r.Name, r.Enabled, r.Action = "r", "R", true, "drop"
		if r.Zone == "" {
			r.Zone = "wan"
		}
		cfg.Firewall.Rules = []config.FirewallRule{r}
		rules, err := Build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return rules.IPv4
	}
	for _, tc := range []struct {
		name string
		rule config.FirewallRule
		want []string // in this order; empty: no twin
	}{
		{"zone", config.FirewallRule{Flow: "in", Protocol: "udp", DstIP: "203.0.113.5/32", DstPort: "51999"}, []string{
			`-A WAN-IN -m conntrack --ctorigdst 203.0.113.5 -p udp -d 198.19.0.1 -m multiport --dports 51999 -m comment --comment "R" -j DROP`,
			`-A WAN-IN -p udp --dport 51999 -m comment`}},
		{"global", config.FirewallRule{Zone: "global", Flow: "any", DstIP: "203.0.113.7/24"}, []string{`-A INPUT -m conntrack --ctorigdst 203.0.113.0/24 -d 198.19.0.1 `}},
		{"set", config.FirewallRule{Flow: "in", DstIPSet: "s"}, []string{
			"-A WAN-IN -d 198.19.0.1 -j NETOS-PORT-1\n",
			"-A NETOS-PORT-1 -m conntrack --ctorigdst 203.0.113.6 -g NETOS-PORT-2\n", "-A NETOS-PORT-1 -m conntrack --ctorigdst 198.51.100.0/24 -g NETOS-PORT-2\n",
			`-A NETOS-PORT-2 -d 198.19.0.1 -m comment --comment "R" -j DROP`}},
		{"reply", config.FirewallRule{Flow: "out", SrcIP: "203.0.113.5"}, []string{`-A WAN-OUT -m conntrack --ctorigdst 203.0.113.5 --ctdir REPLY -s 198.19.0.1 `}},
		{"tcp", config.FirewallRule{Flow: "in", Protocol: "tcp", DstIP: "203.0.113.5"}, nil},
		{"forward", config.FirewallRule{Flow: "forward", DstIP: "203.0.113.5"}, nil},
		// The network contains the internal address: only the twin may judge it.
		{"wide network", config.FirewallRule{Flow: "in", DstIP: "128.0.0.0/1"}, []string{
			"-A WAN-IN -m conntrack --ctorigdst 128.0.0.0/1 -d 198.19.0.1 ",
			"-A WAN-IN -m iprange ! --dst-range 198.19.0.1-198.19.0.1 -d 128.0.0.0/1 "}},
		{"wide set, replies", config.FirewallRule{Flow: "out", SrcIPSet: "wide"}, []string{
			"--ctorigdst 198.0.0.0/8 --ctdir REPLY -g ", "-A WAN-OUT -m iprange ! --src-range 198.19.0.1-198.19.0.1 -m set "}},
		{"large set of senders", config.FirewallRule{Flow: "in", SrcIPSet: "big"}, nil},
	} {
		got := rule(tc.rule)
		if len(tc.want) == 0 && strings.Contains(got, "ctorigdst") {
			t.Errorf("%s: unexpected twin", tc.name)
		}
		rest := got
		for _, want := range tc.want {
			_, after, found := strings.Cut(rest, want)
			if !found {
				t.Errorf("%s: no %q in order", tc.name, want)
			}
			rest = after
		}
	}
	// Too many addresses to check one by one: the rule must hold, so the server
	// goes without the translation.
	for _, r := range []config.FirewallRule{{Flow: "in", DstIPSet: "big"}, {Zone: "global", Flow: "any", SrcIPSet: "big"}} {
		if got := rule(r); strings.Contains(got, "198.19.") || !strings.Contains(got, "--dport 51999 -m comment") {
			t.Errorf("translation in spite of a rule that cannot see through it: %+v", r)
		}
	}
	for _, r := range []config.FirewallRule{{Flow: "in", DstIPSet: "big", Protocol: "tcp"}, {Flow: "in", SrcIPSet: "big"}, {Flow: "forward", DstIPSet: "big"}} {
		if !strings.Contains(rule(r), "198.19.") {
			t.Errorf("no translation because of an unrelated rule: %+v", r)
		}
	}
	// Only the servers a rule can reach lose the translation, or get a twin.
	second := cfg.VPNServers[0]
	second.ID, second.Index, second.Name, second.Port = "y", 2, "Y", 52000
	cfg.VPNServers = append(cfg.VPNServers, second)
	for _, tc := range []struct {
		flow, ports string
		first, last bool // reached by the rule
	}{
		{"in", "123", false, false}, {"in", "51999", true, false}, {"in", "53, 52000", false, true},
		{"in", "51000-51999,60000", true, false}, {"in", "51999-52000", true, true}, {"in", "", true, true},
		{"out", "52000", false, true}, {"any", "123", false, false},
	} {
		r := config.FirewallRule{Flow: tc.flow, Protocol: "udp", DstIPSet: "big", DstPort: tc.ports}
		small := config.FirewallRule{Flow: tc.flow, Protocol: "udp", DstIPSet: "s", DstPort: tc.ports}
		if tc.flow == "out" {
			r = config.FirewallRule{Flow: "out", Protocol: "udp", SrcIPSet: "big", SrcPort: tc.ports}
			small = config.FirewallRule{Flow: "out", Protocol: "udp", SrcIPSet: "s", SrcPort: tc.ports}
		}
		if tc.ports == "" {
			r.Protocol, small.Protocol = "any", "any"
		}
		twins, got := rule(small), rule(r)
		warnings := fmt.Sprint(cfg.Validate().Problems)
		for _, server := range []struct {
			name, address string
			reached       bool
		}{{"X", "198.19.0.1", tc.first}, {"Y", "198.19.0.2", tc.last}} {
			if strings.Contains(got, "--to-destination "+server.address+"\n") == server.reached {
				t.Errorf("%s %q: server %s reached=%v, wrong translation", tc.flow, tc.ports, server.name, server.reached)
			}
			if (strings.Contains(twins, "-d "+server.address+" -j NETOS-PORT") || strings.Contains(twins, "-s "+server.address+" -j NETOS-PORT")) != server.reached {
				t.Errorf("%s %q: server %s reached=%v, wrong twin", tc.flow, tc.ports, server.name, server.reached)
			}
			if strings.Contains(warnings, "VPN-сервер «"+server.name+"»") != server.reached {
				t.Errorf("%s %q: server %s reached=%v, wrong warning: %s", tc.flow, tc.ports, server.name, server.reached, warnings)
			}
		}
	}
	cfg.VPNServers = cfg.VPNServers[:1]
	cfg.VPNServers[0].Enabled = false
	if strings.Contains(rule(config.FirewallRule{Flow: "in", DstIP: "203.0.113.5"}), "ctorigdst") {
		t.Error("twin without a server")
	}
}
