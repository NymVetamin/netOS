package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/channels"
	"github.com/netos-router/netos/internal/subsys/netiface"
)

// Показанные правила обязаны совпадать с применяемыми, включая разрешения для
// серверов L2TP. Адрес берётся из черновика, а не из сохранённого раньше.
func TestFirewallShowsL2TPServers(t *testing.T) {
	dir := t.TempDir()
	old := *firewallRules
	t.Cleanup(func() { *firewallRules = old })
	wan := netiface.NewWAN(nil)
	wan.OwnedLNSRoutePath = filepath.Join(dir, "routes.json")
	firewallRules.LNSAddresses = wan.LNSAddresses
	firewallRules.L2TPChannelServers = channels.New(nil, dir).L2TPServerAddresses
	for name, body := range map[string]string{
		"routes.json":         `[{"destination":"192.0.2.1/32","gateway":"198.51.100.1","interface":"eth4"}]`,
		"vpn-l2tp-ch6.conf":   "\nlns = vpn.example.net\n",
		"vpn-l2tp-ch6.server": "192.0.2.7\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := config.Default()
	c.Interfaces = []config.Interface{{ID: "wan", Name: "eth4", Enabled: true}}
	c.WANs = []config.WAN{{ID: "w4", Name: "L2TP", Interface: "wan", Enabled: true, Proto: "l2tp", Server: "203.0.113.11"}}
	c.Channels = []config.Channel{{ID: "ch", Index: 6, Name: "L2TP", Enabled: true, Type: "l2tp", Config: map[string]any{"server": "vpn.example.net", "username": "u", "password": "p"}}}
	out, err := Render("iptables", c)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"-A INPUT -i eth4 -s 203.0.113.11/32 -p udp --dport 1701 ", "-A INPUT -s 192.0.2.7/32 -p udp --dport 20006 "} {
		if strings.Count(out, rule) != 1 {
			t.Fatalf("нет правила %q", rule)
		}
	}
}
