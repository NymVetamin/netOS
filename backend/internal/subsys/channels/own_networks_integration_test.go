//go:build linux

package channels_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/channels"
	"github.com/netos-router/netos/internal/subsys/firewall"
	"github.com/netos-router/netos/internal/subsys/multiwan"
	"github.com/netos-router/netos/internal/system"
)

// A VPN exit is the client's way to the internet. Connections the client opens
// to another segment or to a statically routed network must stay on the router.
func TestIntegrationChannelKeepsOwnNetworks(t *testing.T) {
	if os.Getenv("NETOS_INTEGRATION") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated root integration only")
	}
	for _, kind := range []string{"net", "mnt"} {
		self, _ := os.Readlink("/proc/self/ns/" + kind)
		host, _ := os.Readlink("/proc/1/ns/" + kind)
		if self == host {
			t.Fatal("refusing host namespace")
		}
	}
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("mount", "--make-rprivate", "/")
	run("mount", "-t", "sysfs", "sysfs", "/sys")
	run("ip", "link", "set", "lo", "up")
	run("sysctl", "-w", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=2", "net.ipv4.conf.default.rp_filter=2")
	root := t.TempDir()
	ns := map[string]string{}
	remote := func(n string, args ...string) string {
		t.Helper()
		return run("ip", append([]string{"netns", "exec", ns[n]}, args...)...)
	}
	for i, n := range []string{"vps", "lan", "srv"} {
		ns[n] = fmt.Sprintf("netos-own-%s-%d", n, os.Getpid())
		run("ip", "netns", "add", ns[n])
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns[n]).Run() })
		prefix := fmt.Sprintf("192.0.%d.", i+2)
		run("ip", "link", "add", "dut"+n, "type", "veth", "peer", "name", "peer"+n)
		run("ip", "link", "set", "peer"+n, "netns", ns[n])
		run("ip", "addr", "add", prefix+"1/24", "dev", "dut"+n)
		run("ip", "link", "set", "dut"+n, "up")
		remote(n, "ip", "link", "set", "lo", "up")
		remote(n, "ip", "addr", "add", prefix+"2/24", "dev", "peer"+n)
		remote(n, "ip", "link", "set", "peer"+n, "up")
		remote(n, "ip", "route", "add", "default", "via", prefix+"1")
	}
	remote("lan", "ip", "link", "set", "peerlan", "address", "02:00:00:00:00:02")
	// A network behind a neighbouring router, and the internet behind the VPS.
	remote("srv", "ip", "addr", "add", "10.50.0.1/32", "dev", "lo")
	run("ip", "route", "add", "10.50.0.0/24", "via", "192.0.4.2", "proto", "static")
	remote("vps", "ip", "addr", "add", "198.51.100.2/32", "dev", "lo")
	run("ip", "route", "add", "default", "via", "192.0.2.2")

	key := func(n string) (string, string) {
		priv := run("wg", "genkey")
		cmd := exec.Command("wg", "pubkey")
		cmd.Stdin = strings.NewReader(priv)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, n), []byte(priv), 0600); err != nil {
			t.Fatal(err)
		}
		return priv, strings.TrimSpace(string(out))
	}
	routerPrivate, routerPublic := key("router")
	_, vpsPublic := key("vps")
	remote("vps", "ip", "link", "add", "wg0", "type", "wireguard")
	remote("vps", "wg", "set", "wg0", "listen-port", "51820", "private-key", filepath.Join(root, "vps"), "peer", routerPublic, "allowed-ips", "0.0.0.0/0")
	remote("vps", "ip", "addr", "add", "10.77.0.1/24", "dev", "wg0")
	remote("vps", "ip", "link", "set", "wg0", "up")
	remote("vps", "ip", "route", "add", "192.0.3.0/24", "dev", "wg0")

	cfg := config.Default()
	cfg.Interfaces = []config.Interface{
		{ID: "vps", Name: "dutvps", Type: "physical", Enabled: true},
		{ID: "lan", Name: "dutlan", Type: "physical", Enabled: true},
		{ID: "srv", Name: "dutsrv", Type: "physical", Enabled: true},
	}
	cfg.WANs = []config.WAN{{ID: "vps", Interface: "vps", Enabled: true}}
	cfg.Networks = []config.Network{
		{ID: "lan", Name: "LAN", Interface: "lan", Enabled: true, Zone: "lan", RouterAddress: "192.0.3.1/24"},
		{ID: "srv", Name: "Servers", Interface: "srv", Enabled: true, Zone: "lan", RouterAddress: "192.0.4.1/24"},
	}
	cfg.Routing.Static = []config.StaticRoute{{ID: "behind", Enabled: true, Destination: "10.50.0.0/24", Gateway: "192.0.4.2"},
		{ID: "off", Enabled: true, Destination: "10.60.0.0/24", Interface: "tnl1"}}
	cfg.Tunnels = []config.Tunnel{{ID: "off", Index: 1, Name: "Off", Type: "gre", Zone: "wan"}}
	cfg.Clients = []config.Client{{ID: "pc", MAC: "02:00:00:00:00:02"}}
	cfg.Channels = append(cfg.Channels, config.Channel{ID: "vpn", Index: 1, Name: "VPN", Type: "wireguard", Enabled: true, Config: map[string]any{
		"address": "10.77.0.2/24", "private_key": routerPrivate, "peer_public_key": vpsPublic,
		"endpoint": "192.0.2.2:51820", "allowed_ips": []any{"0.0.0.0/0"},
	}})
	cfg.Firewall.Enabled = true
	// Segments are separated by default; the administrator opens this one.
	cfg.Firewall.Rules = append(cfg.Firewall.Rules, config.FirewallRule{
		ID: "between", Name: "lan to servers", Enabled: true, Zone: "lan", Flow: "forward", Action: "accept", DstIP: "192.0.4.0/24",
	})

	ctx := context.Background()
	runner := system.NewExec()
	cs := channels.New(runner, filepath.Join(root, "channels"))
	cs.RTTablesPath = filepath.Join(root, "tables")
	fw := firewall.New(runner, filepath.Join(root, "firewall"))

	for _, mode := range []string{"direct", "client", "segment", "policy", "balance"} {
		t.Run(mode, func(t *testing.T) {
			cfg.Clients[0].Channel, cfg.Networks[0].DefaultChannel, cfg.Policies = "", "", nil
			switch mode {
			case "client":
				cfg.Clients[0].Channel = "vpn"
			case "segment":
				cfg.Networks[0].DefaultChannel = "vpn"
			case "balance":
				// Both uplinks lead to the same provider: only the choice between
				// an uplink table and the router's own routes matters here.
				cfg.WANs[0].Index, cfg.WANs[0].Weight = 1, 1
				cfg.Interfaces = append(cfg.Interfaces, config.Interface{ID: "spare", Name: "dutspare", Type: "physical", Enabled: true})
				cfg.WANs = append(cfg.WANs, config.WAN{ID: "spare", Index: 2, Interface: "spare", Enabled: true, Weight: 1})
				cfg.MultiWAN.Enabled, cfg.MultiWAN.Mode = true, "balance"
				for i, wan := range cfg.WANs {
					table := fmt.Sprint(3001 + i)
					run("ip", "route", "add", "default", "via", "192.0.2.2", "table", table)
					run("ip", "rule", "add", "fwmark", fmt.Sprintf("0x%x", multiwan.Mark(wan)), "priority", table, "lookup", table)
				}
			case "policy":
				cfg.Policies = []config.Policy{{ID: "p", Enabled: true, Channel: "vpn", SrcIP: "192.0.3.2"}}
			}
			if err := cs.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			if err := fw.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			if err := fw.Health(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			tunnelled := func() string {
				return strings.Fields(remote("vps", "wg", "show", "wg0", "transfer"))[1]
			}
			for _, target := range []struct{ name, ip string }{
				{"router", "192.0.3.1"}, {"other segment", "192.0.4.2"}, {"static route", "10.50.0.1"},
			} {
				before := tunnelled()
				out, err := exec.Command("ip", "netns", "exec", ns["lan"], "ping", "-n", "-c", "2", "-i", "0.2", "-W", "1", target.ip).CombinedOutput()
				if after := tunnelled(); err != nil || after != before {
					t.Errorf("%s %s: err=%v tunnel bytes %s -> %s\n%s", target.name, target.ip, err, before, after, out)
				}
			}
			if mode == "policy" {
				// A destination the administrator named keeps following the policy.
				cfg.Policies[0].DstIP = "10.50.0.0/24"
				if err := fw.Apply(ctx, cfg); err != nil {
					t.Fatal(err)
				}
				run("conntrack", "-F")
				before := tunnelled()
				_ = exec.Command("ip", "netns", "exec", ns["lan"], "ping", "-n", "-c", "1", "-W", "1", "10.50.0.1").Run()
				if tunnelled() == before {
					t.Error("explicit destination left the channel")
				}
				return
			}
			if mode == "client" || mode == "segment" {
				// The route waits for its disabled tunnel, so the network must not
				// leave the VPN for the uplink meanwhile.
				before := tunnelled()
				_ = exec.Command("ip", "netns", "exec", ns["lan"], "ping", "-n", "-c", "1", "-W", "1", "10.60.0.1").Run()
				if tunnelled() == before {
					t.Error("network behind a disabled tunnel left the channel")
				}
			}
			before := tunnelled()
			remote("lan", "ping", "-n", "-c", "2", "-i", "0.2", "-W", "2", "198.51.100.2")
			if used := tunnelled() != before; used != (mode != "direct" && mode != "balance") {
				t.Errorf("internet through the tunnel: %v", used)
			}
		})
	}
}
