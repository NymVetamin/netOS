//go:build linux

package tunnels_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/firewall"
	"github.com/netos-router/netos/internal/subsys/tunnels"
	"github.com/netos-router/netos/internal/system"
)

func TestIntegrationTunnelLifecycle(t *testing.T) {
	if os.Getenv("NETOS_INTEGRATION") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated root integration only")
	}
	self, _ := os.Readlink("/proc/self/ns/net")
	if host, _ := os.Readlink("/proc/1/ns/net"); self == host {
		t.Fatal("refusing host namespace")
	}
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	ns := fmt.Sprintf("netos-tnl-%d", os.Getpid())
	run("ip", "netns", "add", ns)
	defer exec.Command("ip", "netns", "del", ns).Run()
	remote := func(args ...string) string { t.Helper(); return run("ip", append([]string{"-n", ns}, args...)...) }
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "dutwan", "type", "veth", "peer", "name", "peer")
	run("ip", "link", "set", "peer", "netns", ns)
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "dutwan")
	// The size of a PPPoE uplink: the tunnel must fit inside it.
	run("ip", "link", "set", "dutwan", "mtu", "1492", "up")
	remote("addr", "add", "192.0.2.2/24", "dev", "peer")
	remote("addr", "add", "192.0.2.3/24", "dev", "peer")
	remote("link", "set", "peer", "mtu", "1492", "up")
	far := func(kind, address string) {
		t.Helper()
		_ = exec.Command("ip", "-n", ns, "link", "del", "far").Run()
		remote("link", "add", "far", "type", kind, "local", address, "remote", "192.0.2.1", "ttl", "255")
		remote("addr", "add", "10.255.0.2/30", "dev", "far")
		remote("addr", "add", "10.50.0.1/24", "dev", "far")
		remote("link", "set", "far", "up")
	}
	fromFar := func(args ...string) error {
		return exec.Command("ip", append([]string{"netns", "exec", ns, "ping", "-n", "-c", "1", "-W", "1"}, args...)...).Run()
	}

	root := t.TempDir()
	ctx := context.Background()
	runner := system.NewExec()
	s := tunnels.New(runner, root)
	fw := firewall.New(runner, filepath.Join(root, "firewall"))
	cfg := config.Default()
	cfg.Interfaces = []config.Interface{{ID: "wan", Name: "dutwan", Type: "physical", Enabled: true}}
	cfg.WANs = []config.WAN{{ID: "isp", Index: 1, Interface: "wan", Enabled: true}}
	cfg.Tunnels = []config.Tunnel{{ID: "t", Index: 1, Name: "Far", Enabled: true, Type: "gre", Remote: "192.0.2.2", Address: "10.255.0.1/30", Zone: "lan"}}
	cfg.Firewall.Enabled = true
	apply := func() {
		t.Helper()
		if err := s.Apply(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if err := fw.Apply(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if err := s.Health(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if err := fw.Health(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if actions, err := s.PlanContext(ctx, nil, cfg); err != nil || len(actions) != 0 {
			t.Fatalf("applied tunnel still planned: %+v %v", actions, err)
		}
	}
	index := func() string { return strings.Fields(run("ip", "-o", "link", "show", "dev", "tnl1"))[0] }

	for _, kind := range []string{"gre", "ipip"} {
		far(kind, "192.0.2.2")
		cfg.Tunnels[0].Type = kind
		apply()
		// The far side starts: its packets must pass the uplink's closed chain.
		if err := fromFar("10.255.0.1"); err != nil {
			t.Fatalf("%s: trusted tunnel does not answer: %v", kind, err)
		}
		size := 1492 - cfg.Tunnels[0].Overhead()
		run("ping", "-n", "-c", "1", "-W", "1", "-M", "do", "-s", fmt.Sprint(size-28), "10.255.0.2")
		if err := exec.Command("ping", "-n", "-c", "1", "-W", "1", "-M", "do", "-s", fmt.Sprint(size-27), "10.255.0.2").Run(); err == nil {
			t.Fatalf("%s: MTU is not limited by the uplink", kind)
		}
		before := index()
		apply()
		if index() != before {
			t.Fatalf("%s: repeated apply recreated the tunnel", kind)
		}
	}

	// Internet zone: the router stays closed, its own connections work.
	cfg.Tunnels[0].Zone = "wan"
	apply()
	run("conntrack", "-F")
	if err := exec.Command("ip", "netns", "exec", ns, "python3", "-c", "import socket;socket.create_connection(('10.255.0.1',22),1)").Run(); err == nil {
		t.Fatal("internet-zone tunnel reached the router")
	}
	run("ping", "-n", "-c", "1", "-W", "1", "10.255.0.2")

	// Another machine of the provider must not get into the tunnel.
	far("ipip", "192.0.2.3")
	run("conntrack", "-F")
	if err := exec.Command("ping", "-n", "-c", "1", "-W", "1", "10.255.0.2").Run(); err == nil {
		t.Fatal("packets from a different address were accepted")
	}
	cfg.Tunnels[0].Remote, cfg.Tunnels[0].Address, cfg.Tunnels[0].MTU = "192.0.2.3", "10.255.0.1/29", 1300
	apply()
	run("ping", "-n", "-c", "1", "-W", "1", "10.255.0.2")
	if addresses := run("ip", "-4", "-o", "addr", "show", "dev", "tnl1"); strings.Count(addresses, "inet ") != 1 || !strings.Contains(addresses, "10.255.0.1/29") {
		t.Fatalf("old address left: %s", addresses)
	}

	// The size drifts: the plan shows it, and only a size set by the
	// administrator makes the tunnel unhealthy.
	for _, mtu := range []int{0, 1300} {
		cfg.Tunnels[0].MTU = mtu
		apply()
		run("ip", "link", "set", "tnl1", "mtu", "1280")
		if actions, err := s.PlanContext(ctx, nil, cfg); err != nil || len(actions) != 1 {
			t.Fatalf("mtu %d: drift is not planned: %+v %v", mtu, actions, err)
		}
		if err := s.Health(ctx, cfg); (err != nil) != (mtu != 0) {
			t.Fatalf("mtu %d: health after drift: %v", mtu, err)
		}
		apply()
	}

	// A narrower route to the remote side appears after the tunnel was created.
	cfg.Tunnels[0].MTU = 0
	apply()
	run("ip", "link", "add", "narrow", "mtu", "1400", "type", "dummy")
	run("ip", "link", "set", "narrow", "up")
	for _, step := range []struct {
		route string
		mtu   int
	}{{"add", 1380}, {"del", 1472}} {
		run("ip", "route", step.route, "192.0.2.3/32", "dev", "narrow")
		if err := (tunnels.MTU{S: s}).Apply(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if out := run("ip", "-o", "link", "show", "dev", "tnl1"); !strings.Contains(out, fmt.Sprintf(" mtu %d ", step.mtu)) {
			t.Fatalf("route %s: want MTU %d: %s", step.route, step.mtu, out)
		}
		if actions, err := s.PlanContext(ctx, nil, cfg); err != nil || len(actions) != 0 {
			t.Fatalf("route %s: %+v %v", step.route, actions, err)
		}
	}

	// Two tunnels exchange their remotes: the kernel never holds a duplicate.
	cfg.Tunnels = append(cfg.Tunnels, config.Tunnel{ID: "u", Index: 2, Name: "Second", Enabled: true, Type: "ipip", Remote: "192.0.2.2", Address: "10.255.1.1/30", Zone: "wan"})
	apply()
	cfg.Tunnels[0].Remote, cfg.Tunnels[1].Remote = cfg.Tunnels[1].Remote, cfg.Tunnels[0].Remote
	apply()

	// A failed apply is undone by applying the previous configuration.
	broken := *cfg
	broken.Tunnels = append([]config.Tunnel(nil), cfg.Tunnels...)
	broken.Tunnels[1].Remote = "192.0.2.9"
	broken.Tunnels = append(broken.Tunnels, config.Tunnel{ID: "x", Index: 3, Name: "Bad", Enabled: true, Type: "ipip", Remote: "192.0.2.9", Address: "10.255.2.1/30", Zone: "wan"})
	if err := s.Apply(ctx, &broken); err == nil {
		t.Fatal("duplicate tunnel accepted")
	}
	apply()

	cfg.Tunnels[0].Enabled = false
	cfg.Tunnels = cfg.Tunnels[:1]
	apply()
	if out := run("ip", "-br", "link"); strings.Contains(out, "tnl") {
		t.Fatalf("tunnels left: %s", out)
	}
	if rules := run("iptables", "-S"); strings.Contains(rules, "туннель") || strings.Contains(rules, "tnl") {
		t.Fatalf("rules left: %s", rules)
	}
	if _, err := os.Stat(filepath.Join(root, "owned-tunnels.json")); !os.IsNotExist(err) {
		t.Fatalf("ownership journal left: %v", err)
	}

	// Someone else's interface with our name is an error, not a takeover.
	run("ip", "link", "add", "tnl1", "type", "dummy")
	cfg.Tunnels[0].Enabled = true
	if err := s.Apply(ctx, cfg); err == nil || !strings.Contains(err.Error(), "создан не netOS") {
		t.Fatalf("foreign interface: %v", err)
	}
	run("ip", "link", "show", "dev", "tnl1")
}
