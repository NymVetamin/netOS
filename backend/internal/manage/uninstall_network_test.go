package manage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestoreNetworkdDisabledSocket(t *testing.T) {
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		t.Skip("requires systemctl --root")
	}
	const service = "systemd-networkd.service"
	const socket = "systemd-networkd.socket"
	for _, mode := range []string{"enabled-runtime", "enabled"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			units := filepath.Join(root, "usr/lib/systemd/system")
			if err := os.MkdirAll(units, 0o755); err != nil {
				t.Fatal(err)
			}
			for name, install := range map[string]string{
				service: "WantedBy=multi-user.target\nAlso=" + socket,
				socket:  "WantedBy=sockets.target",
			} {
				if err := os.WriteFile(filepath.Join(units, name), []byte("[Install]\n"+install+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			m, _ := testManager()
			m.Run = func(ctx context.Context, c command) error {
				if c.name != "systemctl" {
					t.Fatalf("unexpected command %s", c.name)
				}
				if c.args[0] == "start" || c.args[0] == "daemon-reload" {
					return nil // Offline roots support unit files only.
				}
				return exec.CommandContext(ctx, systemctl, append([]string{"--root", root}, c.args...)...).Run()
			}
			b := &systemBaseline{NetworkServices: map[string]serviceBaseline{
				service: {Enabled: mode, Active: "active"}, socket: {Enabled: "disabled", Active: "active"},
			}}
			if _, err := m.restoreOriginalNetworkServices(context.Background(), b); err != nil {
				t.Fatal(err)
			}
			for unit, state := range b.NetworkServices {
				out, err := exec.Command(systemctl, "--root", root, "is-enabled", unit).Output()
				if strings.TrimSpace(string(out)) != state.Enabled {
					t.Errorf("%s: got %q (%v), want %s", unit, out, err, state.Enabled)
				}
			}
		})
	}
}

func TestUninstallRestoresDHCPAfterNetworkdAndKeepsRecoveryOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name           string
		recorded, fail bool
	}{
		{"old baseline", false, false}, {"new baseline", true, false},
		{"DHCP failure", true, true}, {"DHCP returned no route", true, true}, {"old baseline DHCP failure", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, out := testManager()
			sandbox(t, m)
			baseline := systemBaseline{Version: 1, Sysctl: map[string]string{}, DefaultRoutes4: []string{"default via 192.0.2.1 dev eth0 proto dhcp"}}
			if tc.recorded {
				baseline.NetworkServices = map[string]serviceBaseline{
					"networking.service":       {Enabled: "enabled", Active: "active"},
					"systemd-networkd.service": {Enabled: "disabled", Active: "inactive"},
					"systemd-networkd.socket":  {Enabled: "disabled", Active: "inactive"},
				}
			}
			data, _ := json.Marshal(baseline)
			baselinePath := m.sys(systemBaselineDir + "/state.json")
			generated := m.sys("/etc/systemd/network/05-netos-eth0.network")
			marker := filepath.Join(m.StateDir, "database-marker")
			for path, body := range map[string][]byte{baselinePath: data, generated: []byte("netos config"), marker: []byte("keep"), m.Binary: []byte("binary"), m.CLI: []byte("cli"), m.Unit: []byte("unit"), m.sys("/etc/network/interfaces"): []byte("allow-hotplug eth0\niface eth0 inet dhcp\n")} {
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			route, dhcp, emergency := true, false, false
			var commands []string
			m.Output = func(_ context.Context, name string, args ...string) (string, error) {
				cmd := name + " " + strings.Join(args, " ")
				switch cmd {
				case "ip -4 route show default":
					if route {
						return "default via 192.0.2.1 dev eth0 proto dhcp\n", nil
					}
				case "ifquery --list":
					return "lo\neth0\n", nil
				}
				if strings.Contains(cmd, "--property=LoadState") {
					return "loaded\n", nil
				}
				return "", nil
			}
			m.Run = func(_ context.Context, c command) error {
				cmd := c.name + " " + strings.Join(c.args, " ")
				commands = append(commands, cmd)
				if cmd == "ip -4 route flush table all proto 201" {
					route = false
				}
				if cmd == "ifup -a --allow=hotplug" {
					if _, err := os.Stat(generated); !os.IsNotExist(err) {
						t.Fatal("DHCP started before releasing netOS config")
					}
					if tc.fail {
						if tc.name == "DHCP returned no route" {
							return nil
						}
						return errors.New("DHCP unavailable")
					}
					dhcp = true
					route = true
				}
				if cmd == "ip -4 route add default via 192.0.2.1 dev eth0 proto 201 onlink" {
					emergency = true
					route = true
				}
				return nil
			}
			err := m.uninstall(context.Background(), true, false, false, true)
			if (err != nil) != tc.fail {
				t.Fatalf("err=%v", err)
			}
			if tc.fail {
				if !emergency || !route || strings.Contains(out.String(), "netOS удалён.") {
					t.Fatal("failed restore reported success or lost emergency route")
				}
				for _, path := range []string{marker, m.Binary, m.CLI, m.Unit, baselinePath} {
					if _, err := os.Stat(path); err != nil {
						t.Fatalf("recovery artifact lost: %s", path)
					}
				}
			} else {
				if !dhcp || !route || emergency {
					t.Fatal("DHCP did not restore connectivity")
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatal("successful uninstall kept database")
				}
			}
			joined := strings.Join(commands, "\n")
			enable := "systemctl enable networking.service"
			if tc.recorded {
				enable = "systemctl enable --no-reload networking.service"
			}
			if !strings.Contains(joined, enable) || !strings.Contains(joined, "systemctl start networking.service") {
				t.Fatal("ifupdown not enabled and started")
			}
			if tc.recorded && strings.Index(joined, "systemctl stop systemd-networkd.service") > strings.Index(joined, "systemctl start networking.service") {
				t.Fatal("network owners overlap")
			}
			log, err := os.ReadFile(m.sys(uninstallLogPath))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(log), "ifup -a --allow=hotplug") || !strings.Contains(string(log), "Завершение удаления") {
				t.Fatal("uninstall transcript incomplete")
			}
		})
	}
}

func TestRestoreNetworkdUnmasksBeforeStartingAndDoesNotStartIfupdown(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	baseline := &systemBaseline{NetworkServices: map[string]serviceBaseline{
		"networking.service":       {Enabled: "disabled", Active: "inactive"},
		"systemd-networkd.service": {Enabled: "enabled", Active: "active"},
		"systemd-networkd.socket":  {Enabled: "enabled", Active: "active"},
	}}
	var commands []string
	maskedService, maskLoaded := true, true
	m.Run = func(_ context.Context, c command) error {
		cmd := c.name + " " + strings.Join(c.args, " ")
		commands = append(commands, cmd)
		if cmd == "systemctl unmask --no-reload systemd-networkd.service" {
			maskedService = false
		}
		if cmd == "systemctl daemon-reload" {
			maskLoaded = maskedService
		}
		if cmd == "systemctl start systemd-networkd.socket" && maskLoaded {
			return errors.New("socket service is masked, refusing")
		}
		return nil
	}
	if _, err := m.restoreOriginalNetworkServices(context.Background(), baseline); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(commands, "\n")
	if strings.Contains(joined, "ifup ") || strings.Contains(joined, "start networking.service") {
		t.Fatal("started unwanted ifupdown")
	}
	if strings.Index(joined, "unmask --no-reload systemd-networkd.service") > strings.Index(joined, "start systemd-networkd.service") {
		t.Fatal("masked owner started")
	}
	if strings.Index(joined, "stop networking.service") > strings.Index(joined, "start systemd-networkd.socket") {
		t.Fatal("old owner still active")
	}
}

func TestUninstallNetworkdPreservesRestoredDHCPDefault(t *testing.T) {
	for _, tc := range []struct {
		name, baselineRoute string
		lease               bool
		reloads, wanChanges int
	}{
		{"DHCP lease returns", "default via 192.0.2.1 dev wan0 proto dhcp", true, 1, 0},
		{"DHCP needs explicit reconfigure", "default via 192.0.2.1 dev wan0 proto dhcp", false, 1, 1},
		{"different DHCP uplink", "default via 192.0.2.1 dev wan1 proto dhcp", true, 2, 1},
		{"original static default", "default via 192.0.2.1 dev wan0 proto static", true, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := testManager()
			sandbox(t, m)
			links := []string{"lan0", "wan0"}
			for _, link := range links {
				if err := os.MkdirAll(m.sys("/sys/class/net/"+link), 0755); err != nil {
					t.Fatal(err)
				}
			}
			b := &systemBaseline{DefaultRoutes4: []string{tc.baselineRoute}, NetworkServices: map[string]serviceBaseline{
				"systemd-networkd.service": {Active: "active", Enabled: "enabled"},
			}}
			var reloads, wanChanges, lanChanges, leaseReads int
			m.Run = func(_ context.Context, c command) error {
				switch c.name + " " + strings.Join(c.args, " ") {
				case "networkctl reload":
					reloads++
				case "networkctl reconfigure wan0":
					wanChanges++
				case "networkctl reconfigure lan0":
					lanChanges++
				}
				return nil
			}
			m.Output = func(_ context.Context, name string, args ...string) (string, error) {
				switch name + " " + strings.Join(args, " ") {
				case "ip -4 route show default":
					leaseReads++
					if tc.lease && leaseReads > 1 {
						return "default via 192.0.2.1 dev wan0 proto dhcp metric 100", nil
					}
					return "default via 192.0.2.1 dev wan0 proto static\ndefault via 198.51.100.1 dev wan1 proto dhcp", nil
				}
				return "", nil
			}
			err := m.restoreNetworking(context.Background(), links, false, nil, b, true, managementUplink{device: "wan0"})
			if err != nil || reloads != tc.reloads || wanChanges != tc.wanChanges || lanChanges != 1 {
				t.Fatalf("restore=%v reloads=%d reconfigure WAN=%d LAN=%d", err, reloads, wanChanges, lanChanges)
			}
		})
	}
}

func TestNetworkRestoreFailureRecoversAddressBeforeGateway(t *testing.T) {
	m, out := testManager()
	linkUp, addressed, routed := false, false, false
	m.Output = func(_ context.Context, name string, args ...string) (string, error) {
		if routed {
			return "default via 192.0.2.1 dev eth0", nil
		}
		return "", nil
	}
	m.Run = func(_ context.Context, c command) error {
		switch c.name + " " + strings.Join(c.args, " ") {
		case "ip link set dev eth0 up":
			linkUp = true
		case "ip -4 addr replace 192.0.2.10/24 dev eth0":
			addressed = linkUp
		case "ip -4 route add default via 192.0.2.1 dev eth0 proto 201 onlink":
			if !addressed {
				return errors.New("Nexthop has invalid gateway")
			}
			routed = true
		}
		return nil
	}
	cause := errors.New("original manager failed")
	err := m.networkRestoreFailure(context.Background(), []defaultRoute{{via: "192.0.2.1", dev: "eth0"}}, managementUplink{device: "eth0", address: "192.0.2.10/24"}, cause)
	if !errors.Is(err, cause) || !routed || strings.Contains(out.String(), "netOS удалён.") {
		t.Fatalf("failed handover must remain an error with recovered connectivity: %v, routed=%v", err, routed)
	}
}

func TestUninstallKeepsDataWhenManagedRouteFlushFails(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	if err := os.MkdirAll(m.StateDir, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(m.StateDir, "database-marker")
	if err := os.WriteFile(marker, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("route flush failed")
	m.Run = func(_ context.Context, c command) error {
		if c.name == "ip" && strings.Join(c.args, " ") == "-4 route flush table all proto 201" {
			return cause
		}
		return nil
	}
	m.Output = func(_ context.Context, name string, args ...string) (string, error) {
		if name == "ip" && strings.Join(args, " ") == "-4 route show default" {
			return "default via 192.0.2.1 dev eth0 proto 201", nil
		}
		return "", nil
	}
	if err := m.uninstall(context.Background(), true, false, false, true); !errors.Is(err, cause) {
		t.Fatalf("uninstall with surviving netOS gateway: %v", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "keep" {
		t.Fatalf("recovery data: %q, %v", data, err)
	}
}

func TestUninstallLogFailureStopsBeforeMutations(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	if err := os.MkdirAll(m.sys(uninstallLogPath), 0755); err != nil {
		t.Fatal(err)
	}
	m.Run = func(context.Context, command) error { t.Fatal("changed machine without a transcript"); return nil }
	if err := m.uninstall(context.Background(), true, false, false, true); err == nil {
		t.Fatal("log failure ignored")
	}
}

func TestUninstallLogSurvivesClosedConsole(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	m.Out, m.Err = failingConsole{}, failingConsole{}
	finish, err := m.beginUninstallLog()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Out.Write([]byte("after disconnect\n")); err != nil {
		t.Fatal(err)
	}
	finish(errors.New("test failure"))
	data, err := os.ReadFile(m.sys(uninstallLogPath))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "after disconnect") || !strings.Contains(string(data), "test failure") {
		t.Fatal("log lost after disconnect")
	}
}

type failingConsole struct{}

func (failingConsole) Write([]byte) (int, error) { return 0, errors.New("terminal closed") }

func TestRestoreHotplugWithInactiveNetworking(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	baseline := &systemBaseline{
		NetworkServices: map[string]serviceBaseline{
			"networking.service": {Enabled: "disabled", Active: "inactive"},
		},
		IfupdownInterfaces: []string{"eth0"},
	}
	var commands []string
	m.Run = func(_ context.Context, c command) error {
		commands = append(commands, c.name+" "+strings.Join(c.args, " "))
		return nil
	}
	if _, err := m.restoreOriginalNetworkServices(context.Background(), baseline); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(commands, "\n")
	if !strings.Contains(joined, "ifup eth0") || strings.Contains(joined, "start networking.service") || strings.Contains(joined, "enable networking.service") {
		t.Fatalf("hotplug ownership not restored: %s", joined)
	}
}

func TestRestoreStaticIfupdownReleasesRetainedAddress(t *testing.T) {
	for _, tc := range []struct{ name, state, profile, want string }{
		{"retained", "lo=lo\n", "address: 192.0.2.7\nnetmask: 255.255.255.0", "ip addr del 192.0.2.7/24 dev eth0"},
		{"prefix form", "", "address: 192.0.2.7/24", "ip addr del 192.0.2.7/24 dev eth0"},
		{"already up", "lo=lo\neth0=eth0\n", "address: 192.0.2.7/24", ""},
		{"dhcp", "lo=lo\n", "", ""},
		{"another address", "lo=lo\n", "address: 192.0.2.70/24", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := testManager()
			sandbox(t, m)
			if err := os.MkdirAll(m.sys("/run/network"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(m.sys("/run/network/ifstate"), []byte(tc.state), 0644); err != nil {
				t.Fatal(err)
			}
			m.Output = func(_ context.Context, name string, args ...string) (string, error) {
				switch name + " " + strings.Join(args, " ") {
				case "ifquery --list":
					return "lo\neth0", nil
				case "ifquery eth0":
					return tc.profile, nil
				case "ip -o addr show dev eth0":
					return "2: eth0    inet 192.0.2.7/24 scope global eth0\n2: eth0    inet 198.51.100.7/24 scope global eth0", nil
				case "systemctl show --property=LoadState --value networking.service":
					return "loaded", nil
				}
				return "", nil
			}
			var commands []string
			m.Run = func(_ context.Context, c command) error {
				commands = append(commands, c.name+" "+strings.Join(c.args, " "))
				return nil
			}
			b := &systemBaseline{NetworkServices: map[string]serviceBaseline{"networking.service": {Enabled: "enabled", Active: "active"}}}
			if _, err := m.restoreOriginalNetworkServices(context.Background(), b); err != nil {
				t.Fatal(err)
			}
			joined := strings.Join(commands, "\n")
			if tc.want == "" {
				if strings.Contains(joined, "addr del") {
					t.Fatalf("address dropped:\n%s", joined)
				}
				return
			}
			del := strings.Index(joined, tc.want)
			if strings.Count(joined, "addr del") != 1 || del < 0 || del > strings.Index(joined, "systemctl start networking.service") {
				t.Fatalf("address not released before start:\n%s", joined)
			}
		})
	}
}
