//go:build linux

package wifi

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/netconf"
	"github.com/netos-router/netos/internal/system"
)

func TestIntegrationHostapdLifecycle(t *testing.T) {
	if os.Getenv("NETOS_INTEGRATION") != "1" || os.Geteuid() != 0 {
		t.Skip("NETOS_INTEGRATION=1 and root are required")
	}
	for _, command := range []string{"hostapd", "hostapd_cli", "iw", "modprobe"} {
		if _, err := exec.LookPath(command); err != nil {
			t.Skipf("%s is not installed", command)
		}
	}
	if _, err := os.Stat("/sys/module/mac80211_hwsim"); err == nil {
		t.Skip("refusing to disrupt an existing mac80211_hwsim instance")
	}
	ctx := context.Background()
	started := time.Now().Format("2006-01-02 15:04:05")
	runner := system.NewExec()
	if _, err := runner.Run(ctx, "modprobe", "mac80211_hwsim", "radios=1"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = runner.Run(context.Background(), "modprobe", "-r", "mac80211_hwsim") })
	out, err := runner.Run(ctx, "iw", "dev")
	if err != nil {
		t.Fatal(err)
	}
	device := ""
	for _, line := range strings.Split(out, "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "Interface" {
			device = fields[1]
			break
		}
	}
	if device == "" {
		t.Fatal("mac80211_hwsim did not create a radio interface")
	}
	hardware, err := ReadHardware(ctx, runner, "US")
	if err != nil || len(hardware.Radios) != 1 || hardware.Radios[0].Device != device || !hardware.Radios[0].AP || len(hardware.Radios[0].Bands) == 0 || len(hardware.Radios[0].Bands[0].Channels) == 0 {
		t.Fatalf("hardware discovery: %+v %v", hardware, err)
	}
	const bridge = "br-wifi997"
	if _, err := runner.Run(ctx, "ip", "link", "show", bridge); err == nil {
		t.Skipf("refusing to reuse existing %s", bridge)
	}
	if _, err := runner.Run(ctx, "ip", "link", "add", "name", bridge, "type", "bridge"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = runner.Run(context.Background(), "ip", "link", "delete", bridge) })
	if _, err := runner.Run(ctx, "ip", "link", "set", "dev", bridge, "up"); err != nil {
		t.Fatal(err)
	}

	root, err := os.MkdirTemp("/var/lib", "netos-wifi-integration-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	s := New(runner, root)
	cfg := config.Default()
	cfg.Components = []config.Component{{ID: "hostapd", Installed: true}}
	cfg.Interfaces = []config.Interface{{ID: "wifi-bridge", Name: bridge, Type: "bridge", Enabled: true}}
	cfg.Networks = []config.Network{{ID: "wifi-net", Name: "Wi-Fi test", Interface: "wifi-bridge", RouterAddress: "192.0.2.1/24", Zone: "lan", Enabled: true}}
	cfg.WiFi = []config.WiFiRadio{{
		ID: "integration", Device: device, Enabled: true, Band: "2.4", Channel: 1, Width: 20, Country: "US", TxPower: 5,
		SSIDs: []config.WiFiSSID{
			{ID: "open", SSID: `netOS\open`, Enabled: true, Security: "open", Network: "wifi-net"},
			{ID: "wpa2", SSID: "netOS-Дом", Enabled: true, Security: "wpa2", Password: "integration-wpa2", Network: "wifi-net", Hidden: true},
			{ID: "wpa3", SSID: "netOS-wpa3", Enabled: true, Security: "wpa3", Password: "integration-wpa3", Network: "wifi-net", Isolate: true},
			{ID: "mixed", SSID: "netOS-mixed", Enabled: true, Security: "wpa2/wpa3", Password: "integration-mixed", Network: "wifi-net"},
		},
	}}
	t.Cleanup(func() { _ = s.Apply(context.Background(), config.Default()) })
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, command := range [][]string{
			{"systemctl", "show", unitName(cfg.WiFi[0]), "--property=ActiveState,SubState,Result,MainPID"},
			{"iw", "dev"},
			{"bridge", "link", "show", "master", bridge},
			{"journalctl", "--no-pager", "-k", "--since", started, "-n", "80", "--grep=^" + bridge + ": port "},
			{"journalctl", "--no-pager", "--since", started, "-n", "80", "-u", "systemd-networkd", "-u", "NetworkManager",
				"--grep=\\b" + regexp.QuoteMeta(device) + "(-n[1-3])?\\b"},
		} {
			out, err := runner.Run(ctx, command[0], command[1:]...)
			t.Logf("%s: %s (%v)", strings.Join(command, " "), out, err)
		}
	})
	if result := cfg.Validate(); result.HasErrors() {
		t.Fatalf("integration config is invalid: %+v", result.Problems)
	}
	// In the daemon netconf installs these files before the Wi-Fi stage.
	if _, err := runner.Run(ctx, "systemctl", "is-active", "--quiet", "systemd-networkd.service"); err == nil {
		var installed []string
		t.Cleanup(func() {
			for _, name := range installed {
				if err := os.Remove(name); err != nil {
					t.Error(err)
				}
			}
			if _, err := runner.Run(ctx, "networkctl", "reload"); err != nil {
				t.Error(err)
			}
		})
		for name, content := range netconf.HostapdPortProfiles(cfg) {
			path := filepath.Join("/run/systemd/network", name)
			file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
			if err != nil {
				t.Fatal(err)
			}
			installed = append(installed, path)
			_, err = file.WriteString(content)
			if err := errors.Join(err, file.Close()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := runner.Run(ctx, "networkctl", "reload"); err != nil {
			t.Fatal(err)
		}
	}
	second := cfg.WiFi[0]
	second.ID, second.Device = "integration-missing", "wqa404"
	if _, err := os.Stat(filepath.Join("/sys/class/net", second.Device)); !os.IsNotExist(err) {
		t.Fatalf("expected absent test device %s: %v", second.Device, err)
	}
	partial := *cfg
	partial.WiFi = []config.WiFiRadio{cfg.WiFi[0], second}
	if err := s.Apply(ctx, &partial); err == nil || !strings.Contains(err.Error(), second.Device) {
		t.Fatalf("expected failure on second radio: %v", err)
	}
	if err := s.Apply(ctx, config.Default()); err != nil {
		t.Fatal(err)
	}
	for _, radio := range partial.WiFi {
		conf, unit := s.paths(radio)
		if pathExists(conf) || pathExists(unit) {
			t.Fatalf("radio %s survived rollback", radio.ID)
		}
	}
	missing := *cfg
	missing.WiFi = []config.WiFiRadio{second}
	engine := apply.NewEngine(quietLogger{}, false)
	if err := engine.Register(s); err != nil {
		t.Fatal(err)
	}
	if degraded, err := engine.ApplyStartup(ctx, &missing); err != nil || degraded != nil {
		t.Fatalf("startup with absent adapter: degraded=%v err=%v", degraded, err)
	}
	if enabled, err := runner.Run(ctx, "systemctl", "is-enabled", unitName(second)); err != nil || strings.TrimSpace(enabled) != "enabled" {
		t.Fatalf("absent adapter unit: %s %v", enabled, err)
	}
	unrelated := missing
	unrelated.System.Hostname = "changed"
	if result, err := engine.Apply(ctx, &unrelated, 1, true); err != nil || result.NeedsConfirm {
		t.Fatalf("unrelated change with absent radio: %+v %v", result, err)
	}
	changedPower := missing
	changedPower.WiFi = append([]config.WiFiRadio(nil), missing.WiFi...)
	changedPower.WiFi[0].TxPower++
	if _, err := engine.Apply(ctx, &changedPower, 2, false); !errors.Is(err, apply.ErrRestored) {
		t.Fatalf("changed power on absent adapter: %v", err)
	}
	if err := s.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	err = s.Health(ctx, cfg)
	if trace := os.Getenv("NETOS_WIFI_TRACE"); trace != "" && (err != nil || os.Getenv("NETOS_WIFI_NETWORKD_PROBE") == "1") {
		data, readErr := os.ReadFile(filepath.Join(trace, "trace"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		t.Logf("bridge calls before first health check returned: %s", data)
		if !strings.Contains(string(data), "br_add_if") {
			t.Error("trace has no bridge port additions during Wi-Fi startup")
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("NETOS_WIFI_NETWORKD_PROBE") == "1" {
		target := device + "-n2"
		masters := func() []string {
			return []string{masterOf(device), masterOf(device + "-n1"), masterOf(target), masterOf(device + "-n3")}
		}
		before := masters()
		for _, master := range before {
			if master != bridge {
				t.Fatalf("BSS bridge membership before networkctl: %q", before)
			}
		}
		// The failing runners applied dracut's DHCP defaults. Match only one hwsim BSS.
		profile, err := os.CreateTemp("/run/systemd/network", "90-netos-qa-*.network")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Remove(profile.Name()); err != nil {
				t.Error(err)
			}
			if out, err := runner.Run(ctx, "networkctl", "reload"); err != nil {
				t.Errorf("reload after removing test profile: %s (%v)", out, err)
			}
		})
		_, writeErr := profile.WriteString("[Match]\nName=" + target + "\n[Network]\nDHCP=yes\n[DHCPv4]\nClientIdentifier=mac\nRequestOptions=17\n[DHCPv6]\nRequestOptions=59 60\n")
		if err := errors.Join(writeErr, profile.Chmod(0644), profile.Close()); err != nil {
			t.Fatal(err)
		}
		if out, err := runner.Run(ctx, "networkctl", "reload"); err != nil {
			t.Fatalf("load test network profile: %s (%v)", out, err)
		}
		if out, err := runner.Run(ctx, "networkctl", "reconfigure", target); err != nil {
			t.Fatalf("reconfigure %s: %s (%v)", target, out, err)
		}
		// networkctl acknowledges scheduling before networkd finishes.
		time.Sleep(3 * time.Second)
		after := masters()
		if trace := os.Getenv("NETOS_WIFI_TRACE"); trace != "" {
			data, err := os.ReadFile(filepath.Join(trace, "trace"))
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("bridge calls after applying DHCP profile to %s: %s", target, data)
		}
		if !t.Run("networkd_keeps_bss", func(t *testing.T) {
			if out, err := runner.Run(ctx, "networkctl", "--no-pager", "status", target); err != nil || !strings.Contains(out, "/run/systemd/network/05-netos-"+target+".network") {
				t.Fatalf("networkctl did not select the netOS profile on %s (%v)", target, err)
			}
			for _, master := range after {
				if master != bridge {
					t.Fatalf("networkctl reconfigure %s: bridge membership before=%q after=%q", target, before, after)
				}
			}
			if err := s.Health(ctx, cfg); err != nil {
				t.Fatalf("networkctl reconfigure %s: bridge membership before=%q after=%q final=%q: %v",
					target, before, after, masters(), err)
			}
			t.Logf("networkctl reconfigure %s: bridge membership before=%q after=%q final=%q", target, before, after, masters())
		}) {
			return
		}
	}
	info, err := runner.Run(ctx, "iw", "dev", device, "info")
	if err != nil || !strings.Contains(info, "type AP") || !strings.Contains(info, "channel 1") {
		t.Fatalf("radio did not enter AP mode: %q (%v)", info, err)
	}
	allInterfaces, err := runner.Run(ctx, "iw", "dev")
	if err != nil {
		t.Fatal(err)
	}
	for index, name := range []string{device, device + "-n1", device + "-n2", device + "-n3"} {
		if !strings.Contains(allInterfaces, "Interface "+name+"\n") {
			t.Fatalf("BSS %d (%s) is not present: %q", index, name, allInterfaces)
		}
	}
	pidBefore, err := runner.Run(ctx, "systemctl", "show", unitName(cfg.WiFi[0]), "--property=MainPID", "--value")
	if err != nil || strings.TrimSpace(pidBefore) == "0" {
		t.Fatalf("hostapd PID: %q %v", pidBefore, err)
	}
	next := *cfg
	next.WiFi = append([]config.WiFiRadio(nil), cfg.WiFi...)
	next.WiFi[0].SSIDs = append([]config.WiFiSSID{{ID: "stored", SSID: "disabled", Network: "wifi-net", Security: "open"}}, cfg.WiFi[0].SSIDs...)
	for _, operation := range []string{"add", "edit", "remove"} {
		if operation == "edit" {
			next.WiFi[0].SSIDs[0].SSID = "changed disabled"
		}
		if operation == "remove" {
			next.WiFi[0].SSIDs = next.WiFi[0].SSIDs[1:]
		}
		if actions, err := s.Plan(cfg, &next); err != nil || len(actions) != 0 {
			t.Fatalf("%s disabled: %v %v", operation, actions, err)
		}
		if err := s.Apply(ctx, &next); err != nil {
			t.Fatal(err)
		}
		if err := s.Health(ctx, &next); err != nil {
			t.Fatal(err)
		}
		pidAfter, err := runner.Run(ctx, "systemctl", "show", unitName(cfg.WiFi[0]), "--property=MainPID", "--value")
		if err != nil || pidAfter != pidBefore {
			t.Fatalf("%s restarted hostapd: %q -> %q %v", operation, pidBefore, pidAfter, err)
		}
	}
	// Switch from the legacy dBm setting to percentages and back to automatic.
	for _, percent := range []int{50, 100, 0} {
		cfg.WiFi[0].TxPower = 0
		cfg.WiFi[0].PowerPercent = percent
		if err := s.Apply(ctx, cfg); err != nil {
			t.Fatalf("power %d: %v", percent, err)
		}
		if err := s.Health(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		info, err := runner.Run(ctx, "iw", "dev", device, "info")
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("power %d: %s", percent, info)
	}
	if err := s.Apply(ctx, config.Default()); err != nil {
		t.Fatal(err)
	}
	conf, unit := s.paths(cfg.WiFi[0])
	for _, path := range []string{conf, unit, filepath.Join(root, "owned-wifi.json")} {
		if _, err := os.Stat(path); err == nil && path != filepath.Join(root, "owned-wifi.json") {
			t.Fatalf("owned Wi-Fi artifact was not removed: %s", path)
		}
	}
}
