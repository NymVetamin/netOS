//go:build linux

package services

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestISCClientLease(t *testing.T)     { testClientLease(t, "isc-dhcp-server") }
func TestKeaClientLease(t *testing.T)     { testClientLease(t, "kea") }
func TestDnsmasqClientLease(t *testing.T) { testClientLease(t, "dnsmasq") }

var installedKeaLeasePath = keaLeasePath // captured before TestMain redirects service files

func testClientLease(t *testing.T, provider string) {
	t.Helper()
	if os.Getenv("NETOS_TEST_NETWORK_NAMESPACE") != "1" || os.Geteuid() != 0 {
		t.Skip("requires the isolated Linux DHCP runner")
	}
	cfg := providerTestConfig()
	cfg.DHCP.Provider = provider
	cfg.Interfaces[0].Name = "qa-lan"
	var rendered string
	var profileDir string
	switch provider {
	case "dnsmasq":
		rendered = NewDnsmasq(nil).Render(cfg)
	case "isc-dhcp-server":
		rendered = NewISCDHCP(nil).Render(cfg)
	case "kea":
		if os.Getenv("NETOS_DISPOSABLE_KEA_PROFILE") != "1" {
			t.Skip("requires a disposable runner for the Kea AppArmor profile")
		}
		profileDir = t.TempDir()
		if out, err := exec.Command("cp", "-a", "/etc/apparmor.d/.", profileDir).CombinedOutput(); err != nil {
			t.Fatalf("copy package profiles: %s (%v)", out, err)
		}
		oldDir, oldLease := dhcpArmorDir, keaLeasePath
		t.Cleanup(func() { dhcpArmorDir, keaLeasePath = oldDir, oldLease })
		dhcpArmorDir, keaLeasePath = profileDir, installedKeaLeasePath
		if err := ensureDHCPArmor(context.Background(), provider, func(context.Context, string, ...string) (string, error) {
			return "", errors.New("profile must only be loaded inside the isolated fixture")
		}); err != nil {
			t.Fatal(err)
		}
		rendered = NewKeaDHCP(nil).Render(cfg)
	default:
		t.Fatal(provider)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "../../../../scripts/tests/dhcp-lease.sh", provider, profileDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = strings.NewReader(rendered)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s lease: %v\n%s", provider, err, out)
	}
}

func TestDHCPProviderSyntax(t *testing.T) {
	if os.Getenv("NETOS_INTEGRATION") != "1" {
		t.Skip("задайте NETOS_INTEGRATION=1")
	}
	if os.Geteuid() != 0 {
		t.Skip("интеграционная проверка DHCP требует root")
	}
	cfg := providerTestConfig()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			cfg.Interfaces[0].Name = iface.Name
			break
		}
	}
	// The package AppArmor profiles allow these paths when checking syntax.
	fixture := func(dir, pattern, content string) string {
		t.Helper()
		f, err := os.CreateTemp(dir, pattern)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(f.Name()) })
		_, err = f.WriteString(content)
		closeErr := f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
		return f.Name()
	}

	if binary, err := exec.LookPath("dhcpd"); err == nil {
		isc := iscCollisionConfig()
		isc.Interfaces = cfg.Interfaces
		conf := fixture("/etc/dhcp", "netos-qa-*.conf", NewISCDHCP(nil).Render(isc))
		leases := fixture("/var/lib/dhcp", "dhcpd.leases.netos-qa-*", "")
		if out, err := exec.Command(binary, "-4", "-t", "-cf", conf, "-lf", leases).CombinedOutput(); err != nil {
			t.Fatalf("dhcpd отклонил конфиг: %v\n%s", err, out)
		}
	} else {
		t.Log("dhcpd не установлен")
	}

	if binary, err := exec.LookPath("kea-dhcp4"); err == nil {
		conf := fixture("/etc/kea", "netos-qa-*.json", NewKeaDHCP(nil).Render(cfg))
		var dir syscall.Stat_t
		if err := syscall.Stat("/etc/kea", &dir); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(binary, "-t", conf)
		// Traverse the package-owned 0750 directory without a DAC override.
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: dir.Gid, NoSetGroups: true}}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Kea отклонил конфиг: %v\n%s", err, out)
		}
	} else {
		t.Log("kea-dhcp4 не установлен")
	}
}
