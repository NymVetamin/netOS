//go:build linux

package services

import (
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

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
