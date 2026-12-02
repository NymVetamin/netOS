//go:build linux

package services

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/config"
)

func TestUnboundClientRecords(t *testing.T) {
	if os.Getenv("NETOS_TEST_NETWORK_NAMESPACE") != "1" {
		t.Skip("requires isolated Linux network namespace with unbound and dig")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	host, hostErr := os.Readlink("/proc/1/ns/net")
	if err != nil || hostErr != nil || self == host {
		t.Fatal("refusing host network namespace")
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %s (%v)", out, err)
	}
	cfg := config.Default()
	cfg.DNS = config.DNS{Enabled: true, Provider: "unbound", Port: 15353,
		StaticRecords: []config.DNSRecord{{Type: "A", Name: "router.example", Value: "192.0.2.9"}}}
	cfg.Networks = nil
	cfg.DHCP.Enabled = false
	// The package test fixture normally redirects this directory below /tmp;
	// use the daemon's packaged working directory under its installed AppArmor policy.
	previous := unboundAnchorPath
	unboundAnchorPath = "/var/lib/unbound/root.key"
	t.Cleanup(func() { unboundAnchorPath = previous })
	f, err := os.CreateTemp("/etc/unbound", "netos-qa-*.conf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(f.Name()) })
	_, writeErr := f.WriteString(NewUnbound(nil).Render(cfg))
	if err := f.Close(); err != nil || writeErr != nil {
		t.Fatalf("write configuration: %v, close: %v", writeErr, err)
	}
	cmd := exec.CommandContext(t.Context(), "unbound", "-d", "-c", f.Name())
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", "127.0.0.1:15353", 200*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Unbound did not start: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, query := range []struct{ transport, name, kind, want string }{
		{"+notcp", "router.example.", "A", "192.0.2.9"},
		{"+tcp", "9.2.0.192.in-addr.arpa.", "PTR", "router.example."},
	} {
		out, err := exec.CommandContext(t.Context(), "dig", "@127.0.0.1", "-p", "15353", "+short", "+tries=1",
			"+time=2", query.transport, query.name, query.kind).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != query.want {
			t.Fatalf("%s %s: %s (%v), want %s", query.transport, query.kind, out, err, query.want)
		}
	}
}
