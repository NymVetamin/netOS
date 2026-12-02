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
	"github.com/netos-router/netos/internal/tlsutil"
)

func isolatedDNSLoopback(t *testing.T) {
	t.Helper()
	if os.Getenv("NETOS_TEST_NETWORK_NAMESPACE") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	host, hostErr := os.Readlink("/proc/1/ns/net")
	if err != nil || hostErr != nil || self == host {
		t.Fatal("refusing host network namespace")
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %s (%v)", out, err)
	}
}

func TestUnboundClientRecords(t *testing.T) {
	isolatedDNSLoopback(t)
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
	startDNSDaemon(t, "127.0.0.1:15353", "unbound", "-d", "-c", f.Name())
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

func startDNSDaemon(t *testing.T, address, binary string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), binary, args...)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", address, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s listener %s: %v", binary, address, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDnsproxyClientAAAAFilter(t *testing.T) {
	isolatedDNSLoopback(t)
	startDNSDaemon(t, "127.0.0.1:15354", "dnsmasq", "--no-daemon", "--conf-file=", "--no-resolv", "--no-hosts",
		"--port=15354", "--listen-address=127.0.0.1", "--bind-interfaces", "--host-record=dual.example,192.0.2.9,2001:db8::9")
	for _, mode := range []string{"unfiltered", "filtered"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.Default()
			cfg.Networks = nil
			cfg.DHCP.Enabled = false
			cfg.IPv6.FilterAAAA = mode == "filtered"
			cfg.DNS = config.DNS{Enabled: true, Provider: "dnsproxy", Port: 15353,
				Upstreams: []config.Upstream{{ID: "local", Type: "plain", Enabled: true, Address: "127.0.0.1:15354"}}}
			startRenderedDNSProxy(t, cfg)
			for _, q := range []struct{ kind, address string }{{"A", "192.0.2.9"}, {"AAAA", "2001:db8::9"}} {
				out, err := exec.CommandContext(t.Context(), "dig", "@127.0.0.1", "-p", "15353", "+tries=1", "+time=2",
					"+noall", "+comments", "+answer", "dual.example.", q.kind).CombinedOutput()
				answer := string(out)
				if err != nil || !strings.Contains(answer, "status: NOERROR,") {
					t.Fatalf("%s: %s (%v)", q.kind, answer, err)
				}
				if cfg.IPv6.FilterAAAA && q.kind == "AAAA" {
					if !strings.Contains(answer, "ANSWER: 0,") {
						t.Fatalf("unexpected AAAA answer: %s", answer)
					}
				} else {
					fields := strings.Fields(answer)
					if !strings.Contains(answer, "ANSWER: 1,") || fields[len(fields)-1] != q.address {
						t.Fatalf("missing %s answer %s: %s", q.kind, q.address, answer)
					}
				}
			}
		})
	}
}

func startRenderedDNSProxy(t *testing.T, cfg *config.Config) {
	t.Helper()
	if err := os.WriteFile(dnsproxyConfPath, []byte(NewDnsproxy(nil).Render(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	startDNSDaemon(t, "127.0.0.1:15353", os.Getenv("NETOS_DNSPROXY_TEST_BINARY"), "--config-path="+dnsproxyConfPath)
}

func TestDnsproxyEncryptedUpstreams(t *testing.T) {
	isolatedDNSLoopback(t)
	startDNSDaemon(t, "127.0.0.1:15354", "dnsmasq", "--no-daemon", "--conf-file=", "--no-resolv", "--no-hosts",
		"--port=15354", "--listen-address=127.0.0.1", "--bind-interfaces", "--host-record=encrypted.example,192.0.2.19")
	cert, key, _, err := tlsutil.EnsureSelfSignedForNames(t.TempDir(), "resolver", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	startDNSDaemon(t, "127.0.0.1:15853", os.Getenv("NETOS_DNSPROXY_TEST_BINARY"),
		"-l", "127.0.0.1", "-p", "0", "--tls-port=15853", "--https-port=15443", "--quic-port=15854",
		"--tls-crt="+cert, "--tls-key="+key, "-u", "127.0.0.1:15354")
	t.Setenv("SSL_CERT_FILE", cert)
	for _, upstream := range []config.Upstream{
		{Enabled: true, ID: "tls", Type: "dot", Address: "127.0.0.1:15853"},
		{Enabled: true, ID: "https", Type: "doh", Address: "127.0.0.1:15443/dns-query"},
		{Enabled: true, ID: "quic", Type: "doq", Address: "127.0.0.1:15854"},
	} {
		t.Run(upstream.Type, func(t *testing.T) {
			cfg := config.Default()
			cfg.Networks = nil
			cfg.DHCP.Enabled = false
			cfg.DNS = config.DNS{Enabled: true, Provider: "dnsproxy", Port: 15353, Upstreams: []config.Upstream{upstream}}
			startRenderedDNSProxy(t, cfg)
			out, err := exec.CommandContext(t.Context(), "dig", "@127.0.0.1", "-p", "15353", "+short", "+tries=1",
				"+time=5", "encrypted.example.", "A").CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "192.0.2.19" {
				t.Fatalf("client query through %s: %s (%v)", upstream.Type, out, err)
			}
		})
	}
}
