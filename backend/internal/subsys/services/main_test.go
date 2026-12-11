package services

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/netos-router/netos/internal/policydns"
	"github.com/netos-router/netos/internal/system"
)

// TestMain keeps every package test away from the host's real service files.
// Individual tests may temporarily replace these paths and restore them to this
// sandbox, so even a root Linux race sweep cannot mutate the running router.
func TestMain(m *testing.M) {
	root, err := os.MkdirTemp("", "netos-services-tests-")
	if err != nil {
		panic(err)
	}
	systemdUnitDir = filepath.Join(root, "systemd")
	dhcpArmorDir, dhcpArmorProfiles = filepath.Join(root, "apparmor.d"), filepath.Join(root, "apparmor-profiles")
	dnsmasqConfPath, dnsmasqLeasePath = filepath.Join(root, "dnsmasq.conf"), filepath.Join(root, "dnsmasq.leases")
	policyDNSConfPath = filepath.Join(root, "policy-dns.json")
	policyDNSProc = filepath.Join(root, "proc")
	policyDNSExecutable = filepath.Join(policyDNSProc, "17", "exe")
	if err := os.MkdirAll(filepath.Dir(policyDNSExecutable), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(policyDNSExecutable, nil, 0o755); err != nil {
		panic(err)
	}
	// The handler reports the config it loaded; tests have no handler.
	policydns.StatusPath = filepath.Join(root, "policy-dns.loaded")
	waitPolicyDNS = func(_ context.Context, hash string) error {
		return os.WriteFile(policydns.StatusPath, []byte(hash+"\n"), 0o644)
	}
	iscConfPath, iscLeasePath = filepath.Join(root, "dhcpd.conf"), filepath.Join(root, "dhcpd.leases")
	keaConfPath, keaLeasePath = filepath.Join(root, "kea.json"), filepath.Join(root, "kea-leases.csv")
	unboundConfPath, unboundAnchorPath = filepath.Join(root, "unbound.conf"), filepath.Join(root, "root.key")
	legacyUnboundAnchorPath = filepath.Join(root, "legacy-root.key")
	priorUnboundAnchorPath = filepath.Join(root, "prior-root.key")
	dnsproxyConfPath, dnsproxyHostsPath, dnsproxyBinary = filepath.Join(root, "dnsproxy.yaml"), filepath.Join(root, "dnsproxy-hosts"), filepath.Join(root, "dnsproxy")
	blocklistCacheDir = filepath.Join(root, "blocklists")
	dnsmasqBlocklistPath = filepath.Join(root, "dnsmasq-blocklist.conf")
	unboundBlocklistPath = filepath.Join(root, "unbound-blocklist.conf")
	dnsproxyBlocklistPath = filepath.Join(root, "dnsproxy-blocklist.hosts")
	systemResolverRoot = root
	system.PolicyRCPath = filepath.Join(root, "policy-rc.d")

	code := m.Run()
	if err := os.RemoveAll(root); err != nil && code == 0 {
		code = 1
	}
	os.Exit(code)
}
