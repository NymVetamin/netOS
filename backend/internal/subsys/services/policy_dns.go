package services

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/geodata"
	"github.com/netos-router/netos/internal/policydns"
	"github.com/netos-router/netos/internal/subsys/policy"
)

var (
	policyDNSConfPath   = "/var/lib/netos/generated/policy-dns.json"
	policyDNSUnit       = "netos-policy-dns.service"
	policyDNSAddress    = fmt.Sprintf("127.0.0.1#%d", config.PolicyDNSHandlerPort)
	policyDNSExecutable = "/usr/local/bin/netosd"
	policyDNSProc       = "/proc"
)

// renderPolicyDNS describes the handler dnsmasq forwards to when kernel
// domain policies exist. It resolves through whatever dnsmasq would use
// otherwise: the selected resolver behind the frontend, or, when dnsmasq is
// the resolver, its plain upstreams and split rules.
func renderPolicyDNS(cfg *config.Config) ([]byte, error) {
	out := policydns.Config{Listen: fmt.Sprintf("127.0.0.1:%d", config.PolicyDNSHandlerPort), Timeout: policy.DomainSetTimeout}
	if cfg.DNS.Provider != "dnsmasq" {
		out.Upstreams = []string{fmt.Sprintf("127.0.0.1:%d", policyDNSBackendPort)}
	} else {
		for _, up := range rootDNSUpstreams(cfg) {
			if up.Type != "plain" {
				continue // dnsmasq does not speak DoT/DoH either; validation warns
			}
			addr, err := config.PlainUpstreamAddr(up.Address)
			if err != nil {
				return nil, err
			}
			out.Upstreams = append(out.Upstreams, addr.String())
		}
		upstreamByID := map[string]config.Upstream{}
		for _, up := range cfg.DNS.Upstreams {
			upstreamByID[up.ID] = up
		}
		for _, rule := range cfg.DNS.SplitRules {
			up, ok := upstreamByID[rule.Upstream]
			if !rule.Enabled || !ok || up.Type != "plain" {
				continue
			}
			addr, err := config.PlainUpstreamAddr(up.Address)
			if err != nil {
				return nil, err
			}
			for _, domain := range rule.Domains {
				out.Split = append(out.Split, policydns.Split{Domain: domain, Upstreams: []string{addr.String()}})
			}
		}
	}
	xrayServers := map[string]bool{}
	for _, server := range cfg.VPNServers {
		if server.Type == "xray" {
			xrayServers[server.ID] = true
		}
	}
	var sites bool
	for _, item := range cfg.Policies {
		if !item.Enabled || xrayServers[item.VPNServer] {
			continue
		}
		dest := item.Destinations()
		if !dest.ByName() {
			continue
		}
		sites = sites || len(dest.Sites) > 0
		out.Policies = append(out.Policies, policydns.Policy{Set: policy.IPv4SetName(item.ID), Domains: dest.Domains, Sites: dest.Sites})
	}
	if sites {
		// The handler reads geosite.dat once at start: a refreshed file must
		// change this config so the handler restarts with it.
		info, err := os.Stat(geodata.Path(geodata.Site))
		if err != nil {
			return nil, fmt.Errorf("нет данных geosite: %w", err)
		}
		out.Data = fmt.Sprintf("geosite.dat %d %d", info.Size(), info.ModTime().UnixNano())
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// RenderPolicyDNS is the handler config for `netos render`.
func RenderPolicyDNS(cfg *config.Config) (string, error) {
	data, err := renderPolicyDNS(cfg)
	return string(data), err
}

func policyDNSUnitContent() string {
	return `[Unit]
Description=netOS: DNS-обработчик доменных политик
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/netosd -policy-dns ` + policyDNSConfPath + `
ExecReload=/bin/kill -HUP $MAINPID
RuntimeDirectory=netos-policy-dns
Restart=always
RestartSec=1
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
`
}

// waitPolicyDNS waits until the handler reports serving the config with
// this hash; a variable so tests need no running handler.
var waitPolicyDNS = func(ctx context.Context, hash string) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		if loadedPolicyDNS() == hash {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("DNS-обработчик доменных политик не принял конфигурацию, см. journalctl -u %s", policyDNSUnit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func loadedPolicyDNS() string {
	data, _ := os.ReadFile(policydns.StatusPath)
	return strings.TrimSpace(string(data))
}

// A replaced netosd can leave its independent DNS worker running from the
// unlinked executable. A matching config hash alone cannot detect that.
func (d *Dnsmasq) policyDNSCurrentProcess(ctx context.Context) (bool, error) {
	raw, err := d.Runner.Run(ctx, "systemctl", "show", "--property=MainPID", "--value", policyDNSUnit)
	if err != nil {
		return false, err
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 32)
	if err != nil {
		return false, fmt.Errorf("MainPID %s: %w", policyDNSUnit, err)
	}
	if pid == 0 {
		return false, nil
	}
	current, err := os.Stat(policyDNSExecutable)
	if err != nil {
		return false, err
	}
	running, err := os.Stat(filepath.Join(policyDNSProc, strconv.FormatUint(pid, 10), "exe"))
	if os.IsNotExist(err) {
		return false, nil // exited between show and stat
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(current, running), nil
}

// applyPolicyDNS runs before dnsmasq points at the handler and returns once
// the handler serves the new config. A changed config is reloaded in place
// (SIGHUP): restarting would leave dnsmasq, which has no other server,
// without DNS for the time the index takes to build. It reports whether the
// config changed, so dnsmasq's cache is cleared of names the new policies
// cover.
func (d *Dnsmasq) applyPolicyDNS(ctx context.Context, cfg *config.Config) (bool, error) {
	content, err := renderPolicyDNS(cfg)
	if err != nil {
		return false, err
	}
	changed, err := writeManagedFile(policyDNSConfPath, content, 0o644)
	if err != nil {
		return false, err
	}
	unitChanged, err := writeManagedFile(filepath.Join(systemdUnitDir, policyDNSUnit), []byte(policyDNSUnitContent()), 0o644)
	if err != nil {
		return false, err
	}
	if unitChanged {
		if err := d.Systemd.DaemonReload(ctx); err != nil {
			return false, err
		}
	}
	hash := policydns.ConfigHash(content)
	current := false
	if !unitChanged {
		current, err = d.policyDNSCurrentProcess(ctx)
		if err != nil {
			return false, err
		}
	}
	switch {
	case !current:
		if err := d.Systemd.Enable(ctx, policyDNSUnit); err != nil {
			return false, err
		}
		if err := d.Systemd.Restart(ctx, policyDNSUnit); err != nil {
			return false, err
		}
	case changed || loadedPolicyDNS() != hash:
		if err := d.Systemd.Reload(ctx, policyDNSUnit); err != nil {
			return false, err
		}
	default:
		return false, nil
	}
	return changed, waitPolicyDNS(ctx, hash)
}

func (d *Dnsmasq) removePolicyDNS(ctx context.Context) error {
	if err := removeManagedUnit(ctx, d.Systemd, policyDNSUnit); err != nil {
		return err
	}
	return removeGenerated(policyDNSConfPath)
}

func (d *Dnsmasq) policyDNSHealth(ctx context.Context, cfg *config.Config) error {
	if !hasKernelDomainPolicies(cfg) {
		if d.Systemd.IsActive(ctx, policyDNSUnit) {
			return fmt.Errorf("DNS-обработчик доменных политик запущен, хотя политик нет")
		}
		return generatedAbsent(policyDNSConfPath)
	}
	if !d.Systemd.IsActive(ctx, policyDNSUnit) {
		return fmt.Errorf("DNS-обработчик доменных политик не запущен")
	}
	current, err := d.policyDNSCurrentProcess(ctx)
	if err != nil {
		return err
	}
	if !current {
		return fmt.Errorf("DNS-обработчик доменных политик не запущен из установленного netosd")
	}
	content, err := renderPolicyDNS(cfg)
	if err != nil {
		return err
	}
	if err := managedFileHealth(policyDNSConfPath, content, 0o644); err != nil {
		return err
	}
	if loadedPolicyDNS() != policydns.ConfigHash(content) {
		return fmt.Errorf("DNS-обработчик доменных политик работает не с текущей конфигурацией")
	}
	return managedFileHealth(filepath.Join(systemdUnitDir, policyDNSUnit), []byte(policyDNSUnitContent()), 0o644)
}
