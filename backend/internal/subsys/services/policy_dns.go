package services

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/geodata"
	"github.com/netos-router/netos/internal/policydns"
	"github.com/netos-router/netos/internal/subsys/policy"
)

var (
	policyDNSConfPath = "/var/lib/netos/generated/policy-dns.json"
	policyDNSUnit     = "netos-policy-dns.service"
	policyDNSAddress  = fmt.Sprintf("127.0.0.1#%d", config.PolicyDNSHandlerPort)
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

// applyPolicyDNS runs before dnsmasq picks up a config forwarding to the
// handler. dnsmasq keeps its previous servers after the handler in
// strict order, so DNS keeps working while the handler restarts. It reports
// whether the handler's config changed: dnsmasq's cache must not keep
// answering names the new policies cover without the handler seeing them.
func (d *Dnsmasq) applyPolicyDNS(ctx context.Context, cfg *config.Config) (bool, error) {
	if !hasKernelDomainPolicies(cfg) {
		if err := removeManagedUnit(ctx, d.Systemd, policyDNSUnit); err != nil {
			return false, err
		}
		return false, removeGenerated(policyDNSConfPath)
	}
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
	if !changed && !unitChanged && d.Systemd.IsActive(ctx, policyDNSUnit) {
		return false, nil
	}
	if err := d.Systemd.Enable(ctx, policyDNSUnit); err != nil {
		return false, err
	}
	return changed, d.Systemd.Restart(ctx, policyDNSUnit)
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
	content, err := renderPolicyDNS(cfg)
	if err != nil {
		return err
	}
	if err := managedFileHealth(policyDNSConfPath, content, 0o644); err != nil {
		return err
	}
	return managedFileHealth(filepath.Join(systemdUnitDir, policyDNSUnit), []byte(policyDNSUnitContent()), 0o644)
}
