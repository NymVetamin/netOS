package services

import (
	"sort"
	"strings"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/policy"
)

const policyDNSBackendPort = config.PolicyDNSBackendPort

// DNSFrontendNeeded — см. config.Config.DNSFrontendNeeded: условие общее
// с валидатором, который по нему решает, занят ли порт 5356.
func DNSFrontendNeeded(cfg *config.Config) bool { return cfg.DNSFrontendNeeded() }

func hasKernelDomainPolicies(cfg *config.Config) bool { return cfg.KernelDomainPolicies() }

func renderDomainPolicyIPSets(cfg *config.Config) []string {
	type rule struct {
		id      string
		domains []string
	}
	xrayServers := map[string]bool{}
	for _, server := range cfg.VPNServers {
		if server.Type == "xray" {
			xrayServers[server.ID] = true
		}
	}
	var rules []rule
	for _, item := range cfg.Policies {
		if !item.Enabled || len(item.Domains) == 0 || xrayServers[item.VPNServer] {
			continue
		}
		// geoip prefixes go to their own set; only names are learned from DNS.
		var domains []string
		for _, domain := range item.Destinations().Domains {
			if domain != "" {
				domains = append(domains, domain)
			}
		}
		sort.Strings(domains)
		rules = append(rules, rule{id: item.ID, domains: domains})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].id < rules[j].id })
	var out []string
	for _, item := range rules {
		if len(item.domains) == 0 {
			continue
		}
		out = append(out, "ipset=/"+strings.Join(item.domains, "/")+"/"+policy.IPv4SetName(item.id))
	}
	return out
}

func backendLocalDNSNeeded(cfg *config.Config) bool {
	return localDNSNeeded(cfg) && !DNSFrontendNeeded(cfg)
}

// rootDNSUpstreams excludes resolvers dedicated to an enabled Split-DNS rule.
// Including one in both places leaks unrelated root queries into its selected
// channel and lets a failing split-only resolver turn a healthy root answer
// into SERVFAIL.
func rootDNSUpstreams(cfg *config.Config) []config.Upstream {
	dedicated := map[string]bool{}
	for _, rule := range cfg.DNS.SplitRules {
		if rule.Enabled && rule.Upstream != "" && len(rule.Domains) > 0 {
			dedicated[rule.Upstream] = true
		}
	}
	var roots []config.Upstream
	for _, up := range cfg.DNS.Upstreams {
		if up.Enabled && !dedicated[up.ID] {
			roots = append(roots, up)
		}
	}
	return roots
}
