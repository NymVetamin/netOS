package services

import "github.com/netos-router/netos/internal/config"

const policyDNSBackendPort = config.PolicyDNSBackendPort

// DNSFrontendNeeded — см. config.Config.DNSFrontendNeeded: условие общее
// с валидатором, который по нему решает, занят ли порт 5356.
func DNSFrontendNeeded(cfg *config.Config) bool { return cfg.DNSFrontendNeeded() }

func hasKernelDomainPolicies(cfg *config.Config) bool { return cfg.KernelDomainPolicies() }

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
