package config

import (
	"reflect"
	"testing"
)

func validDomainPolicyConfig() *Config {
	cfg := Default()
	cfg.DNS.Enabled = true
	cfg.DNS.Provider = "dnsmasq"
	cfg.Components = append(cfg.Components, Component{ID: "dnsmasq", Installed: true})
	cfg.Policies = []Policy{{ID: "domains", Name: "Domains", Enabled: true, Priority: 10, Channel: "direct", Domains: []string{"example.com", "CDN.Example.NET."}}}
	return cfg
}

func TestPolicyDomainsValidationMatrix(t *testing.T) {
	if result := validDomainPolicyConfig().Validate(); result.HasErrors() {
		t.Fatalf("valid domains rejected: %+v", result.Problems)
	}
	tests := []struct {
		name string
		edit func(*Config)
		path string
	}{
		{"empty", func(c *Config) { c.Policies[0].Domains = []string{""} }, "policies[0].domains[0]"},
		{"space", func(c *Config) { c.Policies[0].Domains = []string{"bad domain.example"} }, "policies[0].domains[0]"},
		{"underscore", func(c *Config) { c.Policies[0].Domains = []string{"bad_domain.example"} }, "policies[0].domains[0]"},
		{"duplicate case and dot", func(c *Config) { c.Policies[0].Domains = []string{"Example.COM", "example.com."} }, "policies[0].domains[1]"},
		{"DNS disabled", func(c *Config) { c.DNS.Enabled = false }, "policies[0].domains"},
		{"AAAA allowed", func(c *Config) { c.IPv6.FilterAAAA = false }, "policies[0].domains"},
		{"backend port collision", func(c *Config) {
			c.DNS.Provider = "unbound"
			c.DNS.Port = 5356
			c.Components = append(c.Components, Component{ID: "unbound", Installed: true})
		}, "dns.port"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validDomainPolicyConfig()
			tc.edit(cfg)
			if result := cfg.Validate(); !hasErrorAt(result, tc.path) {
				t.Fatalf("missing error at %s: %+v", tc.path, result.Problems)
			}
		})
	}
}

func TestDisabledAndXrayInboundDomainPoliciesDoNotRequireDNS(t *testing.T) {
	cfg := Default()
	cfg.Policies = []Policy{{ID: "future", Name: "Future", Channel: "direct", Domains: []string{"example.com"}}}
	if result := cfg.Validate(); result.HasErrors() {
		t.Fatalf("disabled policy rejected: %+v", result.Problems)
	}
	cfg.VPNServers = []VPNServer{{ID: "reality", Index: 1, Name: "Reality", Type: "xray", Subnet: "10.9.0.1/24"}}
	cfg.Policies[0].Enabled = true
	cfg.Policies[0].VPNServer = "reality"
	if result := cfg.Validate(); result.HasErrors() {
		t.Fatalf("Xray-native domain policy rejected: %+v", result.Problems)
	}
}

func TestPolicyDomainCountLimit(t *testing.T) {
	cfg := validDomainPolicyConfig()
	cfg.Policies[0].Domains = make([]string, 129)
	for i := range cfg.Policies[0].Domains {
		cfg.Policies[0].Domains[i] = "d" + string(rune('a'+i%26)) + ".example.com"
	}
	if result := cfg.Validate(); !hasErrorAt(result, "policies[0].domains") {
		t.Fatalf("domain limit accepted: %+v", result.Problems)
	}
}

func TestPolicyGeoListsValidation(t *testing.T) {
	cfg := validDomainPolicyConfig()
	cfg.Policies[0].Domains = []string{"GeoIP:RU", "geoip:private", "example.com"}
	if result := cfg.Validate(); result.HasErrors() {
		t.Fatalf("geoip lists rejected: %+v", result.Problems)
	}
	got := (Policy{Domains: []string{"GeoSite:YouTube", "geosite:geolocation-!cn", "geoip:ru", "Example.COM."}}).Destinations()
	if want := (PolicyDestinations{Domains: []string{"example.com"}, Sites: []string{"youtube", "geolocation-!cn"}, IPs: []string{"ru"}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("destinations %+v, want %+v", got, want)
	}

	// geoip prefixes are known in advance: no resolver or AAAA filter needed.
	cfg.Policies[0].Domains = []string{"geoip:ru"}
	cfg.DNS.Enabled = false
	cfg.IPv6.FilterAAAA = false
	if result := cfg.Validate(); result.HasErrors() {
		t.Fatalf("geoip-only policy requires DNS: %+v", result.Problems)
	}

	// geosite is learned from DNS like names.
	cfg = validDomainPolicyConfig()
	cfg.Policies[0].Domains = []string{"geosite:youtube"}
	if result := cfg.Validate(); result.HasErrors() {
		t.Fatalf("geosite for a channel policy rejected: %+v", result.Problems)
	}
	cfg.DNS.Enabled = false
	if result := cfg.Validate(); !hasErrorAt(result, "policies[0].domains") {
		t.Fatalf("geosite without DNS accepted: %+v", result.Problems)
	}

	// The DNS handler asks dnsmasq's servers itself and cannot resolve their names.
	cfg = validDomainPolicyConfig()
	cfg.DNS.Upstreams = append(cfg.DNS.Upstreams, Upstream{ID: "named", Type: "plain", Address: "dns.example#5353"})
	if result := cfg.Validate(); !hasErrorAt(result, "dns.upstreams[") {
		t.Fatalf("named upstream accepted with domain policies: %+v", result.Problems)
	}
	cfg.Policies[0].Enabled = false
	if result := cfg.Validate(); hasErrorAt(result, "dns.upstreams[") {
		t.Fatalf("named upstream rejected without domain policies: %+v", result.Problems)
	}
	if got, err := PlainUpstreamAddr("192.0.2.1#5353"); err != nil || got.String() != "192.0.2.1:5353" {
		t.Fatalf("PlainUpstreamAddr = %v, %v", got, err)
	}

	for _, bad := range [][]string{{"geosite:"}, {"geosite:google@cn"}, {"geoip:r u"}, {"geoip:ru", "GEOIP:RU"}} {
		cfg := validDomainPolicyConfig()
		cfg.Policies[0].Domains = bad
		if result := cfg.Validate(); !hasErrorAt(result, "policies[0].domains[") {
			t.Fatalf("%v accepted: %+v", bad, result.Problems)
		}
	}
}

func TestXrayServerPolicyRejectsDstIPWithGeoIP(t *testing.T) {
	cfg := Default()
	cfg.VPNServers = []VPNServer{{ID: "reality", Index: 1, Name: "Reality", Type: "xray", Subnet: "10.9.0.1/24"}}
	cfg.Policies = []Policy{{ID: "geo", Name: "Geo", Enabled: true, Channel: "direct", VPNServer: "reality", Domains: []string{"geoip:ru", "geosite:youtube"}}}
	if result := cfg.Validate(); hasErrorAt(result, "policies[0]") {
		t.Fatalf("Xray geo policy rejected: %+v", result.Problems)
	}
	cfg.Policies[0].DstIP = "198.51.100.0/24"
	if result := cfg.Validate(); !hasErrorAt(result, "policies[0].dst_ip") {
		t.Fatalf("DstIP with geoip accepted: %+v", result.Problems)
	}
}
