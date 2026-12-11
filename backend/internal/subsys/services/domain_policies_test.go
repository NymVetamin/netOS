package services

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/geodata/geodatatest"
	"github.com/netos-router/netos/internal/policydns"
	"github.com/netos-router/netos/internal/subsys/policy"
)

func dnsDomainPolicyConfig(provider string) *config.Config {
	cfg := providerTestConfig()
	cfg.DHCP.Enabled = false
	cfg.DNS.Enabled = true
	cfg.DNS.Provider = provider
	cfg.DNS.Port = 53
	cfg.DNS.QueryLog = true
	cfg.Policies = []config.Policy{{
		ID: "video", Name: "Video", Enabled: true, Priority: 10, Channel: "direct",
		Domains: []string{"Example.COM.", "cdn.example.net"},
	}}
	return cfg
}

func TestDomainPolicyDNSFrontendAllProviders(t *testing.T) {
	for _, provider := range []string{"dnsmasq", "unbound", "dnsproxy"} {
		t.Run(provider, func(t *testing.T) {
			cfg := dnsDomainPolicyConfig(provider)
			front := NewDnsmasq(nil).Render(cfg)
			for _, want := range []string{
				"max-ttl=" + strconv.Itoa(policy.DomainSetTimeout),
				"max-cache-ttl=" + strconv.Itoa(policy.DomainSetTimeout),
				"\nserver=127.0.0.1#5357\n",
			} {
				if !strings.Contains(front, want) {
					t.Errorf("frontend missing %q:\n%s", want, front)
				}
			}
			if strings.Contains(front, "ipset=") {
				t.Fatalf("frontend still matches names itself:\n%s", front)
			}
			// The handler is the only server: none may answer around it.
			if strings.Count(front, "server=") != 1 || strings.Contains(front, "strict-order") {
				t.Fatalf("dnsmasq can bypass the policy handler:\n%s", front)
			}
			if provider == "dnsmasq" {
				return
			}
			if provider == "unbound" {
				backend := NewUnbound(nil).Render(cfg)
				if !strings.Contains(backend, "port: 5356") || strings.Contains(backend, "interface: 192.168.50.1") || strings.Contains(backend, "log-queries: yes") {
					t.Fatalf("unbound backend exposure/logging wrong:\n%s", backend)
				}
			} else {
				backend := NewDnsproxy(nil).Render(cfg)
				if !strings.Contains(backend, "  - 5356") || strings.Contains(backend, `  - "192.168.50.1"`) || strings.Contains(backend, "verbose: true") {
					t.Fatalf("dnsproxy backend exposure/logging wrong:\n%s", backend)
				}
			}
		})
	}
}

func TestXrayInboundDomainsDoNotEnableDNSFrontend(t *testing.T) {
	cfg := dnsDomainPolicyConfig("unbound")
	cfg.VPNServers = []config.VPNServer{{ID: "reality", Type: "xray"}}
	cfg.Policies[0].VPNServer = "reality"
	if hasKernelDomainPolicies(cfg) {
		t.Fatal("Xray-native domains enabled kernel DNS frontend")
	}
	if output := NewDnsmasq(nil).Render(cfg); strings.Contains(output, "ipset=/") || strings.Contains(output, "127.0.0.1#5356") {
		t.Fatalf("Xray-native domain leaked into dnsmasq:\n%s", output)
	}
}

func TestDomainPolicyStartsBackendBeforeDNSFrontend(t *testing.T) {
	useProviderPaths(t)
	r := newProviderRunner()
	m := NewManager(r)
	m.Resolv.Root = t.TempDir()
	cfg := dnsDomainPolicyConfig("unbound")
	if err := NewDHCP(m).Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := NewDNS(m).Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	backend, front := -1, -1
	for i, command := range r.commands {
		if strings.Contains(command, "systemctl restart "+unboundUnit) {
			backend = i
		}
		if strings.Contains(command, "systemctl restart "+dnsmasqUnit) {
			front = i
		}
	}
	if backend < 0 || front < 0 || backend > front {
		t.Fatalf("backend/front order backend=%d front=%d commands=%v", backend, front, r.commands)
	}
	if !hasCommand(r.commands, "unbound-checkconf") || !hasCommand(r.commands, "dnsmasq --test") {
		t.Fatalf("both configs were not preflighted: %v", r.commands)
	}
}

func TestDomainPolicyFrontendFailureRestoresFirstApplyState(t *testing.T) {
	useProviderPaths(t)
	r := newProviderRunner()
	m := NewManager(r)
	m.Resolv.Root = t.TempDir()
	r.failContains = "systemctl restart " + dnsmasqUnit
	err := NewDNS(m).Apply(context.Background(), dnsDomainPolicyConfig("unbound"))
	if err == nil {
		t.Fatal("injected frontend failure accepted")
	}
	for _, path := range []string{
		dnsmasqConfPath, unboundConfPath, policyDNSConfPath,
		filepath.Join(systemdUnitDir, dnsmasqUnit), filepath.Join(systemdUnitDir, unboundUnit), filepath.Join(systemdUnitDir, policyDNSUnit),
	} {
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("partial DNS transition file survived: %s (%v)", path, statErr)
		}
	}
	if r.active[dnsmasqUnit] || r.active[unboundUnit] || r.active[policyDNSUnit] {
		t.Fatalf("partial DNS services survived: %+v", r.active)
	}
}

func TestDomainPolicySnapshotErrorPreservesRunningServices(t *testing.T) {
	for _, provider := range []string{"unbound", "dnsproxy"} {
		t.Run(provider, func(t *testing.T) {
			useProviderPaths(t)
			r := newProviderRunner()
			backend := unboundUnit
			if provider == "dnsproxy" {
				backend = dnsproxyUnit
			}
			r.active[backend], r.active[dnsmasqUnit] = true, true
			m := NewManager(r)
			m.Resolv.Root = t.TempDir()
			cfg := dnsDomainPolicyConfig(provider)
			for _, unit := range []string{backend, dnsmasqUnit} {
				r.commands = nil
				r.failContains = "--property=LoadState,ActiveState,UnitFileState " + unit
				if err := NewDNS(m).Apply(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), unit) {
					t.Fatalf("missing snapshot error for %s: %v", unit, err)
				}
				if !r.active[backend] || !r.active[dnsmasqUnit] || hasCommand(r.commands, "systemctl disable ") || hasCommand(r.commands, "systemctl stop ") {
					t.Fatalf("snapshot failure changed services: %v", r.commands)
				}
			}
			if err := NewDNS(m).Apply(context.Background(), cfg); err != nil {
				t.Fatalf("retry: %v", err)
			}
		})
	}
}

type dnsSnapshotResponse struct {
	serviceRunner
	out string
}

func (r *dnsSnapshotResponse) Run(context.Context, string, ...string) (string, error) {
	return r.out, nil
}

func TestDNSUnitSnapshotRequiresKnownState(t *testing.T) {
	for _, out := range []string{"", "ActiveState=inactive", "LoadState=not-found\nActiveState=inactive",
		"LoadState=loaded\nActiveState=activating\nUnitFileState=enabled"} {
		if _, err := snapshotDNSUnit(context.Background(), &dnsSnapshotResponse{out: out}, dnsmasqUnit); err == nil {
			t.Fatalf("accepted incomplete or transitional state %q", out)
		}
	}
}

func TestDomainPolicyFrontendFailureRestoresExistingFilesAndServices(t *testing.T) {
	useProviderPaths(t)
	r := newProviderRunner()
	m := NewManager(r)
	m.Resolv.Root = t.TempDir()
	old := map[string]string{
		dnsmasqConfPath: "old dnsmasq\n", unboundConfPath: "old unbound\n",
		filepath.Join(systemdUnitDir, dnsmasqUnit):   "old dnsmasq unit\n",
		filepath.Join(systemdUnitDir, unboundUnit):   "old unbound unit\n",
		policyDNSConfPath:                            "old handler config\n",
		filepath.Join(systemdUnitDir, policyDNSUnit): "old handler unit\n",
	}
	for path, content := range old {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.active[dnsmasqUnit], r.active[unboundUnit], r.active[policyDNSUnit] = true, true, true
	r.failContains = "systemctl restart " + dnsmasqUnit
	err := NewDNS(m).Apply(context.Background(), dnsDomainPolicyConfig("unbound"))
	if err == nil {
		t.Fatal("injected frontend failure accepted")
	}
	for path, want := range old {
		data, readErr := os.ReadFile(path)
		if readErr != nil || string(data) != want {
			t.Fatalf("rollback %s=%q err=%v want=%q", path, data, readErr, want)
		}
	}
	if !r.active[dnsmasqUnit] || !r.active[unboundUnit] || !r.active[policyDNSUnit] {
		t.Fatalf("previous active services not restored: %+v", r.active)
	}
}

func TestPolicyDNSConfigFollowsResolver(t *testing.T) {
	geodatatest.Install(t, map[string][]string{"youtube": {"youtube.com"}}, nil)
	cfg := dnsDomainPolicyConfig("unbound")
	cfg.Policies[0].Domains = []string{"Example.COM.", "geosite:YouTube", "geoip:ru"}
	cfg.Policies = append(cfg.Policies, config.Policy{ID: "ips", Name: "IPs", Enabled: true, Priority: 20, Channel: "direct", Domains: []string{"geoip:us"}})
	data, err := renderPolicyDNS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var got policydns.Config
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("handler config is not JSON: %v\n%s", err, data)
	}
	want := []policydns.Policy{{Set: policy.IPv4SetName("video"), Domains: []string{"example.com"}, Sites: []string{"youtube"}}}
	if !reflect.DeepEqual(got.Policies, want) || !reflect.DeepEqual(got.Upstreams, []string{"127.0.0.1:5356"}) || got.Listen != "127.0.0.1:5357" || got.Timeout != policy.DomainSetTimeout || got.Data == "" {
		t.Fatalf("handler config %+v", got)
	}

	// dnsmasq as resolver: the handler asks its upstreams and applies split rules.
	cfg.DNS.Provider = "dnsmasq"
	cfg.DNS.Upstreams = append(cfg.DNS.Upstreams, config.Upstream{ID: "corp", Type: "plain", Address: "10.0.0.53#5353"})
	cfg.DNS.SplitRules = []config.DNSSplitRule{{ID: "s", Enabled: true, Upstream: "corp", Domains: []string{"corp.example"}}}
	data, err = renderPolicyDNS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got = policydns.Config{}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Upstreams, []string{"1.1.1.1:53", "9.9.9.9:53"}) || !reflect.DeepEqual(got.Split, []policydns.Split{{Domain: "corp.example", Upstreams: []string{"10.0.0.53:5353"}}}) {
		t.Fatalf("native handler config %+v", got)
	}
	front := NewDnsmasq(nil).Render(cfg)
	if strings.Contains(front, "corp.example") || strings.Count(front, "server=") != 1 {
		t.Fatalf("split rule bypasses the handler:\n%s", front)
	}

	// geoip-only policies need no handler.
	cfg.Policies = cfg.Policies[1:]
	if hasKernelDomainPolicies(cfg) || strings.Contains(NewDnsmasq(nil).Render(cfg), "5357") {
		t.Fatal("geoip-only policy starts the handler")
	}
}

func TestChangedPolicyDomainsClearDnsmasqCache(t *testing.T) {
	useProviderPaths(t)
	r := newProviderRunner()
	d := NewDnsmasq(r)
	cfg := dnsDomainPolicyConfig("dnsmasq")
	if err := d.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	before := NewDnsmasq(nil).Render(cfg)
	r.commands = nil
	cfg.Policies[0].Domains = []string{"other.example"}
	if NewDnsmasq(nil).Render(cfg) != before {
		t.Fatal("test premise: dnsmasq config must not depend on policy domains")
	}
	if err := d.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	// A cached answer for other.example would otherwise bypass the handler
	// for up to five minutes.
	if !hasCommand(r.commands, "systemctl reload "+dnsmasqUnit) {
		t.Fatalf("dnsmasq cache kept after policy change: %v", r.commands)
	}
	r.commands = nil
	if err := d.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if hasCommand(r.commands, "systemctl reload "+dnsmasqUnit) || hasCommand(r.commands, "systemctl restart") {
		t.Fatalf("unchanged apply touched services: %v", r.commands)
	}
}

func TestPolicyHandlerRestartsAfterBinaryReplacement(t *testing.T) {
	useProviderPaths(t)
	r := newProviderRunner()
	d := NewDnsmasq(r)
	cfg := dnsDomainPolicyConfig("dnsmasq")
	ctx := context.Background()
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	old := policyDNSExecutable
	defer func() { policyDNSExecutable = old }()
	policyDNSExecutable = filepath.Join(t.TempDir(), "netosd")
	if err := os.WriteFile(policyDNSExecutable, []byte("updated"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := d.Health(ctx, cfg); err == nil {
		t.Fatal("old executable considered healthy")
	}
	r.commands = nil
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if !hasCommand(r.commands, "systemctl restart "+policyDNSUnit) {
		t.Fatalf("old executable kept running: %v", r.commands)
	}
}

func TestPolicyHandlerReloadsInPlaceAndStopsAfterDnsmasq(t *testing.T) {
	useProviderPaths(t)
	r := newProviderRunner()
	d := NewDnsmasq(r)
	cfg := dnsDomainPolicyConfig("dnsmasq")
	if err := d.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := d.Health(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	// A policy change reloads the handler without closing its sockets.
	r.commands = nil
	cfg.Policies[0].Domains = []string{"other.example"}
	if err := d.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if !hasCommand(r.commands, "systemctl reload "+policyDNSUnit) || hasCommand(r.commands, "systemctl restart "+policyDNSUnit) {
		t.Fatalf("handler not reloaded in place: %v", r.commands)
	}

	// A handler still serving an older config is unhealthy.
	if err := os.WriteFile(policydns.StatusPath, []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.Health(context.Background(), cfg); err == nil {
		t.Fatal("handler on a stale config reported healthy")
	}
	if err := d.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := d.Health(context.Background(), cfg); err != nil {
		t.Fatalf("apply did not bring the handler to the current config: %v", err)
	}

	// Turning policies off moves dnsmasq off the handler before stopping it.
	r.commands = nil
	cfg.Policies = nil
	if err := d.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	front, stop := -1, -1
	for i, command := range r.commands {
		if strings.Contains(command, "systemctl restart "+dnsmasqUnit) && front < 0 {
			front = i
		}
		if strings.Contains(command, policyDNSUnit) && (strings.Contains(command, "disable") || strings.Contains(command, "stop")) && stop < 0 {
			stop = i
		}
	}
	if front < 0 || stop < 0 || front > stop {
		t.Fatalf("handler stopped before dnsmasq left it: front=%d stop=%d %v", front, stop, r.commands)
	}
	if _, err := os.Stat(policyDNSConfPath); !os.IsNotExist(err) {
		t.Fatalf("handler config kept: %v", err)
	}
}
