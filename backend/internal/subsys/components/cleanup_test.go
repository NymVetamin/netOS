package components

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

type ipsetRemovalRunner struct {
	installed bool
	purges    int
}

func (r *ipsetRemovalRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	if name == "dpkg-query" {
		if args[len(args)-1] == "ipset" && r.installed {
			return "install ok installed", nil
		}
		return "", fmt.Errorf("not installed")
	}
	if name == "apt-get" && strings.Contains(strings.Join(args, " "), "purge") {
		r.installed = false
		r.purges++
	}
	return "", nil
}
func (r *ipsetRemovalRunner) RunInput(ctx context.Context, _ string, name string, args ...string) (string, error) {
	return r.Run(ctx, name, args...)
}

// Apply reconciles the entire catalog even when the runner only models ipset.
// Keep real external binaries outside these unit tests' filesystem scope.
func isolateCleanupExternalTargets(t *testing.T) {
	t.Helper()
	original := externalReleases
	isolated := make(map[string]externalRelease, len(original))
	for id, rel := range original {
		rel.Target = filepath.Join(t.TempDir(), id)
		isolated[id] = rel
	}
	externalReleases = isolated
	t.Cleanup(func() { externalReleases = original })
}

func TestIPSetRemovalWaitsForConsumers(t *testing.T) {
	isolateCleanupExternalTargets(t)
	r := &ipsetRemovalRunner{installed: true}
	s := New(r, testLogger{})
	s.DeferIPSetRemoval = true
	c := config.Default()
	c.Components = nil
	if err := s.Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if !r.installed || r.purges != 0 {
		t.Fatal("ipset removed before consumer cleanup")
	}
	cleanup := &Cleanup{Components: s}
	if err := cleanup.Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if r.installed || r.purges != 1 {
		t.Fatal("ipset remains after cleanup")
	}
	if err := cleanup.Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if r.purges != 1 {
		t.Fatal("cleanup not idempotent")
	}
}

func TestDomainPolicyKeepsImplicitIPSetPackage(t *testing.T) {
	isolateCleanupExternalTargets(t)
	r := &ipsetRemovalRunner{installed: true}
	s := New(r, testLogger{})
	s.DeferIPSetRemoval = true
	c := config.Default()
	c.Components = nil
	c.Policies = []config.Policy{{ID: "domain-policy", Enabled: true, Domains: []string{"example.com"}}}
	if err := s.Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if err := (&Cleanup{Components: s}).Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if !r.installed || r.purges != 0 {
		t.Fatal("domain policy lost its required ipset package")
	}
	c.Policies[0].Enabled = false
	if err := (&Cleanup{Components: s}).Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if r.installed || r.purges != 1 {
		t.Fatal("ipset package remained after its last consumer was removed")
	}
}

type pppRemovalRunner struct {
	packageStateRunner
	purges [][]string
}

func (r *pppRemovalRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "apt-get" && containsArgument(args, "purge") {
		r.purges = append(r.purges, args)
		for _, pkg := range args {
			delete(r.packageStateRunner, pkg)
		}
		return "", nil
	}
	if name == "systemctl" {
		return "inactive", nil
	}
	return r.packageStateRunner.Run(ctx, name, args...)
}

func TestPPPRemovalWaitsForConsumers(t *testing.T) {
	isolateCleanupExternalTargets(t)
	for _, keep := range []string{"", "l2tp", "pppoe"} {
		r := &pppRemovalRunner{packageStateRunner: packageStateRunner{"ppp": true, "pppoe": true, "xl2tpd": true, "iperf3": true}}
		s := New(r, testLogger{})
		s.DeferPPPRemoval = true
		c := &config.Config{}
		if keep != "" {
			c.Components = []config.Component{{ID: keep, Installed: true}}
		}
		ctx := context.Background()
		if err := s.Apply(ctx, c); err != nil {
			t.Fatal(err)
		}
		for _, pkg := range []string{"ppp", "pppoe", "xl2tpd"} {
			if !r.packageStateRunner[pkg] {
				t.Fatalf("removed %s early", pkg)
			}
			for _, args := range r.purges {
				if !containsArgument(args, "APT::NeverAutoRemove::=^"+pkg+"$") {
					t.Fatalf("early autoremove can remove %s", pkg)
				}
			}
		}
		cleanup := &Cleanup{Components: s}
		if err := cleanup.Apply(ctx, c); err != nil {
			t.Fatal(err)
		}
		if r.packageStateRunner["ppp"] != (keep != "") || r.packageStateRunner["pppoe"] != (keep == "pppoe") || r.packageStateRunner["xl2tpd"] != (keep == "l2tp") {
			t.Fatalf("keep %q: %v", keep, r.packageStateRunner)
		}
		before := len(r.purges)
		if err := cleanup.Apply(ctx, c); err != nil || len(r.purges) != before {
			t.Fatalf("repeat: %v", err)
		}
	}
}
