package policy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/geodata/geodatatest"
)

func geoPolicyConfig(domains ...string) *config.Config {
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: "geo", Name: "Geo", Enabled: true, Priority: 10, Channel: "direct", Domains: domains}}
	return cfg
}

func TestGeoIPPolicyGetsStaticSetFilledFromGeoData(t *testing.T) {
	geodatatest.Install(t, nil, map[string][]string{
		"ru": {"5.8.0.0/16", "2a00::/12"}, "private": {"10.0.0.0/8"},
	})
	ctx := context.Background()
	r := newPolicyRunner()
	s := New(r, t.TempDir())
	cfg := geoPolicyConfig("geoip:ru", "geoip:private", "youtube.com")
	if err := s.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	geo := r.sets[GeoSetName("geo")]
	if geo.kind != "hash:net" || !reflect.DeepEqual(geo.entries, []string{"10.0.0.0/8", "5.8.0.0/16"}) {
		t.Fatalf("geo set = %+v", geo)
	}
	if named := r.sets[IPv4SetName("geo")]; named.kind != "hash:ip" {
		t.Fatalf("domain policy lost its DNS-filled set: %+v", named)
	}
	if err := s.Health(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	// Ownership records the digest, not the prefixes from geoip.dat.
	data, err := os.ReadFile(s.ownedPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "5.8.0.0") {
		t.Fatalf("ownership stores geoip prefixes: %s", data)
	}
	var owned []ownedSet
	if err := json.Unmarshal(data, &owned); err != nil || len(owned) != 2 {
		t.Fatalf("ownership %s: %v", data, err)
	}

	// A set emptied or truncated behind netOS's back is caught by its count.
	saved := r.sets[GeoSetName("geo")]
	r.sets[GeoSetName("geo")] = fakeSet{kind: "hash:net", family: "inet", entries: saved.entries[:1]}
	if err := s.Health(ctx, cfg); err == nil {
		t.Fatal("truncated geo set reported healthy")
	}
	if err := s.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.sets[GeoSetName("geo")].entries; !reflect.DeepEqual(got, saved.entries) {
		t.Fatalf("apply did not repair geo set: %v", got)
	}

	// A geoip-only policy needs no DNS-filled set; cleanup drops the stale one.
	cfg = geoPolicyConfig("geoip:ru")
	if err := s.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if err := NewCleanup(r, s.StateDir).Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.sets[IPv4SetName("geo")]; ok {
		t.Fatal("unused DNS set remains")
	}
	if got := r.sets[GeoSetName("geo")].entries; !reflect.DeepEqual(got, []string{"5.8.0.0/16"}) {
		t.Fatalf("geo set after edit = %v", got)
	}
	if err := s.Health(ctx, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestGeoPolicyFailsClearlyForUnknownList(t *testing.T) {
	geodatatest.Install(t, nil, map[string][]string{"ru": {"5.8.0.0/16"}})
	s := New(newPolicyRunner(), t.TempDir())
	cfg := geoPolicyConfig("geoip:zz")
	if err := s.Apply(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "geoip:zz") {
		t.Fatalf("unknown list error = %v", err)
	}
	actions, err := s.Plan(nil, cfg)
	if err != nil || len(actions) != 1 || !strings.Contains(actions[0].Detail, "geoip:zz") {
		t.Fatalf("plan = %+v, %v", actions, err)
	}
}

func TestGeoSitePolicyChecksCategoriesAndFlushesOnChange(t *testing.T) {
	geodatatest.Install(t, map[string][]string{"youtube": {"youtube.com"}, "google": {"google.com"}}, nil)
	s := New(newPolicyRunner(), t.TempDir())
	if err := s.Apply(context.Background(), geoPolicyConfig("geosite:nope")); err == nil || !strings.Contains(err.Error(), "geosite:nope") {
		t.Fatalf("unknown category error = %v", err)
	}
	first, err := desiredSets(geoPolicyConfig("geosite:youtube"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := desiredSets(geoPolicyConfig("geosite:google"))
	if err != nil {
		t.Fatal(err)
	}
	// Addresses learned for one category must not stay routed for another.
	if first[0].Definition == second[0].Definition {
		t.Fatal("changed category keeps the set definition")
	}
	plain, _ := desiredSets(geoPolicyConfig("example.com"))
	legacy := sha256.Sum256([]byte("example.com"))
	if plain[0].Definition != fmt.Sprintf("%x", legacy[:8]) {
		t.Fatal("plain domain policy changed its definition and would flush on upgrade")
	}
}

func TestGeoSetReplacedByListOfSameLength(t *testing.T) {
	geodatatest.Install(t, nil, map[string][]string{"aa": {"192.0.2.0/24"}, "bb": {"198.51.100.0/24"}})
	ctx := context.Background()
	r := newPolicyRunner()
	s := New(r, t.TempDir())
	if err := s.Apply(ctx, geoPolicyConfig("geoip:aa")); err != nil {
		t.Fatal(err)
	}
	cfg := geoPolicyConfig("geoip:bb")
	if err := s.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.sets[GeoSetName("geo")].entries; !reflect.DeepEqual(got, []string{"198.51.100.0/24"}) {
		t.Fatalf("old geoip list kept: %v", got)
	}
	if err := s.Health(ctx, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestUnchangedApplySavesNoSet(t *testing.T) {
	geodatatest.Install(t, nil, map[string][]string{"ru": {"5.8.0.0/16", "31.13.0.0/16"}})
	ctx := context.Background()
	r := newPolicyRunner()
	s := New(r, t.TempDir())
	cfg := geoPolicyConfig("geoip:ru", "example.com")
	cfg.Firewall.IPSets = []config.FirewallIPSet{{ID: "deny", Name: "Deny", Entries: []string{"192.0.2.1"}}}
	if err := s.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	r.commands = nil
	if err := s.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	for _, command := range r.commands {
		// geoip:us alone would be a dump of 130 thousand lines.
		if strings.HasPrefix(command, "ipset save") {
			t.Fatalf("unchanged apply dumped a set: %v", r.commands)
		}
	}
}

func TestStaticOptionsGrowForLargeGeoIP(t *testing.T) {
	item := ownedSet{Entries: make([]string, 131_615)}
	if got := strings.Join(staticOptions(item), " "); got != "hash:net family inet maxelem 262144" {
		t.Fatalf("options %q", got)
	}
	if got := strings.Join(staticOptions(ownedSet{}), " "); got != "hash:net family inet maxelem 65536" {
		t.Fatalf("default options %q", got)
	}
}
