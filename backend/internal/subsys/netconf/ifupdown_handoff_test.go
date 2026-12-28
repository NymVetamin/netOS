package netconf

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

type lanHandoffRunner struct {
	*backendUnitRunner
	ifdown string
}

func (r *lanHandoffRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "ifdown" {
		r.ifdown = strings.Join(args, " ")
		return "", os.WriteFile(ifupdownStatePath, nil, 0600)
	}
	return r.backendUnitRunner.Run(ctx, name, args...)
}

func TestIfupdownLinkHandoff(t *testing.T) {
	for _, tc := range []string{"unchanged", "foreign", "hook", "new-address", "mapped", "bridge", "bridge-hook", "uplink", "vlan", "other-changed", "other-removed", "redefined", "detached-hook", "not-included", "entering"} {
		t.Run(tc, func(t *testing.T) {
			useTemporaryPaths(t)
			cfg := routerConfig()
			name := "br-lan"
			switch tc {
			case "bridge", "bridge-hook":
			case "uplink", "other-changed", "other-removed", "redefined", "detached-hook":
				name = "eth0"
			case "vlan":
				name = "vl-guest"
			default:
				name = "eth3"
				cfg.Interfaces = append(cfg.Interfaces, config.Interface{ID: "physical-lan", Name: name, Type: "physical", Enabled: true})
				cfg.Networks[0].Interface = "physical-lan"
			}
			main := "source " + ifupdownPath + "\n"
			owned := renderIfupdown(cfg)
			logical := name
			switch tc {
			case "foreign":
				main += "iface " + name + " inet dhcp\n"
			case "hook", "bridge-hook":
				stanza := "iface " + name + " inet manual\n"
				owned = strings.Replace(owned, stanza, stanza+"    down /usr/local/bin/custom\n", 1)
			case "other-changed":
				cfg.Networks[1].RouterAddress = "192.0.2.1/24"
			case "other-removed":
				cfg.Interfaces = cfg.Interfaces[:4]
				cfg.Networks = cfg.Networks[:1]
			case "redefined":
				owned += "\niface eth0 inet dhcp\n"
			case "detached-hook":
				owned += "\n    down /usr/local/bin/custom\n"
			case "mapped":
				logical = "another"
			case "not-included":
				main = ""
			case "new-address":
				cfg.Networks[0].RouterAddress = "192.0.2.1/24"
			}
			if err := os.MkdirAll(ifupdownDir, 0755); err != nil {
				t.Fatal(err)
			}
			for path, data := range map[string]string{ifupdownMain: main, ifupdownPath: owned, ifupdownStatePath: name + "=" + logical + "\n"} {
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			r := &lanHandoffRunner{backendUnitRunner: newBackendUnitRunner()}
			s := New(r, nil)
			if err := s.releaseIfupdown(context.Background(), cfg, tc != "entering"); err != nil {
				t.Fatal(err)
			}
			want := name
			if tc == "unchanged" || tc == "bridge" || tc == "uplink" || tc == "vlan" || tc == "other-changed" || tc == "other-removed" {
				want = "--no-scripts -i /dev/null " + name
			}
			if r.ifdown != want {
				t.Fatalf("ifdown %q, want %q", r.ifdown, want)
			}
			r.ifdown = ""
			if err := s.releaseIfupdown(context.Background(), cfg, true); err != nil || r.ifdown != "" {
				t.Fatalf("repeat %q: %v", r.ifdown, err)
			}
		})
	}
}
