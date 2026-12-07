package netconf

import (
	"path"
	"strconv"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestNetworkdPreservesHostapdPorts(t *testing.T) {
	cfg := routerConfig()
	cfg.WiFi = []config.WiFiRadio{{Device: "wlan0", Enabled: true, SSIDs: []config.WiFiSSID{
		{Enabled: true}, {}, {Enabled: true}, {Enabled: true},
	}}}
	for _, generate := range []func(*config.Config) map[string]string{passiveFiles, renderNetworkd} {
		files := generate(cfg)
		for _, name := range []string{"wlan0-n1", "wlan0-n2"} {
			content := files[networkdPrefix+name+".network"]
			for _, setting := range []string{"INTERFACE=" + name, "KeepMaster=yes", "KeepConfiguration=yes", "RequiredForOnline=no", "ActivationPolicy=manual"} {
				if !strings.Contains(content, setting) {
					t.Fatalf("%s missing %s: %q", name, setting, content)
				}
			}
		}
		if files[networkdPrefix+"wlan0.network"] != "" || files[networkdPrefix+"wlan0-n3.network"] != "" {
			t.Fatal("claimed the primary radio or an unused port")
		}
		cfg.WiFi[0].SSIDs[3].Enabled = false
		if generate(cfg)[networkdPrefix+"wlan0-n2.network"] != "" {
			t.Fatal("removed port still claimed")
		}
		cfg.WiFi[0].SSIDs[3].Enabled = true
		cfg.WiFi[0].Enabled = false
		if generate(cfg)[networkdPrefix+"wlan0-n1.network"] != "" {
			t.Fatal("disabled radio still claimed")
		}
		cfg.WiFi[0].Enabled = true
	}
}

func TestHostapdPortNameIsLiteral(t *testing.T) {
	cfg := routerConfig()
	cfg.WiFi = []config.WiFiRadio{{Device: "w*?[", Enabled: true, SSIDs: []config.WiFiSSID{{Enabled: true}, {Enabled: true}}}}
	for _, contents := range HostapdPortProfiles(cfg) {
		for _, line := range strings.Split(contents, "\n") {
			quoted, ok := strings.CutPrefix(line, "Property=")
			if !ok {
				continue
			}
			property, err := strconv.Unquote(quoted)
			if err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]bool{"w*?[-n1": true, "wlan0-n1": false, "w*?[-n2": false} {
				if got, err := path.Match(property, "INTERFACE="+name); err != nil || got != want {
					t.Fatalf("%q matches %s: %v (%v)", property, name, got, err)
				}
			}
			return
		}
	}
	t.Fatal("missing interface property")
}
