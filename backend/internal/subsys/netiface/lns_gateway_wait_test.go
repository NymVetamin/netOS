package netiface

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
)

// restartingDHCPRunner: шлюз есть, но после перезапуска клиента DHCP появляется
// не сразу; сессия L2TP не поднимается.
type restartingDHCPRunner struct {
	wanApplyMatrixRunner
	restarted, hidden int
	dead              bool // шлюза после перезапуска не будет вовсе
}

func (r *restartingDHCPRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	command := name + " " + strings.Join(args, " ")
	if strings.Contains(command, "addr show dev ppp-") {
		return "", nil
	}
	if strings.HasPrefix(command, "systemctl restart netos-dhcp-") {
		r.restarted, r.hidden = r.restarted+1, 3
	}
	if strings.HasPrefix(command, "ip -4 route show default dev eth-test") {
		if r.hidden > 0 {
			if !r.dead {
				r.hidden--
			}
			return "", nil
		}
		return "default via 192.0.2.1 dev eth-test proto dhcp metric 210\n", nil
	}
	return r.wanApplyMatrixRunner.Run(ctx, name, args...)
}

func (r *restartingDHCPRunner) RunInput(ctx context.Context, _ string, name string, args ...string) (string, error) {
	return r.Run(ctx, name, args...)
}

// После загрузки без DNS скрипт DHCP не знает концентратора. Когда имя
// разрешилось, первое применение перезапускает клиента и обязано дождаться
// шлюза, хотя сам туннель ещё не работал.
func TestApplyWaitsForGatewayAfterDHCPRestart(t *testing.T) {
	for _, dead := range []bool{false, true} {
		newFakeNet(t, "eth-test")
		root := t.TempDir()
		oldScripts, oldRuntime, oldUnits, oldConfs := dhcpScriptDir, dhcpRuntimeDir, systemdUnitDir, pppoeConfDir
		dhcpScriptDir, dhcpRuntimeDir, systemdUnitDir = filepath.Join(root, "generated"), filepath.Join(root, "run"), filepath.Join(root, "units")
		pppoeConfDir = dhcpScriptDir
		t.Cleanup(func() {
			dhcpScriptDir, dhcpRuntimeDir, systemdUnitDir, pppoeConfDir = oldScripts, oldRuntime, oldUnits, oldConfs
		})
		for _, dir := range []string{dhcpScriptDir, dhcpRuntimeDir, systemdUnitDir} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		r := &restartingDHCPRunner{wanApplyMatrixRunner: wanApplyMatrixRunner{active: map[string]bool{}}}
		s := NewWAN(r)
		s.OwnedAddressPath, s.OwnedRoutePath, s.OwnedLNSRoutePath = filepath.Join(root, "addresses.json"), filepath.Join(root, "routes.json"), filepath.Join(root, "lns.json")
		s.PPPoETimeout, s.PPPoePoll = 20*time.Millisecond, time.Millisecond
		s.DHCPTimeout, s.DHCPPoll = 200*time.Millisecond, time.Millisecond
		cfg := config.Default()
		cfg.Interfaces = []config.Interface{{ID: "if-test", Name: "eth-test", Type: "physical", Enabled: true}}
		cfg.WANs = []config.WAN{{ID: "wan-test", Index: 1, Name: "Test", Interface: "if-test", Enabled: true, Metric: 200, Weight: 1,
			Proto: "l2tp", Server: "192.0.2.1", Username: "subscriber", Password: "secret"}}

		cfg.Components = append(cfg.Components, config.Component{ID: "l2tp", Installed: true})
		e := apply.NewEngine(silentLogger{}, false)
		if err := e.Register(s); err != nil {
			t.Fatal(err)
		}
		if _, err := e.ApplyStartup(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		script := filepath.Join(dhcpScriptDir, "udhcpc-eth-test.sh")
		if err := os.WriteFile(script, []byte(renderDHCPScript(210)), 0o755); err != nil {
			t.Fatal(err)
		}
		r.restarted, r.hidden, r.dead = 0, 0, dead
		_, err := e.Apply(context.Background(), cfg, 2, false)
		if r.restarted == 0 {
			t.Fatal("клиент DHCP не перезапускался: сценарий не воспроизведён")
		}
		if dead != (err != nil) {
			t.Fatalf("шлюза нет=%v: %v", dead, err)
		}
	}
}
