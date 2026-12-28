package netiface

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
)

// На машине с тестами pppd и xl2tpd может не быть.
func init() { daemonMissing = func(string) bool { return false } }

type silentLogger struct{}

func (silentLogger) Infof(string, ...any)  {}
func (silentLogger) Warnf(string, ...any)  {}
func (silentLogger) Errorf(string, ...any) {}

// unreachableRunner выполняет команды, но адресов от провайдера не бывает.
type unreachableRunner struct{ wanApplyMatrixRunner }

func (r *unreachableRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "ip" && len(args) > 2 && slices.Contains(args, "addr") && slices.Contains(args, "show") {
		return "", nil
	}
	return r.wanApplyMatrixRunner.Run(ctx, name, args...)
}

func (r *unreachableRunner) RunInput(ctx context.Context, _ string, name string, args ...string) (string, error) {
	return r.Run(ctx, name, args...)
}

// Запуск с недоступным провайдером и с вынутой картой не должен отказывать, а
// строгое применение той же конфигурации — должно.
func TestWANStartupToleratesUnreachableProvider(t *testing.T) {
	for _, tc := range []struct {
		name string
		wan  config.WAN
		port string
	}{
		{"dhcp", config.WAN{Proto: "dhcp"}, "eth-test"},
		{"pppoe", config.WAN{Proto: "pppoe", Username: "subscriber", Password: "secret"}, "eth-test"},
		{"l2tp", config.WAN{Proto: "l2tp", Server: "192.0.2.1", Username: "subscriber", Password: "secret"}, "eth-test"},
		{"missing port", config.WAN{Proto: "static", Address: "192.0.2.2/24", Gateway: "192.0.2.1"}, "eth-other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newFakeNet(t, tc.port)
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
			s := NewWAN(&unreachableRunner{wanApplyMatrixRunner{active: map[string]bool{}}})
			s.OwnedAddressPath, s.OwnedRoutePath, s.OwnedLNSRoutePath = filepath.Join(root, "addresses.json"), filepath.Join(root, "routes.json"), filepath.Join(root, "lns.json")
			s.PPPoETimeout, s.PPPoePoll = 20*time.Millisecond, time.Millisecond
			s.DHCPTimeout, s.DHCPPoll = 20*time.Millisecond, time.Millisecond
			tc.wan.ID, tc.wan.Index, tc.wan.Name, tc.wan.Interface, tc.wan.Enabled, tc.wan.Metric = "wan-test", 1, "Test", "if-test", true, 200
			cfg := config.Default()
			cfg.Interfaces = []config.Interface{{ID: "if-test", Name: "eth-test", Type: "physical", Enabled: true}}
			cfg.WANs = []config.WAN{tc.wan}

			if err := s.Apply(context.Background(), cfg); err == nil {
				t.Fatal("strict apply accepted an unreachable provider")
			}
			e := apply.NewEngine(silentLogger{}, false)
			if err := e.Register(s); err != nil {
				t.Fatal(err)
			}
			if err := e.RecoverStartupConnectivity(context.Background(), cfg); err != nil {
				t.Fatalf("startup failed without the provider: %v", err)
			}
			if !s.Unready(context.Background(), cfg)[apply.WANKey("wan-test")] {
				t.Fatal("unreachable provider is reported ready")
			}
		})
	}
}

// Без программы сессию не ждут; готовая сессия и установленная программа идут
// прежним путём.
func TestWaitPPPSkipsMissingDaemon(t *testing.T) {
	old := daemonMissing
	t.Cleanup(func() { daemonMissing = old })
	for proto, daemon := range map[string]string{"pppoe": "/usr/sbin/pppd", "l2tp": "/usr/sbin/xl2tpd"} {
		daemonMissing = func(path string) bool { return path == daemon }
		s := NewWAN(&unreachableRunner{wanApplyMatrixRunner{active: map[string]bool{}}})
		s.PPPoETimeout, s.PPPoePoll = time.Minute, time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.waitPPPoE(ctx, config.WAN{ID: "wan-test", Name: "Test", Proto: proto})
		cancel()
		if err == nil || !strings.Contains(err.Error(), daemon) {
			t.Fatalf("%s: %v", proto, err)
		}
	}
}
