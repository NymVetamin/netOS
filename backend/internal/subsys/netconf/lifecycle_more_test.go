package netconf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

type failingCommandRunner struct {
	base *backendUnitRunner
	fail string
}

func (r *failingCommandRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	command := name + " " + strings.Join(args, " ")
	if command == r.fail {
		return "", fmt.Errorf("injected failure")
	}
	return r.base.Run(ctx, name, args...)
}

func (r *failingCommandRunner) RunInput(ctx context.Context, input, name string, args ...string) (string, error) {
	return r.base.RunInput(ctx, input, name, args...)
}

func useTemporaryPaths(t *testing.T) {
	t.Helper()
	root := t.TempDir()
	oldState := ifupdownStatePath
	ifupdownStatePath = filepath.Join(root, "ifstate")
	t.Cleanup(func() { ifupdownStatePath = oldState })
	oldBackup := ifupdownBackupPath
	ifupdownBackupPath = filepath.Join(root, "ifupdown-backup.json")
	t.Cleanup(func() { ifupdownBackupPath = oldBackup })
	oldPolicy := system.PolicyRCPath
	system.PolicyRCPath = filepath.Join(root, "policy-rc.d")
	t.Cleanup(func() { system.PolicyRCPath = oldPolicy })
	oldResolver := systemResolverPath
	systemResolverPath = filepath.Join(root, "resolv.conf")
	t.Cleanup(func() { systemResolverPath = oldResolver })
	oldIfupdown, oldNetworkd := ifupdownPath, networkdDir
	oldMain, oldDir := ifupdownMain, ifupdownDir
	oldWait, oldOwnership, oldNM := waitOnlineDropIn, networkdOwnershipDropIn, nmConfPath
	ifupdownPath = filepath.Join(root, "network", "interfaces.d", "netos.conf")
	ifupdownDir = filepath.Dir(ifupdownPath)
	ifupdownMain = filepath.Join(root, "network", "interfaces")
	networkdDir = filepath.Join(root, "systemd", "network")
	waitOnlineDropIn = filepath.Join(root, "systemd", "wait-online.d", "99-netos.conf")
	networkdOwnershipDropIn = filepath.Join(root, "systemd", "networkd.conf.d", "99-netos.conf")
	nmConfPath = filepath.Join(root, "NetworkManager", "conf.d", "99-netos.conf")
	t.Cleanup(func() {
		ifupdownPath, networkdDir = oldIfupdown, oldNetworkd
		ifupdownMain, ifupdownDir = oldMain, oldDir
		waitOnlineDropIn, networkdOwnershipDropIn, nmConfPath = oldWait, oldOwnership, oldNM
	})
}

func TestApplyNetworkdIsExactlyIdempotent(t *testing.T) {
	useTemporaryPaths(t)
	r := newBackendUnitRunner()
	r.active["systemd-networkd.service"] = true
	r.enabled["systemd-networkd.service"] = true
	r.masked["systemd-networkd.socket"] = false
	cfg := routerConfig()
	cfg.System.NetworkBackend = "networkd"
	cfg.WiFi = []config.WiFiRadio{{Device: "wlan0", Enabled: true, SSIDs: []config.WiFiSSID{{Enabled: true}, {Enabled: true}}}}
	s := New(r, nil)
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	r.commands = nil
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	for _, command := range r.commands {
		for _, mutation := range []string{" reload", " restart", " enable", " start", " stop", " mask", " unmask", " disable"} {
			if strings.Contains(command, mutation) {
				t.Fatalf("clean Apply mutated runtime: %s (all commands: %v)", command, r.commands)
			}
		}
	}
	port := filepath.Join(networkdDir, networkdPrefix+"wlan0-n1.network")
	if _, err := os.Stat(port); err != nil {
		t.Fatal(err)
	}
	cfg.WiFi = nil
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(port); !os.IsNotExist(err) {
		t.Fatalf("disabled AP left a networkd profile: %v", err)
	}
}

func TestHealthAndPlanDetectManagedFileDrift(t *testing.T) {
	useTemporaryPaths(t)
	r := newBackendUnitRunner()
	r.active["systemd-networkd.service"] = true
	r.enabled["systemd-networkd.service"] = true
	cfg := routerConfig()
	cfg.System.NetworkBackend = "networkd"
	s := New(r, nil)
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(networkdDir, "05-netos-eth0.network")
	if err := os.WriteFile(path, []byte("corrupt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Health(context.Background(), cfg); err == nil {
		t.Fatal("corrupted managed file passed Health")
	}
	actions, err := s.Plan(cfg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(actions) == 0 {
		t.Fatal("corrupted managed file was absent from Plan")
	}
	if err := os.WriteFile(filepath.Join(networkdDir, "05-netos-stale.network"), []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Health(context.Background(), cfg); err == nil {
		t.Fatal("unexpected managed file passed Health")
	}
}

func TestMissingSelectedBackendDoesNotMutateFiles(t *testing.T) {
	useTemporaryPaths(t)
	r := newBackendUnitRunner()
	delete(r.present, "systemd-networkd.service")
	cfg := routerConfig()
	cfg.System.NetworkBackend = "networkd"
	err := New(r, nil).Apply(context.Background(), cfg)
	if err == nil {
		t.Fatal("missing selected backend was accepted")
	}
	var found bool
	_ = filepath.Walk(filepath.Dir(networkdDir), func(_ string, info os.FileInfo, walkErr error) error {
		if walkErr == nil && info != nil && !info.IsDir() {
			found = true
		}
		return nil
	})
	if found {
		t.Fatal("preflight failure left generated files")
	}
}

func TestHealthDetectsWrongManagedFileMode(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Windows does not preserve Unix permission bits")
	}
	useTemporaryPaths(t)
	r := newBackendUnitRunner()
	r.active["systemd-networkd.service"] = true
	r.enabled["systemd-networkd.service"] = true
	cfg := routerConfig()
	cfg.System.NetworkBackend = "networkd"
	s := New(r, nil)
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(networkdDir, "05-netos-eth0.network")
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Health(context.Background(), cfg); err == nil {
		t.Fatal("wrong mode passed Health")
	}
}

func TestNetworkManagerReloadFailureRestoresPreviousFile(t *testing.T) {
	useTemporaryPaths(t)
	base := newBackendUnitRunner()
	base.present["NetworkManager.service"] = true
	base.active["NetworkManager.service"] = true
	r := &failingCommandRunner{base: base, fail: "systemctl reload NetworkManager.service"}
	old := []byte("[keyfile]\nunmanaged-devices=interface-name:old0\n")
	if err := os.MkdirAll(filepath.Dir(nmConfPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nmConfPath, old, 0o644); err != nil {
		t.Fatal(err)
	}
	err := New(r, nil).syncNetworkManager(context.Background(), []string{"eth0"})
	if err == nil {
		t.Fatal("reload failure was ignored")
	}
	got, readErr := os.ReadFile(nmConfPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != string(old) {
		t.Fatalf("reload failure left new file: %q", got)
	}
}

func TestHealthRequiresExactNetworkdMaskOwnership(t *testing.T) {
	useTemporaryPaths(t)
	r := newBackendUnitRunner()
	r.active["networking.service"] = true
	r.enabled["networking.service"] = true
	cfg := routerConfig()
	cfg.System.NetworkBackend = "ifupdown"
	s := New(r, nil)
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	r.masked["systemd-networkd.socket"] = false
	if err := s.Health(context.Background(), cfg); err == nil {
		t.Fatal("unmasked networkd socket passed ifupdown Health")
	}
}

func TestApplyNetOSAndSwitchToNetworkd(t *testing.T) {
	useTemporaryPaths(t)
	r := newBackendUnitRunner()
	r.active["systemd-networkd.service"] = true
	r.enabled["systemd-networkd.service"] = true
	cfg := routerConfig()
	cfg.System.NetworkBackend = "netos"
	s := New(r, nil)
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.Health(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(waitOnlineDropIn); err != nil {
		t.Fatalf("netos wait-online drop-in: %v", err)
	}
	cfg.System.NetworkBackend = "networkd"
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(waitOnlineDropIn); err != nil {
		t.Fatalf("networkd lost WAN wait-online protection: %v", err)
	}
}

func TestApplyNetOSColdStartsInstalledNetworkdWithPassiveFiles(t *testing.T) {
	useTemporaryPaths(t)
	r := newBackendUnitRunner()
	cfg := routerConfig()
	cfg.System.NetworkBackend = "netos"
	s := New(r, nil)
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if !r.active["systemd-networkd.service"] || !r.enabled["systemd-networkd.service"] {
		t.Fatalf("networkd was not activated: active=%v enabled=%v", r.active, r.enabled)
	}
	for _, name := range managedInterfaces(cfg) {
		if _, err := os.Stat(filepath.Join(networkdDir, networkdPrefix+name+".network")); err != nil {
			t.Fatalf("passive file for %s: %v", name, err)
		}
	}
	if err := s.Health(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
}

func TestApplyIfupdownAndCleanRepeat(t *testing.T) {
	useTemporaryPaths(t)
	r := newBackendUnitRunner()
	r.active["systemd-networkd.service"] = true
	r.enabled["systemd-networkd.service"] = true
	r.active["systemd-networkd.socket"] = true
	r.enabled["systemd-networkd.socket"] = true
	cfg := routerConfig()
	cfg.System.NetworkBackend = "ifupdown"
	s := New(r, nil)
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	commands := strings.Join(r.commands, "\n")
	start := strings.Index(commands, "systemctl start networking.service")
	stop := strings.Index(commands, "systemctl stop systemd-networkd.service")
	if start < 0 || stop < 0 || start >= stop || strings.Contains(commands, "networkctl reload") {
		t.Fatalf("ifupdown takeover interrupted before new owner started:\n%s", commands)
	}
	r.commands = nil
	if err := s.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	for _, command := range r.commands {
		for _, mutation := range []string{" reload", " restart", " enable", " start", " stop", " mask", " unmask", " disable"} {
			if strings.Contains(command, mutation) {
				t.Fatalf("clean ifupdown Apply mutated runtime: %s", command)
			}
		}
	}
}

func TestNetworkManagerCreateRemoveAndAbsentUnit(t *testing.T) {
	useTemporaryPaths(t)
	r := newBackendUnitRunner()
	r.present["NetworkManager.service"] = true
	r.active["NetworkManager.service"] = true
	s := New(r, nil)
	if err := s.syncNetworkManager(context.Background(), []string{"eth1", "eth0"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(nmConfPath)
	if err != nil || !strings.Contains(string(data), "interface-name:eth1;interface-name:eth0") {
		t.Fatalf("created NetworkManager file = %q, %v", data, err)
	}
	if err := s.syncNetworkManager(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nmConfPath); !os.IsNotExist(err) {
		t.Fatalf("empty ownership retained NetworkManager file: %v", err)
	}
	delete(r.present, "NetworkManager.service")
	if err := os.MkdirAll(filepath.Dir(nmConfPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nmConfPath, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.syncNetworkManager(context.Background(), []string{"eth0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nmConfPath); !os.IsNotExist(err) {
		t.Fatalf("absent NetworkManager retained stale file: %v", err)
	}
}

func TestPublicNamePlanAndRenderForAllBackends(t *testing.T) {
	r := newBackendUnitRunner()
	s := New(r, nil)
	if s.Name() != "netconf" {
		t.Fatalf("Name = %q", s.Name())
	}
	old := routerConfig()
	for _, backend := range []string{"ifupdown", "networkd", "netos", ""} {
		cfg := routerConfig()
		cfg.System.NetworkBackend = backend
		if out, err := RenderFor(cfg); err != nil || out == "" {
			t.Fatalf("RenderFor(%q) = %q, %v", backend, out, err)
		}
		actions, err := s.Plan(old, cfg)
		if err != nil || len(actions) != 1 {
			t.Fatalf("Plan(%q) = %#v, %v", backend, actions, err)
		}
	}
	cfg := routerConfig()
	cfg.System.NetworkBackend = "bogus"
	if _, err := RenderFor(cfg); err == nil {
		t.Fatal("unknown backend rendered successfully")
	}
}

type expiringRunner struct {
	*backendUnitRunner
	expire string
	cancel context.CancelFunc
}

func (r *expiringRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name+" "+strings.Join(args, " ") == r.expire {
		r.cancel()
		return "", ctx.Err()
	}
	return r.backendUnitRunner.Run(ctx, name, args...)
}

// Истёкший срок проверки не должен превращаться в «лишний управляемый
// файл»: так откат без интернета сообщал о повреждении, которого нет (QA 2.22).
func TestFilesHealthReportsExpiredCheckInsteadOfStaleFile(t *testing.T) {
	useTemporaryPaths(t)
	base := newBackendUnitRunner()
	cfg := routerConfig()
	cfg.System.NetworkBackend = "netos"
	if err := New(base, nil).Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"systemctl is-active systemd-networkd.service",
		"systemctl list-unit-files --no-legend systemd-networkd.service",
		"systemctl list-unit-files --no-legend NetworkManager.service",
	} {
		ctx, cancel := context.WithCancel(context.Background())
		s := New(&expiringRunner{backendUnitRunner: base, expire: command, cancel: cancel}, nil)
		err := s.filesHealth(ctx, cfg)
		cancel()
		if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "лишний") {
			t.Fatalf("%s: err=%v", command, err)
		}
	}
	if err := New(base, nil).filesHealth(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
}
