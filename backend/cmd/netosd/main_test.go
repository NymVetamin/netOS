package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/api"
	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/bootstrap"
	"github.com/netos-router/netos/internal/certificates"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/store"
	"github.com/netos-router/netos/internal/subsys/channels"
	"github.com/netos-router/netos/internal/subsys/ddns"
	"github.com/netos-router/netos/internal/subsys/multiwan"
	"github.com/netos-router/netos/internal/system"
	"github.com/netos-router/netos/internal/vpnpki"
)

type testLogger struct{ messages []string }

func (l *testLogger) Infof(format string, args ...any)  { l.messages = append(l.messages, format) }
func (l *testLogger) Warnf(format string, args ...any)  { l.messages = append(l.messages, format) }
func (l *testLogger) Errorf(format string, args ...any) { l.messages = append(l.messages, format) }

type testRunner struct{}

func TestCertificateMaintenanceContinuesAfterPKIError(t *testing.T) {
	runner := testRunner{}
	pki := vpnpki.New(t.TempDir(), runner)
	orphan := filepath.Join(pki.Root, "ocserv-orphan")
	if err := os.Mkdir(orphan, 0700); err != nil {
		t.Fatal(err)
	}
	manager := certificates.New(t.TempDir(), nil)
	generated := t.TempDir()
	cfg := config.Default()
	run := func() error {
		return maintainCertificates(context.Background(), cfg, pki, manager, generated, runner)
	}
	for _, host := range []string{"old.example.test", "new.example.test"} {
		cfg.System.Hostname = host
		cfg.VPNServers = []config.VPNServer{{ID: "vpn", Index: 1, Type: "ocserv", Enabled: true, Config: map[string]any{
			"public_endpoint": host + ":443", "tls": map[string]any{"mode": "panel"},
		}}}
		if err := run(); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lost PKI error: %v", err)
		}
		for _, file := range []string{filepath.Join(manager.Dir, "panel-managed.pem"), filepath.Join(generated, "ocserv-srv1-tls", "server.pem")} {
			if _, err := certificates.ReadPair(file, file, host); err != nil {
				t.Fatalf("expected current certificate: %v", err)
			}
		}
	}
	cfg.System.Panel.TLS.Mode = "custom"
	cfg.System.Panel.TLS.CertFile = filepath.Join(manager.Dir, "missing.crt")
	if err := run(); err == nil || !strings.Contains(err.Error(), "state.json") || !strings.Contains(err.Error(), "missing.crt") {
		t.Fatalf("expected both errors: %v", err)
	}
	cfg.System.Panel.TLS.Mode = "selfsigned"
	if err := os.Remove(orphan); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
}

func (testRunner) Run(_ context.Context, name string, _ ...string) (string, error) {
	if name == os.Getenv("NETOS_MAIN_FAIL_COMMAND") {
		return "", errors.New("injected command failure")
	}
	return "", nil
}
func (testRunner) RunInput(ctx context.Context, _ string, name string, args ...string) (string, error) {
	return testRunner{}.Run(ctx, name, args...)
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() {
		os.Stdout = old
		_ = w.Close()
		_ = r.Close()
	}()
	type readResult struct {
		data []byte
		err  error
	}
	read := make(chan readResult, 1)
	go func() {
		data, err := io.ReadAll(r)
		read <- readResult{data: data, err: err}
	}()
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	result := <-read
	if result.err != nil {
		t.Fatal(result.err)
	}
	return string(result.data)
}

func TestReadyMessageDoesNotExposeInitialPassword(t *testing.T) {
	var output strings.Builder
	printReady(&output, []string{"192.0.2.1"}, 8443)

	if strings.Contains(output.String(), "Пароль:") {
		t.Fatal("вывод демона по-прежнему обещает или печатает пароль")
	}
	if !strings.Contains(output.String(), credentialsPath) {
		t.Fatal("администратору не указано безопасное местонахождение учётных данных")
	}
}

func TestPanelAddressesUsesEnabledUniqueNetworksWANsAndFallback(t *testing.T) {
	cfg := config.Default()
	cfg.System.Hostname = "router.test"
	cfg.Networks = []config.Network{
		{Enabled: true, RouterAddress: "192.168.10.1/24"},
		{Enabled: false, RouterAddress: "192.168.20.1/24"},
	}
	cfg.WANs = []config.WAN{
		{Enabled: true, Address: "203.0.113.2/24"},
		{Enabled: true, Address: "192.168.10.1/24"},
		{Enabled: false, Address: "198.51.100.2/24"},
	}
	got := panelAddresses(cfg)
	if strings.Join(got, ",") != "192.168.10.1,203.0.113.2" {
		t.Fatalf("panel addresses=%v", got)
	}
	cfg.Networks, cfg.WANs = nil, nil
	if got := panelAddresses(cfg); len(got) != 1 || got[0] != "router.test" {
		t.Fatalf("fallback addresses=%v", got)
	}
}

func TestEnsureAdminCreatesPrivateCredentialsOnce(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "netos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	oldPath := credentialsPath
	credentialsPath = filepath.Join(t.TempDir(), "initial-credentials")
	t.Cleanup(func() { credentialsPath = oldPath })
	logger := &testLogger{}
	cfg := config.Default()
	if err := os.Mkdir(credentialsPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureAdmin(st, cfg, logger); err == nil {
		t.Fatal("accepted unwritable credentials path")
	}
	if count, err := st.CountUsers(); err != nil || count != 0 {
		t.Fatalf("after failed bootstrap: users=%d err=%v", count, err)
	}
	if err := os.Remove(credentialsPath); err != nil {
		t.Fatal(err)
	}
	output := captureStdout(t, func() {
		if err := ensureAdmin(st, cfg, logger); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(output, "Пароль:") {
		t.Fatal("initial password leaked to stdout")
	}
	data, err := os.ReadFile(credentialsPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(credentialsPath)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("credentials mode=%v err=%v", info.Mode().Perm(), err)
	}
	var password string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Пароль:") {
			password = strings.TrimSpace(strings.TrimPrefix(line, "Пароль:"))
		}
	}
	user, err := st.UserByName("admin")
	if err != nil || len(password) != 16 || !api.VerifyPassword(password, user.PasswordHash) {
		t.Fatalf("credentials do not authenticate: password length=%d err=%v", len(password), err)
	}
	before := string(data)
	if err := ensureAdmin(st, cfg, logger); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(credentialsPath)
	if err != nil || string(after) != before {
		t.Fatalf("second ensureAdmin changed credentials: err=%v", err)
	}
}

func TestLoadOrBootstrapPrefersActiveThenLatestRevision(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "netos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	logger := &testLogger{}
	one := config.Default()
	one.System.Hostname = "active"
	oneID, err := st.CreateRevision(one, "test", "one")
	if err != nil || st.MarkActive(oneID) != nil {
		t.Fatal(err)
	}
	two := config.Default()
	two.System.Hostname = "latest"
	twoID, err := st.CreateRevision(two, "test", "two")
	if err != nil {
		t.Fatal(err)
	}
	cfg, id, err := loadOrBootstrap(context.Background(), st, testRunner{}, logger)
	if err != nil || id != oneID || cfg.System.Hostname != "active" {
		t.Fatalf("active result id=%d cfg=%v err=%v", id, cfg, err)
	}
	if err := st.SetRevisionState(oneID, store.StateSuperseded); err != nil {
		t.Fatal(err)
	}
	cfg, id, err = loadOrBootstrap(context.Background(), st, testRunner{}, logger)
	if err != nil || id != twoID || cfg.System.Hostname != "latest" {
		t.Fatalf("latest result id=%d cfg=%v err=%v", id, cfg, err)
	}
}

func TestLoadOrBootstrapCreatesFirstRevisionAndPropagatesDetectionError(t *testing.T) {
	oldDetect := detectInitial
	t.Cleanup(func() { detectInitial = oldDetect })
	logger := &testLogger{}

	t.Run("first boot", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "netos.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		detectInitial = func(context.Context, system.Runner) (*bootstrap.Detected, error) {
			return &bootstrap.Detected{
				WANInterface: "eth0", WANAddress: "192.0.2.2/24", WANGateway: "192.0.2.1",
				AllInterfaces: []string{"eth0", "eth1"}, LANCandidates: []string{"eth1"},
			}, nil
		}
		cfg, id, err := loadOrBootstrap(context.Background(), st, testRunner{}, logger)
		if err != nil || id == 0 || len(cfg.WANs) != 1 || cfg.WANs[0].Interface != "if-wan" || len(cfg.Interfaces) == 0 || cfg.Interfaces[0].Name != "eth0" {
			t.Fatalf("id=%d cfg=%+v err=%v", id, cfg, err)
		}
		latest, err := st.LatestRevision()
		if err != nil || latest.ID != id {
			t.Fatalf("latest=%+v err=%v", latest, err)
		}
	})

	t.Run("detection failure", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "netos.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		detectInitial = func(context.Context, system.Runner) (*bootstrap.Detected, error) {
			return nil, errors.New("detect failed")
		}
		if _, _, err := loadOrBootstrap(context.Background(), st, testRunner{}, logger); err == nil || !strings.Contains(err.Error(), "detect failed") {
			t.Fatalf("error=%v", err)
		}
	})

	t.Run("initial panel port override", func(t *testing.T) {
		t.Setenv("NETOS_INITIAL_PORT", "9443")
		st, err := store.Open(filepath.Join(t.TempDir(), "netos.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		detectInitial = func(context.Context, system.Runner) (*bootstrap.Detected, error) {
			return &bootstrap.Detected{WANInterface: "eth0", AllInterfaces: []string{"eth0"}}, nil
		}
		cfg, _, err := loadOrBootstrap(context.Background(), st, testRunner{}, logger)
		if err != nil || cfg.System.Panel.Port != 9443 {
			t.Fatalf("port=%d err=%v", cfg.System.Panel.Port, err)
		}
	})

	for _, value := range []string{"zero", "0", "65536", "53"} {
		t.Run("invalid initial port "+value, func(t *testing.T) {
			t.Setenv("NETOS_INITIAL_PORT", value)
			st, err := store.Open(filepath.Join(t.TempDir(), "netos.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			detectInitial = func(context.Context, system.Runner) (*bootstrap.Detected, error) {
				return &bootstrap.Detected{WANInterface: "eth0", AllInterfaces: []string{"eth0"}}, nil
			}
			if _, _, err := loadOrBootstrap(context.Background(), st, testRunner{}, logger); err == nil || !strings.Contains(err.Error(), "NETOS_INITIAL_PORT") {
				t.Fatalf("invalid value %q returned %v", value, err)
			}
		})
	}
}

func TestLoadOrBootstrapDoesNotHideCorruptLatestRevision(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "netos.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO revisions (created_at, author, comment, config, state) VALUES (1, 'test', 'corrupt', '{', 'draft')`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	oldDetect := detectInitial
	detectInitial = func(context.Context, system.Runner) (*bootstrap.Detected, error) {
		t.Fatal("corrupt storage must not trigger bootstrap detection")
		return nil, nil
	}
	t.Cleanup(func() { detectInitial = oldDetect })
	if _, _, err := loadOrBootstrap(context.Background(), st, testRunner{}, &testLogger{}); err == nil || !strings.Contains(err.Error(), "последней ревизии") {
		t.Fatalf("error=%v", err)
	}
}

func TestStartupRequiresRecordedActiveRevision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netos.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := config.Default()
	id, err := st.CreateRevision(cfg, "test", "startup")
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TRIGGER reject_active BEFORE UPDATE OF state ON revisions WHEN NEW.state='active' BEGIN SELECT RAISE(ABORT, 'activation refused'); END"); err != nil {
		t.Fatal(err)
	}
	logger := &testLogger{}
	start := func(revision int64) error {
		return applyStartupRevision(context.Background(), st, apply.NewEngine(logger, false), cfg, revision, false, logger)
	}
	if err := start(id); err == nil || !strings.Contains(err.Error(), "activation refused") {
		t.Errorf("startup despite failed activation: %v", err)
	}
	if _, err := st.ActiveRevision(); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("active after refused write: %v", err)
	}
	if err := start(id + 1); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("startup with missing revision: %v", err)
	}
	if _, err := db.Exec("DROP TRIGGER reject_active"); err != nil {
		t.Fatal(err)
	}
	if err := start(id); err != nil {
		t.Fatal(err)
	}
	if active, err := st.ActiveRevision(); err != nil || active.ID != id {
		t.Fatalf("active after retry: %v, %v", active, err)
	}
}

type registrationRecorder struct {
	*apply.Engine
	registered map[string]int
}

func (r registrationRecorder) Register(s apply.Subsystem) error {
	r.registered[s.Name()]++
	return r.Engine.Register(s)
}

func TestCLIOutputAndSubsystemRegistration(t *testing.T) {
	cfg := config.Default()
	for _, artifact := range renderableArtifacts {
		if !strings.Contains(renderFlagHelp(), artifact) {
			t.Fatalf("render flag help lacks %q: %s", artifact, renderFlagHelp())
		}
	}
	if err := renderArtifact("not-real", cfg); err == nil {
		t.Fatal("unknown render artifact accepted")
	}
	rendered := captureStdout(t, func() {
		if err := renderArtifact("sysctl", cfg); err != nil {
			t.Fatal(err)
		}
	})
	if rendered == "" {
		t.Fatal("sysctl render is empty")
	}
	clean := captureStdout(t, func() { printPlan(nil) })
	if !strings.Contains(clean, "применять нечего") {
		t.Fatalf("clean plan output=%q", clean)
	}
	dirty := captureStdout(t, func() {
		printPlan([]apply.Action{{Subsystem: "firewall", Kind: "update", Target: "rules", Detail: "changed", Disruptive: true}})
	})
	if !strings.Contains(dirty, "firewall") || !strings.Contains(dirty, "changed") {
		t.Fatalf("dirty plan output=%q", dirty)
	}
	summary := captureStdout(t, func() { printSummary(cfg) })
	if !strings.Contains(summary, cfg.System.Hostname) {
		t.Fatalf("summary output=%q", summary)
	}

	runner := testRunner{}
	logger := &testLogger{}
	engine := apply.NewEngine(nil, true)
	mw := multiwan.New(runner, t.TempDir(), logger)
	ch := channels.New(runner, t.TempDir(), logger)
	dynamicDNS := ddns.New(logger)
	recorder := registrationRecorder{engine, make(map[string]int)}
	if err := registerSubsystems(recorder, runner, logger, mw, ch, dynamicDNS); err != nil {
		t.Fatal(err)
	}
	catalog, err := os.ReadFile("../../../docs/apply-contracts.tsv")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(catalog)), "\n")[1:]
	if len(lines) != len(apply.Order) || len(lines) != len(recorder.registered) {
		t.Fatalf("stage counts: catalog=%d order=%d registered=%d", len(lines), len(apply.Order), len(recorder.registered))
	}
	for i, line := range lines {
		stage, _, _ := strings.Cut(line, "\t")
		if stage != apply.Order[i] || recorder.registered[stage] != 1 {
			t.Fatalf("stage %d: catalog=%s order=%s registrations=%d", i, stage, apply.Order[i], recorder.registered[stage])
		}
	}
	if err := registerSubsystems(engine, runner, logger, mw, ch, dynamicDNS); err != nil {
		t.Fatalf("idempotent registration failed: %v", err)
	}
}

func TestMainCLIProcess(t *testing.T) {
	if os.Getenv("NETOS_MAIN_HELPER") != "1" {
		return
	}
	separator := -1
	for i, arg := range os.Args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 {
		t.Fatal("helper arguments separator is missing")
	}
	root := os.Getenv("NETOS_MAIN_ROOT")
	credentialsPath = filepath.Join(root, "initial-credentials")
	stateDir = filepath.Join(root, "generated")
	tlsDir = filepath.Join(root, "tls")
	leasePath = filepath.Join(root, "dnsmasq.leases")
	readyPath = filepath.Join(root, "netosd.ready")
	newRunner = func() system.Runner { return testRunner{} }
	detectInitial = func(context.Context, system.Runner) (*bootstrap.Detected, error) {
		return &bootstrap.Detected{
			WANInterface: "eth0", WANAddress: "192.0.2.2/24", WANGateway: "192.0.2.1",
			AllInterfaces: []string{"eth0", "eth1"}, LANCandidates: []string{"eth1"},
		}, nil
	}
	flag.CommandLine = flag.NewFlagSet("netosd", flag.ExitOnError)
	os.Args = append([]string{os.Getenv("NETOS_MAIN_ARGV0")}, os.Args[separator+1:]...)
	main()
}

func seededCLIStore(t *testing.T) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "netos.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	id, err := st.CreateRevision(cfg, "test", "seed main CLI")
	if err == nil {
		err = st.MarkActive(id)
	}
	closeErr := st.Close()
	if err != nil {
		t.Fatal(err)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	return dbPath
}

func runMainCLI(t *testing.T, argv0 string, args ...string) (string, error) {
	t.Helper()
	return runMainCLIAt(t, t.TempDir(), argv0, args...)
}

func runMainCLIAt(t *testing.T, root, argv0 string, args ...string) (string, error) {
	t.Helper()
	childArgs := append([]string{"-test.run=^TestMainCLIProcess$", "--"}, args...)
	cmd := exec.Command(os.Args[0], childArgs...)
	cmd.Env = append(os.Environ(),
		"NETOS_MAIN_HELPER=1",
		"NETOS_MAIN_ROOT="+root,
		"NETOS_MAIN_ARGV0="+argv0,
	)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func TestPanelPortPreservesPendingWrites(t *testing.T) {
	dbPath := seededCLIStore(t)
	root := filepath.Dir(dbPath)
	generated := filepath.Join(root, "generated")
	if err := os.Mkdir(generated, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, generated} {
		// Pause a writer after Close and before the final Chmod and Rename.
		tmp, err := os.CreateTemp(dir, ".tmp-*")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tmp.WriteString("new contents"); err != nil {
			tmp.Close()
			t.Fatal(err)
		}
		if err := tmp.Close(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			out, err := runMainCLIAt(t, root, "netosd", "-db", dbPath, "-panel-port")
			port := fmt.Sprint(config.Default().System.Panel.Port)
			firstLine, _, _ := strings.Cut(out, "\n")
			if err != nil || strings.TrimSpace(firstLine) != port {
				t.Fatalf("panel-port: %q, %v", out, err)
			}
		}
		if err := os.Chmod(tmp.Name(), 0o600); err != nil {
			t.Fatalf("pending write lost: %v", err)
		}
		target := filepath.Join(dir, "published")
		if err := os.Rename(tmp.Name(), target); err != nil {
			t.Fatal(err)
		}
		if data, err := os.ReadFile(target); err != nil || string(data) != "new contents" {
			t.Fatalf("published data=%q, err=%v", data, err)
		}
	}
}

func TestDaemonStartupCleansAbandonedTemps(t *testing.T) {
	root := t.TempDir()
	generated := filepath.Join(root, "generated")
	if err := os.Mkdir(generated, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := []string{filepath.Join(root, ".tmp-old"), filepath.Join(generated, ".tmp-old")}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory as the database stops startup before any subsystem runs.
	if out, err := runMainCLIAt(t, root, "netosd", "-db", generated); err == nil || !strings.Contains(out, "не удалось открыть базу данных") {
		t.Fatalf("unexpected startup result %q, %v", out, err)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("startup did not clean %s: %v", path, err)
		}
	}
}

func TestMainDryRunExitsWithoutActivatingRevisionOrStartingPanel(t *testing.T) {
	for _, applyFlag := range []bool{false, true} {
		t.Run(fmt.Sprint("apply=", applyFlag), func(t *testing.T) {
			root := t.TempDir()
			dbPath := filepath.Join(root, "netos.db")
			st, err := store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			id, err := st.CreateRevision(config.Default(), "test", "preview only")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			args := []string{"-test.run=^TestMainCLIProcess$", "--", "-db", dbPath, "-dry-run"}
			if applyFlag {
				args = append(args, "-apply")
			}
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), "NETOS_MAIN_HELPER=1", "NETOS_MAIN_ROOT="+root, "NETOS_MAIN_ARGV0=netosd")
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("dry-run did not exit successfully: %v\n%s", err, output)
			}
			rev, err := st.Revision(id)
			if err != nil || rev.State != store.StateDraft {
				t.Fatalf("preview activated revision: %+v, %v", rev, err)
			}
			for _, name := range []string{"initial-credentials", "tls", "netosd.ready"} {
				if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
					t.Fatalf("preview created %s: %v", name, err)
				}
			}
			if users, err := st.CountUsers(); err != nil || users != 0 {
				t.Fatalf("preview created admin: %d users, %v", users, err)
			}
		})
	}
}

func TestMainCLIEndToEnd(t *testing.T) {
	t.Run("daemon version flag", func(t *testing.T) {
		output, err := runMainCLI(t, "netosd", "-version")
		if err != nil || !strings.Contains(output, "netOS dev") {
			t.Fatalf("output=%q err=%v", output, err)
		}
	})

	t.Run("management alias version", func(t *testing.T) {
		output, err := runMainCLI(t, "netos", "version")
		if err != nil || !strings.Contains(output, "dev") {
			t.Fatalf("output=%q err=%v", output, err)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "init existing config", args: []string{"-init"}, want: "1"},
		{name: "render sysctl", args: []string{"-render", "sysctl"}, want: "net.ipv4"},
		{name: "dry run apply", args: []string{"-dry-run", "-apply"}, want: "Конфигурация"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := seededCLIStore(t)
			args := append([]string{"-db", dbPath}, tc.args...)
			output, err := runMainCLI(t, "netosd", args...)
			if err != nil || !strings.Contains(output, tc.want) {
				t.Fatalf("output=%q err=%v", output, err)
			}
		})
	}

	t.Run("plan reports missing live-system prerequisite", func(t *testing.T) {
		t.Setenv("NETOS_MAIN_FAIL_COMMAND", "iptables-save")
		dbPath := seededCLIStore(t)
		output, err := runMainCLI(t, "netosd", "-db", dbPath, "-plan")
		if err == nil || !strings.Contains(output, "injected command failure") {
			t.Fatalf("output=%q err=%v", output, err)
		}
	})

	t.Run("unknown render fails", func(t *testing.T) {
		dbPath := seededCLIStore(t)
		output, err := runMainCLI(t, "netosd", "-db", dbPath, "-render", "not-real")
		if err == nil || output == "" {
			t.Fatalf("output=%q err=%v", output, err)
		}
	})

	t.Run("database open failure", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "netos.db")
		if err := os.Mkdir(dbPath, 0o700); err != nil {
			t.Fatal(err)
		}
		output, err := runMainCLI(t, "netosd", "-db", dbPath, "-init")
		if err == nil || output == "" {
			t.Fatalf("output=%q err=%v", output, err)
		}
	})
}

func runMainInProcess(t *testing.T, argv0 string, args ...string) string {
	t.Helper()
	oldArgs, oldFlags := os.Args, flag.CommandLine
	oldCredentials, oldState := credentialsPath, stateDir
	oldTLS, oldLease, oldReady := tlsDir, leasePath, readyPath
	oldRunner := newRunner
	root := t.TempDir()
	credentialsPath = filepath.Join(root, "initial-credentials")
	stateDir = filepath.Join(root, "generated")
	tlsDir = filepath.Join(root, "tls")
	leasePath = filepath.Join(root, "dnsmasq.leases")
	readyPath = filepath.Join(root, "netosd.ready")
	newRunner = func() system.Runner { return testRunner{} }
	flag.CommandLine = flag.NewFlagSet("netosd", flag.ContinueOnError)
	os.Args = append([]string{argv0}, args...)
	t.Cleanup(func() {
		os.Args, flag.CommandLine = oldArgs, oldFlags
		credentialsPath, stateDir = oldCredentials, oldState
		tlsDir, leasePath, readyPath = oldTLS, oldLease, oldReady
		newRunner = oldRunner
	})
	return captureStdout(t, main)
}

func TestMainSuccessfulBranchesInProcess(t *testing.T) {
	t.Run("version", func(t *testing.T) {
		if output := runMainInProcess(t, "netosd", "-version"); !strings.Contains(output, "netOS dev") {
			t.Fatalf("output=%q", output)
		}
	})
	t.Run("management alias", func(t *testing.T) {
		if output := runMainInProcess(t, "netos", "version"); !strings.Contains(output, "dev") {
			t.Fatalf("output=%q", output)
		}
	})
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "init", args: []string{"-init"}, want: "1"},
		{name: "render", args: []string{"-render", "sysctl"}, want: "net.ipv4"},
		{name: "apply dry run verbose", args: []string{"-dry-run", "-v", "-apply"}, want: "Конфигурация"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := seededCLIStore(t)
			args := append([]string{"-db", dbPath}, tc.args...)
			if output := runMainInProcess(t, "netosd", args...); !strings.Contains(output, tc.want) {
				t.Fatalf("output=%q", output)
			}
		})
	}
}
