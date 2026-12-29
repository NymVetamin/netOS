package manage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/api"
	"github.com/netos-router/netos/internal/store"
	"github.com/netos-router/netos/internal/subsys/policy"
)

func testManager() (*Manager, *bytes.Buffer) {
	out := &bytes.Buffer{}
	m := New("v1.2.3")
	m.LaunchUninstall = nil
	m.In = strings.NewReader("")
	m.Out, m.Err = out, out
	m.EUID = func() int { return 0 }
	m.Run = func(context.Context, command) error { return nil }
	m.Output = func(_ context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && strings.Join(args, " ") == "is-active netosd" {
			return "active\n", nil
		}
		return "", nil
	}
	m.RecordRestoreAudit = func(string) error { return nil }
	m.AcquireMaintenance = func() (func(), error) { return func() {}, nil }
	// Ожидание дефолтного маршрута опрашивает таблицу раз в секунду. С живым
	// time.Sleep каждый тест удаления стоил бы два десятка секунд.
	m.Sleep = func(time.Duration) {}
	return m, out
}

// sandbox уводит все пути менеджера во временный каталог. Тесты удаления и
// сброса выполняют настоящие os.Remove, и без этого прогон под root на машине
// разработки снёс бы установленный там netOS.
func sandbox(t *testing.T, m *Manager) {
	t.Helper()
	root := t.TempDir()
	m.Root = root
	m.StateDir = filepath.Join(root, "var/lib/netos")
	m.ConfigDir = filepath.Join(root, "etc/netos")
	m.LogDir = filepath.Join(root, "var/log/netos")
	m.BackupDir = filepath.Join(root, "var/backups/netos")
	m.Binary = filepath.Join(root, "usr/local/bin/netosd")
	m.CLI = filepath.Join(root, "usr/local/bin/netos")
	m.Unit = filepath.Join(root, "etc/systemd/system/netosd.service")
}

func seedBackupDatabase(t *testing.T, m *Manager) {
	t.Helper()
	db, err := store.Open(filepath.Join(m.StateDir, "netos.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHelpUsesPublicNetosCommands(t *testing.T) {
	m, out := testManager()
	if err := m.Execute(context.Background(), []string{"help"}); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"netos update", "netos reinstall", "netos reset", "netos uninstall"} {
		if !strings.Contains(out.String(), command) {
			t.Fatalf("справка не содержит %q", command)
		}
	}
}

func TestRemoveOwnedPolicySetsUsesValidatedExactNames(t *testing.T) {
	m, out := testManager()
	sandbox(t, m)
	dir := filepath.Join(m.StateDir, "generated")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	name := policy.IPv4SetName("p1")
	data := `[{"policy":"p1","name":"` + name + `","family":"inet","definition":"0123456789abcdef"}]`
	if err := os.WriteFile(filepath.Join(dir, "owned-policy-ipsets.json"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls []command
	m.Run = func(_ context.Context, cmd command) error { calls = append(calls, cmd); return nil }
	m.removeOwnedPolicySets(context.Background())
	if len(calls) != 1 || calls[0].name != "ipset" || strings.Join(calls[0].args, " ") != "destroy "+name {
		t.Fatalf("calls=%+v", calls)
	}

	bad := `[{"policy":"p1","name":"foreign","family":"inet","definition":"0123456789abcdef"}]`
	if err := os.WriteFile(filepath.Join(dir, "owned-policy-ipsets.json"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	calls = nil
	m.removeOwnedPolicySets(context.Background())
	if len(calls) != 0 || !strings.Contains(out.String(), "was not trusted") {
		t.Fatalf("tampered ownership calls=%+v warning=%q", calls, out.String())
	}
}

func TestVersion(t *testing.T) {
	m, out := testManager()
	if err := m.Execute(context.Background(), []string{"version"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "netOS v1.2.3\n" {
		t.Fatalf("неожиданный вывод: %q", out.String())
	}
}

func TestWaitRuntimeReadyRequiresApplyMarker(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	m.Output = func(context.Context, string, ...string) (string, error) { return "failed\n", nil }
	if err := m.waitRuntimeReady(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("падение до готовности вернуло %v", err)
	}

	if err := os.MkdirAll(filepath.Dir(m.sys(runtimeReadyPath)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.sys(runtimeReadyPath), []byte("42\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.Output = func(context.Context, string, ...string) (string, error) { return "active\n", nil }
	if err := m.waitRuntimeReady(context.Background(), 1); err != nil {
		t.Fatalf("готовый runtime не распознан: %v", err)
	}
}

func TestWaitRuntimeReadyChecksServiceWithMarker(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	m.ReadyFile = "/ready"
	if err := os.WriteFile(m.sys(m.ReadyFile), []byte("42\n"), 0600); err != nil {
		t.Fatal(err)
	}
	probeErr := errors.New("systemctl unavailable")
	for _, tc := range []struct {
		state string
		err   error
	}{
		{"", probeErr}, {"active", probeErr}, {"deactivating", nil}, {"activating", nil}, {"", nil},
	} {
		m.Output = func(context.Context, string, ...string) (string, error) { return tc.state, tc.err }
		err := m.waitRuntimeReady(context.Background(), 0)
		if err == nil || (tc.err != nil && !errors.Is(err, tc.err)) {
			t.Fatalf("state=%q probe=%v: got %v", tc.state, tc.err, err)
		}
	}
	calls := 0
	m.Output = func(context.Context, string, ...string) (string, error) {
		calls++
		switch calls {
		case 1:
			return "", probeErr
		case 2:
			return "activating", nil
		default:
			return "active", nil
		}
	}
	if err := m.waitRuntimeReady(context.Background(), 2); err != nil || calls != 3 {
		t.Fatalf("retry: calls=%d err=%v", calls, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.waitRuntimeReady(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}

func TestMutationRequiresRoot(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	m.EUID = func() int { return 1000 }
	m.AcquireMaintenance = func() (func(), error) {
		t.Fatal("unprivileged command acquired maintenance lock")
		return nil, nil
	}
	m.Run = func(context.Context, command) error {
		t.Fatal("unprivileged command executed an external process")
		return nil
	}
	for _, args := range [][]string{
		{"backup"}, {"restore"}, {"reset"}, {"uninstall"}, {"internal-uninstall", "--no-backup"},
		{"update"}, {"reinstall"}, {"internal-panel-activate", "2", "1"}, {"password-reset", "--stdin"},
		{"start"}, {"stop"}, {"restart"}, {"logs"}, {"plan"}, {"apply"}, {"confirm"}, {"render", "iptables"},
	} {
		if err := m.Execute(context.Background(), args); err == nil || !strings.Contains(err.Error(), "root") {
			t.Errorf("%v без root вернул %v", args, err)
		}
	}
}

func TestRecordRestoreAuditPersistsInRestoredDatabase(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	dbPath := m.sys(m.Database)
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(m.BackupDir, "netos-backup-20260901-120000.tar.gz")
	if err := m.recordRestoreAudit(backup); err != nil {
		t.Fatal(err)
	}
	st, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	entries, err := st.ListAudit(10)
	if err != nil || len(entries) != 1 || entries[0].Action != "restore" ||
		entries[0].Target != filepath.Base(backup) || !entries[0].Success {
		t.Fatalf("restore audit=%+v err=%v", entries, err)
	}
}

func TestPasswordResetFromStdinChangesHashRevokesSessionsAndAudits(t *testing.T) {
	m, out := testManager()
	sandbox(t, m)
	dbPath := m.sys(m.Database)
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	oldHash, err := api.HashPassword("old-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("admin", oldHash, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateSession("session-token", "admin", "127.0.0.1", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	const password = "new-password-456"
	m.In = strings.NewReader(password + "\n")
	m.in = nil
	if err := m.Execute(context.Background(), []string{"password-reset", "--stdin"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), password) {
		t.Fatal("password leaked to command output")
	}
	st, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	user, err := st.UserByName("admin")
	if err != nil || !api.VerifyPassword(password, user.PasswordHash) {
		t.Fatalf("new password is not active: %v", err)
	}
	if _, err := st.SessionUser("session-token"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old session remains: %v", err)
	}
	audit, err := st.ListAudit(10)
	if err != nil || len(audit) != 1 || audit[0].Action != "password_reset" || audit[0].Target != "admin" || !audit[0].Success {
		t.Fatalf("audit=%+v err=%v", audit, err)
	}
}

func TestPasswordResetRejectsUnsafeInputAndMissingUser(t *testing.T) {
	tests := []struct {
		name string
		args []string
		in   string
	}{
		{name: "missing stdin flag", args: []string{"password-reset", "admin"}, in: "valid-password-123\n"},
		{name: "extra users", args: []string{"password-reset", "one", "two", "--stdin"}, in: "valid-password-123\n"},
		{name: "control in user", args: []string{"password-reset", "bad\nuser", "--stdin"}, in: "valid-password-123\n"},
		{name: "short password", args: []string{"password-reset", "admin", "--stdin"}, in: "short\n"},
		{name: "NUL password", args: []string{"password-reset", "admin", "--stdin"}, in: "valid\x00password\n"},
		{name: "oversize password", args: []string{"password-reset", "admin", "--stdin"}, in: strings.Repeat("x", 1025) + "\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := testManager()
			m.In = strings.NewReader(tc.in)
			if err := m.Execute(context.Background(), tc.args); err == nil {
				t.Fatal("invalid reset accepted")
			}
		})
	}

	m, _ := testManager()
	sandbox(t, m)
	m.In = strings.NewReader("valid-password-123\n")
	if err := m.Execute(context.Background(), []string{"password-reset", "missing", "--stdin"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing user returned %v", err)
	}

	m, _ = testManager()
	sandbox(t, m)
	st, err := store.Open(m.sys(m.Database))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("one", "hash", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("two", "hash", "viewer"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	m.In = strings.NewReader("valid-password-123\n")
	if err := m.Execute(context.Background(), []string{"password-reset", "--stdin"}); err == nil || !strings.Contains(err.Error(), "несколько") {
		t.Fatalf("ambiguous implicit user returned %v", err)
	}

	m, _ = testManager()
	m.EUID = func() int { return 1000 }
	m.In = strings.NewReader("valid-password-123\n")
	if err := m.Execute(context.Background(), []string{"password-reset", "admin", "--stdin"}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("non-root reset returned %v", err)
	}
}

func TestResetWithoutConfirmationDoesNothing(t *testing.T) {
	m, out := testManager()
	calls := 0
	m.Run = func(context.Context, command) error { calls++; return nil }
	if err := m.Execute(context.Background(), []string{"reset"}); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("после отказа выполнено команд: %d", calls)
	}
	if !strings.Contains(out.String(), "Отменено") {
		t.Fatalf("нет сообщения об отмене: %q", out.String())
	}
}

func TestVersionArgumentRejectsShellSyntax(t *testing.T) {
	if _, err := positionalVersion([]string{"v1.0;reboot"}); err == nil {
		t.Fatal("опасная версия принята")
	}
}

func TestUpdatePassesRequestedVersionToInstaller(t *testing.T) {
	m, _ := testManager()
	var commands []command
	m.Run = func(_ context.Context, spec command) error {
		commands = append(commands, spec)
		return nil
	}
	if err := m.Execute(context.Background(), []string{"update", "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 2 || commands[1].name != "bash" {
		t.Fatalf("неожиданные команды: %#v", commands)
	}
	if !contains(commands[1].env, "NETOS_VERSION=v1.2.4") {
		t.Fatalf("версия не передана установщику: %#v", commands[1].env)
	}
}

func TestReinstallPassesRequestedVersionToInstaller(t *testing.T) {
	m, _ := testManager()
	var commands []command
	m.Run = func(_ context.Context, spec command) error {
		commands = append(commands, spec)
		return nil
	}
	if err := m.Execute(context.Background(), []string{"reinstall", "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 2 || commands[1].name != "bash" ||
		!contains(commands[1].env, "NETOS_VERSION=v1.2.4") {
		t.Fatalf("reinstall не передал версию установщику: %#v", commands)
	}
}

// Сборка из исходников тянет Go и компилирует встроенный SQLite: на роутере
// это десятки минут и уход в своп. Обновление не имеет права свернуть туда
// само — администратор просил обновиться, а не запускать сборку на работающем
// роутере.
func TestUpdateRefusesMissingReleaseInsteadOfBuildingFromSource(t *testing.T) {
	m, _ := testManager()
	m.Output = func(context.Context, string, ...string) (string, error) {
		return "HTTP/2 404\r\n", errors.New("curl: (22) HTTP 404")
	}
	var started bool
	m.Run = func(_ context.Context, spec command) error {
		if spec.name == "bash" {
			started = true
		}
		return nil
	}
	err := m.Execute(context.Background(), []string{"update", "v9.9.9"})
	if err == nil {
		t.Fatal("обновление на несуществующий релиз прошло молча")
	}
	if !strings.Contains(err.Error(), "NETOS_FROM_SOURCE=1") {
		t.Fatalf("отказ не объясняет, как собрать из исходников: %v", err)
	}
	if started {
		t.Fatal("установщик запущен, хотя релиза нет")
	}
}

// Явно запрошенная сборка из исходников должна доходить до установщика.
func TestUpdateBuildsFromSourceWhenAskedExplicitly(t *testing.T) {
	t.Setenv("NETOS_FROM_SOURCE", "1")
	m, _ := testManager()
	m.Output = func(_ context.Context, _ string, args ...string) (string, error) {
		if strings.HasSuffix(args[len(args)-1], "/releases/latest") {
			return "https://github.com/NymVetamin/netOS/releases/tag/v1.2.4", nil
		}
		if !strings.Contains(args[len(args)-1], "/download/v1.2.4/") {
			t.Fatalf("проверен другой релиз: %v", args)
		}
		return "HTTP/2 404\r\n", errors.New("curl: (22) HTTP 404")
	}
	var installer command
	m.Run = func(_ context.Context, spec command) error {
		if spec.name == "bash" {
			installer = spec
		}
		return nil
	}
	if err := m.Execute(context.Background(), []string{"update"}); err != nil {
		t.Fatal(err)
	}
	if !contains(installer.env, "NETOS_FROM_SOURCE=1") || !contains(installer.env, "NETOS_VERSION=v1.2.4") {
		t.Fatalf("сборка из исходников не включена: %#v", installer.env)
	}
}

// Установщик всегда актуальный: именно он отвечает за безопасный откат старого
// или несовместимого бинарника. Выбранная версия передаётся отдельно.
func TestUpdateUsesCurrentInstallerForRequestedTag(t *testing.T) {
	m, _ := testManager()
	m.Version = "v0.04"
	var fetched []string
	m.Run = func(_ context.Context, spec command) error {
		if spec.name == "curl" {
			fetched = append(fetched, spec.args[len(spec.args)-1])
		}
		return nil
	}
	if err := m.Execute(context.Background(), []string{"update", "v0.05"}); err != nil {
		t.Fatal(err)
	}
	want := "https://raw.githubusercontent.com/NymVetamin/netOS/master/install.sh"
	if !contains(fetched, want) {
		t.Fatalf("установщик взят не из тега: %v", fetched)
	}
}

func TestLatestUpdatePinsBinaryVersionButUsesCurrentInstaller(t *testing.T) {
	m, _ := testManager()
	m.Version = "v1.2.2"
	m.Output = func(_ context.Context, _ string, args ...string) (string, error) {
		if contains(args, "https://github.com/NymVetamin/netOS/releases/latest") {
			return "https://github.com/NymVetamin/netOS/releases/tag/v1.2.4", nil
		}
		return "", nil
	}
	var fetched []string
	var installer command
	m.Run = func(_ context.Context, spec command) error {
		if spec.name == "curl" {
			fetched = append(fetched, spec.args[len(spec.args)-1])
		}
		if spec.name == "bash" {
			installer = spec
		}
		return nil
	}
	if err := m.Execute(context.Background(), []string{"update"}); err != nil {
		t.Fatal(err)
	}
	want := "https://raw.githubusercontent.com/NymVetamin/netOS/master/install.sh"
	if !contains(fetched, want) || !contains(installer.env, "NETOS_VERSION=v1.2.4") {
		t.Fatalf("latest не закреплён за тегом: fetched=%v env=%v", fetched, installer.env)
	}
}

func TestRemovePolicyRulesOnlyTouchesNetOSRange(t *testing.T) {
	m, _ := testManager()
	m.Output = func(context.Context, string, ...string) (string, error) {
		return "0: from all lookup local\n10001: from all fwmark 0x1001 lookup 1001\n20100: from 10.0.0.0/8 lookup vpn\n32766: from all lookup main\n", nil
	}
	var commands []command
	m.Run = func(_ context.Context, spec command) error {
		commands = append(commands, spec)
		return nil
	}
	m.removePolicyRules(context.Background())
	if len(commands) != 2 || !contains(commands[0].args, "10001") || !contains(commands[1].args, "20100") {
		t.Fatalf("удалены неверные правила: %#v", commands)
	}
}

// systemctl stop отдаёт код 5 на незагруженный юнит. Если считать это ошибкой,
// удаление после однажды прерванной попытки уже никогда не доработает.
func TestUninstallProceedsWhenUnitIsNotLoaded(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	var commands []command
	m.Run = func(_ context.Context, spec command) error {
		commands = append(commands, spec)
		if spec.name == "systemctl" && len(spec.args) > 0 && spec.args[0] == "stop" {
			return errors.New("Unit netosd.service not loaded")
		}
		return nil
	}
	m.Output = func(_ context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return "unknown\n", errors.New("exit status 4")
		}
		return "", nil
	}
	if err := m.uninstall(context.Background(), true, true, false, false); err != nil {
		t.Fatalf("удаление прервалось на незагруженном юните: %v", err)
	}
	var cleared bool
	for _, c := range commands {
		if c.name == "iptables-restore" {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("удаление не дошло до очистки правил: %#v", commands)
	}
}

func TestStopDaemonReportsRealFailure(t *testing.T) {
	m, _ := testManager()
	stopErr := errors.New("job failed")
	m.Run = func(context.Context, command) error { return stopErr }
	for _, tc := range []struct {
		state     string
		statusErr error
		stopped   bool
	}{
		{"active\n", nil, false}, {"deactivating\n", nil, false},
		{"", errors.New("bus unavailable"), false}, {"\n", nil, false},
		{"inactive\n", errors.New("exit status 3"), true}, {"failed\n", errors.New("exit status 3"), true},
		{"unknown\n", errors.New("exit status 4"), true},
	} {
		m.Output = func(context.Context, string, ...string) (string, error) { return tc.state, tc.statusErr }
		err := m.stopDaemon(context.Background())
		if (err == nil) != tc.stopped || err != nil && !errors.Is(err, stopErr) {
			t.Fatalf("state %q, status error %v: stop returned %v", tc.state, tc.statusErr, err)
		}
	}
}

func TestBackupStopsBeforeCopyWhenSystemctlIsMissing(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	t.Setenv("PATH", t.TempDir())
	m.Run, m.Output = m.runOS, m.outputOS
	for i := 0; i < 2; i++ {
		err := m.backupNow(context.Background())
		if err == nil || !strings.Contains(err.Error(), "systemctl") {
			t.Fatalf("missing systemctl: %v", err)
		}
		if _, err := os.Stat(m.BackupDir); !os.IsNotExist(err) {
			t.Fatalf("backup directory touched after failed stop: %v", err)
		}
	}
}

func TestUninstallClearsOwnedBridgeIPv6AndReportsFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			m, _ := testManager()
			sandbox(t, m)
			var removed []string
			m.Output = func(_ context.Context, name string, args ...string) (string, error) {
				if name == "ebtables-save" {
					return "*filter\n:INPUT ACCEPT\n:FORWARD ACCEPT\n:OUTPUT ACCEPT\n:NETOS-IPV6 DROP\n-A FORWARD -p IPv6 -j NETOS-IPV6\n-A FORWARD -p IPv4 -j ACCEPT\n", nil
				}
				if name == "ebtables" {
					removed = append(removed, strings.Join(args, " "))
					if fail {
						return "", errors.New("bridge cleanup failed")
					}
				}
				return "", nil
			}
			err := m.uninstall(context.Background(), true, true, false, false)
			if fail {
				if err == nil || !strings.Contains(err.Error(), "bridge cleanup failed") {
					t.Fatalf("cleanup error lost: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(removed, "\n") != "-D FORWARD -p IPv6 -j NETOS-IPV6\n-F NETOS-IPV6\n-X NETOS-IPV6" {
				t.Fatalf("cleanup changed foreign rules or retained owned chain: %v", removed)
			}
		})
	}
}

func TestUninstallRemovesKeaLeaseDataUnlessKept(t *testing.T) {
	for _, keepData := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep=%v", keepData), func(t *testing.T) {
			m, _ := testManager()
			sandbox(t, m)
			seedBackupDatabase(t, m)
			m.Run = func(_ context.Context, cmd command) error {
				if cmd.name == "tar" {
					return writeMockBackup(t, cmd.args[3])
				}
				return nil
			}
			lease := m.sys("/var/lib/kea/netos-leases4.csv")
			if err := os.MkdirAll(filepath.Dir(lease), 0o700); err != nil {
				t.Fatal(err)
			}
			suffixes := []string{"", ".1", ".2", ".output", ".completed", ".pid"}
			for _, suffix := range append(append([]string{}, suffixes...), ".foreign") {
				if err := os.WriteFile(lease+suffix, []byte("192.0.2.50,client.qa.lan\n"), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.uninstall(context.Background(), true, keepData, !keepData, false); err != nil {
				t.Fatal(err)
			}
			for _, suffix := range suffixes {
				_, err := os.Stat(lease + suffix)
				if keepData && err != nil {
					t.Fatalf("--keep-data removed Kea leases %s: %v", suffix, err)
				}
				if !keepData && !os.IsNotExist(err) {
					t.Fatalf("full uninstall retained Kea leases %s: %v", suffix, err)
				}
			}
			if _, err := os.Stat(lease + ".foreign"); err != nil {
				t.Fatalf("removed unrelated lease file: %v", err)
			}
		})
	}
}

func TestLogsRequireRoot(t *testing.T) {
	m, _ := testManager()
	m.EUID = func() int { return 1000 }
	if err := m.Execute(context.Background(), []string{"logs"}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("logs без root вернул %v", err)
	}
}

// Удаление обязано возвращать машину в исходное состояние. Оставленное
// описание сегментов пережило бы netOS: система продолжала бы создавать
// бриджи и адреса, которых больше никто не обслуживает.
func TestUninstallRemovesGeneratedNetworkConfig(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	m.Run = func(context.Context, command) error { return nil }

	ifupdown := filepath.Join(m.Root, "etc/network/interfaces.d/netos.conf")
	networkd := filepath.Join(m.Root, "etc/systemd/network/05-netos-br-lan.network")
	networkdOwnership := filepath.Join(m.Root, "etc/systemd/networkd.conf.d/99-netos.conf")
	foreign := filepath.Join(m.Root, "etc/systemd/network/10-all.network")
	for _, path := range []string{ifupdown, networkd, networkdOwnership, foreign} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := m.uninstall(context.Background(), true, true, false, false); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{ifupdown, networkd, networkdOwnership} {
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("после удаления остался %s", path)
		}
	}
	// Чужие файлы не наши, и трогать их нельзя.
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("удалён чужой файл конфигурации сети: %v", err)
	}
}

func TestUninstallRemovesLegacyDaemonHardeningDropIn(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	m.Run = func(context.Context, command) error { return nil }

	dropInDir := filepath.Join(m.Root, "etc/systemd/system/netosd.service.d")
	dropIn := filepath.Join(dropInDir, "90-hardening.conf")
	if err := os.MkdirAll(dropInDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("[Service]\nNoNewPrivileges=true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := m.uninstall(context.Background(), true, true, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
		t.Fatalf("legacy drop-in остался после uninstall: %v", err)
	}
	if _, err := os.Stat(dropInDir); !os.IsNotExist(err) {
		t.Fatalf("пустой каталог drop-in остался после uninstall: %v", err)
	}
}

// Резолвер роутера netOS забирает себе, а значит обязан отдать: машина после
// удаления должна разрешать имена ровно так же, как до установки. Память об
// исходном состоянии лежит в StateDir, который удаление стирает, — восстановить
// файл позже будет неоткуда.
func TestUninstallGivesResolvConfBackToSystem(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	var commands []string
	m.Run = func(_ context.Context, c command) error {
		commands = append(commands, c.name+" "+strings.Join(c.args, " "))
		return nil
	}

	resolv := filepath.Join(m.Root, "etc/resolv.conf")
	state := filepath.Join(m.Root, "var/lib/netos/resolv-conf.state")
	resolved := filepath.Join(m.Root, "usr/lib/systemd/systemd-resolved")
	for _, dir := range []string{filepath.Dir(resolv), filepath.Dir(state), filepath.Dir(resolved)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(resolved, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resolv, []byte("nameserver 127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte(
		`{"kind":"file","content":"nameserver 10.0.0.1\n","resolved_enabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := m.uninstall(context.Background(), true, true, false, false); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(resolv)
	if err != nil {
		t.Fatalf("resolv.conf не восстановлен: %v", err)
	}
	if string(content) != "nameserver 10.0.0.1\n" {
		t.Errorf("восстановлено не исходное содержимое: %q", content)
	}
	var revived bool
	for _, c := range commands {
		if strings.Contains(c, "enable --now systemd-resolved.service") {
			revived = true
		}
	}
	if !revived {
		t.Errorf("systemd-resolved не возвращён системе: %v", commands)
	}
}

func TestUninstallRecoversLegacyResolvConfFromNetworkdLease(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	m.Run = func(context.Context, command) error { return nil }

	resolv := filepath.Join(m.Root, "etc/resolv.conf")
	lease := filepath.Join(m.Root, "run/systemd/netif/leases/2")
	for _, path := range []string{resolv, lease} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(resolv, []byte("# Сгенерировано netOS. Правки будут перезаписаны.\nnameserver 127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lease, []byte("DNS=1.1.1.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := m.uninstall(context.Background(), true, true, false, false); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(resolv)
	if err != nil {
		t.Fatalf("resolv.conf не восстановлен: %v", err)
	}
	if !strings.Contains(string(content), "nameserver 1.1.1.1") || strings.Contains(string(content), "127.0.0.1") {
		t.Fatalf("legacy-resolv.conf не восстановлен из DHCP lease: %q", content)
	}
}

// Удаление снимает маршруты netOS, но systemd-networkd держит в памяти
// прежнюю конфигурацию линка и сам адресацию не перезапускает. Без явного
// reconfigure машина остаётся с адресом и без пути наружу — на удалённом
// роутере это потеря доступа до перезагрузки.
func TestUninstallHandsInterfacesBackToNetworkManager(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)

	networkd := filepath.Join(m.Root, "etc/systemd/network/05-netos-eth0.network")
	if err := os.MkdirAll(filepath.Dir(networkd), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(networkd, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Линк должен существовать: для удалённых виртуальных интерфейсов
	// reconfigure звать незачем.
	if err := os.MkdirAll(filepath.Join(m.Root, "sys/class/net/eth0"), 0o755); err != nil {
		t.Fatal(err)
	}

	var commands []command
	m.Run = func(_ context.Context, spec command) error {
		commands = append(commands, spec)
		return nil
	}
	// Маршрут виден только до очистки: дальше networkd его не возвращает.
	m.Output = func(_ context.Context, name string, args ...string) (string, error) {
		if name == "ip" && contains(args, "default") {
			for _, cmd := range commands {
				if cmd.name == "ip" && contains(cmd.args, "flush") {
					return "", nil
				}
			}
			return "default via 45.38.170.1 dev eth0 proto netos metric 100\n", nil
		}
		return "", nil
	}

	if err := m.uninstall(context.Background(), true, true, false, false); err == nil {
		t.Fatal("temporary route without restored network owner must not count as successful uninstall")
	}

	var reconfigured, restored bool
	for _, c := range commands {
		if c.name == "networkctl" && len(c.args) == 2 && c.args[0] == "reconfigure" && c.args[1] == "eth0" {
			reconfigured = true
		}
		if c.name == "ip" && contains(c.args, "add") && contains(c.args, "45.38.170.1") {
			restored = true
		}
	}
	if !reconfigured {
		t.Fatalf("интерфейс не возвращён systemd-networkd: %#v", commands)
	}
	if !restored {
		t.Fatalf("дефолтный маршрут не восстановлен, машина осталась без связи: %#v", commands)
	}
}

// Когда штатный менеджер сети маршрут вернул, лезть руками нельзя: чужой
// маршрут поверх своего означал бы дубль и неопределённый выбор канала.
func TestUninstallDoesNotAddRouteWhenNetworkManagerReturnedIt(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)

	var commands []command
	m.Run = func(_ context.Context, spec command) error {
		commands = append(commands, spec)
		return nil
	}
	m.Output = func(_ context.Context, name string, args ...string) (string, error) {
		if name == "ip" && contains(args, "default") {
			return "default via 45.38.170.1 dev eth0 proto dhcp\n", nil
		}
		return "", nil
	}

	if err := m.uninstall(context.Background(), true, true, false, false); err != nil {
		t.Fatal(err)
	}
	for _, c := range commands {
		if c.name == "ip" && contains(c.args, "add") {
			t.Fatalf("маршрут добавлен вручную, хотя менеджер сети вернул свой: %#v", c)
		}
	}
}

// Компоненты включает администратор, и на машине с одной панелью их юнитов
// нет. Отсутствующий юнит — достигнутая цель, а не сбой: systemctl не должен
// вызываться и пугать администратора пятью отказами подряд.
func TestUninstallSkipsComponentUnitsThatWereNeverInstalled(t *testing.T) {
	m, out := testManager()
	sandbox(t, m)

	installed := filepath.Join(m.Root, "etc/systemd/system/netos-dnsmasq.service")
	if err := os.MkdirAll(filepath.Dir(installed), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installed, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	var disabled []string
	m.Run = func(_ context.Context, spec command) error {
		if spec.name == "systemctl" && len(spec.args) > 1 && spec.args[0] == "disable" {
			disabled = append(disabled, spec.args[len(spec.args)-1])
		}
		return nil
	}

	if err := m.uninstall(context.Background(), true, true, false, false); err != nil {
		t.Fatal(err)
	}
	if !contains(disabled, "netos-dnsmasq.service") {
		t.Fatalf("заведённый юнит компонента не погашен: %v", disabled)
	}
	for _, unit := range []string{"netos-unbound.service", "netos-dnsproxy.service", "netos-kea-dhcp4.service"} {
		if contains(disabled, unit) {
			t.Fatalf("systemctl вызван для юнита, которого нет: %s", unit)
		}
	}
	if strings.Contains(out.String(), "Предупреждение: systemctl") {
		t.Fatalf("удаление пожаловалось на systemctl из-за юнитов, которых нет: %s", out.String())
	}
}

func TestUninstallStopsAndRemovesDynamicNetworkUnits(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	unitDir := filepath.Join(m.Root, "etc/systemd/system")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	units := []string{
		"netos-dhcp-test.service", "netos-pppoe-test.service", "netos-l2tp-test.service",
		"netos-openconnect-ch12.service", "netos-xray-ch13.service", "netos-xray-srv14.service", "netos-hostapd-test.service", "netos-ocserv-srv15.service", "netos-strongswan.service",
	}
	for _, unit := range units {
		if err := os.WriteFile(filepath.Join(unitDir, unit), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var disabled, commands []string
	m.Run = func(_ context.Context, spec command) error {
		if spec.name == "systemctl" {
			commands = append(commands, strings.Join(spec.args, " "))
		}
		if spec.name == "systemctl" && len(spec.args) > 1 && spec.args[0] == "disable" {
			disabled = append(disabled, spec.args[len(spec.args)-1])
		}
		return nil
	}
	if err := m.uninstall(context.Background(), true, true, false, false); err != nil {
		t.Fatal(err)
	}
	for _, unit := range units {
		if !contains(disabled, unit) {
			t.Errorf("dynamic unit was not disabled: %s", unit)
		}
		if _, err := os.Stat(filepath.Join(unitDir, unit)); !os.IsNotExist(err) {
			t.Errorf("dynamic unit was not removed: %s (%v)", unit, err)
		}
		if !contains(commands, "reset-failed "+unit) {
			t.Errorf("dynamic unit failed state was not cleared: %s", unit)
		}
	}
}

func TestUninstallClearsFailedTransientMaintenanceUnit(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	var commands []string
	m.Run = func(_ context.Context, spec command) error {
		if spec.name == "systemctl" {
			commands = append(commands, strings.Join(spec.args, " "))
		}
		return nil
	}
	if err := m.uninstall(context.Background(), true, true, false, false); err != nil {
		t.Fatal(err)
	}
	if !contains(commands, "reset-failed netos-maintenance.service") {
		t.Fatalf("transient maintenance failure remains after uninstall: %v", commands)
	}
}

func TestUninstallDoesNotClaimSuccessWithRemainingManagedArtifacts(t *testing.T) {
	t.Run("component cannot stop", func(t *testing.T) {
		m, out := testManager()
		sandbox(t, m)
		unit := filepath.Join(m.Root, "etc/systemd/system/netos-stuck.service")
		if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unit, []byte("[Service]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		m.Run = func(_ context.Context, spec command) error {
			if spec.name == "systemctl" && len(spec.args) > 0 && spec.args[len(spec.args)-1] == "netos-stuck.service" {
				return errors.New("stop failed")
			}
			return nil
		}
		if err := m.uninstall(context.Background(), true, true, false, false); err == nil || !strings.Contains(err.Error(), "netos-stuck.service") {
			t.Fatalf("component stop failure was hidden: %v", err)
		}
		if _, err := os.Stat(unit); err != nil {
			t.Fatalf("unit was removed although its service could still run: %v", err)
		}
		if strings.Contains(out.String(), "netOS удалён") {
			t.Fatalf("uninstall claimed success: %s", out.String())
		}
	})

	t.Run("managed file cannot be removed", func(t *testing.T) {
		m, out := testManager()
		sandbox(t, m)
		blocked := filepath.Join(m.Root, "etc/sysctl.d/99-netos.conf")
		if err := os.MkdirAll(blocked, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(blocked, "child"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		m.Run = func(context.Context, command) error { return nil }
		if err := m.uninstall(context.Background(), true, true, false, false); err == nil || !strings.Contains(err.Error(), "99-netos.conf") {
			t.Fatalf("managed-file removal failure was hidden: %v", err)
		}
		if strings.Contains(out.String(), "netOS удалён") {
			t.Fatalf("uninstall claimed success: %s", out.String())
		}
	})
}

func TestResetFailsClosedWhenCleanupIsIncomplete(t *testing.T) {
	for _, failingCommand := range []string{"iptables-restore", "ip6tables-restore"} {
		t.Run(failingCommand, func(t *testing.T) {
			m, out := testManager()
			sandbox(t, m)
			stateFile := filepath.Join(m.StateDir, "must-survive")
			if err := os.MkdirAll(m.StateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(stateFile, []byte("state"), 0o600); err != nil {
				t.Fatal(err)
			}
			m.Run = func(_ context.Context, spec command) error {
				if spec.name == failingCommand {
					return errors.New("injected firewall failure")
				}
				return nil
			}
			if err := m.reset(context.Background(), true, false, true); err == nil || !strings.Contains(err.Error(), "firewall") {
				t.Fatalf("firewall cleanup failure was hidden: %v", err)
			}
			if _, err := os.Stat(stateFile); err != nil {
				t.Fatalf("state was deleted after incomplete firewall cleanup: %v", err)
			}
			if strings.Contains(out.String(), "netOS сброшен") {
				t.Fatalf("reset claimed success: %s", out.String())
			}
		})
	}

	t.Run("component cannot stop", func(t *testing.T) {
		m, out := testManager()
		sandbox(t, m)
		unit := filepath.Join(m.Root, "etc/systemd/system/netos-reset-stuck.service")
		if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unit, []byte("[Service]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		m.Run = func(_ context.Context, spec command) error {
			if spec.name == "systemctl" && len(spec.args) > 0 && spec.args[len(spec.args)-1] == filepath.Base(unit) {
				return errors.New("stop failed")
			}
			return nil
		}
		if err := m.reset(context.Background(), true, false, true); err == nil || !strings.Contains(err.Error(), filepath.Base(unit)) {
			t.Fatalf("component stop failure was hidden: %v", err)
		}
		if strings.Contains(out.String(), "netOS сброшен") {
			t.Fatalf("reset claimed success: %s", out.String())
		}
	})
}

func TestUpdateBackupFailurePreventsInstallation(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	seedBackupDatabase(t, m)
	installed, restarted := false, false
	m.Run = func(_ context.Context, c command) error {
		if c.name == "tar" {
			return fmt.Errorf("disk full")
		}
		if c.name == "bash" {
			installed = true
		}
		if c.name == "systemctl" && strings.Join(c.args, " ") == "start netosd" {
			restarted = true
		}
		return nil
	}
	err := m.Execute(context.Background(), []string{"update", "v1.2.4", "--backup"})
	if err == nil || !strings.Contains(err.Error(), "disk full") || installed || !restarted {
		t.Fatalf("err=%v installed=%v restarted=%v", err, installed, restarted)
	}
}
func TestUpdateRejectsDowngradeEvenWithForce(t *testing.T) {
	m, _ := testManager()
	m.Run = func(context.Context, command) error { t.Fatal("downgrade reached installer"); return nil }
	if err := m.Execute(context.Background(), []string{"update", "v1.2.2", "--force"}); err == nil {
		t.Fatal("downgrade accepted")
	}
}

func TestUpdateFromDevelopmentBuildRequiresForce(t *testing.T) {
	for _, version := range []string{"dev", "qa-899e7de"} {
		t.Run(version, func(t *testing.T) {
			m, _ := testManager()
			m.Version = version
			m.Output = func(context.Context, string, ...string) (string, error) {
				return "https://github.com/NymVetamin/netOS/releases/tag/v0.1", nil
			}
			var commands []string
			m.Run = func(_ context.Context, c command) error {
				commands = append(commands, c.name)
				return nil
			}
			err := m.Execute(context.Background(), []string{"update"})
			if err == nil || !strings.Contains(err.Error(), "--force") || len(commands) != 0 {
				t.Fatalf("unforced update: err=%v commands=%v", err, commands)
			}
			if err := m.Execute(context.Background(), []string{"update", "--force"}); err != nil || !contains(commands, "bash") {
				t.Fatalf("forced update: err=%v commands=%v", err, commands)
			}
		})
	}
}

func TestUpdateWithBackupArchivesBeforeInstaller(t *testing.T) {
	m, _ := testManager()
	sandbox(t, m)
	seedBackupDatabase(t, m)
	started := false
	m.Run = func(_ context.Context, c command) error {
		if c.name == "tar" {
			return writeMockBackup(t, c.args[3])
		}
		if c.name == "systemctl" && strings.Join(c.args, " ") == "start netosd" {
			if err := os.MkdirAll(filepath.Dir(m.sys(m.ReadyFile)), 0700); err != nil {
				return err
			}
			return os.WriteFile(m.sys(m.ReadyFile), []byte("ready"), 0600)
		}
		if c.name == "bash" {
			archives, _ := filepath.Glob(filepath.Join(m.BackupDir, "*.tar.gz"))
			if len(archives) != 1 {
				t.Fatal("installer ran before backup")
			}
			started = true
		}
		return nil
	}
	if err := m.Execute(context.Background(), []string{"update", "v1.2.4", "--backup"}); err != nil {
		t.Fatal(err)
	}
	if !started {
		t.Fatal("installer was not run")
	}
}
