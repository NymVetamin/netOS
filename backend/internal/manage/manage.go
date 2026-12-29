// Package manage реализует пользовательскую команду netos. Демон остаётся
// внутренним процессом netosd, а повседневное управление идёт через этот CLI.
package manage

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"github.com/netos-router/netos/internal/ethernet"
	"github.com/netos-router/netos/internal/releaseversion"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/netos-router/netos/internal/api"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/render"
	"github.com/netos-router/netos/internal/store"
	"github.com/netos-router/netos/internal/subsys/channels"
	"github.com/netos-router/netos/internal/subsys/components"
	"github.com/netos-router/netos/internal/subsys/firewall"
	"github.com/netos-router/netos/internal/subsys/monitor"
	"github.com/netos-router/netos/internal/subsys/netconf"
	"github.com/netos-router/netos/internal/subsys/policy"
	"github.com/netos-router/netos/internal/subsys/samba"
	"github.com/netos-router/netos/internal/subsys/services"
	"github.com/netos-router/netos/internal/subsys/vpnservers"
	"github.com/netos-router/netos/internal/system"
)

const installerRepo = "NymVetamin/netOS"

// installerURL возвращает ссылку на актуальный установщик.
//
// Версию бинарника задаёт NETOS_VERSION. Сам установщик намеренно берётся из
// master: старый установщик может не уметь безопасно откатить несовместимый
// бинарник. Это особенно важно при явном выборе старого релиза — обновление не
// должно оставлять роутер в цикле рестартов только потому, что в том теге ещё не
// было проверки устойчивого запуска.
func installerURL(version string) string {
	return fmt.Sprintf("https://raw.githubusercontent.com/%s/master/install.sh", installerRepo)
}

// renderableArtifacts берётся из единого каталога render, которым также
// пользуются daemon и панель. Help и completion строятся из этого же списка.
var renderableArtifacts = render.IDs()

type command struct {
	name      string
	args      []string
	env       []string
	stdin     string
	stdinFile *os.File
	// feedStdin означает, что stdin команды задаёт вызывающий, даже когда
	// текст пуст. Без этого признака пустой снимок означал бы «читай из stdin
	// самой netos», и ip6tables-restore вычитывал следующие строки скрипта,
	// которым её запустили: удаление падало на «line 1 failed».
	feedStdin bool
	// silent прячет вывод команды. Нужен там, где неудача ожидаема и ничего не
	// значит: systemctl честно пишет «Unit NetworkManager.service not found» на
	// машине, где его нет, и это выглядело бы сбоем удаления.
	silent bool
}

type Manager struct {
	In                 io.Reader
	Out                io.Writer
	Err                io.Writer
	Version            string
	EUID               func() int
	Now                func() time.Time
	Getenv             func(string) string
	Run                func(context.Context, command) error
	Output             func(context.Context, string, ...string) (string, error)
	Sleep              func(time.Duration)
	AcquireMaintenance func() (func(), error)
	LaunchUninstall    func(context.Context, bool, bool) error
	// RecordRestoreAudit appends the completion record after the restored
	// database has replaced the old one. Tests may replace it with a recorder.
	RecordRestoreAudit func(string) error

	// Root подставляется перед всеми системными путями. В работе он пуст, а в
	// тестах указывает на временный каталог: иначе прогон тестов удаления под
	// root снёс бы установленный netOS на самой машине сборки.
	// in — общий буферизованный ввод для всех вопросов подряд.
	//
	// Отдельный bufio.Reader на каждый вопрос читать нельзя: он забирает из
	// потока всё, что успело прийти, и следующий вопрос получает EOF вместо
	// ответа. Заметно это только там, где вопросов два — «сбросить?» и
	// «сделать копию?», — и выглядит как молча выбранный ответ по умолчанию.
	in *bufio.Reader

	Root      string
	StateDir  string
	ConfigDir string
	LogDir    string
	BackupDir string
	Binary    string
	CLI       string
	Unit      string
	Database  string
	ReadyFile string
}

// sys возвращает системный путь с учётом Root.
func (m *Manager) sys(path string) string {
	if m.Root == "" {
		return path
	}
	return filepath.Join(m.Root, path)
}

func New(version string) *Manager {
	m := &Manager{
		In: os.Stdin, Out: os.Stdout, Err: os.Stderr,
		Version: version, EUID: effectiveUID, Now: time.Now, Getenv: os.Getenv, Sleep: time.Sleep,
		StateDir: "/var/lib/netos", ConfigDir: "/etc/netos", LogDir: "/var/log/netos",
		BackupDir: "/var/backups/netos", Binary: "/usr/local/bin/netosd",
		CLI: "/usr/local/bin/netos", Unit: "/etc/systemd/system/netosd.service",
		Database: "/var/lib/netos/netos.db", ReadyFile: "/run/netosd.ready",
	}
	m.Run = m.runOS
	m.Output = m.outputOS
	m.RecordRestoreAudit = m.recordRestoreAudit
	m.AcquireMaintenance = m.lockMaintenance
	m.LaunchUninstall = m.launchUninstall
	return m
}

func (m *Manager) recordRestoreAudit(backup string) error {
	st, err := store.Open(m.sys(m.Database))
	if err != nil {
		return err
	}
	defer st.Close()
	return st.Audit(store.AuditEntry{
		User: "system", Action: "restore", Target: filepath.Base(backup),
		Detail: "restore completed", Success: true,
	})
}

func (m *Manager) Execute(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		m.help()
		return nil
	}
	// systemd serializes panel jobs, but independent CLI processes can bypass
	// that queue. Keep ownership across the whole operation, including rollback.
	switch args[0] {
	case "backup", "restore", "reset", "uninstall", "internal-uninstall", "update", "reinstall", "internal-panel-activate", "password-reset", "start", "stop", "restart":
		if err := m.requireRoot(); err != nil {
			return err
		}
		// The systemd worker takes the lock; the waiting SSH client must not hold it.
		if args[0] == "uninstall" && m.LaunchUninstall != nil {
			break
		}
		release, err := m.AcquireMaintenance()
		if err != nil {
			return err
		}
		defer release()
	}

	switch args[0] {
	case "internal-panel-activate":
		if len(args) != 3 {
			return fmt.Errorf("внутренняя команда panel-activate требует target и previous revision")
		}
		if err := m.requireRoot(); err != nil {
			return err
		}
		target, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || target < 1 {
			return fmt.Errorf("некорректная целевая ревизия")
		}
		previous, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil || previous < 1 || previous == target {
			return fmt.Errorf("некорректная предыдущая ревизия")
		}
		return m.activatePanelRevision(ctx, target, previous)
	case "version", "--version", "-v":
		if len(args) != 1 {
			return fmt.Errorf("команда version не принимает параметры")
		}
		fmt.Fprintf(m.Out, "netOS %s\n", displayVersion(m.Version))
		return nil
	case "status":
		if len(args) != 1 {
			return fmt.Errorf("команда status не принимает параметры")
		}
		return m.status(ctx)
	case "logs":
		if err := onlyFlags(args[1:], "--follow", "-f", "--system"); err != nil {
			return err
		}
		if err := m.requireRoot(); err != nil {
			return err
		}
		follow := contains(args[1:], "--follow") || contains(args[1:], "-f")
		if contains(args[1:], "--system") {
			logArgs := []string{"-u", "netosd", "--no-pager", "-n", "100"}
			if follow {
				logArgs = append(logArgs, "-f")
			}
			return m.run(ctx, "journalctl", logArgs...)
		}
		return m.auditLogs(ctx, follow)
	case "start", "stop", "restart":
		if len(args) != 1 {
			return fmt.Errorf("команда %s не принимает параметры", args[0])
		}
		if err := m.requireRoot(); err != nil {
			return err
		}
		return m.run(ctx, "systemctl", args[0], "netosd")
	case "plan":
		if len(args) != 1 {
			return fmt.Errorf("команда plan не принимает параметры")
		}
		if err := m.requireRoot(); err != nil {
			return err
		}
		return m.run(ctx, m.Binary, "-plan")
	case "apply", "confirm":
		owner := ""
		if args[0] == "apply" && len(args) == 3 && args[1] == "--user" && strings.TrimSpace(args[2]) != "" && !strings.HasPrefix(args[2], "-") {
			owner = args[2]
		} else if len(args) != 1 {
			return fmt.Errorf("использование: netos apply [--user <логин>] или netos confirm")
		}
		if err := m.requireRoot(); err != nil {
			return err
		}
		if args[0] == "apply" {
			return m.applyDraft(ctx, owner)
		}
		return m.confirmDraft(ctx)
	case "render":
		if len(args) == 2 && args[1] == "--list" {
			fmt.Fprintln(m.Out, strings.Join(renderableArtifacts, "\n"))
			return nil
		}
		if err := m.requireRoot(); err != nil {
			return err
		}
		if len(args) == 2 {
			if _, ok := render.ByID(args[1]); ok {
				return m.run(ctx, m.Binary, "-render", args[1])
			}
		}
		return fmt.Errorf("использование: netos render %s", strings.Join(renderableArtifacts, "|"))
	case "backup":
		if len(args) != 1 {
			return fmt.Errorf("команда backup не принимает параметры")
		}
		if err := m.requireRoot(); err != nil {
			return err
		}
		backupCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		return m.backupNow(backupCtx)
	case "password-reset":
		if err := m.requireRoot(); err != nil {
			return err
		}
		rest, stdin := extractFlags(args[1:], "--stdin")
		if !stdin || len(rest) > 1 {
			return fmt.Errorf("использование: netos password-reset [пользователь] --stdin")
		}
		username := ""
		if len(rest) == 1 {
			username = rest[0]
		}
		return m.resetPasswordFromStdin(username)
	case "update", "reinstall":
		if err := m.requireRoot(); err != nil {
			return err
		}
		rest, force := extractFlags(args[1:], "--force", "-f")
		rest, backup := extractFlags(rest, "--backup")
		version, err := positionalVersion(rest)
		if err != nil {
			return err
		}
		// reinstall разворачивает версию заново по определению: за этой
		// командой приходят, когда установка развалилась, и отказ «у вас уже
		// последняя» был бы ровно тем, чего от неё не ждут.
		return m.install(ctx, version, force || args[0] == "reinstall", backup)
	case "reset":
		if err := m.requireRoot(); err != nil {
			return err
		}
		if err := onlyFlags(args[1:], "--yes", "-y", "--backup", "--no-backup"); err != nil {
			return err
		}
		if contains(args[1:], "--backup") && contains(args[1:], "--no-backup") {
			return fmt.Errorf("--backup и --no-backup исключают друг друга")
		}
		return m.reset(ctx,
			contains(args[1:], "--yes") || contains(args[1:], "-y"),
			contains(args[1:], "--backup"), contains(args[1:], "--no-backup"))
	case "restore":
		if err := m.requireRoot(); err != nil {
			return err
		}
		rest, yes := extractFlags(args[1:], "--yes", "-y")
		if len(rest) > 1 {
			return fmt.Errorf("ожидался не более чем один файл резервной копии")
		}
		choice := ""
		if len(rest) == 1 {
			choice = rest[0]
			if strings.HasPrefix(choice, "-") {
				return fmt.Errorf("неизвестный параметр %q", choice)
			}
		}
		return m.restore(ctx, choice, yes)
	case "completion":
		shell := "bash"
		if len(args) == 2 {
			shell = args[1]
		} else if len(args) > 2 {
			return fmt.Errorf("использование: netos completion [bash]")
		}
		if shell != "bash" {
			return fmt.Errorf("дополнение поддерживается только для bash")
		}
		fmt.Fprint(m.Out, bashCompletion())
		return nil
	case "internal-uninstall":
		if err := onlyFlags(args[1:], "--keep-data", "--backup", "--no-backup"); err != nil {
			return err
		}
		if contains(args[1:], "--backup") == contains(args[1:], "--no-backup") {
			return fmt.Errorf("требуется ровно один выбор резервной копии")
		}
		return m.uninstallRun(ctx, contains(args[1:], "--keep-data"), contains(args[1:], "--backup"))
	case "uninstall":
		if err := m.requireRoot(); err != nil {
			return err
		}
		if err := onlyFlags(args[1:], "--yes", "-y", "--keep-data", "--backup", "--no-backup"); err != nil {
			return err
		}
		if contains(args[1:], "--backup") && contains(args[1:], "--no-backup") {
			return fmt.Errorf("--backup и --no-backup исключают друг друга")
		}
		return m.uninstall(ctx,
			contains(args[1:], "--yes") || contains(args[1:], "-y"),
			contains(args[1:], "--keep-data"), contains(args[1:], "--backup"), contains(args[1:], "--no-backup"))
	default:
		return fmt.Errorf("неизвестная команда %q; используйте netos help", args[0])
	}
}

// activatePanelRevision performs the only safe transition for settings used by
// the listening socket itself. The old daemon cannot rebind its own HTTP
// listener while serving the request, so a transient systemd unit activates
// the prepared revision, restarts netosd and waits for the daemon's post-Apply
// ready marker. A failed start restores the previous active revision and
// restarts once more instead of leaving the router in Restart=always loop.
func (m *Manager) activatePanelRevision(ctx context.Context, targetID, previousID int64) error {
	st, err := store.Open(m.sys(m.Database))
	if err != nil {
		return fmt.Errorf("открытие базы конфигурации: %w", err)
	}
	defer st.Close()

	target, err := st.Revision(targetID)
	if err != nil {
		return fmt.Errorf("целевая ревизия: %w", err)
	}
	previous, err := st.Revision(previousID)
	if err != nil {
		return fmt.Errorf("предыдущая ревизия: %w", err)
	}
	if target.State != store.StateApplying {
		return fmt.Errorf("целевая ревизия %d находится в состоянии %s, ожидалось applying", targetID, target.State)
	}
	if previous.State != store.StateActive {
		return fmt.Errorf("предыдущая ревизия %d находится в состоянии %s, ожидалось active", previousID, previous.State)
	}

	if err := st.MarkActive(targetID); err != nil {
		return fmt.Errorf("активация ревизии панели: %w", err)
	}
	activationErr := m.restartAndWaitReady(ctx, targetID, panelReadyAttempts(target.Config))
	if activationErr == nil {
		return nil
	}

	if err := st.RollbackActive(targetID, previousID); err != nil {
		return fmt.Errorf("новая панель не запустилась (%v), не удалось вернуть ревизию %d: %w", activationErr, previousID, err)
	}
	if err := m.restartAndWaitReady(ctx, previousID, panelReadyAttempts(previous.Config)); err != nil {
		return fmt.Errorf("новая панель не запустилась (%v); предыдущая ревизия возвращена, но её запуск также не подтверждён: %w", activationErr, err)
	}
	return fmt.Errorf("новая панель не запустилась, предыдущая ревизия восстановлена: %w", activationErr)
}

func panelReadyAttempts(cfg *config.Config) int {
	if cfg != nil && cfg.System.Panel.TLS.Mode == "acme" {
		return 360
	}
	return 60
}

func (m *Manager) restartAndWaitReady(ctx context.Context, revisionID int64, attempts int) error {
	// A marker left by the daemon that is about to be stopped proves nothing
	// about the new process. This matters especially during rollback, where the
	// expected revision ID is the same one that was ready before the transition.
	if err := os.Remove(m.sys(m.ReadyFile)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("удаление устаревшего маркера готовности: %w", err)
	}
	if err := m.run(ctx, "systemctl", "restart", "netosd"); err != nil {
		return err
	}
	want := strconv.FormatInt(revisionID, 10)
	for attempt := 0; attempt < attempts; attempt++ {
		if data, err := os.ReadFile(m.sys(m.ReadyFile)); err == nil && strings.TrimSpace(string(data)) == want {
			return nil
		}
		state, _ := m.Output(ctx, "systemctl", "is-active", "netosd")
		if state = strings.TrimSpace(state); state == "inactive" || state == "failed" {
			return fmt.Errorf("netosd перешёл в состояние %s до готовности ревизии %d", state, revisionID)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			m.Sleep(time.Second)
		}
	}
	return fmt.Errorf("netosd не подтвердил готовность ревизии %d за %d секунд", revisionID, attempts)
}

func (m *Manager) help() {
	fmt.Fprintln(m.Out, `netOS — управление роутером

Использование:
  netos status                 живая сводка роутера (при отказе — состояние службы)
  netos logs [-f|--follow]     журнал действий как в панели
  netos logs --system [-f]    технический журнал службы
  netos update [версия] [-f|--force] [--backup]
                               обновить до latest или указанной версии;
                               без --force ничего не делает, если версия та же
                               для перехода между несравнимыми версиями нужен --force
  netos reinstall [версия]     развернуть версию заново, даже если она уже стоит
  netos reset [--backup|--no-backup] [-y|--yes]
                               сбросить настройки и пользователей к заводским
  netos backup                 создать резервную копию
  netos password-reset [user] --stdin
                               задать пароль из stdin и отозвать его сессии
  netos restore [файл] [-y|--yes]
                               восстановить из резервной копии; без файла
                               покажет список и спросит, какую брать
  netos uninstall [--keep-data] [--backup|--no-backup] [-y|--yes]
                               удалить netOS; перед удалением данных спросить о копии
                               с --yes выбор копии нужно указать явно
  netos start|stop|restart     управление службой
  netos plan                   что netOS изменит в живой системе, если применить
                               конфигурацию прямо сейчас
  netos apply [--user <логин>]  применить черновик; при нескольких указать владельца
  netos confirm                подтвердить изменения, ожидающие подтверждения
  netos render <артефакт>      вывести сгенерированный конфиг:
                               `+strings.Join(renderableArtifacts, ", ")+`
  netos render --list          вывести машинно-читаемый список артефактов
  netos completion [bash]      скрипт дополнения команд для оболочки
  netos version                версия netOS

update и reinstall сохраняют конфигурацию, пользователей и сертификаты.`)
}

// bashCompletion — скрипт дополнения. Держим его здесь, а не отдельным файлом
// в репозитории: список команд и артефактов задан рядом, и разъехаться им
// труднее. Установщик кладёт вывод в /etc/bash_completion.d/netos.
const bashCompletionTemplate = `# Дополнение команд netos. Сгенерировано: netos completion bash
_netos() {
    local cur cmd
    cur="${COMP_WORDS[COMP_CWORD]}"
    cmd="${COMP_WORDS[1]}"

    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=($(compgen -W "status logs start stop restart plan apply confirm render backup password-reset restore update reinstall reset uninstall completion version help" -- "$cur"))
        return
    fi

    case "$cmd" in
        apply)
            COMPREPLY=()
            if [ "$COMP_CWORD" -eq 2 ]; then
                COMPREPLY=($(compgen -W "--user" -- "$cur"))
            fi
            ;;
        render)
            COMPREPLY=($(compgen -W "{{ARTIFACTS}}" -- "$cur"))
            ;;
        logs)
            COMPREPLY=($(compgen -W "-f --follow --system" -- "$cur"))
            ;;
        update|reinstall)
            COMPREPLY=($(compgen -W "latest -f --force" -- "$cur"))
            ;;
        reset)
            COMPREPLY=($(compgen -W "-y --yes --backup --no-backup" -- "$cur"))
            ;;
        uninstall)
            COMPREPLY=($(compgen -W "-y --yes --keep-data --backup --no-backup" -- "$cur"))
            ;;
        restore)
            # Резервные копии видны только root, и у остальных список будет
            # пуст — это честнее, чем показывать несуществующие имена.
            COMPREPLY=($(compgen -W "-y --yes $(ls /var/backups/netos/*.tar.gz 2>/dev/null)" -- "$cur"))
            ;;
        password-reset)
            COMPREPLY=($(compgen -W "--stdin" -- "$cur"))
            ;;
        completion)
            COMPREPLY=($(compgen -W "bash" -- "$cur"))
            ;;
        *)
            COMPREPLY=()
            ;;
    esac
}
complete -F _netos netos
`

func bashCompletion() string {
	return strings.Replace(bashCompletionTemplate, "{{ARTIFACTS}}", strings.Join(renderableArtifacts, " "), 1)
}

func (m *Manager) resetPasswordFromStdin(username string) error {
	if len(username) > 64 || strings.TrimSpace(username) != username ||
		strings.IndexFunc(username, unicode.IsControl) >= 0 {
		return fmt.Errorf("некорректное имя пользователя")
	}
	line, err := m.reader().ReadString('\n')
	if err != nil && err != io.EOF {
		return fmt.Errorf("чтение пароля: %w", err)
	}
	password := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(password) < api.MinPasswordBytes || len(password) > api.MaxPasswordBytes || strings.IndexByte(password, 0) >= 0 {
		return fmt.Errorf("пароль должен содержать от %d до %d байт без NUL", api.MinPasswordBytes, api.MaxPasswordBytes)
	}
	hash, err := api.HashPassword(password)
	if err != nil {
		return fmt.Errorf("хеширование пароля: %w", err)
	}
	st, err := store.Open(m.sys(m.Database))
	if err != nil {
		return err
	}
	defer st.Close()
	if username == "" {
		username, err = st.SingleUsername()
		if err != nil {
			return err
		}
	}
	_, err = st.ResetPasswordByRoot(username, hash)
	if err != nil {
		return err
	}
	fmt.Fprintf(m.Out, "Пароль пользователя %s изменён; активные сессии отозваны.\n", username)
	return nil
}

func (m *Manager) install(ctx context.Context, version string, force bool, backup ...bool) error {
	fromSource := os.Getenv("NETOS_FROM_SOURCE") == "1"
	resolvedVersion := version
	if resolvedVersion == "" || resolvedVersion == "latest" {
		resolvedVersion = m.latestVersion(ctx)
		if resolvedVersion == "" {
			return fmt.Errorf("не удалось определить тег последнего релиза; повторите позже или укажите версию явно")
		}
	}
	cmp, known := releaseversion.Compare(resolvedVersion, m.Version)
	if known && cmp < 0 {
		return fmt.Errorf("установка старой версии доступна только после удаления netOS")
	}
	name := resolvedVersion

	// Обновление до версии, которая уже стоит, — это несколько минут загрузки,
	// перезапуск службы и разрыв связности ради нулевого результата. Проверяем
	// заранее, пока не начались загрузка и остановка службы.
	if !force && m.Version != "" && m.Version != "dev" {
		target := resolvedVersion
		if target != "" && sameVersion(target, m.Version) {
			fmt.Fprintf(m.Out, "netOS %s — это уже установленная версия, обновлять нечего.\n",
				displayVersion(m.Version))
			fmt.Fprintln(m.Out, "Развернуть её заново: netos update --force (или netos reinstall).")
			return nil
		}
	}
	if !force && !known {
		return fmt.Errorf("невозможно сравнить установленную версию %q с %q; для установки укажите --force", m.Version, resolvedVersion)
	}

	// Наличие релиза проверяется до всего остального. Иначе первым, что видит
	// администратор, оказывается отказ curl на скачивании установщика с
	// несуществующего тега — код возврата вместо внятной причины.
	//
	// Сборка из исходников тянет весь Go и компилирует встроенный SQLite. На
	// роутере это десятки минут, а при гигабайте памяти — уход в своп до
	// полной неотзывчивости машины. Уводить туда обновление самовольно нельзя:
	// администратор просил обновиться, а не запускать сборочный конвейер на
	// работающем роутере. Поэтому отсутствие релиза — отказ с объяснением, а
	// сборка включается явно.
	if headers, err := m.Output(ctx, "curl", "-4", "-fsSIL", "--retry", "2", releaseURL(resolvedVersion)); err != nil {
		status := ""
		for _, line := range strings.Split(headers, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasPrefix(fields[0], "HTTP/") {
				status = fields[1]
			}
		}
		if status != "404" {
			return fmt.Errorf("не удалось проверить доступность релиза %s: %w", name, err)
		}
		if !fromSource {
			return fmt.Errorf("готового релиза %s нет. Укажите существующую версию "+
				"или соберите из исходников явно: NETOS_FROM_SOURCE=1 netos update", name)
		}
		fmt.Fprintln(m.Out, "Готового релиза для этой версии нет — собираю из исходников.")
	}

	tmp, err := os.CreateTemp("", "netos-install-*.sh")
	if err != nil {
		return err
	}
	path := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(path)

	fmt.Fprintln(m.Out, "Загружаю установщик netOS…")
	if err := m.run(ctx, "curl", "-4", "-fsSL", "--retry", "3", "-o", path, installerURL(resolvedVersion)); err != nil {
		return fmt.Errorf("не удалось загрузить установщик версии %s: %w", name, err)
	}

	if len(backup) > 0 && backup[0] {
		if err := m.backupNow(ctx); err != nil {
			return fmt.Errorf("копия перед обновлением: %w", err)
		}
	}

	packages := system.Packages{OwnershipDir: m.sys(system.PackageOwnershipDir), R: componentRestoreRunner{m}}
	if err := packages.RecoverPackageCapture(ctx); err != nil {
		return fmt.Errorf("учёт пакетов перед установкой: %w", err)
	}

	var env []string
	env = append(env, "NETOS_VERSION="+resolvedVersion)
	if fromSource {
		env = append(env, "NETOS_FROM_SOURCE=1")
	}
	return m.runEnv(ctx, env, "bash", path)
}

// latestVersion узнаёт тег последнего релиза по редиректу releases/latest.
//
// Через редирект, а не через api.github.com: у API есть лимит на анонимные
// запросы, и на роутере за общим NAT он вполне достижим — обновление начало бы
// молча считать, что версия устарела. Пустая строка означает «выяснить не
// удалось»: в этом случае установщик не запускается.
func (m *Manager) latestVersion(ctx context.Context) string {
	out, err := m.Output(ctx, "curl", "-4", "-fsSLI", "-o", "/dev/null",
		"-w", "%{url_effective}", "--retry", "2",
		fmt.Sprintf("https://github.com/%s/releases/latest", installerRepo))
	if err != nil {
		return ""
	}
	url := strings.TrimSpace(out)
	i := strings.LastIndex(url, "/tag/")
	if i < 0 {
		return ""
	}
	tag := url[i+len("/tag/"):]
	if !validVersion(tag) {
		return ""
	}
	return tag
}

// sameVersion сравнивает теги, не придираясь к ведущей v: релиз может быть
// помечен «v0.06», а в бинарник через ldflags попасть «0.06».
func sameVersion(a, b string) bool {
	return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v")
}

func releaseURL(version string) string {
	if version == "" || version == "latest" {
		return fmt.Sprintf("https://github.com/NymVetamin/netOS/releases/latest/download/netosd-linux-%s", runtime.GOARCH)
	}
	return fmt.Sprintf("https://github.com/NymVetamin/netOS/releases/download/%s/netosd-linux-%s", version, runtime.GOARCH)
}

// reset возвращает netOS к заводскому состоянию.
//
// withBackup и noBackup — это три разных ответа администратора, а не булев
// флаг: «сделай копию», «не делай» и «я не сказал». В последнем случае
// спрашиваем: копия занимает место и время, а решение принимает владелец
// машины.
func (m *Manager) reset(ctx context.Context, yes, withBackup, noBackup bool) error {
	if !yes && !m.confirm("Сброс удалит все настройки, историю и пользователей. Продолжить?") {
		fmt.Fprintln(m.Out, "Отменено.")
		return nil
	}

	makeBackup := true
	switch {
	case noBackup:
		makeBackup = false
	case withBackup:
		makeBackup = true
	case !yes:
		makeBackup = m.confirm("Сделать резервную копию перед сбросом?")
	}
	uplink, err := m.captureManagementUplink(ctx, "сбросом")
	if err != nil {
		return err
	}

	if err := m.stopDaemon(ctx); err != nil {
		return err
	}
	backup := ""
	if makeBackup {
		path, err := m.backup(ctx, "reset")
		if err != nil {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return err
		}
		backup = path
	}
	// Сброс обязан убрать не только данные, но и уже применённое состояние.
	// После удаления БД новый демон больше не знает имён старых каналов,
	// VPN-серверов и интерфейсов и потому сам удалить их уже не сможет.
	if err := m.removeComponentUnits(ctx); err != nil {
		_ = m.run(ctx, "systemctl", "start", "netosd")
		return err
	}
	if err := m.clearNetOSFirewall(ctx); err != nil {
		_ = m.run(ctx, "systemctl", "start", "netosd")
		return err
	}
	// Локальный DNS сейчас уже остановлен, а его резервное состояние исчезнет
	// вместе с StateDir. Вернуть системный resolv.conf нужно до удаления данных,
	// иначе заводской запуск и последующее restore не смогут скачать компоненты.
	if resolvedWanted, err := services.RestoreSystemResolverFiles(m.Root); err != nil {
		_ = m.run(ctx, "systemctl", "start", "netosd")
		return fmt.Errorf("восстановление системного резолвера: %w", err)
	} else if resolvedWanted {
		m.quiet(ctx, "systemctl", "enable", "--now", "systemd-resolved.service")
	}
	if len(uplink.route) != 0 {
		if err := m.protectManagementUplink(ctx, uplink); err != nil {
			return m.recoverReset(fmt.Errorf("сохранение аплинка перед сбросом: %w", err))
		}
	}
	m.bestEffort(ctx, "ip", "-4", "route", "flush", "table", "all", "proto", "201")
	if err := m.removeOwnedMultiWAN(ctx); err != nil {
		return m.recoverReset(err)
	}
	m.removePolicyRules(ctx)
	m.removeOwnedPolicySets(ctx)
	if err := m.removeOwnedQoS(ctx); err != nil {
		return m.recoverReset(err)
	}
	if err := m.removeOwnedAddressesExcept(ctx, uplink.device, uplink.address, nil); err != nil {
		return m.recoverReset(err)
	}
	if err := m.removeCompetingDefaultRoutes(ctx, uplink); err != nil {
		return m.recoverReset(err)
	}
	m.removeVirtualInterfaces(ctx)
	for _, path := range []string{
		m.sys("/etc/network/interfaces.d/netos.conf"),
		m.sys("/etc/systemd/networkd.conf.d/99-netos.conf"),
		m.sys("/etc/systemd/system/systemd-networkd-wait-online.service.d/99-netos.conf"),
		m.sys("/etc/NetworkManager/conf.d/99-netos.conf"),
		m.sys("/etc/sysctl.d/99-netos.conf"),
		m.sys("/etc/sysctl.d/99-netos-ipv6.conf"),
		m.sys("/etc/systemd/timesyncd.conf.d/90-netos.conf"),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return fmt.Errorf("удаление %s: %w", path, err)
		}
	}
	// Без профиля даже до первого Apply networkd успевает выбрать
	// дистрибутивный DHCP и снять адрес текущего SSH-соединения.
	uplinkProfile := m.sys("/etc/systemd/network/05-netos-" + uplink.device + ".network")
	for _, pattern := range []string{
		m.sys("/etc/systemd/network/05-netos-*"),
		m.sys("/etc/systemd/system/netos-*.service.d"),
	} {
		matches, _ := filepath.Glob(pattern)
		for _, path := range matches {
			if uplink.device != "" && path == uplinkProfile {
				if _, err := system.WriteFileAtomicIfChanged(path, netconf.ResetUplinkProfile(uplink.device), 0o644); err != nil {
					return m.recoverReset(fmt.Errorf("сохранение профиля аплинка при сбросе: %w", err))
				}
				continue
			}
			if err := os.RemoveAll(path); err != nil {
				_ = m.run(ctx, "systemctl", "start", "netosd")
				return fmt.Errorf("удаление %s: %w", path, err)
			}
		}
	}
	m.bestEffort(ctx, "systemctl", "daemon-reload")
	for _, path := range []string{m.StateDir, m.ConfigDir, m.LogDir} {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("удаление %s: %w", path, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(m.StateDir, "generated"), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(m.ConfigDir, "tls"), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(m.LogDir, 0o755); err != nil {
		return err
	}
	if err := m.run(ctx, "systemctl", "enable", "--now", "netosd"); err != nil {
		if backup != "" {
			return fmt.Errorf("запуск после сброса: %w; резервная копия: %s", err, backup)
		}
		return fmt.Errorf("запуск после сброса: %w", err)
	}
	if err := m.printCredentials(ctx); err != nil {
		return fmt.Errorf("сброс выполнен, но новые данные входа не выданы: %w", err)
	}
	fmt.Fprintln(m.Out, "netOS сброшен.")
	if backup != "" {
		fmt.Fprintf(m.Out, "Резервная копия: %s\n", backup)
	}
	return nil
}

// Ownership and the old database still exist at this point. A fresh daemon
// startup reconciles the services and addresses removed by the failed reset.
func (m *Manager) recoverReset(cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := m.run(ctx, "systemctl", "start", "netosd"); err != nil {
		return fmt.Errorf("%v; запуск после неудачного сброса: %w", cause, err)
	}
	return cause
}

// printCredentials waits for the first login credentials, displays them, and
// removes the plaintext file only after successful output.
func (m *Manager) printCredentials(ctx context.Context) error {
	credentials := filepath.Join(m.StateDir, "initial-credentials")
	// Файл появляется не сразу: демон сначала применяет всю конфигурацию и
	// только потом заводит учётную запись.
	// Match the installer's startup budget: package cleanup and a fresh Apply
	// can exceed 40 seconds on the smallest supported machines.
	for i := 0; i < 720; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if info, err := os.Stat(credentials); err == nil && info.Size() > 0 {
			break
		} else if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("проверка начальных учётных данных: %w", err)
		}
		m.Sleep(500 * time.Millisecond)
	}
	data, err := os.ReadFile(credentials)
	if err != nil {
		return fmt.Errorf("чтение начальных учётных данных после ожидания: %w; проверьте: netos logs -f", err)
	}
	if len(data) == 0 {
		return fmt.Errorf("новые данные входа не созданы за 360 секунд; проверьте: netos logs -f")
	}
	var output strings.Builder
	output.WriteString("\nДанные для входа:\n\n")
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		output.WriteString("  " + line + "\n")
	}
	output.WriteString("\n")
	if _, err := io.WriteString(m.Out, output.String()); err != nil {
		return fmt.Errorf("вывод новых данных входа: %w", err)
	}
	if err := os.Remove(credentials); err != nil {
		return fmt.Errorf("удаление прочитанных начальных учётных данных: %w", err)
	}
	return nil
}

// backupEntry — резервная копия, найденная в каталоге.
type backupEntry struct {
	path     string
	name     string
	size     int64
	when     time.Time
	stamp    string
	series   string
	sequence string
}

var backupFilename = regexp.MustCompile(`^netos-(.+)-([0-9]{8}-[0-9]{6})(?:-([1-9][0-9]*))?\.tar\.gz$`)

// listBackups перечисляет копии, новыми вперёд.
func (m *Manager) listBackups() ([]backupEntry, error) {
	paths, err := filepath.Glob(filepath.Join(m.BackupDir, "netos-*.tar.gz"))
	if err != nil {
		return nil, err
	}
	entries := make([]backupEntry, 0, len(paths))
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		entry := backupEntry{
			path: path, name: filepath.Base(path),
			size: info.Size(), when: info.ModTime(),
		}
		if parts := backupFilename.FindStringSubmatch(entry.name); parts != nil {
			entry.series, entry.stamp, entry.sequence = parts[1], parts[2], parts[3]
		}
		entries = append(entries, entry)
	}
	// При равном mtime номер упорядочивает копии только внутри одной серии.
	sort.Slice(entries, func(i, j int) bool {
		a, b := &entries[i], &entries[j]
		if !a.when.Equal(b.when) {
			return a.when.After(b.when)
		}
		if a.stamp != b.stamp {
			return a.stamp > b.stamp
		}
		if a.series != b.series {
			return a.series > b.series
		}
		if len(a.sequence) != len(b.sequence) {
			return len(a.sequence) > len(b.sequence)
		}
		if a.sequence != b.sequence {
			return a.sequence > b.sequence
		}
		return a.name > b.name
	})
	return entries, nil
}

// restore возвращает состояние из резервной копии.
//
// Копия — это /var/lib/netos, /etc/netos и /var/log/netos целиком: конфигурация,
// история ревизий, учётные записи и сертификат панели. Живая система приводится
// в соответствие обычным путём — восстановленную конфигурацию применяет netosd
// при запуске.
func (m *Manager) restore(ctx context.Context, choice string, yes bool) error {
	var selected string
	if choice != "" {
		// Принимаем и полный путь, и одно имя файла: в списке видно имя, и
		// набирать каталог целиком незачем.
		selected = choice
		if !strings.ContainsRune(choice, filepath.Separator) {
			selected = filepath.Join(m.BackupDir, choice)
		}
		if _, err := os.Stat(selected); err != nil {
			return fmt.Errorf("резервная копия %s не найдена", choice)
		}
	} else {
		entries, err := m.listBackups()
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return fmt.Errorf("в %s нет ни одной резервной копии", m.BackupDir)
		}
		fmt.Fprintf(m.Out, "Резервные копии в %s:\n\n", m.BackupDir)
		for i, e := range entries {
			fmt.Fprintf(m.Out, "  %2d) %s   %s, %s\n",
				i+1, e.when.Format("2006-01-02 15:04"), e.name, humanSize(e.size))
		}
		fmt.Fprintln(m.Out)
		if yes {
			// Выбирать за администратора можно только очевидное.
			selected = entries[0].path
			fmt.Fprintf(m.Out, "Беру самую свежую: %s\n", entries[0].name)
		} else {
			fmt.Fprintf(m.Out, "Какую восстановить? [1-%d, пусто — отмена] ", len(entries))
			line, _ := m.reader().ReadString('\n')
			line = strings.TrimSpace(line)
			if line == "" {
				fmt.Fprintln(m.Out, "Отменено.")
				return nil
			}
			n, err := strconv.Atoi(line)
			if err != nil || n < 1 || n > len(entries) {
				return fmt.Errorf("нет копии с номером %q", line)
			}
			selected = entries[n-1].path
		}
	}
	// Выбранный файл может лежать в каталоге, который restore очищает, и быть
	// доступным на запись другим. Проверяется и распаковывается закрытая копия.
	archive, cleanup, err := m.privateArchive(selected)
	if err != nil {
		return fmt.Errorf("подготовка резервной копии: %w", err)
	}
	defer cleanup()
	if err := validateBackupContents(archive); err != nil {
		return fmt.Errorf("небезопасная или повреждённая резервная копия: %w", err)
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("перемотка резервной копии: %w", err)
	}

	if !yes && !m.confirm(fmt.Sprintf(
		"Текущая конфигурация, история и учётные записи будут заменены содержимым %s. Продолжить?",
		filepath.Base(selected))) {
		fmt.Fprintln(m.Out, "Отменено.")
		return nil
	}
	uplink, err := m.captureManagementUplink(ctx, "восстановлением")
	if err != nil {
		return err
	}

	if err := m.stopDaemon(ctx); err != nil {
		return err
	}

	// Состояние до восстановления сохраняется всегда и без вопросов:
	// администратор согласился его заменить, а вернуться к нему после неудачного
	// восстановления будет неоткуда.
	safety, err := m.backup(ctx, "before-restore")
	if err != nil {
		if startErr := m.run(ctx, "systemctl", "start", "netosd"); startErr != nil {
			return fmt.Errorf("%w; повторный запуск netosd после отмены восстановления: %w", err, startErr)
		}
		return err
	}
	if err := m.protectManagementUplink(ctx, uplink); err != nil {
		if startErr := m.run(ctx, "systemctl", "start", "netosd"); startErr != nil {
			return fmt.Errorf("сохранение management uplink перед восстановлением: %w; повторный запуск netosd после отмены восстановления: %w", err, startErr)
		}
		return fmt.Errorf("сохранение management uplink перед восстановлением: %w", err)
	}
	// Restore may need to install components before its selected DNS daemon
	// exists. Restore the captured system resolver before stopping that daemon;
	// the normal DNS stage will take ownership again after it is ready.
	if err := m.prepareRestoreResolver(ctx); err != nil {
		return m.rollbackRestore(ctx, safety, err, uplink)
	}

	// Сначала снимаем живое состояние текущей конфигурации, пока её журналы
	// ownership ещё доступны. После удаления StateDir новый демон увидит только
	// восстановленную конфигурацию и уже не сможет отличить оставшиеся от
	// текущей установки hostapd/WireGuard/QoS-объекты от чужих.
	if err := m.removeComponentUnits(ctx); err != nil {
		return m.rollbackRestore(ctx, safety, err, uplink)
	}
	if err := m.clearNetOSFirewall(ctx); err != nil {
		return m.rollbackRestore(ctx, safety, err, uplink)
	}
	m.bestEffort(ctx, "ip", "-4", "route", "flush", "table", "all", "proto", "201")
	m.bestEffort(ctx, "ip", "-6", "route", "flush", "table", "all", "proto", "201")
	if err := m.removeOwnedMultiWAN(ctx); err != nil {
		return m.rollbackRestore(ctx, safety, err, uplink)
	}
	m.removePolicyRules(ctx)
	m.removeOwnedPolicySets(ctx)
	if err := m.removeOwnedQoS(ctx); err != nil {
		return m.rollbackRestore(ctx, safety, err, uplink)
	}
	if err := m.removeOwnedAddressesExcept(ctx, uplink.device, uplink.address, nil); err != nil {
		return m.rollbackRestore(ctx, safety, err, uplink)
	}
	m.removeVirtualInterfaces(ctx)

	// Каталоги очищаются перед распаковкой: tar кладёт файлы поверх, и без
	// уборки в восстановленной установке остались бы сегменты, правила и
	// пользователи, которых в копии нет.
	for _, path := range []string{m.StateDir, m.ConfigDir, m.LogDir} {
		if err := os.RemoveAll(path); err != nil {
			return m.rollbackRestore(ctx, safety, fmt.Errorf("очистка %s: %w", path, err), uplink)
		}
	}
	if err := m.extractArchive(ctx, archive); err != nil {
		return m.rollbackRestore(ctx, safety, fmt.Errorf("распаковка %s: %w", selected, err), uplink)
	}

	// Старый маркер принадлежит предыдущему процессу. Новый демон создаст его
	// только после успешного Engine.Apply восстановленной ревизии.
	_ = os.Remove(m.sys(m.ReadyFile))
	if err := m.run(ctx, "systemctl", "start", "netosd"); err != nil {
		return m.rollbackRestore(ctx, safety, fmt.Errorf("запуск после восстановления: %w", err), uplink)
	}
	if err := m.waitRuntimeReady(ctx, 240); err != nil {
		return m.rollbackRestore(ctx, safety, fmt.Errorf("ожидание применения после восстановления: %w", err), uplink)
	}
	if err := m.RecordRestoreAudit(selected); err != nil {
		return fmt.Errorf("restore completed, but its audit record was not saved: %w", err)
	}
	fmt.Fprintf(m.Out, "Восстановлено из %s\n", filepath.Base(selected))
	fmt.Fprintf(m.Out, "Состояние до восстановления сохранено: %s\n", safety)
	fmt.Fprintln(m.Out, "Конфигурация из копии применена при запуске службы: netos status")
	return nil
}

// privateArchive копирует архив в закрытый файл рядом с резервными копиями.
func (m *Manager) privateArchive(selected string) (*os.File, func(), error) {
	source, err := os.Open(selected)
	if err != nil {
		return nil, nil, err
	}
	defer source.Close()
	if err := os.MkdirAll(m.BackupDir, 0o700); err != nil {
		return nil, nil, err
	}
	private, err := os.CreateTemp(m.BackupDir, ".restore-*.tmp")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() {
		_ = private.Close()
		_ = os.Remove(private.Name())
	}
	// Без имени копия исчезнет, даже если процесс прервут.
	_ = os.Remove(private.Name())
	n, err := io.Copy(private, io.LimitReader(source, maxBackupBytes+1))
	if err == nil && n > maxBackupBytes {
		err = errBackupBytes
	}
	if err == nil {
		_, err = private.Seek(0, io.SeekStart)
	}
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return private, cleanup, nil
}

// extractArchive не доверяет владельцам и правам из архива: всё достаётся root
// и закрыто от остальных, кроме входа в /etc/netos и в каталог журнала, который
// dnsmasq переоткрывает под своим пользователем.
func (m *Manager) extractArchive(ctx context.Context, archive *os.File) error {
	restoreUmask := privateUmask()
	err := m.Run(ctx, command{name: "tar", args: []string{"-C", string(filepath.Separator), "-xzf", "-", "--no-same-owner", "--no-same-permissions"}, stdinFile: archive})
	restoreUmask()
	if err != nil {
		return err
	}
	for dir, mode := range map[string]os.FileMode{m.StateDir: 0o700, m.ConfigDir: 0o755, m.LogDir: 0o755} {
		if err := os.Chmod(dir, mode); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	// smbd requires exactly 0755 here, even under a private state directory.
	lockDir := filepath.Join(m.StateDir, "generated", "samba", "msg.lock")
	info, err := os.Lstat(lockDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s: ожидался каталог блокировок Samba", lockDir)
	}
	return os.Chmod(lockDir, 0o755)
}

func (m *Manager) rollbackRestore(_ context.Context, safety string, cause error, uplink managementUplink) error {
	rollbackCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := m.stopDaemon(rollbackCtx); err != nil {
		return fmt.Errorf("%v; остановка перед rollback: %w", cause, err)
	}
	if err := m.prepareRestoreResolver(rollbackCtx); err != nil {
		return fmt.Errorf("%v; резолвер перед rollback: %w", cause, err)
	}
	// Keep the failed attempt's ownership until its live objects are gone.
	if err := m.removeComponentUnits(rollbackCtx); err != nil {
		return fmt.Errorf("%v; очистка компонентов перед rollback: %w", cause, err)
	}
	if err := m.clearNetOSFirewall(rollbackCtx); err != nil {
		return fmt.Errorf("%v; очистка firewall перед rollback: %w", cause, err)
	}
	if err := m.removeOwnedQoS(rollbackCtx); err != nil {
		return fmt.Errorf("%v; очистка QoS перед rollback: %w", cause, err)
	}
	if err := m.protectManagementUplink(rollbackCtx, uplink); err != nil {
		return fmt.Errorf("%v; сохранение management uplink перед rollback: %w", cause, err)
	}
	if err := m.removeOwnedAddressesExcept(rollbackCtx, uplink.device, uplink.address, nil); err != nil {
		return fmt.Errorf("%v; очистка адресов перед rollback: %w", cause, err)
	}
	m.removeOwnedPolicySets(rollbackCtx)
	if err := m.removeOwnedMultiWAN(rollbackCtx); err != nil {
		return fmt.Errorf("%v; очистка Multi-WAN перед rollback: %w", cause, err)
	}
	m.removePolicyRules(rollbackCtx)
	m.bestEffort(rollbackCtx, "ip", "-4", "route", "flush", "table", "all", "proto", "201")
	m.bestEffort(rollbackCtx, "ip", "-6", "route", "flush", "table", "all", "proto", "201")
	m.removeVirtualInterfaces(rollbackCtx)
	for _, target := range []string{m.StateDir, m.ConfigDir, m.LogDir} {
		if err := os.RemoveAll(target); err != nil {
			return fmt.Errorf("%v; rollback из %s не удался при очистке %s: %w", cause, safety, target, err)
		}
	}
	if err := m.run(rollbackCtx, "tar", "-C", string(filepath.Separator), "-xzf", safety); err != nil {
		return fmt.Errorf("%v; rollback из %s не распакован: %w", cause, safety, err)
	}
	_ = os.Remove(m.sys(m.ReadyFile))
	if err := m.run(rollbackCtx, "systemctl", "start", "netosd"); err != nil {
		return fmt.Errorf("%v; rollback из %s распакован, но netosd не запущен: %w", cause, safety, err)
	}
	if err := m.waitRuntimeReady(rollbackCtx, 240); err != nil {
		return fmt.Errorf("%v; rollback из %s распакован, но не применён: %w", cause, safety, err)
	}
	return fmt.Errorf("%v; предыдущее состояние автоматически восстановлено из %s", cause, safety)
}

func (m *Manager) waitRuntimeReady(ctx context.Context, attempts int) error {
	for i := 0; ; i++ {
		_, err := os.Stat(m.sys(m.ReadyFile))
		marker := err == nil
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		state, probeErr := m.Output(ctx, "systemctl", "is-active", "netosd")
		if err := ctx.Err(); err != nil {
			return err
		}
		state = strings.TrimSpace(state)
		if marker && state == "active" && probeErr == nil {
			return nil
		}
		if state == "inactive" || state == "failed" || (marker && (state == "unknown" || state == "deactivating")) {
			return fmt.Errorf("netosd перешёл в состояние %s до окончания применения", state)
		}
		if i >= attempts {
			if probeErr != nil {
				return fmt.Errorf("проверка состояния netosd: %w", probeErr)
			}
			return fmt.Errorf("netosd не завершил стартовое применение за %s", time.Duration(attempts)*500*time.Millisecond)
		}
		m.Sleep(500 * time.Millisecond)
	}
}

const (
	maxBackupEntries = 100_000
	maxBackupBytes   = int64(2 << 30)
	runtimeReadyPath = "/run/netosd.ready"
)

var (
	errBackupEntries = errors.New("слишком много файлов")
	errBackupBytes   = errors.New("распакованный объём превышает предел")
)

// validateBackupContents ensures that root extraction cannot escape the three
// directories owned by netOS. Links and special files are intentionally
// rejected: they are unnecessary in a netOS backup and can redirect later tar
// entries to arbitrary paths.
func validateBackupContents(archive io.Reader) error {
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var entries int
	var total int64
	var databaseFound bool
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		entries++
		if entries > maxBackupEntries {
			return errBackupEntries
		}
		name := strings.TrimPrefix(h.Name, "./")
		// GNU tar (которым backup и создаётся) завершает имена каталогов
		// слешем. Для обычных файлов такой суффикс остаётся недопустимым.
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		clean := path.Clean(name)
		if clean == "." || clean != name || path.IsAbs(name) || strings.HasPrefix(clean, "../") || !backupPathAllowed(clean) {
			return fmt.Errorf("недопустимый путь %q", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			if h.Size < 0 || total > maxBackupBytes-h.Size {
				return errBackupBytes
			}
			total += h.Size
			if clean == "var/lib/netos/netos.db" {
				if h.Size == 0 {
					return fmt.Errorf("база данных в резервной копии пуста")
				}
				databaseFound = true
			}
		case tar.TypeDir:
		default:
			return fmt.Errorf("недопустимый тип файла для %q", h.Name)
		}
	}
	// Starting netosd without its database creates a fresh installation. Reject
	// incomplete archives before restore stops services or replaces live state.
	if !databaseFound {
		return fmt.Errorf("резервная копия не содержит базу данных var/lib/netos/netos.db")
	}
	// tar EOF can precede record padding and the gzip checksum. Finish the
	// same stream before publishing the backup or stopping the live daemon.
	tail, err := io.Copy(io.Discard, io.LimitReader(gz, maxBackupBytes+1))
	if err != nil {
		return err
	}
	if tail > maxBackupBytes {
		return fmt.Errorf("слишком большой остаток после конца tar")
	}
	return nil
}

func backupPathAllowed(name string) bool {
	for _, root := range []string{"var/lib/netos", "etc/netos", "var/log/netos"} {
		if name == root || strings.HasPrefix(name, root+"/") {
			return true
		}
	}
	return false
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f МБ", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d КБ", n/(1<<10))
	default:
		return fmt.Sprintf("%d Б", n)
	}
}

// removeComponentUnits останавливает и удаляет каждый сгенерированный юнит
// компонента. Одна маска надёжнее списка: новые подсистемы автоматически
// попадают и в reset, и в uninstall, а сам netosd под неё не подходит.
func (m *Manager) removeComponentUnits(ctx context.Context) error {
	mountUnits, err := samba.OwnedMountUnits(filepath.Join(m.StateDir, "generated"))
	if err != nil {
		return fmt.Errorf("реестр накопителей: %w", err)
	}
	units, _ := filepath.Glob(m.sys("/etc/systemd/system/netos-*.service"))
	for _, unit := range units {
		name := filepath.Base(unit)
		if err := m.run(ctx, "systemctl", "disable", "--no-reload", "--now", name); err != nil {
			return fmt.Errorf("остановка компонента %s: %w", name, err)
		}
		if err := os.Remove(unit); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("удаление unit %s: %w", unit, err)
		}
	}
	if err := vpnservers.RemoveL2TPPreUpHooks(filepath.Join(m.StateDir, "generated"), m.sys("/etc/ppp/ip-pre-up.d")); err != nil {
		return fmt.Errorf("удаление PPP hooks: %w", err)
	}
	// Повреждённый вручную файл не повод обрывать удаление на полпути.
	if err := vpnservers.RemoveL2TPChapSecrets(m.sys("/etc/ppp/chap-secrets")); err != nil {
		fmt.Fprintf(m.Err, "Предупреждение: пароли L2TP не убраны из /etc/ppp/chap-secrets, удалите блоки netos-l2tp-srv вручную: %v\n", err)
	}
	if err := channels.RemoveIKEv2ChannelAppArmor(ctx, m.sys("/etc/apparmor.d"), m.sys("/sys/kernel/security/apparmor/profiles"), m.Output); err != nil {
		return fmt.Errorf("удаление разрешений AppArmor каналов IKEv2: %w", err)
	}
	if err := vpnservers.RemoveIKEv2AppArmor(ctx, m.sys("/etc/apparmor.d"), m.sys("/sys/kernel/security/apparmor/profiles"), m.Output); err != nil {
		return fmt.Errorf("удаление разрешений AppArmor IKEv2: %w", err)
	}
	if err := system.RemoveWireGuardAppArmor(ctx, m.sys("/etc/apparmor.d"), m.sys("/sys/kernel/security/apparmor/profiles"), m.Output); err != nil {
		return fmt.Errorf("удаление разрешений AppArmor WireGuard: %w", err)
	}
	if err := services.RemoveDHCPAppArmor(ctx, m.sys("/etc/apparmor.d"), m.sys("/sys/kernel/security/apparmor/profiles"), m.Output); err != nil {
		return fmt.Errorf("удаление разрешений AppArmor DHCP: %w", err)
	}
	// An automount stop can lazily detach a busy filesystem. Unmount the
	// actual filesystems normally before stopping their automounts.
	if err := samba.UnmountOwnedVolumes(ctx, filepath.Join(m.StateDir, "generated"), m.Output); err != nil {
		return err
	}
	for _, name := range mountUnits {
		unit := m.sys("/etc/systemd/system/" + name)
		if _, err := os.Lstat(unit); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := m.run(ctx, "systemctl", "disable", "--no-reload", "--now", name); err != nil {
			return fmt.Errorf("отключение накопителя: %w", err)
		}
		if err := os.Remove(unit); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

const (
	emptyFilter    = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
	emptyNAT       = "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n"
	emptyMangle    = "*mangle\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n"
	emptyFirewall4 = emptyFilter + emptyNAT + emptyMangle
	emptyFirewall6 = emptyFilter
)

func (m *Manager) clearNetOSFirewall(ctx context.Context) error {
	if err := monitor.Clear(ctx, m.Output); err != nil {
		return err
	}
	if err := m.Run(ctx, command{name: "iptables-restore", stdin: emptyFirewall4, feedStdin: true}); err != nil {
		return fmt.Errorf("очистка IPv4 firewall: %w", err)
	}
	if err := m.Run(ctx, command{name: "ip6tables-restore", stdin: emptyFirewall6, feedStdin: true}); err != nil {
		return fmt.Errorf("очистка IPv6 firewall: %w", err)
	}
	return nil
}

func (m *Manager) removeOwnedPolicySets(ctx context.Context) {
	stateDir := filepath.Join(m.StateDir, "generated")
	names, err := policy.OwnedSetNames(stateDir)
	if err != nil {
		fmt.Fprintf(m.Err, "Warning: policy ipset ownership %s was not trusted: %v\n", stateDir, err)
		return
	}
	for _, name := range names {
		m.bestEffort(ctx, "ipset", "destroy", name)
	}
}

func (m *Manager) uninstall(ctx context.Context, yes, keepData, withBackup, noBackup bool) (retErr error) {
	if yes && !keepData && !withBackup && !noBackup {
		return fmt.Errorf("для удаления без вопросов укажите --backup или --no-backup")
	}
	if !yes && !m.confirm("netOS и применённая им конфигурация будут удалены. Продолжить?") {
		fmt.Fprintln(m.Out, "Отменено.")
		return nil
	}
	takeBackup := withBackup
	if !keepData && !withBackup && !noBackup {
		takeBackup = m.confirm("Создать резервную копию перед удалением?")
	}
	if m.LaunchUninstall != nil {
		return m.LaunchUninstall(ctx, keepData, takeBackup)
	}
	return m.uninstallRun(ctx, keepData, takeBackup)
}

func (m *Manager) uninstallRun(ctx context.Context, keepData, takeBackup bool) (retErr error) {
	finishLog, err := m.beginUninstallLog()
	if err != nil {
		return fmt.Errorf("журнал удаления недоступен; система не изменена: %w", err)
	}
	defer func() { finishLog(retErr) }()
	fmt.Fprintln(m.Out, "Проверяем исходное состояние и сохраняем путь управления…")
	baseline, err := m.readSystemBaseline()
	if err != nil {
		return fmt.Errorf("системный baseline повреждён; удаление остановлено до изменений: %w", err)
	}
	componentBaseline, err := system.ReadComponentBaseline(m.sys(system.PackageOwnershipDir))
	if err != nil {
		return fmt.Errorf("снимок исходных компонентов повреждён; удаление остановлено до изменений: %w", err)
	}
	// The purge runs after the network is handed back to the OS; a refusal
	// found only there left the router half removed, and every retry failed
	// the same way. The final step plans again against the current state.
	if _, err := m.planPackagePurge(ctx); err != nil {
		return fmt.Errorf("удаление остановлено до изменений, система не изменена: %w", err)
	}
	uplink, err := m.captureManagementUplink(ctx, "удалением")
	if err != nil {
		return err
	}
	savedRoutes := m.captureDefaultRoutes(ctx)
	needDefault := len(savedRoutes) > 0 || (baseline != nil && len(baseline.DefaultRoutes4) > 0)
	releaseSSH, err := m.protectUninstallSSH(ctx, uplink)
	if err != nil {
		return err
	}
	fmt.Fprintln(m.Out, "Останавливаем netOS и его компоненты…")
	if err := m.stopDaemon(ctx); err != nil {
		return err
	}
	if takeBackup {
		backup, err := m.backup(ctx, "uninstall")
		if err != nil {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return err
		}
		fmt.Fprintf(m.Out, "Резервная копия: %s\n", backup)
	}

	// --no-reload у каждого disable ниже — не микрооптимизация. systemctl
	// сам просит systemd перечитать юниты после снятия симлинков, и на
	// удалении с десятком компонентов это десяток перезагрузок конфигурации
	// подряд. Каждая занимает около полусекунды и прогоняет все генераторы,
	// включая чужие сломанные: журнал заполняется их ошибками, а команда
	// заметно тормозит. Перечитывание нужно ровно одно — оно идёт ниже, после
	// удаления файлов юнитов.
	m.bestEffort(ctx, "systemctl", "disable", "--no-reload", "netosd")
	componentUnits, _ := filepath.Glob(m.sys("/etc/systemd/system/netos-*.service"))
	if err := m.removeComponentUnits(ctx); err != nil {
		_ = m.run(ctx, "systemctl", "start", "netosd")
		return err
	}

	// Старым установкам без baseline остаётся совместимый разрешающий fallback.
	// Точный сохранённый firewall возвращается в самом конце системной уборки:
	// до этого он мог бы оборвать удалённую сессию и оставить половину netOS.
	if baseline == nil {
		if err := m.clearNetOSFirewall(ctx); err != nil {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return err
		}
	}
	// Routes were captured before stopping components; PPP/VPN shutdown and
	// removal of managed route protocols may already remove the default.
	if err := m.run(ctx, "ip", "-4", "route", "flush", "table", "all", "proto", strconv.Itoa(config.RouteProto)); err != nil {
		return m.networkRestoreFailure(ctx, savedRoutes, uplink, fmt.Errorf("очистка маршрутов аплинков netOS: %w", err))
	}
	m.bestEffort(ctx, "ip", "-6", "route", "flush", "table", "all", "proto", "201")
	m.bestEffort(ctx, "ip", "-4", "route", "flush", "table", "all", "proto", "202")
	m.bestEffort(ctx, "ip", "-6", "route", "flush", "table", "all", "proto", "202")
	if err := m.removeOwnedMultiWAN(ctx); err != nil {
		return err
	}
	m.removePolicyRules(ctx)
	if err := m.removeOwnedQoS(ctx); err != nil {
		return err
	}
	if err := monitor.Clear(ctx, m.Output); err != nil {
		return err
	}
	if err := firewall.ClearBridgeIPv6(ctx, m.Output); err != nil {
		if failure := m.uninstallFirewallFailure(ctx, baseline, "удаление Ethernet-фильтра IPv6", err); failure != nil {
			return failure
		}
	}
	m.removeVirtualInterfaces(ctx)
	if err := ethernet.Apply(ctx, m.Output, filepath.Join(m.StateDir, "owned-links.ethernet.json"), nil); err != nil {
		return err
	}
	if baseline != nil {
		if err := m.restoreBaselineRouting(ctx, baseline); err != nil {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return err
		}
		if err := m.restoreBaselineHostSettings(ctx, baseline); err != nil {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return err
		}
		// tuned меняет часть сетевых sysctl при запуске, поэтому сначала
		// возвращаем сервис, а затем последней записью — точные значения ядра.
		if err := m.restoreBaselineTuned(ctx, baseline); err != nil {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return fmt.Errorf("восстановление tuned: %w", err)
		}
		if err := m.restoreBaselineSysctl(baseline); err != nil {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return err
		}
	} else {
		// Legacy fallback для установок, сделанных до появления baseline.
		for key, value := range map[string]string{
			"net.ipv4.ip_forward":                "0",
			"net.ipv6.conf.all.disable_ipv6":     "0",
			"net.ipv6.conf.default.disable_ipv6": "0",
			"net.ipv6.conf.all.accept_ra":        "1",
			"net.ipv6.conf.default.accept_ra":    "1",
			"net.ipv6.conf.all.autoconf":         "1",
			"net.ipv6.conf.default.autoconf":     "1",
		} {
			path := filepath.Join(m.sys("/proc/sys"), filepath.Join(strings.Split(key, ".")...))
			_ = os.WriteFile(path, []byte(value), 0o644)
		}
	}

	// Резолвер роутера возвращается системе до удаления состояния: чем был
	// /etc/resolv.conf до netOS, помнит файл в StateDir, и после его удаления
	// восстанавливать будет неоткуда.
	if resolvedWanted, err := services.RestoreSystemResolverFiles(m.Root); err != nil {
		fmt.Fprintf(m.Err, "Предупреждение: резолвер системы не восстановлен: %v\n", err)
	} else if baseline != nil {
		if err := m.restoreBaselineResolved(ctx, baseline); err != nil {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return fmt.Errorf("восстановление systemd-resolved: %w", err)
		}
	} else if resolvedWanted {
		m.quiet(ctx, "systemctl", "enable", "--now", "systemd-resolved.service")
	}

	// Режим управления сетью определяется до удаления файлов: после него
	// понять, кому возвращать интерфейсы, будет уже нельзя.
	ifupdownMode := false
	if _, err := os.Stat(m.sys("/etc/network/interfaces.d/netos.conf")); err == nil {
		ifupdownMode = true
	}
	if ifupdownMode {
		// Release the generated configuration before restoring its original
		// stanzas; otherwise ifup's state cache can skip starting DHCP.
		if err := m.run(ctx, "systemctl", "stop", "networking.service"); err != nil {
			return m.networkRestoreFailure(ctx, savedRoutes, uplink, err)
		}
	}

	for _, path := range []string{
		// Старые установщики выносили hardening в drop-in. Основной unit уже
		// содержит эти настройки, но uninstall обязан убрать и legacy-файл.
		m.sys("/etc/systemd/system/netosd.service.d/90-hardening.conf"),
		m.sys("/etc/systemd/system/netos-dnsmasq.service"),
		m.sys("/etc/systemd/system/netos-isc-dhcp.service"),
		m.sys("/etc/systemd/system/netos-kea-dhcp4.service"),
		m.sys("/etc/sysctl.d/99-netos.conf"), m.sys("/etc/sysctl.d/99-netos-ipv6.conf"),
		m.sys("/etc/modules-load.d/netos.conf"),
		m.sys("/etc/iproute2/rt_tables.d/netos.conf"), m.sys("/etc/iproute2/rt_protos.d/netos.conf"),
		m.sys("/etc/iproute2/rt_tables.d/netos-channels.conf"),
		m.sys("/etc/apt/apt.conf.d/99netos"),
		// Репозиторий Amnezia подключает компонент AmneziaWG.
		m.sys("/etc/apt/sources.list.d/netos-amnezia.list"),
		m.sys("/etc/apt/keyrings/netos-amnezia.asc"),
		m.sys("/etc/bash_completion.d/netos"),
		m.sys("/usr/share/bash-completion/completions/netos"),
		m.sys("/etc/unbound/netos.conf"),
		m.sys("/etc/unbound/netos-blocklist.conf"),
		// Персистентная конфигурация сети: без неё удаление netOS оставило бы
		// машину с описанием сегментов, которых больше никто не создаёт.
		m.sys("/etc/network/interfaces.d/netos.conf"),
		m.sys("/etc/systemd/networkd.conf.d/99-netos.conf"),
		m.sys("/etc/systemd/system/systemd-networkd-wait-online.service.d/99-netos.conf"),
		// Отстранение NetworkManager снимается вместе с netOS: иначе
		// интерфейсы остались бы ничьими и после перезагрузки машина не
		// поднялась бы в сеть.
		m.sys("/etc/NetworkManager/conf.d/99-netos.conf"),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return fmt.Errorf("удаление %s: %w", path, err)
		}
	}
	if baseline == nil {
		path := m.sys("/etc/systemd/timesyncd.conf.d/90-netos.conf")
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return fmt.Errorf("удаление %s: %w", path, err)
		}
	}
	// Удаляем каталог только если он пуст: чужие drop-in файлы пользователя
	// сохраняются, а принадлежащий netOS пустой хвост после uninstall не остаётся.
	_ = os.Remove(m.sys("/etc/systemd/system/netosd.service.d"))
	networkd, _ := filepath.Glob(m.sys("/etc/systemd/network/05-netos-*"))
	var links []string
	seenLinks := make(map[string]bool, len(networkd))
	recordLink := func(name string) {
		if !seenLinks[name] {
			links = append(links, name)
			seenLinks[name] = true
		}
	}
	for _, path := range networkd {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "05-netos-"), ".network")
		if name != "" {
			recordLink(name)
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return fmt.Errorf("удаление %s: %w", path, err)
		}
	}
	// Демоны, которых netOS погасил ради единоличного управления, возвращаются
	// вместе с системой: удаление обязано оставлять машину такой, какой она
	// была до установки.
	if baseline == nil {
		for _, unit := range []string{"tuned.service"} {
			m.quiet(ctx, "systemctl", "enable", "--now", unit)
		}
	}
	// Штатный менеджер может назначить тот же адрес LAN при возврате порта.
	// Убираем адреса netOS до передачи управления, сохраняя управляющий адрес.
	// После прерванного удаления список адресов переживает файлы .network.
	if err := m.removeOwnedAddressesExcept(ctx, uplink.device, uplink.address, recordLink); err != nil {
		return fmt.Errorf("удаление адресов netOS: %w", err)
	}
	// NetworkManager должен узнать, что интерфейсы снова его.
	m.quiet(ctx, "systemctl", "reload", "NetworkManager.service")
	if err := netconf.RestoreIfupdown(m.Root); err != nil {
		return fmt.Errorf("восстановление исходной конфигурации networking: %w", err)
	}
	fmt.Fprintln(m.Out, "Возвращаем управление сетью ОС и проверяем шлюз…")
	if err := m.restoreNetworking(ctx, links, ifupdownMode, savedRoutes, baseline, needDefault, uplink); err != nil {
		return err
	}
	// Только теперь известны DNS-серверы, полученные возвращённой сетью.
	if err := services.RecoverResolverWithoutResolved(m.Root); err != nil {
		fmt.Fprintf(m.Err, "Предупреждение: резолвер системы не восстановлен: %v\n", err)
	}
	if baseline != nil {
		if err := m.restoreBaselineFirewall(ctx, baseline); err != nil {
			_ = m.run(ctx, "systemctl", "start", "netosd")
			return err
		}
	}
	m.removeOwnedPolicySets(ctx)
	if err := m.recordUninstallFirewallRestored(baseline); err != nil {
		return fmt.Errorf("сохранение этапа восстановления firewall: %w", err)
	}
	// До этого места unit, бинарник и данные остаются доступны для аварийного
	// повторного Apply. Удаляем их только после успешного возврата системы.
	fmt.Fprintln(m.Out, "Сеть восстановлена. Удаляем оставшиеся файлы netOS…")
	if err := m.removePackagesPreservingUnbound(ctx, keepData); err != nil {
		return fmt.Errorf("удаление пакетов netOS: %w", err)
	}
	if err := system.RestoreComponentPackages(ctx, componentRestoreRunner{m}, m.Root, m.sys(system.PackageOwnershipDir), componentBaseline); err != nil {
		return err
	}
	if componentBaseline != nil && len(componentBaseline.Packages) > 0 {
		if err := m.run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
		if state, _ := m.Output(ctx, "systemctl", "is-active", "apparmor.service"); strings.TrimSpace(state) == "active" {
			if err := m.run(ctx, "systemctl", "reload", "apparmor.service"); err != nil {
				return err
			}
		}
		var units []string
		for unit := range componentBaseline.Services {
			units = append(units, unit)
		}
		sort.Strings(units)
		for _, unit := range units {
			state := componentBaseline.Services[unit]
			if err := m.restoreServiceBaseline(ctx, unit, serviceBaseline{Enabled: state.Enabled, Active: state.Active}); err != nil {
				return fmt.Errorf("восстановление исходной службы %s: %w", unit, err)
			}
		}
	}
	if needDefault && !m.waitDefaultRoute(ctx, 3, "") {
		return m.networkRestoreFailure(ctx, savedRoutes, uplink, fmt.Errorf("шлюз пропал после удаления пакетов"))
	}
	if err := releaseSSH(); err != nil {
		return err
	}
	if err := components.RemoveOwnedExternal(m.Root); err != nil {
		return err
	}
	if err := os.Remove(m.Unit); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("удаление unit netOS: %w", err)
	}
	if !keepData {
		for _, path := range []string{m.StateDir, m.ConfigDir, m.LogDir} {
			if err := os.RemoveAll(path); err != nil {
				return err
			}
		}
		// Kea's AppArmor profile forces this netOS-owned lease database outside
		// StateDir. Full uninstall must remove its client data; --keep-data
		// intentionally preserves it for reinstall.
		for _, suffix := range []string{"", ".1", ".2", ".output", ".completed", ".pid"} {
			keaLease := m.sys("/var/lib/kea/netos-leases4.csv" + suffix)
			if err := os.Remove(keaLease); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove netOS Kea leases %s: %w", keaLease, err)
			}
		}
		if err := os.Remove(m.sys("/var/lib/unbound/netos-root.key")); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("удаление якоря DNSSEC netOS: %w", err)
		}
		if err := os.RemoveAll(m.sys("/var/lib/unbound/netos")); err != nil {
			return fmt.Errorf("удаление состояния DNSSEC netOS: %w", err)
		}
	}
	if err := os.Remove(m.Binary); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("удаление netosd: %w", err)
	}
	if err := os.Remove(m.CLI); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("удаление CLI netOS: %w", err)
	}
	m.bestEffort(ctx, "systemctl", "daemon-reload")
	// A failed transient maintenance job survives daemon-reload and remains a
	// netOS unit after uninstall. Reset only our known transient job.
	m.bestEffort(ctx, "systemctl", "reset-failed", "netos-maintenance.service")
	for _, unit := range componentUnits {
		m.bestEffort(ctx, "systemctl", "reset-failed", filepath.Base(unit))
	}
	if !keepData && baseline != nil {
		if err := os.RemoveAll(m.sys(systemBaselineDir)); err != nil {
			return fmt.Errorf("удаление использованного системного baseline: %w", err)
		}
	} else if keepData {
		// Reinstall распознаёт сохранённую БД как upgrade. Старый baseline уже
		// использован и может устареть, пока netOS отсутствует; удаляем его и
		// просим установщик снять новый непосредственно перед следующим Apply.
		dir := m.sys(systemBaselineDir)
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, ".capture-required"), nil, 0o600); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(m.sys(system.PackageOwnershipDir)); err != nil {
		return err
	}
	fmt.Fprintln(m.Out, "netOS удалён.")
	return nil
}

func (m *Manager) backup(ctx context.Context, reason string) (string, error) {
	prefix := "netos-" + reason
	dbPath := filepath.Join(m.StateDir, "netos.db")
	db, err := os.Lstat(dbPath)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("проверка базы перед копированием: %w", err)
	}
	if os.IsNotExist(err) || !db.Mode().IsRegular() || db.Size() == 0 {
		if reason != "before-restore" {
			return "", fmt.Errorf("резервная копия не создана: для восстановления нужен непустой файл %s", dbPath)
		}
		// Preserve even an incomplete installation for rollback, outside the restore list.
		prefix = "rollback-before-restore"
	}
	if err := os.MkdirAll(m.BackupDir, 0o700); err != nil {
		return "", err
	}
	stamp := m.Now().Format("20060102-150405")
	var sources []string
	for _, source := range []string{m.StateDir, m.ConfigDir, m.LogDir} {
		if _, err := os.Stat(source); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return "", err
		}
		sources = append(sources, strings.TrimPrefix(filepath.Clean(source), string(filepath.Separator)))
	}
	file, err := os.CreateTemp(m.BackupDir, ".backup-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if len(sources) == 0 {
		gzipWriter := gzip.NewWriter(file)
		tarWriter := tar.NewWriter(gzipWriter)
		if err := tarWriter.Close(); err != nil {
			_ = gzipWriter.Close()
			_ = file.Close()
			return "", err
		}
		if err := gzipWriter.Close(); err != nil {
			_ = file.Close()
			return "", err
		}
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	if len(sources) != 0 {
		args := []string{"-C", string(filepath.Separator), "-czf", tmp}
		// Statistics are not settings; netosd recreates them empty after restore.
		// netos.db-wal stays: after a crash it may hold committed changes.
		// Excludes precede the sources; "*" also takes -wal/-shm/-journal.
		for _, name := range []string{"second-history.sqlite", "client-history.sqlite", "traffic-history.json"} {
			args = append(args, "--exclude="+strings.TrimPrefix(filepath.Join(m.StateDir, name), string(filepath.Separator))+"*")
		}
		args = append(args, sources...)
		if err := m.run(ctx, "tar", args...); err != nil {
			return "", fmt.Errorf("резервное копирование: %w", err)
		}
	}
	// Архив содержит базу с хэшами паролей, bearer-сессиями и секретами
	// сетей. Права каталога уже 0700, но сам файл также должен оставаться
	// закрытым при переносе или ошибочном изменении прав родителя.
	if err := os.Chmod(tmp, 0o600); err != nil {
		return "", fmt.Errorf("права резервной копии: %w", err)
	}
	if prefix != "rollback-before-restore" {
		archive, err := os.Open(tmp)
		if err != nil {
			return "", err
		}
		stop := context.AfterFunc(ctx, func() { _ = archive.Close() })
		err = validateBackupContents(archive)
		stop()
		closeErr := archive.Close()
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if closeErr != nil {
			return "", closeErr
		}
		if err != nil {
			if reason != "before-restore" || (!errors.Is(err, errBackupEntries) && !errors.Is(err, errBackupBytes)) {
				return "", fmt.Errorf("проверка созданной резервной копии: %w", err)
			}
			prefix = "rollback-before-restore"
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	stem := prefix + "-" + stamp
	path := filepath.Join(m.BackupDir, stem+".tar.gz")
	for sequence := 2; ; sequence++ {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			break
		} else if err != nil {
			return "", err
		}
		path = filepath.Join(m.BackupDir, fmt.Sprintf("%s-%d.tar.gz", stem, sequence))
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return path, nil
}

func (m *Manager) backupNow(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var path string
	err := m.stopDaemon(ctx)
	if err != nil && ctx.Err() == nil {
		return err
	}
	// An interrupted systemctl may already have submitted its stop job.
	// In that case skip the archive but still submit the matching start.
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		path, err = m.backup(ctx, "backup")
	}
	// A marker from an already stopped or abruptly terminated daemon must not
	// make the new process look ready. The daemon writes it only after the full
	// startup Apply and a live HTTPS /api/ping probe.
	removeErr := os.Remove(m.sys(m.ReadyFile))
	if os.IsNotExist(removeErr) {
		removeErr = nil
	}
	startErr := ctx.Err()
	if startErr == nil {
		startErr = m.run(ctx, "systemctl", "start", "netosd")
	}
	if startErr != nil && ctx.Err() != nil {
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
		startErr = m.run(recoveryCtx, "systemctl", "start", "netosd")
		cancel()
	}
	if removeErr != nil {
		removeErr = fmt.Errorf("не удалось сбросить маркер готовности: %w", removeErr)
	}
	if startErr != nil {
		startErr = fmt.Errorf("служба не запустилась: %w", startErr)
	}
	if err != nil {
		return errors.Join(err, removeErr, startErr)
	}
	if recoveryErr := errors.Join(removeErr, startErr); recoveryErr != nil {
		return fmt.Errorf("резервная копия создана в %s, но %w", path, recoveryErr)
	}
	// systemd Type=simple reports start success as soon as the process exists.
	// netosd is usable only after its startup reconciliation and listener probe
	// have completed, which can take minutes on a small router.
	if readyErr := m.waitRuntimeReady(ctx, backupReadyAttempts); readyErr != nil {
		return fmt.Errorf("резервная копия создана в %s, но панель не достигла готовности: %w", path, readyErr)
	}
	fmt.Fprintf(m.Out, "Резервная копия создана: %s\n", path)
	return nil
}

// waitRuntimeReady sleeps for 500 ms between attempts. Keep the same six
// minute startup allowance used by installation without making normal backups
// wait any longer than the daemon actually needs.
const backupReadyAttempts = 720

// defaultRoute описывает дефолтный маршрут в объёме, которого хватает, чтобы
// вернуть его на место.
type defaultRoute struct {
	via string
	dev string
}

// captureDefaultRoutes запоминает дефолтные маршруты до того, как удаление их
// снесёт.
func (m *Manager) captureDefaultRoutes(ctx context.Context) []defaultRoute {
	out, err := m.Output(ctx, "ip", "-4", "route", "show", "default")
	if err != nil {
		return nil
	}
	var routes []defaultRoute
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		var r defaultRoute
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "via":
				r.via = fields[i+1]
			case "dev":
				r.dev = fields[i+1]
			}
		}
		if r.dev != "" {
			routes = append(routes, r)
		}
	}
	return routes
}

// restoreNetworking returns both persistent ownership and live connectivity.
// A failed handover must retain the binary, database and baseline for retry.
func (m *Manager) restoreNetworking(ctx context.Context, links []string, ifupdownMode bool, saved []defaultRoute, baseline *systemBaseline, needDefault bool, uplink managementUplink) error {
	dhcpUplink := baseline.hadNetworkdDHCPDefault(uplink.device)
	if !dhcpUplink {
		m.quiet(ctx, "networkctl", "reload")
	}
	restored, err := m.restoreOriginalNetworkServices(ctx, baseline)
	if err != nil {
		return m.networkRestoreFailure(ctx, saved, uplink, err)
	}
	// Do not reactivate networkd through its socket after restoring an
	// originally inactive service, or let it race the restored ifupdown owner.
	if !restored || (baseline != nil && serviceWasActive(baseline.NetworkServices["systemd-networkd.service"])) {
		reloadErr := m.Run(ctx, command{name: "networkctl", args: []string{"reload"}, silent: true})
		for _, link := range links {
			if _, err := os.Stat(m.sys("/sys/class/net/" + link)); err != nil {
				continue
			}
			// Reload starts DHCP on the restored profile. Reconfiguring the
			// uplink again can tear down the lease and its working default.
			if dhcpUplink && link == uplink.device && reloadErr == nil && m.waitDefaultRoute(ctx, 20, link) {
				continue
			}
			m.quiet(ctx, "networkctl", "reconfigure", link)
		}
	}
	if ifupdownMode && !restored {
		if err := m.run(ctx, "systemctl", "restart", "networking"); err != nil {
			return m.networkRestoreFailure(ctx, saved, uplink, err)
		}
	}
	if !needDefault || m.waitDefaultRoute(ctx, 20, "") {
		return nil
	}
	return m.networkRestoreFailure(ctx, saved, uplink, fmt.Errorf("штатный менеджер сети не вернул шлюз по умолчанию"))
}

func (m *Manager) networkRestoreFailure(ctx context.Context, saved []defaultRoute, uplink managementUplink, cause error) error {
	// ifdown may remove the address as well as routes. A gateway alone cannot
	// recover management connectivity without a connected source network.
	if uplink.device != "" && uplink.address != "" {
		m.bestEffort(ctx, "ip", "link", "set", "dev", uplink.device, "up")
		m.bestEffort(ctx, "ip", "-4", "addr", "replace", uplink.address, "dev", uplink.device)
	}
	// Keep a temporary escape route, but never call that a successful return
	// to persistent OS networking or delete recovery data afterwards.
	if !m.waitDefaultRoute(ctx, 0, "") {
		// A retry flushes netOS routes before checking the OS network manager.
		proto := strconv.Itoa(config.RouteProto)
		for _, route := range saved {
			if route.via != "" {
				m.bestEffort(ctx, "ip", "-4", "route", "add", "default", "via", route.via, "dev", route.dev, "proto", proto, "onlink")
			} else {
				m.bestEffort(ctx, "ip", "-4", "route", "add", "default", "dev", route.dev, "proto", proto)
			}
		}
		if len(saved) > 0 && m.waitDefaultRoute(ctx, 3, "") {
			fmt.Fprintln(m.Out, "Временно возвращён прежний шлюз для сохранения доступа.")
		}
	}
	return fmt.Errorf("удаление остановлено: восстановление сети не завершено: %w. Бинарник, данные и исходное состояние сохранены; журнал: %s", cause, uninstallLogPath)
}

// waitDefaultRoute ждёт появления дефолтного маршрута, опрашивая таблицу раз в
// секунду. DHCP-аренда приходит не мгновенно, а проверять сразу после
// reconfigure означало бы объявить восстановление неудачным раньше времени.
func (m *Manager) waitDefaultRoute(ctx context.Context, attempts int, dhcpDevice string) bool {
	for i := 0; ; i++ {
		if ctx.Err() != nil {
			return false
		}
		// iproute2 omits dev from output when the query filters on dev.
		out, err := m.Output(ctx, "ip", "-4", "route", "show", "default")
		if err == nil && usableDefaultRoute(out, dhcpDevice) {
			return true
		}
		if i >= attempts {
			return false
		}
		m.Sleep(time.Second)
	}
}

// quiet выполняет попытку восстановления, о неудаче которой сообщать нечего.
//
// Гасится и вывод самой команды: systemctl честно пишет «Unit
// NetworkManager.service not found» на машине, где его нет, и это выглядело бы
// сбоем удаления, хотя ничего не произошло.
func (m *Manager) quiet(ctx context.Context, name string, args ...string) {
	_ = m.Run(ctx, command{name: name, args: args, silent: true})
}

func (m *Manager) removePolicyRules(ctx context.Context) {
	out, err := m.Output(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		fmt.Fprintf(m.Err, "Предупреждение: чтение policy rules: %v\n", err)
		return
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var priority int
		if _, err := fmt.Sscanf(strings.TrimSuffix(fields[0], ":"), "%d", &priority); err != nil {
			continue
		}
		// 10000-19999 принадлежат автоматически создаваемым правилам каналов,
		// 20000-29999 — пользовательским policy rules из раздела маршрутизации.
		if priority >= 10000 && priority <= 29999 {
			m.bestEffort(ctx, "ip", "-4", "rule", "del", "priority", fmt.Sprint(priority))
		}
	}
}

func (m *Manager) removeVirtualInterfaces(ctx context.Context) {
	entries, err := os.ReadDir(m.sys("/sys/class/net"))
	if err != nil {
		fmt.Fprintf(m.Err, "Предупреждение: чтение интерфейсов: %v\n", err)
		return
	}
	owned, ownershipErr := m.ownedVirtualInterfaceNames()
	if ownershipErr != nil {
		fmt.Fprintf(m.Err, "Предупреждение: чтение ownership интерфейсов: %v\n", ownershipErr)
	}
	for _, entry := range entries {
		// Узкие legacy-шаблоны нужны установкам до ownership-журналов. Общие
		// br-/bond-/d- намеренно не используются: это обычные чужие имена.
		if owned[entry.Name()] || legacyUnambiguousNetOSLink(entry.Name()) {
			m.bestEffort(ctx, "ip", "link", "delete", entry.Name())
		}
	}
}

// reader отдаёт общий буферизованный ввод, создавая его при первом вопросе.
func (m *Manager) reader() *bufio.Reader {
	if m.in == nil {
		m.in = bufio.NewReader(m.In)
	}
	return m.in
}

func (m *Manager) confirm(question string) bool {
	fmt.Fprintf(m.Out, "%s [y/N] ", question)
	line, _ := m.reader().ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "д", "да":
		return true
	default:
		return false
	}
}

// stopDaemon останавливает службу. Отсутствующий или уже остановленный юнит —
// не ошибка: удаление и сброс должны доводиться до конца и на машине, где
// предыдущая попытка оборвалась на середине (systemctl stop отдаёт код 5 на
// незагруженный юнит, и без этой проверки uninstall падал на первом же шаге).
func (m *Manager) stopDaemon(ctx context.Context) error {
	stopErr := m.run(ctx, "systemctl", "stop", "netosd")
	if stopErr == nil {
		return nil
	}
	state, _ := m.Output(ctx, "systemctl", "is-active", "netosd")
	switch strings.TrimSpace(state) {
	case "inactive", "failed", "unknown":
		return nil
	}
	return stopErr
}

func (m *Manager) requireRoot() error {
	if m.EUID() != 0 {
		return fmt.Errorf("нужны права root; запустите команду через sudo")
	}
	return nil
}

func (m *Manager) run(ctx context.Context, name string, args ...string) error {
	return m.Run(ctx, command{name: name, args: args})
}

func (m *Manager) runEnv(ctx context.Context, env []string, name string, args ...string) error {
	return m.Run(ctx, command{name: name, args: args, env: env})
}

func (m *Manager) bestEffort(ctx context.Context, name string, args ...string) {
	if err := m.run(ctx, name, args...); err != nil {
		fmt.Fprintf(m.Err, "Предупреждение: %s: %v\n", name, err)
	}
}

func (m *Manager) bestEffortInput(ctx context.Context, input, name string, args ...string) {
	if err := m.Run(ctx, command{name: name, args: args, stdin: input, feedStdin: true}); err != nil {
		fmt.Fprintf(m.Err, "Предупреждение: %s: %v\n", name, err)
	}
}

func (m *Manager) runOS(ctx context.Context, spec command) error {
	cmd := exec.CommandContext(ctx, spec.name, spec.args...)
	cmd.Stdout, cmd.Stderr = m.Out, m.Err
	var stderr strings.Builder
	cmd.Stderr = io.MultiWriter(m.Err, &stderr)
	if spec.silent {
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	}
	if spec.stdinFile != nil {
		cmd.Stdin = spec.stdinFile
	} else if spec.feedStdin || spec.stdin != "" {
		cmd.Stdin = strings.NewReader(spec.stdin)
	} else {
		cmd.Stdin = m.In
	}
	cmd.Env = append(os.Environ(), spec.env...)
	if err := cmd.Run(); err != nil {
		if detail := strings.TrimSpace(stderr.String()); detail != "" {
			return fmt.Errorf("%w: %s", err, detail)
		}
		return err
	}
	return nil
}

func (m *Manager) outputOS(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stderr = m.Err
	out, err := cmd.Output()
	return string(out), err
}

func positionalVersion(args []string) (string, error) {
	if len(args) > 1 {
		return "", fmt.Errorf("ожидалась не более чем одна версия")
	}
	if len(args) == 0 {
		return "", nil
	}
	if strings.HasPrefix(args[0], "-") || !validVersion(args[0]) {
		return "", fmt.Errorf("некорректная версия %q", args[0])
	}
	return args[0], nil
}

func validVersion(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune("._+-", r) {
			continue
		}
		return false
	}
	return true
}

// extractFlags отделяет перечисленные флаги от позиционных аргументов и
// сообщает, встретился ли хоть один из них. Нужен там, где флаг может стоять
// и до, и после значения: "netos update --force v0.06" и "netos update v0.06
// --force" — одна и та же команда.
func extractFlags(args []string, flags ...string) ([]string, bool) {
	var rest []string
	found := false
	for _, arg := range args {
		if contains(flags, arg) {
			found = true
			continue
		}
		rest = append(rest, arg)
	}
	return rest, found
}

func onlyFlags(args []string, allowed ...string) error {
	for _, arg := range args {
		if !contains(allowed, arg) {
			return fmt.Errorf("неизвестный параметр %q", arg)
		}
	}
	return nil
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func displayVersion(version string) string {
	if version == "" {
		return "dev"
	}
	return version
}
