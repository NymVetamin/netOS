// Package apply приводит систему в состояние, описанное конфигурацией.
//
// Ключевая идея: применение — это транзакция. Пользователь может отрезать себе
// доступ одним неудачным правилом файрволла, поэтому после применения запускается
// таймер: если админ не подтвердил, что панель всё ещё отвечает, движок
// автоматически возвращает предыдущую ревизию.
package apply

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

// Subsystem — часть системы, которую netosd приводит в соответствие конфигу.
// Все реализации обязаны быть идемпотентными: повторный Apply с тем же
// конфигом не должен ничего менять и не должен рвать существующий трафик.
// Plan, Apply и Health читают общий снимок конфигурации транзакции.
type Subsystem interface {
	Name() string
	// Plan возвращает человекочитаемый список изменений. Используется для
	// предпросмотра в UI и для журнала аудита. old может быть nil при первом
	// применении.
	Plan(old, new *config.Config) ([]Action, error)
	// Apply приводит подсистему к состоянию new.
	Apply(ctx context.Context, cfg *config.Config) error
	// Health проверяет, что подсистема после применения работает. Ошибка здесь
	// приводит к немедленному откату, не дожидаясь таймера подтверждения.
	Health(ctx context.Context, cfg *config.Config) error
}

// ContextPlanner is implemented by planners that inspect live system state.
// Pure config planners can keep the smaller Subsystem interface; live probes
// must stop when an HTTP client goes away or the control-plane budget expires.
type ContextPlanner interface {
	PlanContext(ctx context.Context, old, new *config.Config) ([]Action, error)
}

// Action — одно запланированное изменение.
type Action struct {
	Subsystem string `json:"subsystem"`
	Kind      string `json:"kind"` // create | update | delete | reload | noop
	Target    string `json:"target"`
	Detail    string `json:"detail,omitempty"`
	// Disruptive помечает изменения, которые кратковременно рвут связность.
	// UI показывает такие отдельно и предупреждает.
	Disruptive bool `json:"disruptive"`
	// Confirmation overrides the legacy subsystem classification only for
	// explicitly audited actions. Disruptive actions always require confirmation.
	Confirmation Confirmation `json:"confirmation,omitempty"`
}

type Confirmation string

const (
	ConfirmationSafe     Confirmation = "safe"
	ConfirmationRequired Confirmation = "required"
)

// Order задаёт порядок применения подсистем. Он не случаен: правила файрволла
// и политики маршрутизации ссылаются на интерфейсы, которых до создания
// каналов не существует, а DHCP-сервер не поднимется на интерфейсе без адреса.
var Order = []string{
	"iptv-prepare",
	"socks-prepare",
	// После остановки меняющихся слушателей устанавливаем компоненты: без пакетов остальным подсистемам
	// нечего запускать.
	"components",
	"system",
	"sysctl",
	"bridge-ipv6",
	// При прямом управлении netconf переводит линки в пассивный режим
	// systemd-networkd до настройки интерфейсов и адресов средствами netOS.
	"netconf",
	"interfaces",
	// IPv6 applies after interfaces are created. Перечитывая свои файлы,
	// systemd-networkd переписывает у каждого управляемого линка
	// net.ipv6.conf.<линк>.accept_ra: приём объявлений маршрутизатора он
	// делает сам и ядру его не оставляет. Пока ipv6 отрабатывал раньше, режим
	// passthrough не включался вовсе — проверка после применения находила на
	// аплинке 0 вместо 1 и откатывала конфигурацию целиком. Последнее слово о
	// параметрах ядра принадлежит netOS, поэтому он говорит его последним.
	"ipv6",
	"networks",
	"wan",
	"multiwan",
	"qos",
	// Статический маршрут может вести через туннель, поэтому туннели раньше.
	"ip-tunnels",
	"routing",
	"channels",
	"vpn-servers",
	"peer-channels",
	"tunnel-routes",
	// Размер туннеля зависит от маршрута до другой стороны, а он мог появиться
	// только что.
	"tunnel-mtu",
	"policy",
	"firewall",
	"ipv6-discovery",
	"traffic-monitor",
	"socks",
	"iptv",
	"policy-cleanup",
	"dhcp",
	"dns",
	"ddns",
	"wifi",
	"samba",
	"components-cleanup",
}

// startupConnectivityOrder is the dependency-safe subset that can restore a
// previously active management path without downloading optional components.
// Boot-time network managers may already have loaded files from an interrupted
// provisional revision; running the ordinary component-first Apply in that
// state can fail on DNS/downloads before it ever gets a chance to restore WAN.
var startupConnectivityOrder = []string{
	"iptv-prepare",
	"socks-prepare",
	"netconf", "interfaces", "ipv6", "networks", "wan", "multiwan", "ip-tunnels", "routing", "tunnel-mtu", "firewall", "ipv6-discovery",
}

// connectivitySubsystems — подсистемы, изменение которых способно оборвать
// доступ администратора к панели: адреса, маршруты, правила файрволла,
// беспроводная сеть. Только их изменения требуют подтверждения после
// применения.
//
// Остальное подтверждать незачем. Смена сервера DHCP, резолвера, имени хоста
// или установка компонента связь с панелью не рвут: администратор, которому
// нечего проверять, получает окно с обратным отсчётом и вынужден нажимать
// «Всё работает» после каждой мелочи. Ценность подтверждения от этого падает —
// его начинают подтверждать не глядя, а именно оно спасает от правила
// файрволла, закрывшего доступ.
var connectivitySubsystems = map[string]bool{
	"netconf":     true,
	"interfaces":  true,
	"networks":    true,
	"wan":         true,
	"multiwan":    true,
	"qos":         true,
	"routing":     true,
	"channels":    true,
	"policy":      true,
	"firewall":    true,
	"ipv6":        true,
	"bridge-ipv6": true,
	"wifi":        true,
	"vpn-servers": true,
}

// NeedsConfirmation сообщает, требует ли план подтверждения администратором.
//
// Пустой план подтверждать тоже нечего: применять нечего, значит и рваться
// нечему.
func NeedsConfirmation(actions []Action) bool {
	for _, a := range actions {
		if a.Disruptive {
			return true
		}
		switch a.Confirmation {
		case ConfirmationSafe:
			continue
		case "": // Existing planners retain their protection until audited.
			if connectivitySubsystems[a.Subsystem] {
				return true
			}
		default: // Required or unknown classifications must fail closed.
			return true
		}
	}
	return false
}

// RollbackInfo описывает состоявшийся откат. Панель показывает его
// администратору: иначе человек, не успевший подтвердить изменения, увидит
// лишь молча вернувшиеся старые настройки и не поймёт, что произошло.
type RollbackInfo struct {
	At       time.Time `json:"at"`
	Revision int64     `json:"revision"`
	// Reason: timeout — не дождались подтверждения, health — не прошла
	// проверка после применения, manual — откат по команде администратора.
	Reason  string `json:"reason"`
	Details string `json:"details,omitempty"`
}

// Engine оркестрирует применение конфигурации.
type Engine struct {
	// opMu сериализует все операции, меняющие живую систему. Обычный mu
	// защищает только состояние движка и не может удерживаться во время
	// медленных внешних команд.
	opMu       sync.Mutex
	mu         sync.Mutex
	subsystems map[string]Subsystem
	current    *config.Config

	// lastRollback хранит сведения о последнем откате до тех пор, пока
	// администратор их не увидит.
	lastRollback *RollbackInfo
	// OnRollback вызывается после отката: владелец движка обновляет состояние
	// ревизии в базе и журнал аудита.
	OnRollback func(RollbackInfo)

	// pending хранит состояние незавершённой транзакции: если админ не
	// подтвердит применение, движок вернёт previous.
	pending *pendingCommit
	log     Logger
	dryRun  bool

	// problems — внешние подключения, без которых применена текущая
	// конфигурация; failed — подсистемы, не применённые при запуске.
	problems map[string]string
	failed   []string
	// startup переносит итог раннего восстановления в ApplyStartup, чтобы один
	// недоступный аплинк не ждали дважды. Защищён opMu.
	startup *tolerance
	// links — индексы настроенных физических портов на прошлой проверке
	// Converge; scanLinks подменяется в тестах. Защищены mu.
	links     map[string]int
	scanLinks func(*config.Config) map[string]int
}

type pendingCommit struct {
	previous        *config.Config
	revision        int64
	deadline        time.Time
	timer           *time.Timer
	cancelled       bool
	rollbackStarted bool
}

// Logger — минимальный интерфейс журналирования, чтобы движок не зависел от
// конкретной библиотеки.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// NewEngine создаёт движок. dryRun печатает действия вместо выполнения —
// используется в тестах и при отладке на не-Linux машинах.
func NewEngine(log Logger, dryRun bool) *Engine {
	return &Engine{
		subsystems: map[string]Subsystem{},
		log:        log,
		dryRun:     dryRun,
		scanLinks:  physicalLinks,
	}
}

// Register добавляет подсистему. Имя должно присутствовать в Order, иначе
// подсистема никогда не будет применена.
func (e *Engine) Register(s Subsystem) error {
	for _, name := range Order {
		if name == s.Name() {
			e.subsystems[s.Name()] = s
			return nil
		}
	}
	return fmt.Errorf("подсистема %q отсутствует в порядке применения", s.Name())
}

// LastRollback возвращает сведения о последнем откате, если он был.
func (e *Engine) LastRollback() *RollbackInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastRollback
}

// ClearRollback убирает отметку об откате — панель вызывает это, когда
// администратор прочитал сообщение.
func (e *Engine) ClearRollback() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastRollback = nil
}

// Maintain serializes background managed-file updates with Apply and rollback.
// The callback must not call an operation that acquires opMu again.
func (e *Engine) Maintain(ctx context.Context, fn func(*config.Config) error) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(e.Current())
}

// Current возвращает применённую сейчас конфигурацию.
func (e *Engine) Current() *config.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.current
}

// RecoverStartupConnectivity reapplies only the local networking primitives
// of a known-good revision. It is intended for daemon startup, before the full
// transaction installs or checks optional packages and external binaries.
func (e *Engine) RecoverStartupConnectivity(ctx context.Context, cfg *config.Config) error {
	if cfg == nil {
		return fmt.Errorf("конфигурация восстановления отсутствует")
	}
	if e.dryRun {
		return nil
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	cfg = cfg.RuntimeNetworkConfig()
	e.startup = e.newTolerance(ctx, nil, nil, true)
	ctx = withTolerance(ctx, e.startup)
	var failures []string
	for _, name := range startupConnectivityOrder {
		s, ok := e.subsystems[name]
		if !ok {
			continue
		}
		if err := s.Apply(ctx, cfg); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", name, err))
		}
	}
	// DNS Apply can download packages and blocklists, so it must remain outside
	// the early order. Its optional recovery hook only starts a saved resolver
	// already selected by resolv.conf, after local connectivity is restored.
	if s, ok := e.subsystems["dns"].(interface {
		RecoverStartup(context.Context, *config.Config) error
	}); ok {
		if err := s.RecoverStartup(ctx, cfg); err != nil {
			failures = append(failures, fmt.Sprintf("dns startup: %v", err))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("раннее восстановление: %s", strings.Join(failures, "; "))
	}
	return nil
}

// Plan собирает планы всех подсистем в порядке применения.
func (e *Engine) Plan(new *config.Config) ([]Action, error) {
	return e.PlanContext(context.Background(), new)
}

func (e *Engine) PlanContext(ctx context.Context, new *config.Config) ([]Action, error) {
	e.mu.Lock()
	old := e.current
	e.mu.Unlock()
	return e.PlanFromContext(ctx, old, new)
}

// PlanFrom строит план перехода между двумя заданными конфигурациями.
//
// Нужен там, где применённое состояние известно не движку, а вызывающему:
// команда netos plan работает отдельным процессом, своей истории применений у
// неё нет, и без явного old она сравнивала бы конфигурацию с пустотой — то
// есть всегда печатала бы план первой установки.
func (e *Engine) PlanFrom(old, new *config.Config) ([]Action, error) {
	return e.PlanFromContext(context.Background(), old, new)
}

func (e *Engine) PlanFromContext(ctx context.Context, old, new *config.Config) ([]Action, error) {
	old, new, err := prepareRuntimeTransition(old, new)
	if err != nil {
		return nil, err
	}
	return e.planRuntime(ctx, old, new)
}

func (e *Engine) planRuntime(ctx context.Context, old, new *config.Config) ([]Action, error) {
	ctx = system.WithPlanUnitReads(ctx)
	var actions []Action
	for _, name := range Order {
		s, ok := e.subsystems[name]
		if !ok {
			continue
		}
		var sub []Action
		var err error
		if planner, ok := s.(ContextPlanner); ok {
			sub, err = planner.PlanContext(ctx, old, new)
		} else {
			sub, err = s.Plan(old, new)
		}
		if err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			return nil, fmt.Errorf("план подсистемы %s: %w", name, err)
		}
		for i := range sub {
			sub[i].Subsystem = name
		}
		actions = append(actions, sub...)
	}
	return actions, nil
}

func prepareRuntimeTransition(old, next *config.Config) (*config.Config, *config.Config, error) {
	if old == next {
		runtime := next.RuntimeNetworkConfig()
		return runtime, runtime, nil
	}
	if old != nil && next != nil {
		if old.System.Panel.Port != next.System.Panel.Port {
			return nil, nil, fmt.Errorf("порт панели нельзя менять без перезапуска netosd")
		}
		if old.System.Panel.TLS != next.System.Panel.TLS {
			return nil, nil, fmt.Errorf("параметры TLS панели нельзя менять без перезапуска netosd")
		}
	}
	return old.RuntimeNetworkConfig(), next.RuntimeNetworkConfig(), nil
}

// Result описывает исход применения.
type Result struct {
	Applied      []Action  `json:"applied"`
	NeedsConfirm bool      `json:"needs_confirm"`
	Deadline     time.Time `json:"deadline,omitempty"`
	Revision     int64     `json:"revision"`
}

// ErrPendingConfirmation означает, что применение отклонено до того, как
// что-либо изменилось: предыдущая транзакция ещё ждёт подтверждения. Живое
// состояние осталось прежним, и говорить об откате здесь нельзя.
var ErrPendingConfirmation = errors.New("предыдущее применение ещё не подтверждено")

// ErrRestored accompanies the original error only after rollback and its health check succeed.
var ErrRestored = errors.New("система возвращена к прежней конфигурации")

// Apply применяет конфигурацию целиком.
//
// Если needConfirm истинно, запускается таймер отката длиной
// cfg.System.Panel.CommitTimeout. Первое применение при загрузке системы
// подтверждения не требует: подтверждать некому.
func (e *Engine) Apply(ctx context.Context, cfg *config.Config, revision int64, needConfirm bool) (*Result, error) {
	return e.ApplyWithCommit(ctx, cfg, revision, needConfirm, nil, nil)
}

// ApplyWithCommit persists an immediately active revision before publishing Current.
// check, when provided, verifies the caller's snapshot after any concurrent rollback.
// A change awaiting confirmation is persisted separately by Confirm.
func (e *Engine) ApplyWithCommit(ctx context.Context, cfg *config.Config, revision int64, needConfirm bool, check func() error, commit func(int64) error) (*Result, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	if check != nil {
		if err := check(); err != nil {
			return nil, err
		}
	}

	if cfg == nil {
		return nil, fmt.Errorf("конфигурация не задана")
	}
	if res := cfg.Validate(); res.HasErrors() {
		return nil, fmt.Errorf("конфигурация не прошла проверку: %d ошибок", len(res.Problems))
	}

	e.mu.Lock()
	// Незавершённая транзакция блокирует новую: иначе откат вернёт не то,
	// что ожидает пользователь.
	if e.pending != nil {
		e.mu.Unlock()
		return nil, ErrPendingConfirmation
	}
	previous := e.current
	e.mu.Unlock()

	oldRuntime, nextRuntime, err := prepareRuntimeTransition(previous, cfg)
	if err != nil {
		return nil, err
	}
	actions, err := e.planRuntime(ctx, oldRuntime, nextRuntime)
	if err != nil {
		return nil, err
	}

	tolerated := e.newTolerance(ctx, oldRuntime, nextRuntime, false)
	ctx = withTolerance(ctx, tolerated)
	if err := e.runRuntime(ctx, nextRuntime); err != nil {
		// Применение упало на середине — система в промежуточном состоянии,
		// немедленно возвращаемся к предыдущему конфигу.
		e.log.Errorf("применение не удалось: %v", err)
		return nil, e.restoreAfterFailure(nextRuntime, oldRuntime, err)
	}

	if err := e.healthRuntime(ctx, nextRuntime); err != nil {
		e.log.Errorf("проверка после применения не прошла: %v", err)
		return nil, e.restoreAfterFailure(nextRuntime, oldRuntime, fmt.Errorf("проверка после применения не прошла: %w", err))
	}

	waitForConfirm := needConfirm && previous != nil && NeedsConfirmation(actions)
	if !waitForConfirm && commit != nil {
		if err := commit(revision); err != nil {
			return nil, e.restoreAfterFailure(nextRuntime, oldRuntime, fmt.Errorf("фиксация ревизии %d: %w", revision, err))
		}
	}

	e.reportProblems(tolerated)
	e.mu.Lock()
	e.current = cfg
	e.failed = nil
	res := &Result{Applied: actions, Revision: revision}

	if waitForConfirm {
		timeout := time.Duration(cfg.System.Panel.CommitTimeout) * time.Second
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		p := &pendingCommit{
			previous: previous,
			revision: revision,
			deadline: time.Now().Add(timeout),
		}
		p.timer = time.AfterFunc(timeout, func() { e.rollbackExpired(p) })
		e.pending = p
		res.NeedsConfirm = true
		res.Deadline = p.deadline
		e.log.Infof("конфигурация применена, ожидается подтверждение в течение %s", timeout)
	}
	e.mu.Unlock()

	return res, nil
}

// Confirm подтверждает, что админ по-прежнему имеет доступ, и отменяет откат.
func (e *Engine) Confirm(commit func(int64) error) (int64, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil {
		return 0, fmt.Errorf("нет применения, ожидающего подтверждения")
	}
	if e.pending.rollbackStarted {
		return 0, fmt.Errorf("откат уже начат; повторите откат")
	}
	if !time.Now().Before(e.pending.deadline) {
		return 0, fmt.Errorf("срок подтверждения применения истёк")
	}
	revision := e.pending.revision
	if commit != nil {
		if err := commit(revision); err != nil {
			return 0, fmt.Errorf("фиксация ревизии %d: %w", revision, err)
		}
	}
	e.pending.timer.Stop()
	e.pending.cancelled = true
	e.pending = nil
	e.log.Infof("применение подтверждено")
	return revision, nil
}

// Pending сообщает, ожидается ли подтверждение и до какого момента.
func (e *Engine) Pending() (bool, time.Time) {
	_, deadline := e.PendingRevision()
	return !deadline.IsZero(), deadline
}

// PendingRevision reads the identifier and deadline of the same transaction.
func (e *Engine) PendingRevision() (int64, time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil {
		return 0, time.Time{}
	}
	return e.pending.revision, e.pending.deadline
}

// Rollback немедленно возвращает предыдущую конфигурацию по явной команде.
func (e *Engine) Rollback(ctx context.Context) error {
	e.mu.Lock()
	p := e.pending
	e.mu.Unlock()
	if p == nil {
		return fmt.Errorf("нечего откатывать")
	}
	err := e.doRollback(ctx, p, "manual", "откат по команде администратора")
	if err == nil {
		p.timer.Stop()
	}
	return err
}

// errRollbackObsolete означает, что откатывать уже нечего: администратор успел
// подтвердить применение, пока таймер ждал opMu. Это штатная гонка, а не сбой,
// и в журнал она попадать не должна.
var errRollbackObsolete = errors.New("откат уже завершён или отменён")

func (e *Engine) rollbackExpired(p *pendingCommit) {
	e.mu.Lock()
	if p.cancelled || e.pending != p {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	e.log.Warnf("подтверждение не получено, откат к предыдущей конфигурации")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	err := e.doRollback(ctx, p, "timeout", "подтверждение не получено в отведённое время")
	switch {
	case errors.Is(err, errRollbackObsolete):
		e.log.Infof("откат отменён: применение подтверждено вовремя")
	case err != nil:
		e.log.Errorf("автоматический откат не удался: %v", err)
		e.mu.Lock()
		if e.pending == p {
			// Между попытками администратор может завершить откат вручную.
			p.timer.Reset(time.Minute)
		}
		e.mu.Unlock()
	}
}

func (e *Engine) doRollback(ctx context.Context, p *pendingCommit, reason, details string) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.pending != p || p.cancelled {
		e.mu.Unlock()
		return errRollbackObsolete
	}
	p.rollbackStarted = true
	failing := e.current
	e.mu.Unlock()

	if err := e.restoreRuntime(ctx, failing.RuntimeNetworkConfig(), p.previous.RuntimeNetworkConfig()); err != nil {
		return err
	}

	info := RollbackInfo{
		At:       time.Now(),
		Revision: p.revision,
		Reason:   reason,
		Details:  details,
	}

	e.mu.Lock()
	e.current = p.previous
	if e.pending == p {
		e.pending = nil
	}
	e.lastRollback = &info
	callback := e.OnRollback
	e.mu.Unlock()

	if callback != nil {
		callback(info)
	}
	e.log.Infof("откат выполнен: %s", details)
	return nil
}

type restoringKey struct{}

// WithRestoring помечает контекст отката применения failing.
func WithRestoring(ctx context.Context, failing *config.Config) context.Context {
	return context.WithValue(ctx, restoringKey{}, failing)
}

// RestoringFrom возвращает конфигурацию, применение которой сейчас
// откатывается, или nil вне отката.
func RestoringFrom(ctx context.Context) *config.Config {
	cfg, _ := ctx.Value(restoringKey{}).(*config.Config)
	return cfg
}

// restoreRuntime возвращает cfg вместо failing. Возврат прежних настроек не
// должен зависеть от того, отвечает ли сейчас провайдер или VPN-сервер.
func (e *Engine) restoreRuntime(ctx context.Context, failing, cfg *config.Config) error {
	t := e.newTolerance(ctx, failing, cfg, true)
	ctx = WithRestoring(withTolerance(ctx, t), failing)
	if err := e.runRuntime(ctx, cfg); err != nil {
		return err
	}
	if err := e.healthRuntime(ctx, cfg); err != nil {
		return fmt.Errorf("проверка после отката: %w", err)
	}
	e.reportProblems(t)
	return nil
}

func (e *Engine) restoreAfterFailure(failing, previousRuntime *config.Config, cause error) error {
	if previousRuntime == nil {
		return cause
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := e.restoreRuntime(ctx, failing, previousRuntime); err != nil {
		return fmt.Errorf("%w; откат не удался: %v", cause, err)
	}
	e.log.Warnf("выполнен откат к предыдущей конфигурации")
	return fmt.Errorf("%w; %w", cause, ErrRestored)
}

func (e *Engine) runRuntime(ctx context.Context, cfg *config.Config) error {
	for _, name := range Order {
		s, ok := e.subsystems[name]
		if !ok {
			continue
		}
		if e.dryRun {
			e.log.Infof("[dry-run] подсистема %s", name)
			continue
		}
		start := time.Now()
		if err := s.Apply(ctx, cfg); err != nil {
			return fmt.Errorf("подсистема %s: %w", name, err)
		}
		e.log.Infof("подсистема %s применена за %s", name, time.Since(start).Round(time.Millisecond))
	}
	return nil
}

func (e *Engine) healthRuntime(ctx context.Context, cfg *config.Config) error {
	if e.dryRun {
		return nil
	}
	for _, name := range Order {
		s, ok := e.subsystems[name]
		if !ok {
			continue
		}
		if err := s.Health(ctx, cfg); err != nil {
			return fmt.Errorf("подсистема %s: %w", name, err)
		}
	}
	return nil
}
