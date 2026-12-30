package apply

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/netos-router/netos/internal/config"
)

// Связь с провайдером или VPN-сервером зависит не от netOS. Подсистема
// называет такой объект ключом и спрашивает Tolerate, можно ли продолжать без
// него. Без tolerance в контексте ответ всегда «нет»: строгая проверка — это
// поведение по умолчанию.

// WANKey, WANSetupKey и ChannelKey — ключи внешних подключений. WANSetupKey
// отличает ненастроенный туннель L2TP (нет шлюза или адреса концентратора) от
// неподнявшегося: после появления сети его нужно настроить заново.
func WANKey(id string) string      { return "wan:" + id }
func WANSetupKey(id string) string { return "wan-setup:" + id }
func ChannelKey(id string) string  { return "channel:" + id }

// LinkReporter сообщает, какие внешние подключения конфигурации сейчас не
// готовы. Проверка однократная, без ожидания.
type LinkReporter interface {
	Unready(ctx context.Context, cfg *config.Config) map[string]bool
}

type tolerance struct {
	all     bool            // запуск и откат: неготовым может быть любое подключение
	allowed map[string]bool // не работали до применения и применением не затронуты

	mu        sync.Mutex
	found     map[string]string
	waited    map[string]bool // ожидание начато с полным временем
	exhausted map[string]bool // вид подключений, ожидание которых уже истекло
}

type toleranceKey struct{}
type linkKey struct{}

func withTolerance(ctx context.Context, t *tolerance) context.Context {
	return context.WithValue(ctx, toleranceKey{}, t)
}

// ForLink связывает контекст с внешним подключением.
func ForLink(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, linkKey{}, key)
}

// Tolerate запоминает неготовность подключения из ForLink и сообщает, можно ли
// продолжать применение без него.
func Tolerate(ctx context.Context, err error) bool {
	t, _ := ctx.Value(toleranceKey{}).(*tolerance)
	key, _ := ctx.Value(linkKey{}).(string)
	if t == nil || key == "" || err == nil || ctx.Err() != nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.all && !t.allowed[key] {
		return false
	}
	if _, known := t.found[key]; !known {
		t.found[key] = err.Error()
	}
	if t.waited[key] {
		t.exhausted[linkKind(key)] = true
	}
	return true
}

// Tolerable сообщает, что применение может продолжиться без подключения из
// ForLink.
func Tolerable(ctx context.Context) bool {
	t, _ := ctx.Value(toleranceKey{}).(*tolerance)
	key, _ := ctx.Value(linkKey{}).(string)
	return t != nil && key != "" && (t.all || t.allowed[key])
}

// WaitTimeout сокращает ожидание до одной проверки, если результат уже
// известен: подключение не работало до применения, либо при запуске или откате
// истекло ожидание другого такого же — это имело то же время.
func WaitTimeout(ctx context.Context, timeout time.Duration) time.Duration {
	t, _ := ctx.Value(toleranceKey{}).(*tolerance)
	key, _ := ctx.Value(linkKey{}).(string)
	if t == nil || key == "" {
		return timeout
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.allowed[key] || t.exhausted[linkKind(key)] {
		return 0
	}
	if t.all {
		t.waited[key] = true
	}
	return timeout
}

func linkKind(key string) string {
	kind, _, _ := strings.Cut(key, ":")
	return kind
}

func (t *tolerance) problems() map[string]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]string, len(t.found))
	for key, reason := range t.found {
		out[key] = reason
	}
	return out
}

func (e *Engine) unready(ctx context.Context, cfg *config.Config) map[string]bool {
	out := map[string]bool{}
	if cfg == nil || e.dryRun {
		return out
	}
	for _, name := range Order {
		if reporter, ok := e.subsystems[name].(LinkReporter); ok {
			for key := range reporter.Unready(ctx, cfg) {
				out[key] = true
			}
		}
	}
	return out
}

func (e *Engine) newTolerance(ctx context.Context, from, to *config.Config, all bool) *tolerance {
	t := &tolerance{all: all, allowed: map[string]bool{}, found: map[string]string{}, waited: map[string]bool{}, exhausted: map[string]bool{}}
	if from == nil || to == nil {
		return t
	}
	for key := range e.unready(ctx, from) {
		if linkUnchanged(from, to, key) {
			t.allowed[key] = true
		}
	}
	return t
}

// linkUnchanged сообщает, что применение не трогает параметры подключения.
// Имя, проверки и вес на его установление не влияют.
func linkUnchanged(from, to *config.Config, key string) bool {
	kind, id, _ := strings.Cut(key, ":")
	switch kind {
	case "wan", "wan-setup":
		before, okBefore := findByID(from.WANs, func(w config.WAN) bool { return w.ID == id })
		after, okAfter := findByID(to.WANs, func(w config.WAN) bool { return w.ID == id })
		if !okBefore || !okAfter || !sameInterface(from, to, after.Interface, map[string]bool{}) {
			return false
		}
		before.Name, before.Probe, before.Weight, before.DNSServers = after.Name, after.Probe, after.Weight, after.DNSServers
		return reflect.DeepEqual(before, after)
	case "channel":
		before, okBefore := findByID(from.Channels, func(ch config.Channel) bool { return ch.ID == id })
		after, okAfter := findByID(to.Channels, func(ch config.Channel) bool { return ch.ID == id })
		before.Name, before.Probe, before.FailMode, before.Fallback, before.AcceptInbound =
			after.Name, after.Probe, after.FailMode, after.Fallback, after.AcceptInbound
		return okBefore && okAfter && reflect.DeepEqual(before, after)
	}
	// Ключ прочих объектов содержит все их параметры.
	return true
}

func findByID[T any](items []T, match func(T) bool) (T, bool) {
	if i := slices.IndexFunc(items, match); i >= 0 {
		return items[i], true
	}
	var zero T
	return zero, false
}

func sameInterface(from, to *config.Config, id string, seen map[string]bool) bool {
	if id == "" || seen[id] {
		return true
	}
	seen[id] = true
	before, okBefore := from.InterfaceByID(id)
	after, okAfter := to.InterfaceByID(id)
	before.Label = after.Label
	if !okBefore || !okAfter || !reflect.DeepEqual(before, after) {
		return false
	}
	for _, member := range after.Members {
		if !sameInterface(from, to, member, seen) {
			return false
		}
	}
	return sameInterface(from, to, after.Parent, seen)
}

// reportProblems запоминает, без каких подключений применена конфигурация.
func (e *Engine) reportProblems(t *tolerance) {
	problems := t.problems()
	keys := make([]string, 0, len(problems))
	for key := range problems {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		e.log.Warnf("применено без неготового подключения %s: %s", key, problems[key])
	}
	e.mu.Lock()
	e.problems = problems
	e.mu.Unlock()
}

const (
	convergeInterval = 10 * time.Second
	convergeRetryMin = 30 * time.Second
	convergeRetryMax = 5 * time.Minute
)

// ApplyStartup применяет уже подтверждённую ревизию при запуске демона.
// Откатываться здесь некуда, а администратору нужна панель, поэтому отказ одной
// подсистемы не останавливает остальные. err возвращается, только если
// конфигурация неприменима или не загружен firewall; прочие отказы попадают в
// degraded, их повторяет Converge.
func (e *Engine) ApplyStartup(ctx context.Context, cfg *config.Config) (degraded, err error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if res := cfg.Validate(); res.HasErrors() {
		return nil, fmt.Errorf("конфигурация не прошла проверку: %d ошибок", len(res.Problems))
	}
	_, runtime, err := prepareRuntimeTransition(nil, cfg)
	if err != nil {
		return nil, err
	}
	e.linksAppeared(runtime)
	degraded, err = e.applyAll(ctx, runtime, Order)
	if err == nil {
		e.mu.Lock()
		e.current = cfg
		e.mu.Unlock()
	}
	return degraded, err
}

// applyAll вызывается под opMu. Полный проход по Order заново собирает список
// неготовых подключений, частичный его только дополняет.
func (e *Engine) applyAll(ctx context.Context, runtime *config.Config, names []string) (degraded, err error) {
	t := e.startup
	e.startup = nil
	if t == nil {
		t = e.newTolerance(ctx, runtime, runtime, true)
	}
	// Раннее восстановление могло не найти то, что полный проход уже установил.
	t.found = map[string]string{}
	ctx = withTolerance(ctx, t)
	failures := map[string]error{}
	for _, name := range names {
		if s, ok := e.subsystems[name]; ok {
			if err := s.Apply(ctx, runtime); err != nil {
				failures[name] = err
			}
		}
	}
	for _, name := range names {
		if s, ok := e.subsystems[name]; ok && failures[name] == nil {
			if err := s.Health(ctx, runtime); err != nil {
				failures[name] = err
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if failure := failures["firewall"]; failure != nil {
		return nil, fmt.Errorf("подсистема firewall: %w", failure)
	}
	var failed []string
	var joined []error
	for _, name := range names {
		if failures[name] != nil {
			failed = append(failed, name)
			joined = append(joined, fmt.Errorf("подсистема %s: %w", name, failures[name]))
		}
	}
	if len(names) < len(Order) {
		e.mu.Lock()
		for key, reason := range e.problems {
			if _, known := t.found[key]; !known {
				t.found[key] = reason
			}
		}
		e.mu.Unlock()
	}
	e.reportProblems(t)
	e.mu.Lock()
	e.failed = failed
	e.mu.Unlock()
	return errors.Join(joined...), nil
}

// Degraded сообщает, что после запуска часть подсистем ещё не применена.
func (e *Engine) Degraded() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.failed) > 0
}

// Converge доводит применённую конфигурацию до полной, когда возвращается
// связь с провайдером или VPN-сервером, и повторяет отказавшие при запуске
// подсистемы. settled вызывается на каждом шаге без отказавших подсистем.
func (e *Engine) Converge(ctx context.Context, settled func()) {
	ticker := time.NewTicker(convergeInterval)
	defer ticker.Stop()
	// Отказавшая подсистема только что проверена: первый повтор — через паузу.
	retryAt, delay := time.Now().Add(convergeRetryMin), convergeRetryMin
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		switch attempted, unfinished := e.convergeOnce(ctx, time.Now().After(retryAt)); {
		case !unfinished:
			retryAt, delay = time.Time{}, 0
		case attempted:
			delay = min(max(2*delay, convergeRetryMin), convergeRetryMax)
			retryAt = time.Now().Add(delay)
		}
		if settled != nil && !e.Degraded() {
			settled()
		}
	}
}

// convergeOnce сообщает, выполнялся ли повтор и осталась ли работа. Пока
// пауза не истекла (due ложно), подсистемы не трогаются.
func (e *Engine) convergeOnce(ctx context.Context, due bool) (attempted, unfinished bool) {
	e.mu.Lock()
	pending := e.pending != nil
	unfinished = len(e.problems) > 0 || len(e.failed) > 0
	current := e.current
	e.mu.Unlock()
	if pending || current == nil {
		return false, unfinished
	}
	appeared := e.linksAppeared(current)
	if !appeared && (!unfinished || !due) {
		return false, unfinished
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	current, failed, problems := e.current, e.failed, e.problems
	pending = e.pending != nil
	e.mu.Unlock()
	if current == nil || pending {
		return false, true
	}
	runtime := current.RuntimeNetworkConfig()
	names := failed
	if slices.Contains(failed, "wan") || slices.Contains(failed, "channels") {
		// Правила firewall строятся по адресам, которые сохраняют wan и channels.
		names = append(slices.Clip(failed), "firewall")
	}
	if appeared {
		e.log.Infof("появился порт из конфигурации, применяю конфигурацию повторно")
		names = Order
	}
	if len(problems) > 0 && !appeared {
		unready := e.unready(ctx, runtime)
		for key := range problems {
			if !unready[key] {
				e.log.Infof("подключение %s готово, применяю конфигурацию повторно", key)
				names = Order
				break
			}
		}
	}
	if len(names) == 0 {
		return false, true
	}
	degraded, err := e.applyAll(ctx, runtime, names)
	if err = errors.Join(degraded, err); err != nil && ctx.Err() == nil {
		e.log.Warnf("повторное применение: %v", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return true, len(e.problems) > 0 || len(e.failed) > 0
}

// linksAppeared запоминает индексы настроенных физических портов и сообщает,
// появился ли порт или сменил индекс (вынут и вставлен) с прошлой проверки.
// Порт, которого не было при применении, не попадает ни в мост, ни под
// клиент DHCP: его юнит связан с устройством и с ним же останавливается.
// Пропажа порта сама по себе ничего не требует; порт, только что добавленный
// в конфигурацию, применён вместе с ней.
func (e *Engine) linksAppeared(cfg *config.Config) bool {
	if e.dryRun || e.scanLinks == nil {
		return false
	}
	now := e.scanLinks(cfg)
	if now == nil {
		return false // Ядро не ответило: сравнивать не с чем.
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	before := e.links
	e.links = now
	for name, index := range now {
		if previous, known := before[name]; known && index != 0 && index != previous {
			return true
		}
	}
	return false
}

// physicalLinks — один запрос списка интерфейсов к ядру. Отсутствующий порт
// записывается нулём.
func physicalLinks(cfg *config.Config) map[string]int {
	out := map[string]int{}
	for _, i := range cfg.Interfaces {
		if i.Enabled && i.Type == "physical" {
			out[i.Name] = 0
		}
	}
	if len(out) == 0 {
		return out
	}
	links, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, link := range links {
		if _, wanted := out[link.Name]; wanted {
			out[link.Name] = link.Index
		}
	}
	return out
}
