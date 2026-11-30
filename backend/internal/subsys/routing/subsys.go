// Package routing управляет таблицами маршрутизации, статическими маршрутами
// и правилами выбора таблиц.
//
// Это фундамент для выбора канала под каждого клиента: канал получает
// собственную таблицу с маршрутом по умолчанию через свой туннель, а правило
// направляет в неё помеченный трафик. Пока каналов нет, тот же механизм
// доступен администратору напрямую.
package routing

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

// Файл с именами таблиц. Именованные таблицы удобнее номеров: команда
// ip route show table netos-vpn читается без сверки с документацией.
var rtTablesPath = "/etc/iproute2/rt_tables.d/netos.conf"

// Собственный протокол маршрутов аплинков. Пользовательская статика
// использует стандартный proto static и не требует отдельной регистрации.
var rtProtosPath = "/etc/iproute2/rt_protos.d/netos.conf"

// Приоритеты правил netOS занимают отдельный диапазон, чтобы не спорить с
// правилами системы (0, 32766, 32767) и оставить место для ручных.
const (
	rulePriorityBase = 20000
	rulePriorityMax  = 29999
)

type Subsystem struct {
	Runner system.Runner
}

func New(r system.Runner) *Subsystem { return &Subsystem{Runner: r} }

func (s *Subsystem) Name() string { return "routing" }

func (s *Subsystem) Plan(old, new *config.Config) ([]apply.Action, error) {
	return s.PlanContext(context.Background(), old, new)
}

func (s *Subsystem) PlanContext(ctx context.Context, old, new *config.Config) ([]apply.Action, error) {
	var actions []apply.Action

	if old == nil {
		if n := len(enabledRoutes(new)); n > 0 {
			actions = append(actions, apply.Action{
				Kind: "create", Target: "статические маршруты", Detail: fmt.Sprintf("%d шт.", n),
			})
		}
		if n := len(enabledRules(new)); n > 0 {
			actions = append(actions, apply.Action{
				Kind: "create", Target: "правила маршрутизации", Detail: fmt.Sprintf("%d шт.", n),
			})
		}
		return actions, nil
	}

	oldRoutes, newRoutes := enabledRoutes(old), enabledRoutes(new)
	routesEqual := reflect.DeepEqual(oldRoutes, newRoutes)
	oldRules, newRules := enabledRules(old), enabledRules(new)
	rulesChanged := !reflect.DeepEqual(oldRules, newRules)
	readRules := sync.OnceValues(func() (ruleSnapshot, error) {
		out, err := s.Runner.Run(ctx, "ip", "-4", "rule", "show")
		if err != nil {
			return ruleSnapshot{}, err
		}
		match, unique := compareRules(out, new, newRules)
		return ruleSnapshot{output: out, unchanged: match && unique}, nil
	})
	if !reflect.DeepEqual(old.Routing.Tables, new.Routing.Tables) {
		action := apply.Action{Kind: "update", Target: "таблицы маршрутизации"}
		if routesEqual && !rulesChanged && s.unusedTablesOnly(ctx, old, new, oldRoutes, oldRules, readRules) {
			action.Confirmation = apply.ConfirmationSafe
		}
		actions = append(actions, action)
	}
	if !routesEqual {
		actions = append(actions, apply.Action{Kind: "update", Target: "статические маршруты"})
	}
	drift := false
	if !rulesChanged {
		live, err := readRules()
		if err != nil {
			return nil, err
		}
		drift = !live.unchanged
	}
	if rulesChanged || drift {
		actions = append(actions, apply.Action{
			Kind: "update", Target: "правила маршрутизации", Disruptive: true,
		})
	}
	if !drift && len(actions) > 0 && routingNamesOnly(old, new, oldRoutes, newRoutes) && s.unusedTablesOnly(ctx, old, old, oldRoutes, oldRules, readRules) {
		// Identical table registries leave only the helper's exact live-state
		// checks: a name edit must not silently exempt concurrent route repair.
		for i := range actions {
			actions[i].Disruptive = false
			actions[i].Confirmation = apply.ConfirmationSafe
		}
	}
	return actions, nil
}

func routingNamesOnly(old, next *config.Config, oldRoutes, newRoutes []config.StaticRoute) bool {
	strip := func(cfg *config.Config, routes []config.StaticRoute) config.Routing {
		out := cfg.Routing
		out.Static = append([]config.StaticRoute(nil), routes...)
		out.Rules = append([]config.RouteRule(nil), out.Rules...)
		for i := range out.Static {
			out.Static[i].Name = ""
		}
		for i := range out.Rules {
			out.Rules[i].Name = ""
		}
		return out
	}
	return reflect.DeepEqual(strip(old, oldRoutes), strip(next, newRoutes))
}

func (s *Subsystem) Apply(ctx context.Context, cfg *config.Config) error {
	if err := s.writeProtos(); err != nil {
		return err
	}
	if err := s.writeTables(cfg); err != nil {
		return err
	}
	if err := s.applyRoutes(ctx, cfg); err != nil {
		return err
	}
	return s.applyRules(ctx, cfg)
}

// writeTables регистрирует имена таблиц, чтобы к ним можно было обращаться по
// имени и в командах netOS, и вручную из консоли.
func (s *Subsystem) writeTables(cfg *config.Config) error {
	var b strings.Builder
	b.WriteString("# Сгенерировано netOS. Правки будут перезаписаны.\n")
	for _, t := range cfg.Routing.Tables {
		fmt.Fprintf(&b, "%d\t%s\n", t.Number, t.Name)
	}
	return writeRegistry(rtTablesPath, []byte(b.String()))
}

// writeProtos регистрирует имя протокола, чтобы ip route показывал proto netos
// вместо голого номера.
func (s *Subsystem) writeProtos() error {
	var b strings.Builder
	b.WriteString("# Сгенерировано netOS. Правки будут перезаписаны.\n")
	fmt.Fprintf(&b, "%d\t%s\n", config.RouteProto, config.RouteProtoName)
	return writeRegistry(rtProtosPath, []byte(b.String()))
}

func writeRegistry(path string, data []byte) error {
	const mode = 0o644
	info, err := os.Lstat(path)
	if err == nil && info.Mode().IsRegular() && info.Size() == int64(len(data)) &&
		(runtime.GOOS == "windows" || info.Mode() == mode) && !system.FileChanged(path, data) {
		return nil
	}
	return system.WriteFileAtomic(path, data, mode)
}

// applyRoutes приводит статические маршруты к описанному виду.
//
// netOS владеет полным набором статических маршрутов во всех таблицах.
// При очистке учитываются proto static и прежний netos-static (202).
// Маршруты аплинков с proto 201, а также DHCP и маршруты ядра не затрагиваются.
func (s *Subsystem) applyRoutes(ctx context.Context, cfg *config.Config) error {
	wanted := map[string]map[routeIdentity]config.StaticRoute{"-4": {}, "-6": {}}
	live := map[string]map[routeIdentity]string{"-4": {}, "-6": {}}
	base, tunnels := splitRoutes(cfg, true)
	for _, routes := range [][]config.StaticRoute{base, tunnels} {
		for _, r := range routes {
			wanted[routeFamily(r)][staticRouteKey(r)] = r
		}
	}

	for _, family := range []string{"-4", "-6"} {
		// table all находит хвосты даже в таблицах, уже удалённых из конфигурации.
		for _, protocol := range []string{"static", fmt.Sprint(config.StaticRouteProto)} {
			out, err := s.Runner.Run(ctx, "ip", family, "route", "show", "table", "all", "proto", protocol)
			if err != nil {
				return fmt.Errorf("чтение статических маршрутов (%s, proto %s): %w", family, protocol, err)
			}
			for _, line := range strings.Split(out, "\n") {
				line = strings.TrimSpace(line)
				// Строки nexthop продолжают многопутевой маршрут: его целиком
				// снимает del по первой строке, а сами они для del не годятся.
				if line == "" || strings.HasPrefix(line, "nexthop ") {
					continue
				}
				key := routeLineKey(line).configuredKey(wanted[family])
				if _, keep := wanted[family][key]; keep {
					if protocol == "static" {
						live[family][key] = line
						delete(wanted[family], key)
					}
					continue
				}
				args := append([]string{family, "route", "del"}, system.ReplayableRouteFields(line)...)
				if _, err := s.Runner.Run(ctx, "ip", args...); err != nil {
					return fmt.Errorf("удаление старого маршрута %q: %w", line, err)
				}
			}
		}
	}

	return s.installRoutes(ctx, base, live)
}

func (s *Subsystem) installRoutes(ctx context.Context, routes []config.StaticRoute, live map[string]map[routeIdentity]string) error {
	for _, r := range routes {
		if staticRouteAlreadyApplied(live[routeFamily(r)][staticRouteKey(r)], r) {
			continue
		}
		args := []string{routeFamily(r), "route", "replace"}

		switch r.Type {
		case "blackhole", "unreachable", "prohibit":
			args = append(args, r.Type, r.Destination)
		default:
			args = append(args, r.Destination)
			if r.Gateway != "" {
				args = append(args, "via", r.Gateway)
			}
			if r.Interface != "" {
				args = append(args, "dev", r.Interface)
			}
		}
		if r.Metric > 0 {
			args = append(args, "metric", fmt.Sprint(r.Metric))
		}
		if r.Table != "" {
			args = append(args, "table", r.Table)
		}
		args = append(args, "proto", "static")

		if _, err := s.Runner.Run(ctx, "ip", args...); err != nil {
			err = fmt.Errorf("маршрут %s: %w", r.Destination, err)
			if apply.Tolerate(apply.ForLink(ctx, routeLinkKey(r)), err) {
				continue
			}
			return err
		}
	}
	return nil
}

func routeLinkKey(r config.StaticRoute) string {
	return fmt.Sprintf("route:%+v", staticRouteKey(r))
}

// Unready перечисляет статические маршруты, которых сейчас нет в ядре: их
// шлюз или интерфейс может принадлежать ещё не поднявшемуся подключению.
func (s *Subsystem) Unready(ctx context.Context, cfg *config.Config) map[string]bool {
	routes := enabledRoutes(cfg)
	live, err := (&TunnelRoutes{Runner: s.Runner}).snapshot(ctx, routes)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, r := range routes {
		if !staticRouteAlreadyApplied(live[routeFamily(r)][staticRouteKey(r)], r) {
			out[routeLinkKey(r)] = true
		}
	}
	return out
}

func routeFamily(r config.StaticRoute) string {
	for _, value := range []string{r.Destination, r.Gateway} {
		if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Addr().Is6() {
			return "-6"
		}
		if addr, err := netip.ParseAddr(value); err == nil && addr.Is6() {
			return "-6"
		}
	}
	return "-4"
}

type routeIdentity struct {
	table, destination, routeType, gateway, iface string
	metric                                        int
}

func (key routeIdentity) configuredKey(wanted map[routeIdentity]config.StaticRoute) routeIdentity {
	if key.gateway != "" && key.iface != "" {
		implicit := key
		implicit.iface = ""
		if _, ok := wanted[implicit]; ok {
			return implicit
		}
	}
	return key
}

func routeKey(table, destination, routeType, gateway, iface string, metric int) routeIdentity {
	// IPv6 reject routes report the kernel's synthetic loopback device.
	// No device is passed when creating these routes.
	if routeType == "blackhole" || routeType == "unreachable" || routeType == "prohibit" {
		iface = ""
	}
	if table == "main" {
		table = ""
	}
	// ip route show renders host prefixes without /32 or /128.
	if prefix, err := netip.ParsePrefix(destination); err == nil {
		if prefix.Bits() == 0 {
			destination = "default"
		} else {
			destination = prefix.Masked().String()
		}
	} else if addr, err := netip.ParseAddr(destination); err == nil {
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		destination = netip.PrefixFrom(addr, bits).String()
	}
	if addr, err := netip.ParseAddr(gateway); err == nil {
		gateway = addr.String()
	}
	if routeType == "" {
		routeType = "unicast"
	}
	return routeIdentity{table, destination, routeType, gateway, iface, metric}
}

func staticRouteKey(r config.StaticRoute) routeIdentity {
	metric := r.Metric
	// Linux assigns metric 1024 to IPv6 routes without an explicit metric.
	if metric == 0 && routeFamily(r) == "-6" {
		metric = config.DefaultIPv6RouteMetric
	}
	// installRoutes omits the next hop for reject routes.
	switch r.Type {
	case "blackhole", "unreachable", "prohibit":
		r.Gateway = ""
	}
	return routeKey(r.Table, r.Destination, r.Type, r.Gateway, r.Interface, metric)
}

func routeLineKey(line string) routeIdentity {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return routeIdentity{}
	}
	destination := fields[0]
	routeType := "unicast"
	if (destination == "blackhole" || destination == "unreachable" || destination == "prohibit") && len(fields) > 1 {
		routeType = destination
		destination = fields[1]
	}
	table, gateway, iface, metric := "", "", "", 0
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "table":
			table = fields[i+1]
		case "via":
			gateway = fields[i+1]
		case "dev":
			iface = fields[i+1]
		case "metric":
			_, _ = fmt.Sscan(fields[i+1], &metric)
		}
	}
	// Some iproute2 outputs omit the default metric.
	if metric == 0 && (strings.Contains(destination, ":") || strings.Contains(gateway, ":")) {
		metric = config.DefaultIPv6RouteMetric
	}
	return routeKey(table, destination, routeType, gateway, iface, metric)
}

// applyRules сохраняет полностью совпадающий набор правил выбора таблиц.
// При расхождении остаётся полная пересборка принадлежащего netOS диапазона.
func (s *Subsystem) applyRules(ctx context.Context, cfg *config.Config) error {
	out, err := s.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	if rulesAlreadyApplied(out, cfg) {
		return nil
	}
	for _, line := range strings.Split(out, "\n") {
		prio := leadingPriority(line)
		if prio < rulePriorityBase || prio > rulePriorityMax {
			continue
		}
		if _, err := s.Runner.Run(ctx, "ip", "-4", "rule", "del", "priority", fmt.Sprint(prio)); err != nil {
			return fmt.Errorf("удаление старого правила с приоритетом %d: %w", prio, err)
		}
	}

	for _, r := range enabledRules(cfg) {
		args := []string{"-4", "rule", "add"}
		if r.From != "" {
			args = append(args, "from", r.From)
		} else {
			args = append(args, "from", "all")
		}
		if r.To != "" {
			args = append(args, "to", r.To)
		}
		if r.FwMark != "" {
			args = append(args, "fwmark", r.FwMark)
		}
		if r.Interface != "" {
			args = append(args, "iif", r.Interface)
		}
		priority := r.Priority
		if priority < rulePriorityBase || priority > rulePriorityMax {
			priority = rulePriorityBase + 100
		}
		args = append(args, "priority", fmt.Sprint(priority), "lookup", r.Table)

		if _, err := s.Runner.Run(ctx, "ip", args...); err != nil {
			return fmt.Errorf("правило маршрутизации %s: %w", r.Name, err)
		}
	}
	return nil
}

func (s *Subsystem) Health(ctx context.Context, cfg *config.Config) error {
	rules := enabledRules(cfg)
	out, err := s.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	if matches, _ := compareRules(out, cfg, rules); !matches {
		return fmt.Errorf("правила маршрутизации в ядре расходятся с конфигурацией")
	}
	return nil
}

// ---------------------------------------------------------------------------

func enabledRoutes(cfg *config.Config) []config.StaticRoute {
	base, tunnels := splitRoutes(cfg, true)
	return append(base, tunnels...)
}

func enabledRules(cfg *config.Config) []config.RouteRule {
	var out []config.RouteRule
	for _, r := range cfg.Routing.Rules {
		if r.Enabled && r.Table != "" {
			out = append(out, r)
		}
	}
	return out
}

// leadingPriority вытаскивает приоритет из строки вида "20100: from all ...".
func leadingPriority(line string) int {
	line = strings.TrimSpace(line)
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return -1
	}
	n := 0
	for _, ch := range line[:idx] {
		if ch < '0' || ch > '9' {
			return -1
		}
		n = n*10 + int(ch-'0')
	}
	return n
}
