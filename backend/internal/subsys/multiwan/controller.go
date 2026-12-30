// Package multiwan контролирует доступность нескольких аплинков и убирает
// маршрут отказавшего подключения до его восстановления.
package multiwan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	goruntime "runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

type Logger interface {
	Infof(string, ...any)
	Warnf(string, ...any)
}

type discardLogger struct{}

func (discardLogger) Infof(string, ...any) {}
func (discardLogger) Warnf(string, ...any) {}

type linkState struct {
	Failures  int
	Successes int
	Down      bool
	Next      time.Time
}

type Controller struct {
	Runner    system.Runner
	StatePath string
	Logger    Logger
	Probe     func(context.Context, config.WAN, string) bool
	// Notify reports an uplink becoming unavailable or available again; optional.
	Notify func(up bool, name, detail string)

	mu             sync.Mutex
	probeMu        sync.RWMutex
	probeDown      map[string]bool
	states         map[string]*linkState
	suppressed     map[string]string
	knownRoutes    map[string]string
	pausedUntil    time.Time
	balanceDirty   bool
	pppRoutesDirty bool
	leaseDir       string // where the DHCP client script keeps each uplink's address
	leases         map[string]time.Time
}

func (c *Controller) notify(up bool, name, detail string) {
	if c.Notify != nil {
		c.Notify(up, name, detail)
	}
}

// ProbeDown reports the last completed health decision for an uplink.
func (c *Controller) ProbeDown(id string) bool {
	c.probeMu.RLock()
	defer c.probeMu.RUnlock()
	return c.probeDown[id]
}

// Publish only after a completed operation, while mu still protects states.
// Status readers must not wait for network probes or route reconciliation.
func (c *Controller) publishProbeStatus() {
	c.probeMu.Lock()
	defer c.probeMu.Unlock()
	for id := range c.probeDown {
		if state := c.states[id]; state == nil || !state.Down {
			delete(c.probeDown, id)
		}
	}
	for id, state := range c.states {
		if state.Down {
			if c.probeDown == nil {
				c.probeDown = make(map[string]bool)
			}
			c.probeDown[id] = true
		}
	}
}

const (
	tableBase    = 3000
	markBase     = 0x3000
	priorityBase = 30000
)

func Table(w config.WAN) int    { return tableBase + w.Index }
func Mark(w config.WAN) int     { return markBase + w.Index }
func Priority(w config.WAN) int { return priorityBase + w.Index }

func New(r system.Runner, stateDir string, logger Logger) *Controller {
	if logger == nil {
		logger = discardLogger{}
	}
	c := &Controller{Runner: r, StatePath: filepath.Join(stateDir, "multiwan-suppressed.json"), Logger: logger, leaseDir: "/run"}
	c.Probe = c.probe
	return c
}

func (c *Controller) Name() string { return "multiwan" }

func (c *Controller) Plan(old, next *config.Config) ([]apply.Action, error) {
	return c.PlanContext(context.Background(), old, next)
}

func (c *Controller) PlanContext(ctx context.Context, old, next *config.Config) ([]apply.Action, error) {
	if old == nil || !reflect.DeepEqual(old.MultiWAN, next.MultiWAN) || !reflect.DeepEqual(old.WANs, next.WANs) {
		if next.MultiWAN.Enabled {
			return []apply.Action{{Kind: "update", Target: "Multi-WAN failover", Detail: "пробы доступности", Disruptive: true}}, nil
		}
		if old != nil && old.MultiWAN.Enabled {
			return []apply.Action{{Kind: "delete", Target: "Multi-WAN failover", Disruptive: true}}, nil
		}
	}
	if old != nil {
		if err := c.Health(ctx, next); err != nil {
			return []apply.Action{{Kind: "update", Target: "Multi-WAN", Detail: err.Error(), Disruptive: true}}, nil
		}
	}
	return nil, nil
}

// Apply возвращает маршруты, которые монитор мог снять до перезапуска или
// изменения конфигурации. После успешного применения Run начнёт новый цикл.
func (c *Controller) Apply(ctx context.Context, cfg *config.Config) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.publishProbeStatus()
	if err := c.load(); err != nil {
		return err
	}
	configuredWANs := make(map[string]config.WAN, len(cfg.WANs))
	for _, wan := range cfg.WANs {
		configuredWANs[wan.ID] = wan
	}
	for id, line := range c.suppressed {
		wan, configured := configuredWANs[id]
		if !configured || !wan.Enabled {
			// WAN.Apply has already removed this uplink's routes. Its old
			// failover snapshot must not resurrect the deleted configuration.
			continue
		}
		iface := interfaceName(cfg, wan)
		if routeIface(line) != "" && routeIface(line) != iface {
			continue
		}
		// WAN.Apply has already installed the new route. A failover snapshot
		// from the previous metric or gateway must not restore the old default.
		if (wan.Proto == "pppoe" || wan.Proto == "l2tp") && routeMetric(line) != wan.Metric {
			continue
		}
		live, err := c.defaultRoute(ctx, iface)
		if err != nil {
			return err
		}
		if live != "" && live != line {
			continue
		}
		if err := c.restore(ctx, line); err != nil {
			return fmt.Errorf("восстановление аплинка %s: %w", id, err)
		}
	}
	c.suppressed = map[string]string{}
	c.states = map[string]*linkState{}
	c.knownRoutes = map[string]string{}
	c.pausedUntil = time.Now().Add(15 * time.Second)
	if err := c.save(); err != nil {
		return err
	}
	if err := c.reconcileBalance(ctx, cfg); err != nil {
		c.balanceDirty = cfg.MultiWAN.Enabled && cfg.MultiWAN.Mode == "balance"
		return err
	}
	for _, wan := range cfg.WANs {
		if !wan.Enabled {
			continue
		}
		line, err := c.defaultRoute(ctx, interfaceName(cfg, wan))
		if err != nil {
			return err
		}
		if line != "" {
			c.knownRoutes[wan.ID] = line
		}
	}
	c.balanceDirty = false
	c.pppRoutesDirty = false
	return nil
}

func (c *Controller) Health(ctx context.Context, cfg *config.Config) error {
	suppressed, err := readSuppressed(c.StatePath)
	if err != nil {
		return err
	}
	wanByID := map[string]config.WAN{}
	for _, wan := range cfg.WANs {
		if wan.Enabled {
			wanByID[wan.ID] = wan
		}
	}
	if len(suppressed) > 0 && (!cfg.MultiWAN.Enabled || cfg.MultiWAN.Mode != "failover") {
		return fmt.Errorf("подавленные маршруты остались вне режима failover")
	}
	for id, line := range suppressed {
		wan, ok := wanByID[id]
		if !ok || strings.TrimSpace(line) == "" {
			return fmt.Errorf("состояние подавленного аплинка %s не соответствует конфигурации", id)
		}
		live, err := c.defaultRoute(ctx, interfaceName(cfg, wan))
		if err != nil {
			return err
		}
		if live != "" {
			return fmt.Errorf("маршрут аплинка %s одновременно сохранён как подавленный и присутствует", wan.Name)
		}
	}

	ownedPath := c.balanceOwnedPath()
	var owned []int
	data, err := os.ReadFile(ownedPath)
	if err == nil {
		if err := json.Unmarshal(data, &owned); err != nil {
			return fmt.Errorf("разбор ownership Multi-WAN balance: %w", err)
		}
		info, statErr := os.Stat(ownedPath)
		if statErr != nil {
			return statErr
		}
		if goruntime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			return fmt.Errorf("права ownership Multi-WAN balance: %04o", info.Mode().Perm())
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	var expected []int
	if cfg.MultiWAN.Enabled || len(enabledWANs(cfg)) > 1 {
		for _, wan := range cfg.WANs {
			if wan.Enabled {
				expected = append(expected, wan.Index)
			}
		}
		sort.Ints(expected)
	}
	if !reflect.DeepEqual(owned, expected) {
		return fmt.Errorf("ownership Multi-WAN balance расходится с конфигурацией")
	}
	if len(expected) == 0 {
		return nil
	}
	rules, err := c.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	for _, wan := range cfg.WANs {
		if !wan.Enabled {
			continue
		}
		table := fmt.Sprint(Table(wan))
		routes, err := c.Runner.Run(ctx, "ip", "-4", "route", "show", "table", table)
		if err != nil {
			if !missingFIBTable(err) {
				return err
			}
			routes = ""
		}
		if !hasBlackholeDefault(routes) {
			return fmt.Errorf("в таблице balance %s нет защитного blackhole default", wan.Name)
		}
		ruleOK := hasBalanceRule(rules, fmt.Sprint(Priority(wan)), fmt.Sprintf("0x%x", Mark(wan)), table)
		if !cfg.MultiWAN.Enabled || cfg.MultiWAN.Mode == "failover" {
			ruleOK = ruleOK && hasProbeRule(rules, fmt.Sprint(Priority(wan)), interfaceName(cfg, wan), table)
		}
		if !ruleOK {
			return fmt.Errorf("правило balance %s отсутствует или указывает не в ту таблицу", wan.Name)
		}
	}
	return nil
}

func readSuppressed(path string) (map[string]string, error) {
	out := map[string]string{}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("разбор состояния подавленных маршрутов: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if goruntime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("права состояния подавленных маршрутов: %04o", info.Mode().Perm())
	}
	return out, nil
}

func hasBlackholeDefault(routes string) bool {
	for _, line := range strings.Split(routes, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "blackhole" && fields[1] == "default" {
			return true
		}
	}
	return false
}

func (c *Controller) Run(ctx context.Context, current func() *config.Config) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer c.restoreAll()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.tick(ctx, current())
		}
	}
}

func (c *Controller) restoreAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for id, line := range c.suppressed {
		if err := c.restore(ctx, line); err != nil {
			c.Logger.Warnf("Multi-WAN: маршрут %s не восстановлен при остановке: %v", id, err)
			continue
		}
		delete(c.suppressed, id)
	}
	_ = c.save()
}

func (c *Controller) tick(ctx context.Context, cfg *config.Config) {
	if cfg == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.publishProbeStatus()
	if time.Now().Before(c.pausedUntil) {
		return
	}
	if c.states == nil {
		c.states = map[string]*linkState{}
	}
	if c.knownRoutes == nil {
		c.knownRoutes = map[string]string{}
	}
	if c.suppressed == nil {
		if err := c.load(); err != nil {
			c.Logger.Warnf("Multi-WAN: состояние подавленных маршрутов не загружено: %v", err)
			return
		}
	}
	wanted := map[string]bool{}
	balanceChanged := false
	if cfg.MultiWAN.Enabled {
		for _, wan := range cfg.WANs {
			if !wan.Enabled || !wan.Probe.Enabled {
				continue
			}
			wanted[wan.ID] = true
			state := c.states[wan.ID]
			if state == nil {
				state = &linkState{}
				c.states[wan.ID] = state
			}
			if time.Now().Before(state.Next) {
				continue
			}
			interval := time.Duration(wan.Probe.Interval) * time.Second
			if interval <= 0 {
				interval = 10 * time.Second
			}
			state.Next = time.Now().Add(interval)
			iface := interfaceName(cfg, wan)
			if cfg.MultiWAN.Mode == "failover" {
				if err := c.refreshProbeRoute(ctx, wan, iface); err != nil {
					c.Logger.Warnf("Multi-WAN: маршрут проверки %s: %v", wan.Name, err)
				}
			}
			ok := iface != "" && c.Probe(ctx, wan, iface)
			if c.record(ctx, wan, iface, state, ok, cfg.MultiWAN.Mode == "failover") {
				balanceChanged = true
			}
		}
	}
	if cfg.MultiWAN.Enabled && cfg.MultiWAN.Mode == "balance" {
		c.balanceDirty = c.balanceDirty || balanceChanged
		if c.balanceDirty {
			if err := c.reconcileBalance(ctx, cfg); err != nil {
				c.Logger.Warnf("Multi-WAN: balance state не пересобран: %v", err)
			} else if err := c.reconcileBalanceClassifier(ctx, cfg); err != nil {
				c.Logger.Warnf("Multi-WAN: классификатор balance не пересобран: %v", err)
			} else {
				c.balanceDirty = false
			}
		}
	} else {
		c.balanceDirty = false
	}
	// PPP reconnects independently of an apply. The kernel removes routes
	// through a vanished PPP device from our client tables; when it returns,
	// rebuild those tables even if the Multi-WAN switch is off. A second WAN
	// still uses these tables to keep forwarded flows on their selected path.
	enabledCount := 0
	var restoreWANs map[string]bool
	for id := range c.suppressed {
		if !wanted[id] {
			if restoreWANs == nil {
				restoreWANs = make(map[string]bool)
			}
			restoreWANs[id] = false
		}
	}
	for _, wan := range cfg.WANs {
		if wan.Enabled {
			enabledCount++
			if _, needsRestore := restoreWANs[wan.ID]; needsRestore {
				restoreWANs[wan.ID] = true
			}
		}
	}
	keepPPP := map[string]bool{}
	if enabledCount > 1 {
		for _, wan := range cfg.WANs {
			if !wan.Enabled || (wan.Proto != "pppoe" && wan.Proto != "l2tp") {
				continue
			}
			// Retain the last route even if its refresh fails, for the next retry.
			keepPPP[wan.ID] = true
			line, err := c.defaultRoute(ctx, interfaceName(cfg, wan))
			if err != nil {
				c.pppRoutesDirty = true
				c.Logger.Warnf("Multi-WAN: маршрут PPP %s: %v", wan.Name, err)
				continue
			}
			if line == c.knownRoutes[wan.ID] && !c.pppRoutesDirty {
				continue
			}
			// A vanished PPP device removes client-table routes. After a failed
			// read/rebuild, the same main route text does not prove those survived.
			c.pppRoutesDirty = true
			if err := c.reconcileBalance(ctx, cfg); err != nil {
				c.Logger.Warnf("Multi-WAN: таблица PPP %s не пересобрана: %v", wan.Name, err)
				continue
			}
			c.pppRoutesDirty = false
			c.knownRoutes[wan.ID] = line
		}
	}
	if cfg.MultiWAN.Enabled || enabledCount > 1 {
		c.followDHCPLeases(ctx, cfg)
	}
	for id, line := range c.suppressed {
		if wanted[id] {
			continue
		}
		if restoreWANs[id] {
			if err := c.restore(ctx, line); err != nil {
				c.Logger.Warnf("Multi-WAN: восстановление %s: %v", id, err)
				continue
			}
		}
		delete(c.suppressed, id)
		delete(c.states, id)
		_ = c.save()
	}
	for id := range c.knownRoutes {
		if !wanted[id] && !keepPPP[id] {
			delete(c.knownRoutes, id)
		}
	}
}

func (c *Controller) record(ctx context.Context, wan config.WAN, iface string, state *linkState, ok, suppress bool) bool {
	fail := wan.Probe.FailThreshold
	if fail <= 0 {
		fail = 3
	}
	rise := wan.Probe.RiseThreshold
	if rise <= 0 {
		rise = 2
	}
	if ok {
		state.Failures = 0
		state.Successes++
		if state.Down && state.Successes >= rise {
			if suppress {
				if err := c.restore(ctx, c.suppressed[wan.ID]); err != nil {
					c.Logger.Warnf("Multi-WAN: %s снова доступен, маршрут не восстановлен: %v", wan.Name, err)
					return false
				}
			}
			delete(c.suppressed, wan.ID)
			state.Down = false
			_ = c.save()
			c.Logger.Infof("Multi-WAN: аплинк %s восстановлен", wan.Name)
			c.notify(true, wan.Name, "")
			return true
		}
		return false
	}
	state.Successes = 0
	state.Failures++
	if state.Down || state.Failures < fail {
		return false
	}
	if !suppress {
		state.Down = true
		c.Logger.Warnf("Multi-WAN: аплинк %s недоступен", wan.Name)
		c.notify(false, wan.Name, "")
		return true
	}
	line, err := c.defaultRoute(ctx, iface)
	if err != nil {
		c.Logger.Warnf("Multi-WAN: маршрут %s: %v", wan.Name, err)
		return false
	}
	live := line
	if line == "" {
		line = c.knownRoutes[wan.ID]
	}
	if line == "" {
		return false
	}
	if live != "" {
		if _, err := c.Runner.Run(ctx, "ip", append([]string{"-4", "route", "del"}, strings.Fields(line)...)...); err != nil {
			c.Logger.Warnf("Multi-WAN: отключение %s: %v", wan.Name, err)
			return false
		}
	}
	c.suppressed[wan.ID] = line
	state.Down = true
	if err := c.save(); err != nil {
		c.Logger.Warnf("Multi-WAN: состояние отключённого аплинка %s не сохранено: %v", wan.Name, err)
		// Without durable state a daemon crash would permanently lose the
		// removed default route. Put it back immediately; if that fails, keep
		// the in-memory entry so restoreAll still gets another chance.
		if restoreErr := c.restore(ctx, line); restoreErr != nil {
			c.Logger.Warnf("Multi-WAN: маршрут %s не восстановлен после ошибки сохранения: %v", wan.Name, restoreErr)
			return false
		}
		delete(c.suppressed, wan.ID)
		state.Down = false
		return false
	}
	c.Logger.Warnf("Multi-WAN: аплинк %s недоступен, выбран резервный", wan.Name)
	c.notify(false, wan.Name, "трафик переведён на резервный аплинк")
	return true
}

// followDHCPLeases rebuilds the uplink tables when a lease brings another address
// or gateway: the kernel drops the routes of the old address from them, and
// replies through that uplink would meet only the blackhole. The client script
// rewrites its file on every lease, so between leases this is one stat a tick.
func (c *Controller) followDHCPLeases(ctx context.Context, cfg *config.Config) {
	if c.leases == nil {
		c.leases = map[string]time.Time{}
	}
	for _, wan := range cfg.WANs {
		if !wan.Enabled || wan.Proto != "dhcp" || wan.Index <= 0 {
			continue
		}
		iface := interfaceName(cfg, wan)
		path := filepath.Join(c.leaseDir, "netos-dhcp-"+iface+".address")
		info, err := os.Stat(path)
		if err != nil || info.ModTime().Equal(c.leases[iface]) {
			continue // no lease yet, or the one already checked
		}
		current, err := c.leaseInTable(ctx, wan, iface, path)
		if err == nil && !current {
			err = c.reconcileBalance(ctx, cfg)
		}
		if err != nil {
			c.Logger.Warnf("Multi-WAN: таблица аплинка %s после смены адреса: %v", wan.Name, err)
			continue
		}
		c.leases[iface] = info.ModTime()
	}
}

func (c *Controller) leaseInTable(ctx context.Context, wan config.WAN, iface, path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	lease, err := netip.ParsePrefix(strings.TrimSpace(string(data)))
	if err != nil {
		return false, err
	}
	rules, err := c.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return false, err
	}
	table := fmt.Sprint(Table(wan))
	if !hasSourceRule(rules, fmt.Sprint(Priority(wan)), lease.Addr().String(), table) {
		return false, nil
	}
	main, err := c.Runner.Run(ctx, "ip", "-4", "route", "show", "table", "main", "dev", iface)
	if err != nil {
		return false, err
	}
	live, err := c.Runner.Run(ctx, "ip", "-4", "route", "show", "table", table, "dev", iface)
	if err != nil && !missingFIBTable(err) {
		return false, err
	}
	gateway, networks := uplinkRoutes(main)
	if gateway == "" {
		gateway = routeGateway(c.suppressed[wan.ID])
	}
	liveGateway, liveNetworks := uplinkRoutes(live)
	return gateway == liveGateway && slices.Equal(networks, liveNetworks), nil
}

// uplinkRoutes is what ensureBalanceTable copies: the gateway of the first
// default route and the connected networks.
func uplinkRoutes(routes string) (gateway string, networks []string) {
	found := false
	for _, line := range strings.Split(routes, "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
		case fields[0] == "default":
			if !found {
				gateway, found = routeGateway(line), true
			}
		case strings.Contains(line+" ", " scope link "):
			networks = append(networks, fields[0])
		}
	}
	slices.Sort(networks)
	return gateway, slices.Compact(networks)
}

func routeGateway(line string) string {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "via" {
			return fields[i+1]
		}
	}
	return ""
}

func (c *Controller) defaultRoute(ctx context.Context, iface string) (string, error) {
	out, err := c.Runner.Run(ctx, "ip", "-4", "route", "show", "default", "dev", iface)
	if missingDevice(err) {
		// Сессия PPP ещё не поднята: интерфейса нет, значит нет и маршрута.
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" {
			// Строку повторяют в del/replace и таблицах аплинка, а linkdown
			// (аплинк без кабеля) iproute2 на входе отвергает.
			line = strings.Join(system.ReplayableRouteFields(line), " ")
			// При фильтре `route show ... dev X` iproute2 опускает `dev X`
			// из вывода. Для последующего восстановления возвращаем его явно.
			if !strings.Contains(" "+line+" ", " dev ") {
				line += " dev " + iface
			}
			return line, nil
		}
	}
	return "", nil
}

func (c *Controller) restore(ctx context.Context, line string) error {
	if line == "" {
		return nil
	}
	// Сохранённая прежней версией строка может нести linkdown.
	_, err := c.Runner.Run(ctx, "ip", append([]string{"-4", "route", "replace"}, system.ReplayableRouteFields(line)...)...)
	return err
}

func routeIface(line string) string {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "dev" {
			return fields[i+1]
		}
	}
	return ""
}

func routeMetric(line string) int {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "metric" {
			metric, _ := strconv.Atoi(fields[i+1])
			return metric
		}
	}
	return 0
}

func (c *Controller) probe(ctx context.Context, wan config.WAN, iface string) bool {
	timeout := wan.Probe.Timeout
	if timeout <= 0 {
		timeout = 3
	}
	for _, target := range wan.Probe.Targets {
		var err error
		switch wan.Probe.Type {
		case "http":
			_, err = c.Runner.Run(ctx, "curl", "--interface", iface, "--fail", "--silent", "--max-time", fmt.Sprint(timeout), target)
		case "tcp":
			host, port, splitErr := net.SplitHostPort(target)
			if splitErr != nil {
				continue
			}
			if wan.Probe.TCPResponse != "" {
				err = probeTCPExchange(ctx, iface, net.JoinHostPort(host, port), time.Duration(timeout)*time.Second, wan.Probe.TCPRequest, wan.Probe.TCPResponse)
			} else {
				err = probeTCP(ctx, iface, net.JoinHostPort(host, port), time.Duration(timeout)*time.Second)
			}
		default:
			family := "-4"
			if ip := net.ParseIP(target); ip != nil && ip.To4() == nil {
				family = "-6"
			}
			_, err = c.Runner.Run(ctx, "ping", family, "-I", iface, "-c", "1", "-W", fmt.Sprint(timeout), target)
		}
		if err == nil {
			return true
		}
	}
	return false
}

func interfaceName(cfg *config.Config, wan config.WAN) string {
	if wan.Proto == "pppoe" || wan.Proto == "l2tp" {
		return "ppp-" + wan.ID
	}
	return cfg.InterfaceName(wan.Interface)
}

type balanceKernelSnapshot struct {
	index  int
	routes string
	rule   string
}

type balanceOwnedSnapshot struct {
	existed bool
	data    []byte
	mode    os.FileMode
}

func captureOwnedFile(path string) (balanceOwnedSnapshot, error) {
	var snapshot balanceOwnedSnapshot
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	if !info.Mode().IsRegular() {
		return snapshot, fmt.Errorf("ownership Multi-WAN %s не является обычным файлом", path)
	}
	snapshot.existed = true
	snapshot.mode = info.Mode().Perm()
	snapshot.data, err = os.ReadFile(path)
	return snapshot, err
}

func (c *Controller) captureBalanceKernel(ctx context.Context, indices map[int]bool) ([]balanceKernelSnapshot, error) {
	if len(indices) == 0 {
		return nil, nil
	}
	rules, err := c.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return nil, err
	}
	ordered := make([]int, 0, len(indices))
	for index := range indices {
		ordered = append(ordered, index)
	}
	sort.Ints(ordered)
	groupByPriority := make(map[string]int, len(ordered))
	for i, index := range ordered {
		groupByPriority[strconv.Itoa(priorityBase+index)] = i
	}
	groups := make([]strings.Builder, len(ordered))
	for line := range strings.SplitSeq(rules, "\n") {
		line = strings.TrimSpace(line)
		priority, _, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		if i, ok := groupByPriority[priority]; ok {
			groups[i].WriteString(line)
			groups[i].WriteByte('\n')
		}
	}
	snapshots := make([]balanceKernelSnapshot, 0, len(ordered))
	for i, index := range ordered {
		routes, err := c.Runner.Run(ctx, "ip", "-4", "route", "show", "table", fmt.Sprint(tableBase+index))
		if err != nil {
			if !missingFIBTable(err) {
				return nil, err
			}
			// Таблицы ещё нет — это чистое состояние перед первым включением
			// балансировки, а не сбой. Ядро на такой запрос отвечает ошибкой
			// «FIB table does not exist», и пока она считалась настоящей,
			// первое же включение балансировки откатывалось целиком.
			routes = ""
		}
		snapshots = append(snapshots, balanceKernelSnapshot{index: index, routes: routes, rule: groups[i].String()})
	}
	return snapshots, nil
}

// missingFIBTable распознаёт отсутствие таблицы маршрутизации.
//
// Пустая таблица и несуществующая для ядра одно и то же, но iproute2 на вторую
// отвечает ненулевым кодом возврата. Судить о результате по одному коду нельзя:
// до первого создания таблицы это штатное состояние.
func missingFIBTable(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "fib table does not exist")
}

// missingDevice распознаёт ответ iproute2 об отсутствующем интерфейсе.
func missingDevice(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "cannot find device") ||
		(strings.Contains(text, "device \"") && strings.Contains(text, "does not exist"))
}

func (c *Controller) restoreBalance(ctx context.Context, kernel []balanceKernelSnapshot, ownedPath string, owned balanceOwnedSnapshot) error {
	var failures []string
	for _, snapshot := range kernel {
		table := fmt.Sprint(tableBase + snapshot.index)
		priority := fmt.Sprint(priorityBase + snapshot.index)
		if _, err := c.Runner.Run(ctx, "ip", "-4", "route", "flush", "table", table); err != nil && !missingFIBTable(err) {
			failures = append(failures, err.Error())
			continue
		}
		for _, line := range strings.Split(snapshot.routes, "\n") {
			fields := system.ReplayableRouteFields(line)
			if len(fields) == 0 {
				continue
			}
			args := append([]string{"-4", "route", "replace"}, fields...)
			if !containsField(fields, "table") {
				args = append(args, "table", table)
			}
			if _, err := c.Runner.Run(ctx, "ip", args...); err != nil {
				failures = append(failures, err.Error())
			}
		}
		liveRules, err := c.Runner.Run(ctx, "ip", "-4", "rule", "show")
		if err != nil {
			failures = append(failures, err.Error())
		} else if err := c.deleteRuleGroup(ctx, liveRules, priority); err != nil {
			failures = append(failures, err.Error())
		}
		for _, rule := range strings.Split(strings.TrimSpace(snapshot.rule), "\n") {
			if rule == "" {
				continue
			}
			parts := strings.SplitN(rule, ":", 2)
			if len(parts) != 2 {
				failures = append(failures, "не удалось разобрать прежнее правило "+snapshot.rule)
			} else {
				args := []string{"-4", "rule", "add", "priority", strings.TrimSpace(parts[0])}
				args = append(args, strings.Fields(parts[1])...)
				if _, err := c.Runner.Run(ctx, "ip", args...); err != nil {
					failures = append(failures, err.Error())
				}
			}
		}
	}
	if owned.existed {
		if err := system.WriteFileAtomic(ownedPath, owned.data, owned.mode); err != nil {
			failures = append(failures, err.Error())
		}
	} else if err := os.Remove(ownedPath); err != nil && !os.IsNotExist(err) {
		failures = append(failures, err.Error())
	}
	if len(failures) > 0 {
		return fmt.Errorf("rollback Multi-WAN balance: %s", strings.Join(failures, "; "))
	}
	return nil
}

func containsField(fields []string, want string) bool {
	for _, field := range fields {
		if field == want {
			return true
		}
	}
	return false
}

func (c *Controller) reconcileBalance(ctx context.Context, cfg *config.Config) error {
	ownedPath := c.balanceOwnedPath()
	var previous []int
	if data, err := os.ReadFile(ownedPath); err == nil {
		if err := json.Unmarshal(data, &previous); err != nil {
			return fmt.Errorf("разбор ownership Multi-WAN balance: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	wanted := map[int]bool{}
	type desiredTable struct {
		wan   config.WAN
		route string
		iface string
		probe bool
	}
	var desired []desiredTable
	if cfg.MultiWAN.Enabled || len(enabledWANs(cfg)) > 1 {
		var live []string
		for _, wan := range cfg.WANs {
			if !wan.Enabled {
				continue
			}
			wanted[wan.Index] = true
			line, err := c.defaultRoute(ctx, interfaceName(cfg, wan))
			if err != nil {
				return fmt.Errorf("маршрут аплинка %s: %w", wan.Name, err)
			}
			if cfg.MultiWAN.Enabled && cfg.MultiWAN.Mode == "failover" && line == "" {
				line = c.suppressed[wan.ID]
			}
			live = append(live, line)
		}
		i := 0
		for _, wan := range cfg.WANs {
			if !wan.Enabled {
				continue
			}
			route := live[i]
			i++
			// Keep the selected uplink's own route while only its health target is
			// down. Existing connmarks must stay pinned to that still-live path;
			// the runtime classifier separately removes it from the pool for new
			// flows. A physically withdrawn route naturally leaves only blackhole.
			iface := interfaceName(cfg, wan)
			probe := !cfg.MultiWAN.Enabled || cfg.MultiWAN.Mode == "failover"
			desired = append(desired, desiredTable{wan: wan, route: route, iface: iface, probe: probe})
		}
	}
	indices := map[int]bool{}
	for _, index := range previous {
		indices[index] = true
	}
	for index := range wanted {
		indices[index] = true
	}
	ownedSnapshot, err := captureOwnedFile(ownedPath)
	if err != nil {
		return err
	}
	kernelSnapshot, err := c.captureBalanceKernel(ctx, indices)
	if err != nil {
		return err
	}
	rollback := func(cause error) error {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := c.restoreBalance(rollbackCtx, kernelSnapshot, ownedPath, ownedSnapshot); err != nil {
			return fmt.Errorf("%v; %w", cause, err)
		}
		return cause
	}
	kernelByIndex := make(map[int]balanceKernelSnapshot, len(kernelSnapshot))
	for _, snapshot := range kernelSnapshot {
		kernelByIndex[snapshot.index] = snapshot
	}
	for _, item := range desired {
		if err := c.ensureBalanceTable(ctx, item.wan, item.route, item.iface, item.probe); err != nil {
			return rollback(err)
		}
	}
	for _, index := range previous {
		if !wanted[index] {
			if kernelByIndex[index].rule != "" {
				if err := c.deleteRuleGroup(ctx, kernelByIndex[index].rule, fmt.Sprint(priorityBase+index)); err != nil {
					return rollback(err)
				}
			}
			if _, err := c.Runner.Run(ctx, "ip", "-4", "route", "flush", "table", fmt.Sprint(tableBase+index)); err != nil {
				return rollback(err)
			}
		}
	}
	var next []int
	for index := range wanted {
		next = append(next, index)
	}
	sort.Ints(next)
	if len(next) == 0 {
		if err := os.Remove(ownedPath); err != nil && !os.IsNotExist(err) {
			return rollback(err)
		}
		return nil
	}
	data, _ := json.Marshal(next)
	data = append(data, '\n')
	if system.FileChanged(ownedPath, data) {
		if err := system.WriteFileAtomic(ownedPath, data, 0o600); err != nil {
			return rollback(err)
		}
	}
	return nil
}

// reconcileBalanceClassifier atomically replaces only the contents of the
// netOS-owned balance chain. Existing connections restore their connmark before
// entering this chain; therefore removing a down WAN here affects new flows
// without moving established NAT sessions to a different public address.
func (c *Controller) reconcileBalanceClassifier(ctx context.Context, cfg *config.Config) error {
	if !cfg.MultiWAN.Enabled || cfg.MultiWAN.Mode != "balance" {
		return nil
	}
	rules := c.balanceClassifier(cfg)
	if _, err := c.Runner.RunInput(ctx, rules, "iptables-restore", "--noflush"); err != nil {
		return err
	}
	if c.StatePath == "" {
		return nil
	}
	data, err := json.Marshal(classifierSnapshot{Config: classifierConfigHash(cfg), Rules: rules})
	if err != nil {
		return err
	}
	return system.WriteFileAtomic(filepath.Join(filepath.Dir(c.StatePath), "multiwan-classifier.json"), data, 0o600)
}

type classifierSnapshot struct {
	Config string
	Rules  string
}

func classifierConfigHash(cfg *config.Config) string {
	data, _ := json.Marshal(cfg)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// ClassifierRules exposes the same health-adjusted rules the controller owns.
// Firewall drift checks must compare with these, not the all-WAN bootstrap.
func (c *Controller) ClassifierRules(cfg *config.Config) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !cfg.MultiWAN.Enabled || cfg.MultiWAN.Mode != "balance" {
		return ""
	}
	// CLI plan runs in another process; use the controller's last successful
	// desired state, never the live rules being checked for drift.
	if c.states == nil && c.StatePath != "" {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(c.StatePath), "multiwan-classifier.json"))
		var snapshot classifierSnapshot
		if err == nil && json.Unmarshal(data, &snapshot) == nil && snapshot.Config == classifierConfigHash(cfg) {
			return snapshot.Rules
		}
	}
	return c.balanceClassifier(cfg)
}

func (c *Controller) balanceClassifier(cfg *config.Config) string {
	var active []config.WAN
	for _, wan := range enabledWANs(cfg) {
		if state := c.states[wan.ID]; state != nil && state.Down {
			continue
		}
		active = append(active, wan)
	}
	return "*mangle\n-F NETOS-MULTIWAN\n" + strings.Join(ClassifierChain(cfg, active), "\n") + "\nCOMMIT\n"
}

// ClassifierChain is the only source of the NETOS-MULTIWAN rules: the firewall
// writes them with every uplink, the controller with the healthy ones, and the
// firewall then compares the live chain with the controller's version.
func ClassifierChain(cfg *config.Config, active []config.WAN) []string {
	var rules []string
	add := func(format string, args ...any) {
		rules = append(rules, fmt.Sprintf("-A NETOS-MULTIWAN "+format, args...))
	}
	// Incoming WAN connections and traffic to the router and our own networks
	// must use their normal routes, even when balancing is not sticky.
	for _, wan := range enabledWANs(cfg) {
		if iface := interfaceName(cfg, wan); iface != "" {
			add("-i %s -j RETURN", iface)
		}
	}
	add("-m addrtype --dst-type LOCAL -j RETURN")
	for _, subnet := range cfg.OwnNetworks() {
		add("-d %s -j RETURN", subnet)
	}
	remaining := 0
	for _, wan := range active {
		remaining += wan.Weight
	}
	for i, wan := range active {
		mark := fmt.Sprintf("0x%x", Mark(wan))
		if i == len(active)-1 {
			add("-j MARK --set-mark %s", mark)
		} else {
			add("-m statistic --mode random --probability %.6f -j MARK --set-mark %s", float64(wan.Weight)/float64(remaining), mark)
		}
		// The first packet has no SNAT state yet. Remember its selected WAN
		// now so subsequent translated packets can restore it before routing.
		add("-m mark --mark %s -j CONNMARK --save-mark", mark)
		add("-m mark --mark %s -j RETURN", mark)
		remaining -= wan.Weight
	}
	if len(active) == 0 {
		add("-j DROP")
	}
	return rules
}

func enabledWANs(cfg *config.Config) []config.WAN {
	var out []config.WAN
	for _, wan := range cfg.WANs {
		if wan.Enabled {
			out = append(out, wan)
		}
	}
	return out
}

func (c *Controller) ensureBalanceTable(ctx context.Context, wan config.WAN, route, iface string, probeRule bool) error {
	table := fmt.Sprint(Table(wan))
	priority := fmt.Sprint(Priority(wan))
	mark := fmt.Sprintf("0x%x", Mark(wan))
	if _, err := c.Runner.Run(ctx, "ip", "-4", "route", "flush", "table", table); err != nil && !missingFIBTable(err) {
		return fmt.Errorf("очистка таблицы %s аплинка %s: %w", table, wan.Name, err)
	}
	// A policy table is selected before the main table. It therefore needs the
	// main table's connected routes both to reach its own DHCP gateway and to
	// return traffic from a WAN address to a directly connected LAN/VPN client.
	// Previously it contained only a default route: DHCP/L2TP gateways could be
	// rejected as invalid, and the source rule added for management replies sent
	// LAN-originated connections back out through the WAN gateway.
	connected, err := c.Runner.Run(ctx, "ip", "-4", "route", "show", "table", "main", "scope", "link")
	if err != nil {
		return fmt.Errorf("связные маршруты таблицы аплинка %s: %w", wan.Name, err)
	}
	for _, line := range strings.Split(connected, "\n") {
		fields := system.ReplayableRouteFields(line)
		if len(fields) == 0 || fields[0] == "default" || containsField(fields, "table") {
			continue
		}
		args := append([]string{"-4", "route", "replace"}, fields...)
		args = append(args, "table", table)
		if _, err := c.Runner.Run(ctx, "ip", args...); err != nil {
			return fmt.Errorf("связный маршрут таблицы аплинка %s: %w", wan.Name, err)
		}
	}
	if route != "" {
		fields := strings.Fields(route)
		if probeRule && iface != "" {
			fields = probeRouteFields(route)
		}
		args := append([]string{"-4", "route", "replace"}, fields...)
		args = append(args, "table", table)
		if _, err := c.Runner.Run(ctx, "ip", args...); err != nil {
			return fmt.Errorf("таблица аплинка %s: %w", wan.Name, err)
		}
	}
	if _, err := c.Runner.Run(ctx, "ip", "-4", "route", "replace", "blackhole", "default", "metric", "32767", "table", table); err != nil {
		return err
	}
	rules, err := c.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	selector := []string{"fwmark", mark}
	ruleOK := hasBalanceRule(rules, priority, mark, table)
	selectorCount := 1
	var sources []string
	if probeRule && iface != "" {
		selector = []string{"oif", iface}
		ruleOK = ruleOK && hasProbeRule(rules, priority, iface, table)
		selectorCount++
	}
	if iface != "" {
		addresses, err := c.Runner.Run(ctx, "ip", "-o", "-4", "addr", "show", "dev", iface)
		if err != nil && !missingDevice(err) {
			return err
		}
		fields := strings.Fields(addresses)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "inet" {
				prefix, err := netip.ParsePrefix(fields[i+1])
				if err == nil && prefix.Addr().Is4() {
					sources = append(sources, prefix.Addr().String())
				}
			}
		}
		for _, source := range sources {
			ruleOK = ruleOK && hasSourceRule(rules, priority, source, table)
		}
	}
	// Keep marked established failover flows in their original WAN table,
	// alongside interface-bound probes and one rule per local WAN IP.
	// Rebuild it when an address disappears, including a transition to balance.
	count := 0
	for _, line := range strings.Split(rules, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), priority+":") {
			count++
		}
	}
	ruleOK = ruleOK && count == selectorCount+len(sources)
	if !ruleOK {
		if err := c.deleteRuleGroup(ctx, rules, priority); err != nil {
			return err
		}
		args := append([]string{"-4", "rule", "add"}, selector...)
		args = append(args, "priority", priority, "lookup", table)
		if _, err := c.Runner.Run(ctx, "ip", args...); err != nil {
			return err
		}
		if probeRule && iface != "" {
			if _, err := c.Runner.Run(ctx, "ip", "-4", "rule", "add", "fwmark", mark, "priority", priority, "lookup", table); err != nil {
				return err
			}
		}
		for _, source := range sources {
			// Replies to an address on a failed-health WAN must still use that
			// WAN. Its data-plane default may be withdrawn while SSH/TLS remains
			// reachable; routing the replies via the backup breaks management.
			if _, err := c.Runner.Run(ctx, "ip", "-4", "rule", "add", "from", source+"/32", "priority", priority, "lookup", table); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Controller) deleteRuleGroup(ctx context.Context, rules, priority string) error {
	for _, line := range strings.Split(rules, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), priority+":") {
			if _, err := c.Runner.Run(ctx, "ip", "-4", "rule", "del", "priority", priority); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReleaseSources removes the source rules of addresses that no longer belong to
// an uplink of their own but carry its tunnel. Multi-WAN itself is applied after
// the tunnel is up, and until then the rule leads to a table where the kernel
// has left only the blackhole.
func ReleaseSources(ctx context.Context, r system.Runner, addresses map[string]bool) error {
	rules, err := r.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 || fields[1] != "from" || !addresses[strings.TrimSuffix(fields[2], "/32")] || fields[3] != "lookup" {
			continue
		}
		priority, err := strconv.Atoi(strings.TrimSuffix(fields[0], ":"))
		if err != nil || priority < priorityBase || priority > priorityBase+999 || fields[4] != fmt.Sprint(tableBase+priority-priorityBase) {
			continue
		}
		if _, err := r.Run(ctx, "ip", "-4", "rule", "del", "from", fields[2], "priority", fmt.Sprint(priority), "lookup", fields[4]); err != nil {
			return err
		}
	}
	return nil
}

func hasSourceRule(rules, priority, source, table string) bool {
	for _, line := range strings.Split(rules, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), priority+":") {
			continue
		}
		fields := strings.Fields(line)
		from, lookup := false, false
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "from" {
				from = strings.TrimSuffix(fields[i+1], "/32") == source
			}
			if fields[i] == "lookup" || fields[i] == "table" {
				lookup = fields[i+1] == table
			}
		}
		if from && lookup {
			return true
		}
	}
	return false
}

// A withdrawn main-table default must remain usable by interface-bound health
// probes. The oif policy applies to locally bound sockets, not forwarded client
// traffic, so recovery checks cannot send ordinary traffic through a failed WAN.
// Refresh the owned table before probing to follow DHCP gateway/metric changes.
func (c *Controller) refreshProbeRoute(ctx context.Context, wan config.WAN, iface string) error {
	if wan.Index <= 0 || iface == "" {
		return nil
	}
	if _, err := os.Stat(c.balanceOwnedPath()); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if c.knownRoutes == nil {
		c.knownRoutes = map[string]string{}
	}
	line, err := c.defaultRoute(ctx, iface)
	if err != nil {
		return err
	}
	if line == "" {
		line = c.suppressed[wan.ID]
	}
	if line == "" {
		line = c.knownRoutes[wan.ID]
	} else {
		c.knownRoutes[wan.ID] = line
	}
	if line == "" {
		return nil
	}
	args := append([]string{"-4", "route", "replace"}, probeRouteFields(line)...)
	args = append(args, "table", fmt.Sprint(Table(wan)))
	_, err = c.Runner.Run(ctx, "ip", args...)
	return err
}

func probeRouteFields(route string) []string {
	// A probe table has one usable default. Keep a stable metric so a DHCP
	// metric change replaces that default instead of leaving the old one behind.
	fields := strings.Fields(route)
	var result []string
	for i := 0; i < len(fields); i++ {
		if fields[i] == "metric" && i+1 < len(fields) {
			i++
			continue
		}
		result = append(result, fields[i])
	}
	return result
}

func hasProbeRule(rules, priority, iface, table string) bool {
	for _, line := range strings.Split(rules, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), priority+":") {
			continue
		}
		fields := strings.Fields(line)
		ifaceOK, tableOK := false, false
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "oif":
				ifaceOK = fields[i+1] == iface
			case "lookup", "table":
				tableOK = fields[i+1] == table
			}
		}
		if ifaceOK && tableOK {
			return true
		}
	}
	return false
}

func hasBalanceRule(rules, priority, mark, table string) bool {
	for _, line := range strings.Split(rules, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), priority+":") {
			continue
		}
		fields := strings.Fields(line)
		markOK, tableOK := false, false
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "fwmark":
				markOK = strings.SplitN(fields[i+1], "/", 2)[0] == mark
			case "lookup", "table":
				tableOK = fields[i+1] == table
			}
		}
		if markOK && tableOK {
			return true
		}
	}
	return false
}

func (c *Controller) balanceOwnedPath() string {
	return filepath.Join(filepath.Dir(c.StatePath), "multiwan-balance.json")
}

func (c *Controller) load() error {
	suppressed, err := readSuppressed(c.StatePath)
	if err != nil {
		return err
	}
	c.suppressed = suppressed
	return nil
}

func (c *Controller) save() error {
	if len(c.suppressed) == 0 {
		if err := os.Remove(c.StatePath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(c.suppressed, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if !system.FileChanged(c.StatePath, data) {
		return nil
	}
	return system.WriteFileAtomic(c.StatePath, data, 0o600)
}
