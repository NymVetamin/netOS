package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

// Subsystem применяет правила файрволла.
type Subsystem struct {
	Runner   system.Runner
	StateDir string // куда складывать сгенерированные ruleset'ы
	// Legacy заставляет использовать iptables-legacy вместо стандартного
	// iptables-nft. На системах, где часть правил ставит кто-то ещё через
	// nft, смешивать бэкенды нельзя, и выбор остаётся за администратором.
	Legacy             bool
	MultiWANClassifier func(*config.Config) string
	// LNSAddresses вызывается раз на сборку правил и возвращает поиск адресов
	// концентратора L2TP-аплинка на интерфейсе.
	LNSAddresses func() func(w config.WAN, iface string) []string
	// L2TPChannelServers возвращает адреса сервера L2TP-канала.
	L2TPChannelServers func(config.Channel) []string
}

func New(r system.Runner, stateDir string) *Subsystem {
	return &Subsystem{Runner: r, StateDir: stateDir}
}

func (s *Subsystem) Name() string { return "firewall" }

// Build собирает те же правила, что загружает Apply, — вместе с сохранёнными
// адресами серверов L2TP.
func (s *Subsystem) Build(cfg *config.Config) (*Ruleset, error) {
	var lns func(config.WAN, string) []string
	if s.LNSAddresses != nil {
		lns = s.LNSAddresses()
	}
	return build(cfg, lns, s.L2TPChannelServers)
}

func (s *Subsystem) restoreCmd() string {
	if s.Legacy {
		return "iptables-legacy-restore"
	}
	return "iptables-restore"
}

func (s *Subsystem) restore6Cmd() string {
	if s.Legacy {
		return "ip6tables-legacy-restore"
	}
	return "ip6tables-restore"
}

// Plan сравнивает сгенерированный ruleset с применённым и показывает, что
// изменится. Диффа по строкам достаточно: правила детерминированы, порядок
// стабилен, поэтому изменение в UI даёт минимальный дифф в плане.
func (s *Subsystem) Plan(old, new *config.Config) ([]apply.Action, error) {
	return s.PlanContext(context.Background(), old, new)
}

func (s *Subsystem) PlanContext(ctx context.Context, old, new *config.Config) ([]apply.Action, error) {
	newRS, err := s.Build(new)
	if err != nil {
		return nil, err
	}
	if old == nil {
		return []apply.Action{{
			Kind:   "create",
			Target: "iptables",
			Detail: fmt.Sprintf("установка %d правил", countRules(newRS.IPv4)),
		}}, nil
	}
	oldRS, err := s.Build(old)
	if err != nil {
		return nil, err
	}
	var actions []apply.Action
	if oldRS.IPv4 != newRS.IPv4 {
		added, removed := diffCount(oldRS.IPv4, newRS.IPv4)
		actions = append(actions, apply.Action{
			Kind:   "update",
			Target: "iptables",
			Detail: fmt.Sprintf("+%d правил, -%d правил", added, removed),
		})
	}
	if oldRS.IPv6 != newRS.IPv6 {
		detail := "обновление блокировки IPv6"
		if new.IPv6.Mode != "off" {
			detail = "обновление фильтрации IPv6"
		}
		actions = append(actions, apply.Action{Kind: "update", Target: "ip6tables", Detail: detail})
	}
	if len(actions) > 0 && (annotationsOnly(old, new) || (clientRoutingOnly(old, new) && s.managementRoutingSafe(ctx, new)) || (clientAccessOnly(old, new) && s.clientAccessSafe(ctx, old, new))) {
		// A harmless config diff can accompany a live firewall repair. Never
		// suppress its rollback timer unless the previous rules really match.
		s.runtimeRules(old, oldRS)
		ipv4OK, ipv6OK, err := s.liveMatches(ctx, oldRS)
		if err == nil && ipv4OK && ipv6OK {
			for i := range actions {
				actions[i].Confirmation = apply.ConfirmationSafe
			}
		}
	}
	if len(actions) == 0 {
		s.runtimeRules(new, newRS)
		ipv4OK, ipv6OK, err := s.liveMatches(ctx, newRS)
		if err != nil {
			return nil, err
		}
		if !ipv4OK {
			actions = append(actions, apply.Action{Kind: "update", Target: "iptables", Detail: "исправление расхождения с живыми правилами"})
		}
		if !ipv6OK {
			actions = append(actions, apply.Action{Kind: "update", Target: "ip6tables", Detail: "исправление расхождения с живыми правилами IPv6"})
		}
	}
	return actions, nil
}

func (s *Subsystem) Apply(ctx context.Context, cfg *config.Config) error {
	rs, err := s.Build(cfg)
	if err != nil {
		return err
	}
	path := filepath.Join(s.StateDir, "iptables.rules")
	path6 := filepath.Join(s.StateDir, "ip6tables.rules")
	previousLive, err := s.snapshotLive(ctx)
	if err != nil {
		return err
	}
	ipv4OK := rulesetMatches(previousLive.ipv4, rs.IPv4)
	ipv6OK := previousLive.ipv6Missing || rulesetMatches(previousLive.ipv6, rs.IPv6)
	state4OK := rulesetFileReady(path, []byte(rs.IPv4))
	state6OK := rulesetFileReady(path6, []byte(rs.IPv6))
	if ipv4OK && ipv6OK && state4OK && state6OK {
		return nil
	}
	if ipv4OK && ipv6OK {
		return persistRulesetPair(path, []byte(rs.IPv4), path6, []byte(rs.IPv6))
	}
	if _, err := s.Runner.RunInput(ctx, rs.IPv4, s.restoreCmd(), "--test"); err != nil {
		return fmt.Errorf("проверка правил iptables: %w", err)
	}
	if _, err := s.Runner.RunInput(ctx, rs.IPv6, s.restore6Cmd(), "--test"); err != nil && !missingIPv6Tables(err) {
		return fmt.Errorf("проверка правил ip6tables: %w", err)
	}

	// Сохраняем ruleset на диск: он нужен для отладки, для показа в панели
	// и для восстановления правил при загрузке до старта netosd.
	previous4, err := snapshotRuleset(path)
	if err != nil {
		return fmt.Errorf("чтение предыдущего ruleset: %w", err)
	}
	previous6, err := snapshotRuleset(path6)
	if err != nil {
		return fmt.Errorf("чтение предыдущего ruleset IPv6: %w", err)
	}
	// DHCP/DNS applies after firewall. Close the old listener before lifting its
	// restriction, including when a previous transition failed partway through.
	const chain = "\n:" + localDNSChain + " "
	if !strings.Contains(rs.IPv4, chain) && (strings.Contains(previousLive.ipv4, chain) || strings.Contains(previousLive.ipv6, chain)) {
		if err := system.NewSystemd(s.Runner).StopIfPresent(ctx, "netos-dnsmasq.service"); err != nil {
			return fmt.Errorf("остановка служебного DNS перед освобождением порта: %w", err)
		}
	}
	if err := system.WriteFileAtomic(path, []byte(rs.IPv4), 0o600); err != nil {
		return fmt.Errorf("сохранение ruleset: %w", err)
	}
	if err := system.WriteFileAtomic(path6, []byte(rs.IPv6), 0o600); err != nil {
		restoreErr := restoreRulesetSnapshot(previous4)
		return joinFirewallError(fmt.Errorf("сохранение ruleset IPv6: %w", err), restoreErr)
	}
	if _, err := s.Runner.RunInput(ctx, rs.IPv6, s.restore6Cmd()); err != nil {
		// Ядро может быть собрано без IPv6 вовсе — тогда блокировать нечего.
		if !missingIPv6Tables(err) {
			return s.rollbackApply(ctx, fmt.Errorf("применение правил ip6tables: %w", err), previous4, previous6, previousLive)
		}
	}
	if _, err := s.Runner.RunInput(ctx, rs.IPv4, s.restoreCmd()); err != nil {
		return s.rollbackApply(ctx, fmt.Errorf("применение правил iptables: %w", err), previous4, previous6, previousLive)
	}
	// A MAC DROP rule prevents new packets from the client, but replies in an
	// already established conntrack entry are accepted before the reply-side
	// packet can be matched by source MAC. Remove those entries when applying a
	// block so the UI's "blocked" state takes effect for existing TCP and UDP
	// sessions as well. This is deliberately best-effort: a stale/empty neighbor
	// cache must not make an otherwise valid firewall transaction fail.
	s.dropBlockedClientConnections(ctx, cfg)
	s.dropRetargetedXrayFlows(ctx, previousLive.ipv4, rs.IPv4)

	return nil
}

var xrayDNAT = regexp.MustCompile(`(?m)^-A PREROUTING -p udp (?:-m udp )?--dport (\d+) .* --to-destination (198\.19\.\d+\.\d+)$`)

// NAT is decided on a flow's first packet, and a WireGuard client with keepalive
// never lets its flow expire: after the listener moves to or from the internal
// address, it would keep sending to the old place forever.
func (s *Subsystem) dropRetargetedXrayFlows(ctx context.Context, before, after string) {
	targets := map[string]int{}
	for i, rules := range []string{before, after} {
		for _, match := range xrayDNAT.FindAllStringSubmatch(rules, -1) {
			targets[match[1]+" "+match[2]] |= 1 << i
		}
	}
	// Only flows to the router itself: the same port in transit is not ours.
	// conntrack exits nonzero when nothing matches.
	drop := func(port string, filter ...string) {
		_, _ = s.Runner.Run(ctx, "conntrack", append([]string{"-D", "-f", "ipv4", "-p", "udp", "--orig-port-dst", port}, filter...)...)
	}
	var local []string
	for target, seen := range targets {
		port, internal, _ := strings.Cut(target, " ")
		switch seen {
		case 1:
			drop(port, "--reply-src", internal)
		case 2:
			if local == nil {
				out, _ := s.Runner.Run(ctx, "ip", "-4", "-o", "addr", "show")
				for _, line := range strings.Split(out, "\n") {
					if fields := strings.Fields(line); len(fields) > 3 && fields[2] == "inet" {
						address, _, _ := strings.Cut(fields[3], "/")
						local = append(local, address)
					}
				}
			}
			for _, address := range local {
				drop(port, "--orig-dst", address, "--reply-src", address)
			}
		}
	}
}

func (s *Subsystem) dropBlockedClientConnections(ctx context.Context, cfg *config.Config) {
	blocked := map[string]bool{}
	for _, client := range cfg.Clients {
		if client.Blocked && client.MAC != "" {
			blocked[strings.ToLower(client.MAC)] = true
		}
	}
	if len(blocked) == 0 {
		return
	}
	out, err := s.Runner.Run(ctx, "ip", "-4", "neigh", "show")
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] != "lladdr" || !blocked[strings.ToLower(fields[i+1])] {
				continue
			}
			if ip, err := netip.ParseAddr(fields[0]); err == nil && ip.Is4() && !seen[ip.String()] {
				seen[ip.String()] = true
				_, _ = s.Runner.Run(ctx, "conntrack", "-D", "-s", ip.String())
			}
			break
		}
	}
}

// Health проверяет, что цепочки netOS действительно на месте. Если что-то
// сбросило правила между применением и проверкой, лучше узнать об этом сразу
// и откатиться, чем оставить роутер с политикой DROP и без разрешающих правил.
func (s *Subsystem) Health(ctx context.Context, cfg *config.Config) error {
	expected, err := s.Build(cfg)
	if err != nil {
		return err
	}
	s.runtimeRules(cfg, expected)
	ipv4OK, ipv6OK, err := s.liveMatches(ctx, expected)
	if err != nil {
		return err
	}
	if !ipv4OK {
		return fmt.Errorf("живые правила iptables не соответствуют конфигурации")
	}
	if !ipv6OK {
		return fmt.Errorf("живые правила ip6tables не соответствуют конфигурации")
	}
	return nil
}

func (s *Subsystem) runtimeRules(cfg *config.Config, rs *Ruleset) {
	if s.MultiWANClassifier == nil || !strings.Contains(rs.IPv4, ":NETOS-MULTIWAN ") {
		return
	}
	dynamic := s.MultiWANClassifier(cfg)
	if dynamic == "" {
		return
	}
	var replacement []string
	for _, line := range strings.Split(dynamic, "\n") {
		if strings.HasPrefix(line, "-A NETOS-MULTIWAN ") {
			replacement = append(replacement, line)
		}
	}
	var out []string
	inserted := false
	for _, line := range strings.Split(rs.IPv4, "\n") {
		if strings.HasPrefix(line, "-A NETOS-MULTIWAN ") {
			if !inserted {
				out = append(out, replacement...)
				inserted = true
			}
			continue
		}
		out = append(out, line)
	}
	rs.IPv4 = strings.Join(out, "\n")
}

// RestoreOnBoot возвращает содержимое ruleset'а, сохранённого при последнем
// применении. Используется юнитом, который поднимает правила до старта сети,
// чтобы между загрузкой и стартом netosd не было окна без файрволла.
func (s *Subsystem) RestoreOnBoot() ([]byte, error) {
	return os.ReadFile(filepath.Join(s.StateDir, "iptables.rules"))
}

func countRules(ruleset string) int {
	n := 0
	for _, line := range strings.Split(ruleset, "\n") {
		if strings.HasPrefix(line, "-A ") {
			n++
		}
	}
	return n
}

func diffCount(old, new string) (added, removed int) {
	oldSet := map[string]bool{}
	for _, line := range strings.Split(old, "\n") {
		if strings.HasPrefix(line, "-A ") {
			oldSet[line] = true
		}
	}
	newSet := map[string]bool{}
	for _, line := range strings.Split(new, "\n") {
		if strings.HasPrefix(line, "-A ") {
			newSet[line] = true
			if !oldSet[line] {
				added++
			}
		}
	}
	for line := range oldSet {
		if !newSet[line] {
			removed++
		}
	}
	return added, removed
}

type rulesetSnapshot struct {
	path   string
	data   []byte
	exists bool
}

type liveRulesetSnapshot struct {
	ipv4        string
	ipv6        string
	ipv6Missing bool
}

func snapshotRuleset(path string) (rulesetSnapshot, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return rulesetSnapshot{path: path}, nil
	}
	if err != nil {
		return rulesetSnapshot{}, err
	}
	return rulesetSnapshot{path: path, data: data, exists: true}, nil
}

func restoreRulesetSnapshot(snapshot rulesetSnapshot) error {
	if snapshot.exists {
		return system.WriteFileAtomic(snapshot.path, snapshot.data, 0o600)
	}
	if err := os.Remove(snapshot.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func rulesetFileReady(path string, expected []byte) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		return false
	}
	data, err := os.ReadFile(path)
	return err == nil && string(data) == string(expected)
}

func persistRulesetPair(path4 string, data4 []byte, path6 string, data6 []byte) error {
	previous4, err := snapshotRuleset(path4)
	if err != nil {
		return fmt.Errorf("чтение предыдущего ruleset: %w", err)
	}
	previous6, err := snapshotRuleset(path6)
	if err != nil {
		return fmt.Errorf("чтение предыдущего ruleset IPv6: %w", err)
	}
	if err := system.WriteFileAtomic(path4, data4, 0o600); err != nil {
		return fmt.Errorf("сохранение ruleset: %w", err)
	}
	if err := system.WriteFileAtomic(path6, data6, 0o600); err != nil {
		rollbackErr := restoreRulesetSnapshot(previous4)
		if restore6Err := restoreRulesetSnapshot(previous6); restore6Err != nil {
			if rollbackErr == nil {
				rollbackErr = restore6Err
			} else {
				rollbackErr = fmt.Errorf("%v; IPv6: %w", rollbackErr, restore6Err)
			}
		}
		return joinFirewallError(fmt.Errorf("сохранение ruleset IPv6: %w", err), rollbackErr)
	}
	return nil
}

func (s *Subsystem) rollbackApply(ctx context.Context, cause error, previous4, previous6 rulesetSnapshot, live liveRulesetSnapshot) error {
	var rollbackErrs []string
	for _, snapshot := range []rulesetSnapshot{previous4, previous6} {
		if err := restoreRulesetSnapshot(snapshot); err != nil {
			rollbackErrs = append(rollbackErrs, err.Error())
		}
	}
	if !live.ipv6Missing {
		if _, err := s.Runner.RunInput(ctx, live.ipv6, s.restore6Cmd()); err != nil && !missingIPv6Tables(err) {
			rollbackErrs = append(rollbackErrs, "ip6tables: "+err.Error())
		}
	}
	if _, err := s.Runner.RunInput(ctx, live.ipv4, s.restoreCmd()); err != nil {
		rollbackErrs = append(rollbackErrs, "iptables: "+err.Error())
	}
	if len(rollbackErrs) != 0 {
		return fmt.Errorf("%w; восстановление предыдущих правил: %s", cause, strings.Join(rollbackErrs, "; "))
	}
	return cause
}

func joinFirewallError(cause, rollback error) error {
	if rollback == nil {
		return cause
	}
	return fmt.Errorf("%w; восстановление предыдущего ruleset: %v", cause, rollback)
}

func missingIPv6Tables(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "does not exist") || strings.Contains(text, "no such file") || strings.Contains(text, "not found")
}

func (s *Subsystem) liveMatches(ctx context.Context, expected *Ruleset) (ipv4OK, ipv6OK bool, err error) {
	live, err := s.snapshotLive(ctx)
	if err != nil {
		return false, false, err
	}
	return rulesetMatches(live.ipv4, expected.IPv4), live.ipv6Missing || rulesetMatches(live.ipv6, expected.IPv6), nil
}

func (s *Subsystem) snapshotLive(ctx context.Context) (liveRulesetSnapshot, error) {
	save4, save6 := "iptables-save", "ip6tables-save"
	if s.Legacy {
		save4, save6 = "iptables-legacy-save", "ip6tables-legacy-save"
	}
	live4, err := s.Runner.Run(ctx, save4)
	if err != nil {
		return liveRulesetSnapshot{}, fmt.Errorf("чтение текущих правил iptables: %w", err)
	}
	live6, err := s.Runner.Run(ctx, save6)
	if err != nil {
		if missingIPv6Tables(err) {
			return liveRulesetSnapshot{ipv4: live4, ipv6Missing: true}, nil
		}
		return liveRulesetSnapshot{}, fmt.Errorf("чтение текущих правил ip6tables: %w", err)
	}
	return liveRulesetSnapshot{ipv4: live4, ipv6: live6}, nil
}

func normalizeRuleset(ruleset string) string {
	var normalized []string
	for _, raw := range strings.Split(strings.ReplaceAll(ruleset, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, ":") {
			if counter := strings.LastIndex(line, " ["); counter >= 0 && strings.HasSuffix(line, "]") {
				line = line[:counter] + " [0:0]"
			}
		}
		normalized = append(normalized, line)
	}
	return strings.Join(normalized, "\n")
}

func rulesetMatches(live, expected string) bool {
	liveTables := rulesetTables(normalizeRuleset(live))
	expectedTables := rulesetTables(normalizeRuleset(expected))
	for name, expectedTable := range expectedTables {
		if liveTables[name] != expectedTable {
			return false
		}
	}
	return true
}

func rulesetTables(normalized string) map[string]string {
	tables := map[string]string{}
	var name string
	var lines []string
	for _, line := range strings.Split(normalized, "\n") {
		if strings.HasPrefix(line, "*") {
			name = strings.TrimPrefix(line, "*")
			lines = []string{line}
			continue
		}
		if name == "" {
			continue
		}
		lines = append(lines, line)
		if line == "COMMIT" {
			tables[name] = canonicalTable(lines)
			name = ""
			lines = nil
		}
	}
	return tables
}

// canonicalTable mirrors the harmless formatting performed by the nft-backed
// iptables-save implementation.  It emits chain declarations alphabetically
// and groups rules by chain, while preserving the order of rules inside each
// chain (the part that changes packet semantics).
func canonicalTable(lines []string) string {
	chains := map[string]string{}
	rules := map[string][]string{}
	var other []string
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "*") || line == "COMMIT":
			continue
		case strings.HasPrefix(line, ":"):
			name := strings.Fields(strings.TrimPrefix(line, ":"))
			if len(name) > 0 {
				chains[name[0]] = line
			}
		case strings.HasPrefix(line, "-A "):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				rules[fields[1]] = append(rules[fields[1]], canonicalRule(line))
			}
		default:
			other = append(other, line)
		}
	}
	names := make([]string, 0, len(chains))
	for name := range chains {
		names = append(names, name)
	}
	sort.Strings(names)
	var result []string
	for _, name := range names {
		result = append(result, chains[name])
	}
	for _, name := range names {
		result = append(result, rules[name]...)
	}
	sort.Strings(other)
	result = append(result, other...)
	return strings.Join(result, "\n")
}

// canonicalRule приводит правило к записи, не зависящей от того, как его
// напечатал iptables-save.
//
// Сравнивать строки приходится потому, что проверка после применения сверяет
// живой ruleset с сгенерированным. Реализация поверх nft печатает то же самое
// правило иначе: переставляет адресные и протокольные селекторы, дописывает к
// адресу хоста /32, опускает подразумеваемый уровень журналирования и
// избыточный «-m tcp». Без этих приведений верное правило считалось
// несовпавшим, и вся конфигурация откатывалась — сохранить его было нельзя.
func canonicalRule(line string) string {
	for _, protocol := range []string{"tcp", "udp", "icmp", "icmpv6"} {
		if strings.Contains(line, "-p "+protocol) {
			line = strings.ReplaceAll(line, " -m "+protocol+" ", " ")
		}
	}
	for _, option := range []string{"--ctstate ", "--state "} {
		start := strings.Index(line, option)
		if start < 0 {
			continue
		}
		valueStart := start + len(option)
		valueEnd := strings.IndexByte(line[valueStart:], ' ')
		if valueEnd < 0 {
			valueEnd = len(line)
		} else {
			valueEnd += valueStart
		}
		states := strings.Split(line[valueStart:valueEnd], ",")
		sort.Strings(states)
		line = line[:valueStart] + strings.Join(states, ",") + line[valueEnd:]
	}
	return canonicalRuleTokens(line)
}

// coreSelectorOrder — порядок, в котором селекторы печатает реализация поверх
// nft. Приводим к нему обе стороны: логика правила от их порядка не зависит.
var coreSelectorOrder = []string{"-s", "-d", "-i", "-o", "-p"}

var coreSelectorAlias = map[string]string{
	"-s": "-s", "--source": "-s",
	"-d": "-d", "--destination": "-d",
	"-i": "-i", "--in-interface": "-i",
	"-o": "-o", "--out-interface": "-o",
	"-p": "-p", "--protocol": "-p",
}

var protocolNumbers = map[string]string{"igmp": "2", "ipencap": "4", "gre": "47"}

func canonicalRuleTokens(line string) string {
	tokens := splitRuleTokens(line)
	if len(tokens) < 2 || tokens[0] != "-A" {
		return line
	}
	core := map[string][]string{}
	rest := make([]string, 0, len(tokens))
	logTarget := false
	for i := 2; i < len(tokens); i++ {
		token := tokens[i]
		negated := ""
		if token == "!" && i+1 < len(tokens) {
			negated = "! "
			i++
			token = tokens[i]
		}
		flag, isCore := coreSelectorAlias[token]
		if isCore && i+1 < len(tokens) {
			i++
			value := tokens[i]
			// iptables versions save these by name or by protocol number.
			if number := protocolNumbers[value]; flag == "-p" && number != "" {
				value = number
			}
			if flag == "-s" || flag == "-d" {
				value = canonicalAddress(value)
			}
			core[flag] = append(core[flag], negated+flag+" "+value)
			continue
		}
		if negated != "" {
			rest = append(rest, "!")
		}
		if i+1 < len(tokens) {
			if replacement, skip, handled := canonicalOption(token, tokens[i+1]); handled {
				i++
				if !skip {
					rest = append(rest, replacement...)
				}
				continue
			}
		}
		if token == "-j" && i+1 < len(tokens) && tokens[i+1] == "LOG" {
			logTarget = true
		}
		// Уровень 4 — значение по умолчанию для LOG, и в выводе оно опускается.
		if logTarget && token == "--log-level" && i+1 < len(tokens) &&
			(tokens[i+1] == "4" || tokens[i+1] == "warning") {
			i++
			continue
		}
		rest = append(rest, token)
	}
	out := make([]string, 0, len(tokens))
	out = append(out, tokens[0], tokens[1])
	for _, flag := range coreSelectorOrder {
		out = append(out, core[flag]...)
	}
	out = append(out, rest...)
	return strings.Join(out, " ")
}

// canonicalOption приводит к одному виду опции, которые реализация поверх nft
// печатает иначе, чем они были заданы. Возвращает замену, признак того, что
// опцию надо выбросить целиком, и признак того, что опция вообще опознана.
//
// Каждое приведение здесь — не косметика: без него верное правило считалось
// несовпавшим, и вся конфигурация откатывалась.
func canonicalOption(token, value string) (replacement []string, skip, handled bool) {
	if token == "--comment" || token == "--log-prefix" {
		if decoded, err := strconv.Unquote(value); err == nil {
			value = decoded
		}
		return []string{token, strconv.Quote(value)}, false, true
	}
	switch token {
	case "--set-mark", "--set-xmark":
		// MARK --set-mark 0x1001 ядро хранит как --set-xmark 0x1001/0xffffffff:
		// установка значения — это запись с полной маской.
		return []string{"--set-xmark", canonicalMarkValue(value, "0xffffffff")}, false, true
	case "--mark":
		return []string{"--mark", canonicalMarkValue(value, "")}, false, true
	case "--nfmask", "--ctmask":
		// CONNMARK печатает маски всегда, а по умолчанию они полные.
		if canonicalMarkNumber(value) == "0xffffffff" {
			return nil, true, true
		}
		return []string{token, canonicalMarkNumber(value)}, false, true
	case "--timestart", "--timestop":
		// -m time дописывает секунды к времени вида 12:00.
		if strings.Count(value, ":") == 1 {
			value += ":00"
		}
		// With only one bound, iptables-save also prints the other bound's
		// default. Explicit defaults and omitted bounds select the same time.
		if token == "--timestart" && value == "00:00:00" || token == "--timestop" && value == "23:59:59" {
			return nil, true, true
		}
		return []string{token, value}, false, true
	case "--weekdays":
		// The kernel sorts the weekday mask and omits it when every day is
		// selected. Checkbox click order must not cause a false drift report.
		days := strings.Split(value, ",")
		sort.Strings(days)
		value = strings.Join(days, ",")
		if value == "Fri,Mon,Sat,Sun,Thu,Tue,Wed" {
			return nil, true, true
		}
		return []string{token, value}, false, true
	case "--datestart", "--datestop":
		// Границы диапазона по умолчанию печатаются, даже когда их не задавали.
		if value == "1970-01-01T00:00:00" || value == "2038-01-19T03:14:07" {
			return nil, true, true
		}
		return []string{token, value}, false, true
	case "--probability":
		// Вероятность хранится 32-битной дробью, и обратно печатается с
		// ошибкой квантования — она на порядки меньше шестого знака.
		if parsed, err := strconv.ParseFloat(value, 64); err == nil {
			return []string{token, fmt.Sprintf("%.6f", parsed)}, false, true
		}
		return []string{token, value}, false, true
	}
	return nil, false, false
}

// canonicalMarkValue печатает метку и её маску в том виде, в каком их выводит
// iptables-save: шестнадцатеричными, с маской, когда она задана.
func canonicalMarkValue(value, defaultMask string) string {
	mark, mask, hasMask := strings.Cut(value, "/")
	if !hasMask {
		mask = defaultMask
	}
	if mask == "" {
		return canonicalMarkNumber(mark)
	}
	return canonicalMarkNumber(mark) + "/" + canonicalMarkNumber(mask)
}

func canonicalMarkNumber(value string) string {
	parsed, err := strconv.ParseUint(value, 0, 64)
	if err != nil {
		return value
	}
	return fmt.Sprintf("0x%x", parsed)
}

// canonicalAddress дописывает длину префикса: адрес хоста iptables-save
// печатает как 192.0.2.1/32, а в сгенерированном правиле он стоит без неё.
func canonicalAddress(value string) string {
	if value == "" || strings.ContainsAny(value, "/,") {
		return value
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return value
	}
	return fmt.Sprintf("%s/%d", addr.String(), addr.BitLen())
}

// splitRuleTokens делит строку на слова, не разрывая закавыченный комментарий.
func splitRuleTokens(line string) []string {
	var out []string
	var cur strings.Builder
	quoted, started := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			quoted = !quoted
			cur.WriteByte(c)
			started = true
		case c == ' ' && !quoted:
			if started {
				out = append(out, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteByte(c)
			started = true
		}
	}
	if started {
		out = append(out, cur.String())
	}
	return out
}
