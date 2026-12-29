// Package firewall собирает набор правил iptables из конфигурации и применяет
// его одним вызовом iptables-restore.
//
// Устройство подчинено одному требованию: вывод iptables-save должен читаться
// без сверки с панелью, потому что читать его приходится в самый неудачный
// момент.
//
//   - Цепочка называется по зоне и направлению: WAN-IN, LAN-FWD, VPN-OUT.
//     Из имени сразу понятно, какой трафик внутри, и не нужно выяснять, что
//     означает очередной netos-чего-то-там.
//   - Цепочка создаётся, только если в её зоне есть хотя бы один интерфейс, и
//     сразу получает переход из своей встроенной цепочки. Объявленных цепочек,
//     в которые ниоткуда нет входа, не бывает.
//   - Каждое правило в ядре соответствует правилу в конфигурации. netOS не
//     добавляет ничего от себя: что администратор видит в панели, то и работает.
package firewall

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/channels"
	"github.com/netos-router/netos/internal/subsys/multiwan"
	"github.com/netos-router/netos/internal/subsys/policy"
	"github.com/netos-router/netos/internal/subsys/vpnservers"
)

// Ruleset — сгенерированный набор правил.
type Ruleset struct {
	IPv4 string
	IPv6 string
	// RuleIDs links generated IPv4 lines to saved rules without changing commands.
	RuleIDs map[string][]string
}

type zoneMap struct {
	members map[string][]string
	uplinks []string
}

// hook связывает направление с встроенной цепочкой и суффиксом имени.
type hook struct {
	flow    string // in | out | forward
	builtin string // INPUT | OUTPUT | FORWARD
	suffix  string // IN | OUT | FWD
	// selector — по какому интерфейсу зона определяется в этой цепочке.
	selector string // -i | -o
}

var hooks = []hook{
	{flow: "in", builtin: "INPUT", suffix: "IN", selector: "-i"},
	{flow: "forward", builtin: "FORWARD", suffix: "FWD", selector: "-i"},
	{flow: "out", builtin: "OUTPUT", suffix: "OUT", selector: "-o"},
}

func Build(cfg *config.Config) (*Ruleset, error) { return build(cfg, nil, nil) }

// build дополняет правила известными адресами серверов L2TP, аплинков по
// интерфейсам и VPN-каналов: в конфигурации сервер может быть задан именем, а загрузка правил
// не должна зависеть от DNS.
func build(cfg *config.Config, lns func(config.WAN, string) []string, channelServers func(config.Channel) []string) (*Ruleset, error) {
	zones := buildZoneMap(cfg)

	b := builder{localDNS: cfg.UsesLocalDNSPort(), lns: lns, channelServers: channelServers}
	b.mangle(cfg, zones)
	b.nat(cfg, zones)
	b.filter(cfg, zones)

	v6 := builder{localDNS: b.localDNS}
	return &Ruleset{IPv4: b.String(), IPv6: v6.buildIPv6(cfg), RuleIDs: b.ruleIDs}, nil
}

// buildZoneMap раскладывает интерфейсы по зонам.
func buildZoneMap(cfg *config.Config) zoneMap {
	byID := map[string]string{}
	for _, iface := range cfg.Interfaces {
		byID[iface.ID] = iface.Name
	}

	byZone := make(map[string]map[string]struct{})
	add := func(zone, iface string) bool {
		if zone == "" || iface == "" {
			return false
		}
		names := byZone[zone]
		if names == nil {
			names = make(map[string]struct{})
			byZone[zone] = names
		}
		if _, exists := names[iface]; exists {
			return false
		}
		names[iface] = struct{}{}
		return true
	}

	var uplinks []string
	for _, w := range cfg.WANs {
		if !w.Enabled {
			continue
		}
		name := byID[w.Interface]
		if w.Proto == "pppoe" || w.Proto == "l2tp" {
			name = "ppp-" + w.ID
		}
		if add("wan", name) {
			uplinks = append(uplinks, name)
		}
	}
	for _, n := range cfg.Networks {
		if n.Enabled {
			add(n.Zone, byID[n.Interface])
		}
	}

	// A channel is an Internet exit: its far end is no more trusted than the
	// provider. An exit through a server client shares the server interface;
	// filter classifies it by the peer address (clientExitsAsWAN).
	for _, ch := range cfg.Channels {
		if ch.Enabled {
			add("wan", config.ChannelInterface(ch))
		}
	}
	for _, t := range cfg.Tunnels {
		if t.Enabled {
			add(t.Zone, config.TunnelInterface(t))
		}
	}
	for _, s := range cfg.VPNServers {
		if s.Enabled {
			add("vpn", serverInterface(s))
		}
	}

	zm := zoneMap{members: make(map[string][]string, len(byZone)), uplinks: uplinks}
	for zone, names := range byZone {
		interfaces := make([]string, 0, len(names))
		for name := range names {
			interfaces = append(interfaces, name)
		}
		sort.Strings(interfaces)
		zm.members[zone] = interfaces
	}
	return zm
}

func channelInterface(ch config.Channel) string {
	if ch.WireGuardPeer != nil {
		return channels.InterfaceName(ch)
	}
	switch ch.Type {
	case "wireguard":
		return fmt.Sprintf("wg-ch%d", ch.Index)
	case "l2tp":
		return fmt.Sprintf("ppp-ch%d", ch.Index)
	case "ikev2":
		return fmt.Sprintf("xfrm-ch%d", ch.Index)
	case "xray", "openconnect":
		return fmt.Sprintf("tun-ch%d", ch.Index)
	}
	return ""
}

// serverInterface — селектор интерфейса сервера VPN для правил зоны.
//
// У ocserv это шаблон: настройка device задаёт только начало имени, номер
// рабочего процесса ocserv дописывает сам, и точный «-i vpns3» не совпадал ни
// с одним пакетом — разрешённый трафик клиента доходил до запрета по умолчанию.
func serverInterface(s config.VPNServer) string {
	switch s.Type {
	case "wireguard":
		return fmt.Sprintf("wg-srv%d", s.Index)
	case "ocserv":
		return fmt.Sprintf("vpns%d+", s.Index)
	case "ikev2":
		return fmt.Sprintf("xfrm-srv%d", s.Index)
	case "l2tp":
		return config.L2TPInterfacePrefix(s.Index) + "+"
	}
	return ""
}

type builder struct {
	localDNS bool
	sb       strings.Builder
	ruleIDs  map[string][]string
	ruleID   string
	// Classification in mangle determines whether filter needs the block chain.
	internetBlock  bool
	portChains     int
	xrayServers    []xrayServer // the nat table translates to them
	lns            func(config.WAN, string) []string
	channelServers func(config.Channel) []string
	sets           map[string][]string // entries by set, only with xrayServers
}

type xrayServer struct {
	address string
	port    int
}

func (b *builder) String() string { return b.sb.String() }

func (b *builder) line(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	b.sb.WriteString(line + "\n")
	if b.ruleID != "" {
		if b.ruleIDs == nil {
			b.ruleIDs = map[string][]string{}
		}
		b.ruleIDs[line] = append(b.ruleIDs[line], b.ruleID)
	}
}

// ChainName возвращает имя цепочки для зоны и направления: WAN-IN, LAN-FWD.
func ChainName(zone, suffix string) string {
	return strings.ToUpper(zone) + "-" + suffix
}

// ExpectedChains перечисляет цепочки, которые должны появиться в ядре при
// текущей конфигурации. Используется проверкой после применения: требовать
// цепочку для зоны без интерфейсов нельзя — генератор её и не создаёт.
func ExpectedChains(cfg *config.Config) []string {
	if !cfg.Firewall.Enabled {
		return nil
	}
	var out []string
	for _, c := range liveChains(cfg, buildZoneMap(cfg)) {
		out = append(out, c.chain)
	}
	return out
}

type liveChain struct {
	zone  config.Zone
	hook  hook
	chain string
}

func liveChains(cfg *config.Config, zones zoneMap) []liveChain {
	var peerExit bool
	for _, server := range cfg.VPNServers {
		if server.Enabled && server.Type == "wireguard" {
			for _, p := range server.Peers {
				if p.Enabled && p.UseAsChannel {
					peerExit = true
					break
				}
			}
		}
		if peerExit {
			break
		}
	}
	var chains []liveChain

	for _, z := range cfg.Firewall.Zones {
		for _, h := range hooks {
			if len(zones.members[z.Name]) == 0 && !(peerExit && z.Name == "wan" && h.flow != "out") {
				continue
			}
			chains = append(chains, liveChain{zone: z, hook: h, chain: ChainName(z.Name, h.suffix)})
		}
	}
	return chains
}

// ---------------------------------------------------------------------------
// filter
// ---------------------------------------------------------------------------

const localDNSChain = "NETOS-LOCAL-DNS"

func (b *builder) restrictLocalDNS() {
	if b.localDNS {
		b.line(":%s - [0:0]", localDNSChain)
		for _, protocol := range []string{"tcp", "udp"} {
			b.line("-A INPUT ! -i lo -p %s --dport %d -j %s", protocol, config.LocalDNSPort, localDNSChain)
		}
		b.line("-A %s -j DROP", localDNSChain)
	}
}

func (b *builder) filter(cfg *config.Config, zones zoneMap) {
	b.line("*filter")

	if !cfg.Firewall.Enabled {
		// Выключенный файрволл — честно открытый роутер, а не «оставить как
		// было»: иначе старые правила продолжат резать трафик, а панель будет
		// показывать, что фильтрации нет.
		b.line(":INPUT ACCEPT [0:0]")
		b.line(":FORWARD ACCEPT [0:0]")
		b.line(":OUTPUT ACCEPT [0:0]")
		b.restrictLocalDNS()
		b.internetBlockedClients(cfg, false)
		b.line("COMMIT")
		return
	}

	outputPolicy := cfg.Firewall.OutputPolicy
	if outputPolicy == "" {
		outputPolicy = "accept"
	}

	b.line(":INPUT DROP [0:0]")
	b.line(":FORWARD DROP [0:0]")
	b.line(":OUTPUT %s [0:0]", strings.ToUpper(target(outputPolicy)))

	// Объявляем только те цепочки, для которых есть интерфейсы: цепочка без
	// входа — мусор, который сбивает с толку при разборе.
	chains := liveChains(cfg, zones)
	targets := map[string]bool{}
	for _, c := range chains {
		targets[c.chain] = true
		b.line(":%s - [0:0]", c.chain)
	}

	// Заблокированный клиент не должен сохранить доступ по уже установленному
	// соединению или обойти запрет статическим IP. Поэтому эти правила стоят
	// раньше системного ESTABLISHED и дополняют отказ DHCP-сервера в аренде.
	b.restrictLocalDNS()
	b.isolation(cfg)
	b.blockedClients(cfg)
	b.internetBlockedClients(cfg, false)
	b.sambaAccess(cfg)
	b.socksAccess(cfg)

	for _, server := range cfg.VPNServers {
		if address := vpnservers.XrayInternalAddress(server, cfg); server.Enabled && address != "" {
			b.xrayServers = append(b.xrayServers, xrayServer{address, server.Port})
		}
	}

	if len(b.xrayServers) > 0 {
		b.sets = make(map[string][]string, len(cfg.Firewall.IPSets))
		for _, set := range cfg.Firewall.IPSets {
			b.sets[set.ID] = set.Entries
		}
	}

	// 1. Правила без привязки к зоне — прямо во встроенных цепочках.
	b.line("# --- правила без привязки к зоне ---")
	if cfg.UsesACME() {
		// HTTP-01 проверяет домен с непредсказуемых адресов CA. На этом порту
		// панель не обслуживается: handler отвечает на challenge и перенаправляет
		// навигацию на HTTPS; API и вход по HTTP недоступны.
		b.line("-A INPUT -p tcp --dport 80 -m conntrack --ctstate NEW -m comment --comment %q -j ACCEPT", "ACME HTTP-01")
	}
	for _, h := range hooks {
		for _, r := range cfg.Firewall.Rules {
			if !r.Enabled || r.Zone != "global" {
				continue
			}
			if r.Flow != h.flow && r.Flow != "any" {
				continue
			}
			// A global source still permits a restricted destination zone.
			// An empty destination zone must match no interfaces, not all traffic.
			if h.flow == "forward" && r.DstZone != "" {
				for _, out := range zones.members[r.DstZone] {
					if r.OutInterface != "" && r.OutInterface != out {
						continue
					}
					copy := r
					copy.OutInterface = ""
					b.emitRule(h.builtin, copy, " -o "+out)
				}
				continue
			}
			b.emitLocalRule(h.flow, h.builtin, r)
		}
	}

	// 2. Разбор по зонам: переход в цепочку по интерфейсу.
	b.iptvAccess(cfg)
	b.l2tpClientAccept(cfg)
	b.line("# --- разбор по зонам ---")
	// strongSwan 6.0.1 не всегда присваивает входящий XFRM ID трафику
	// road-warrior. Ядро уже проверило IPsec-политику, поэтому классифицируем
	// такой трафик до перехода по физическому WAN-интерфейсу.
	b.clientExitsAsWAN(cfg, targets)
	jumped := map[string]bool{}
	if ikev2ServerEnabled(cfg) && targets["VPN-IN"] {
		// An IKEv2 channel's packets match the IPsec policy too; its XFRM
		// interface puts them in the Internet zone first.
		for _, ch := range cfg.Channels {
			if iface := config.ChannelInterface(ch); ch.Enabled && ch.Type == "ikev2" {
				b.line("-A INPUT -i %s -j %s", iface, zoneTarget(targets, "WAN-IN"))
				b.line("-A FORWARD -i %s -j %s", iface, zoneTarget(targets, "WAN-FWD"))
				jumped["INPUT "+iface], jumped["FORWARD "+iface] = true, true
			}
		}
		b.line("-A INPUT -m policy --dir in --pol ipsec -j %s", ChainName("vpn", "IN"))
		b.line("-A FORWARD -m policy --dir in --pol ipsec -j %s", ChainName("vpn", "FWD"))
	}
	for _, c := range chains {
		for _, iface := range zones.members[c.zone.Name] {
			if !jumped[c.hook.builtin+" "+iface] {
				b.line("-A %s %s %s -j %s", c.hook.builtin, c.hook.selector, iface, c.chain)
			}
		}
	}

	// 3. Содержимое цепочек.
	type ruleGroup struct{ zone, flow string }
	grouped := make(map[ruleGroup][]int, len(chains))
	for _, c := range chains {
		grouped[ruleGroup{c.zone.Name, c.hook.flow}] = nil
	}
	if len(chains) > 0 {
		for i, r := range cfg.Firewall.Rules {
			if !r.Enabled {
				continue
			}
			key := ruleGroup{r.Zone, r.Flow}
			if _, exists := grouped[key]; exists {
				grouped[key] = append(grouped[key], i)
			}
		}
	}
	for _, c := range chains {
		b.line("# --- %s: %s ---", c.chain, describeChain(c.zone, c.hook))

		for _, index := range grouped[ruleGroup{c.zone.Name, c.hook.flow}] {
			r := cfg.Firewall.Rules[index]
			// Зона назначения разворачивается в выходные интерфейсы, поэтому
			// одно правило панели может дать несколько строк в ядре.
			if c.hook.flow == "forward" && r.DstZone != "" {
				for _, out := range zones.members[r.DstZone] {
					if r.OutInterface != "" && r.OutInterface != out {
						continue
					}
					copy := r
					copy.OutInterface = ""
					b.emitRule(c.chain, copy, " -o "+out)
				}
				continue
			}
			b.emitLocalRule(c.hook.flow, c.chain, r)
		}

		// Проброшенные порты: без разрешения в форварде трансляция сработает,
		// а пакет всё равно не дойдёт.
		if c.hook.flow == "forward" && c.zone.Name == "wan" {
			b.portForwardAccept(cfg, c.chain)
			b.channelTransit(cfg, c.chain, zones.uplinks)
		}
		if c.hook.flow == "in" && c.zone.Name == "wan" {
			b.vpnServerAccept(cfg, c.chain)
			b.tunnelAccept(cfg, c.chain)
		}
		if c.hook.flow == "forward" {
			b.intersegmentDefault(cfg, c.chain, c.zone.Name)
		}

		// Политика зоны завершает вход и форвард. Для исхода политика общая и
		// задана в самой цепочке OUTPUT, поэтому здесь просто возвращаемся.
		if c.hook.flow == "out" {
			b.line("-A %s -j RETURN", c.chain)
		} else {
			b.line("-A %s -m comment --comment %q -j %s",
				c.chain, "политика зоны", target(c.zone.Policy))
		}
	}

	b.line("COMMIT")
}

// Unmatched outputs return to WAN-FWD and follow its remaining rules.
func (b *builder) channelTransit(cfg *config.Config, chain string, uplinks []string) {
	if len(uplinks) == 0 {
		return
	}
	declared := false
	for _, ch := range cfg.Channels {
		if !ch.Enabled || !ch.AcceptInbound || ch.Type != "wireguard" || ch.WireGuardPeer != nil {
			continue
		}
		if !declared {
			b.line(":NETOS-WG-UPLINK - [0:0]")
			for _, out := range uplinks {
				b.line("-A NETOS-WG-UPLINK -o %s -j ACCEPT", out)
			}
			declared = true
		}
		b.line("-A %s -i %s -m comment --comment %q -j NETOS-WG-UPLINK", chain, config.ChannelInterface(ch), truncate("транзит из канала «"+ch.Name+"»", 240))
	}
}

func zoneTarget(declared map[string]bool, chain string) string {
	if declared[chain] {
		return chain
	}
	return "DROP"
}

// A server client used as an Internet channel is the far end of that channel,
// not a VPN user: what it opens towards the router is judged as the Internet.
// Its address is the only source NETOS-WGEXIT lets through for new connections.
func (b *builder) clientExitsAsWAN(cfg *config.Config, declared map[string]bool) {
	for _, server := range cfg.VPNServers {
		if !server.Enabled || server.Type != "wireguard" {
			continue
		}
		for _, peer := range server.Peers {
			if peer.Enabled && peer.UseAsChannel {
				iface := serverInterface(server)
				comment := truncate("выход через клиента «"+peer.Name+"»", 240)
				for _, h := range hooks {
					if h.flow == "out" {
						continue
					}
					source := ChainName("vpn", h.suffix)
					if !declared[source] {
						source = h.builtin
					}
					b.line("-A %s -s %s/32 -i %s -m comment --comment %q -j %s", source, peer.Address, iface, comment, zoneTarget(declared, ChainName("wan", h.suffix)))
				}
			}
		}
	}
}

func ikev2ServerEnabled(cfg *config.Config) bool {
	for _, server := range cfg.VPNServers {
		if server.Enabled && server.Type == "ikev2" {
			return true
		}
	}
	return false
}

func (b *builder) vpnServerAccept(cfg *config.Config, chain string) {
	for _, server := range cfg.VPNServers {
		if !server.Enabled {
			continue
		}
		comment := truncate("VPN-сервер «"+server.Name+"»", 240)
		switch server.Type {
		case "wireguard":
			b.line("-A %s -p udp --dport %d -m comment --comment %q -j ACCEPT", chain, server.Port, comment)
		case "xray":
			transport := "tcp"
			if xr, err := server.XrayConfig(); err == nil && (xr.Protocol == "wireguard" || xr.Protocol == "hysteria") {
				transport = "udp"
			}
			b.line("-A %s -p %s --dport %d -m comment --comment %q -j ACCEPT", chain, transport, server.Port, comment)
		case "ocserv":
			b.line("-A %s -p tcp --dport %d -m comment --comment %q -j ACCEPT", chain, server.Port, comment)
			b.line("-A %s -p udp --dport %d -m comment --comment %q -j ACCEPT", chain, server.Port, comment)
		case "ikev2":
			b.line("-A %s -p udp --dport 500 -m comment --comment %q -j ACCEPT", chain, comment)
			b.line("-A %s -p udp --dport 4500 -m comment --comment %q -j ACCEPT", chain, comment)
			b.line("-A %s -p esp -m comment --comment %q -j ACCEPT", chain, comment)
		case "l2tp":
			if server.UsesL2TPIPsec() {
				b.line("-A %s -p udp -m multiport --dports 500,4500 -m comment --comment %q -j ACCEPT", chain, comment)
				b.line("-A %s -p esp -m comment --comment %q -j ACCEPT", chain, comment)
				b.line("-A %s -p udp --dport 1701 -m comment --comment %q -j ACCEPT", chain, comment)
			}
		}
	}
}

// l2tpClientAccept впускает пакеты туннеля от сервера L2TP. При
// загрузке туннель поднимается раньше правил, и conntrack о нём не знает: без
// этого входящие терялись бы до первого исходящего пакета роутера.
func (b *builder) l2tpClientAccept(cfg *config.Config) {
	for _, w := range cfg.WANs {
		if !w.Enabled || w.Proto != "l2tp" || b.lns == nil {
			continue
		}
		iface := cfg.InterfaceName(w.Interface)
		for _, address := range b.lns(w, iface) {
			b.line("-A INPUT -i %s -s %s -p udp --dport 1701 -m comment --comment %q -j ACCEPT", iface, address, truncate("L2TP-аплинк «"+w.Name+"»", 240))
		}
	}
	for _, ch := range cfg.Channels {
		if !ch.Enabled || ch.Type != "l2tp" || b.channelServers == nil {
			continue
		}
		for _, address := range b.channelServers(ch) {
			b.line("-A INPUT -s %s/32 -p udp --dport %d -m comment --comment %q -j ACCEPT", address, channels.L2TPLocalPort(ch), truncate("L2TP-канал «"+ch.Name+"»", 240))
		}
	}
}

// tunnelAccept впускает внешние пакеты туннеля только от его другой стороны.
func (b *builder) tunnelAccept(cfg *config.Config, chain string) {
	for _, t := range cfg.Tunnels {
		if !t.Enabled {
			continue
		}
		protocol := 47 // GRE
		if t.Type == "ipip" {
			protocol = 4
		}
		b.line("-A %s -s %s/32 -p %d -m comment --comment %q -j ACCEPT", chain, t.Remote, protocol, truncate("туннель «"+t.Name+"»", 240))
	}
}

func (b *builder) blockedClients(cfg *config.Config) {
	type blockedClient struct {
		mac  string
		name string
	}
	var clients []blockedClient
	for _, client := range cfg.Clients {
		if client.Blocked && client.MAC != "" {
			clients = append(clients, blockedClient{mac: strings.ToLower(client.MAC), name: client.Name})
		}
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].mac < clients[j].mac })
	if len(clients) == 0 {
		return
	}
	b.line("# --- заблокированные клиенты ---")
	for _, client := range clients {
		comment := "заблокирован клиент " + client.mac
		if client.name != "" {
			comment = "заблокирован клиент " + client.name
		}
		for _, chain := range []string{"INPUT", "FORWARD"} {
			b.line("-A %s -m mac --mac-source %s -m comment --comment %q -j DROP",
				chain, client.mac, truncate(comment, 240))
		}
	}

}

// emitLocalRule writes a rule without an output zone. DNAT to an Xray WireGuard
// server has replaced the router's address before the filter table, while the
// connection still remembers the one the client used. So a rule naming the
// router's address gets a twin that asks the connection; without it a DROP would
// silently stop matching. The rule itself must not judge the internal address: a
// network that happens to contain it says nothing about the original one.
func (b *builder) emitLocalRule(flow, chain string, r config.FirewallRule) {
	twin := r
	address, set, option, module, direction := &twin.DstIP, &twin.DstIPSet, "-d", "--dst-range", ""
	if flow == "out" {
		address, set, option, module, direction = &twin.SrcIP, &twin.SrcIPSet, "-s", "--src-range", " --ctdir REPLY"
	}
	var servers []string
	if flow != "forward" && (*address != "" || *set != "") {
		for _, server := range b.xrayServers {
			if r.MatchesUDPServer(flow, server.port) {
				servers = append(servers, server.address)
			}
		}
	}
	if len(servers) == 0 {
		b.emitRule(chain, r, "")
		return
	}
	extra := ""
	if *address != "" {
		extra = " -m conntrack --ctorigdst " + connAddress(*address) + direction
	}
	named := append([]string{*address}, b.sets[*set]...)
	entries := b.sets[*set]
	inSet := *set != ""
	*set = ""
	exclude := ""
	for _, internal := range servers {
		if slices.ContainsFunc(named, func(value string) bool { return addressIn(internal, value) }) {
			exclude += fmt.Sprintf(" -m iprange ! %s %s-%s", module, internal, internal)
		}
		*address = internal
		if !inSet {
			b.emitRule(chain, twin, extra)
			continue
		}
		gate := b.newPortChain()
		b.line("-A %s %s %s -j %s", chain, option, internal, gate)
		next := b.newPortChain()
		for _, entry := range entries {
			b.line("-A %s -m conntrack --ctorigdst %s%s -g %s", gate, connAddress(entry), direction, next)
		}
		b.emitRule(next, twin, extra)
	}
	b.emitRule(chain, r, exclude)
}

func addressIn(address, network string) bool {
	if prefix, err := netip.ParsePrefix(network); err == nil {
		return prefix.Contains(netip.MustParseAddr(address))
	}
	return address == network
}

// connAddress is the form iptables-save prints for --ctorigdst.
func connAddress(value string) string {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return value
	}
	if prefix.IsSingleIP() {
		return prefix.Addr().String()
	}
	return prefix.Masked().String()
}

// emitRule выводит правило и при необходимости цепочки для длинных списков портов.
func (b *builder) emitRule(chain string, r config.FirewallRule, extra string) {
	var sources, destinations []string
	r.SrcPort, sources = splitPortMatch(r.SrcPort)
	r.DstPort, destinations = splitPortMatch(r.DstPort)
	sel := extra + selectors(r)
	if len(sources)+len(destinations) > 0 {
		gate := b.newPortChain()
		b.line("-A %s%s -j %s", chain, sel, gate)
		chain = b.portGate(gate, r.Protocol, "--sports", sources)
		chain = b.portGate(chain, r.Protocol, "--dports", destinations)
		sel = ""
	}
	if r.Log {
		// iptables-nft's save conversion preserves only 28 prefix bytes.
		// Limit only logging: every matching packet must still reach the
		// action below after this rule's log allowance is exhausted.
		b.line("-A %s%s -m limit --limit 5/sec --limit-burst 10 -j LOG --log-prefix %q --log-level 4", chain, sel, truncate("netos "+r.Name+": ", 28))
	}
	b.ruleID = r.ID
	defer func() { b.ruleID = "" }()
	if r.Action == "continue" {
		// «Передать дальше по списку» — это правило без перехода: пакет
		// считается счётчиком и проверяется следующей строкой. RETURN здесь не
		// годится и стоял тут ошибочно: во встроенной цепочке он завершает
		// проверку и отдаёт пакет политике по умолчанию, то есть следующее
		// запрещающее правило не срабатывало вовсе.
		if strings.TrimSpace(sel) == "" {
			// Правило без единого условия: iptables нужен хотя бы один match,
			// иначе строку не из чего собрать.
			sel = fmt.Sprintf(" -m comment --comment %q", truncate(r.Name, 240))
		}
		b.line("-A %s%s", chain, sel)
		return
	}
	b.line("-A %s%s -j %s", chain, sel, target(r.Action))
}

func (b *builder) newPortChain() string {
	b.portChains++
	chain := fmt.Sprintf("NETOS-PORT-%d", b.portChains)
	b.line(":%s - [0:0]", chain)
	return chain
}

// goto skips the other alternatives even if this packet matches overlapping
// ranges. At the end of any gate, execution resumes after the caller's jump.
func (b *builder) portGate(chain, protocol, option string, groups []string) string {
	if len(groups) == 0 {
		return chain
	}
	next := b.newPortChain()
	for _, group := range groups {
		b.line("-A %s -p %s -m multiport %s %s -g %s", chain, protocol, option, group, next)
	}
	return next
}

// portForwardAccept разрешает транзит уже перенаправленных пакетов.
//
// Без этого трансляция сработает, а пакет всё равно не дойдёт: классическая
// ловушка ручной настройки, на которой спотыкаются все.
func (b *builder) portForwardAccept(cfg *config.Config, chain string) {
	for _, n := range cfg.Firewall.NAT {
		if !n.Enabled || n.Direction != "destination" {
			continue
		}
		for _, proto := range protocols(n.Protocol) {
			port := n.DestPort
			if port == "" {
				port = n.ExtPort
			}
			port = iptablesPortSpec(port)
			b.line("-A %s -d %s -p %s --dport %s -m conntrack --ctstate DNAT -m comment --comment %q -j ACCEPT",
				chain, n.DestIP, proto, port, "проброс: "+n.Name)
		}
	}
}

// Isolate before global ESTABLISHED/allow rules, but never run ordinary zone
// policies early. Each source enters only its own zone's isolation chain.
func (b *builder) isolation(cfg *config.Config) {
	segments := cfg.InternalSegments()
	var isolatedSegments []config.InternalSegment
	for _, segment := range segments {
		if segment.Isolated {
			isolatedSegments = append(isolatedSegments, segment)
		}
	}
	if len(isolatedSegments) == 0 {
		return
	}
	declared := map[string]bool{}
	for _, source := range segments {
		if source.Proxy {
			continue
		}
		chain := ChainName(source.Zone, "ISOLATION")
		destinations := isolatedSegments
		if source.Isolated {
			destinations = segments
		}
		linked := false
		for _, destination := range destinations {
			if source.ID == destination.ID {
				continue
			}
			if !linked {
				if !declared[chain] {
					b.line(":%s - [0:0]", chain)
					declared[chain] = true
				}
				b.line("-A FORWARD -s %s -j %s", source.Subnet, chain)
				linked = true
			}
			isolated := destination.Name
			if source.Isolated {
				isolated = source.Name
			}
			comment := "изоляция «" + isolated + "»: " + source.Name + " → " + destination.Name
			b.line("-A %s -s %s -d %s -m comment --comment %q -j REJECT --reject-with icmp-port-unreachable", chain, source.Subnet, destination.Subnet, truncate(comment, 240))
		}
	}
}

// Intersegment traffic needs an explicit firewall rule even when the source
// zone's ordinary forward policy accepts Internet traffic.
func (b *builder) intersegmentDefault(cfg *config.Config, chain, zone string) {
	for _, source := range cfg.Networks {
		if !source.Enabled || source.Zone != zone || source.Isolated {
			continue
		}
		for _, destination := range cfg.Networks {
			if !destination.Enabled || destination.Isolated || source.ID == destination.ID {
				continue
			}
			b.line("-A %s -s %s -d %s -m comment --comment %q -j REJECT --reject-with icmp-port-unreachable",
				chain, subnetOf(source.RouterAddress), subnetOf(destination.RouterAddress), "intersegment default")
		}
	}
}

// describeChain даёт человекочитаемое пояснение к заголовку цепочки.
func describeChain(z config.Zone, h hook) string {
	switch h.flow {
	case "in":
		return "трафик из зоны «" + z.Title + "» к самому роутеру"
	case "out":
		return "трафик самого роутера в зону «" + z.Title + "»"
	default:
		return "транзитный трафик из зоны «" + z.Title + "»"
	}
}

func selectors(r config.FirewallRule) string {
	var s strings.Builder
	if r.Flow == "forward" && r.OutInterface != "" {
		fmt.Fprintf(&s, " -o %s", r.OutInterface)
	}

	if r.Interface != "" {
		if r.Flow == "out" {
			fmt.Fprintf(&s, " -o %s", r.Interface)
		} else {
			fmt.Fprintf(&s, " -i %s", r.Interface)
		}
	}
	if r.Protocol != "" && r.Protocol != "any" {
		fmt.Fprintf(&s, " -p %s", r.Protocol)
	}
	if r.SrcIP != "" {
		fmt.Fprintf(&s, " -s %s", r.SrcIP)
	}
	if r.DstIP != "" {
		fmt.Fprintf(&s, " -d %s", r.DstIP)
	}
	if r.SrcIPSet != "" {
		fmt.Fprintf(&s, " -m set --match-set %s src", policy.FirewallSetName(r.SrcIPSet))
	}
	if r.DstIPSet != "" {
		fmt.Fprintf(&s, " -m set --match-set %s dst", policy.FirewallSetName(r.DstIPSet))
	}
	if r.SrcMAC != "" {
		fmt.Fprintf(&s, " -m mac --mac-source %s", filterMAC(r.SrcMAC))
	}
	if r.SrcPort != "" {
		fmt.Fprintf(&s, " -m multiport --sports %s", r.SrcPort)
	}
	if r.DstPort != "" {
		fmt.Fprintf(&s, " -m multiport --dports %s", r.DstPort)
	}
	if r.ConnState != "" {
		fmt.Fprintf(&s, " -m conntrack --ctstate %s", strings.ToUpper(trimListItems(r.ConnState)))
	}
	if r.Schedule != nil {
		s.WriteString(scheduleMatch(*r.Schedule))
	}
	if r.Name != "" {
		fmt.Fprintf(&s, " -m comment --comment %q", truncate(r.Name, 240))
	}
	return s.String()
}

// iptables accepts colon notation, while validation also accepts the other
// six-byte forms understood by net.ParseMAC. Preserve invalid input for the
// existing validation/error path instead of silently changing its meaning.
func filterMAC(value string) string {
	if strings.ContainsAny(value, "-.") {
		if mac, err := net.ParseMAC(value); err == nil && len(mac) == 6 {
			return mac.String()
		}
	}
	return value
}

func scheduleMatch(s config.Schedule) string {
	var b strings.Builder
	b.WriteString(" -m time")
	if s.TimeStart != "" {
		fmt.Fprintf(&b, " --timestart %s", s.TimeStart)
	}
	if s.TimeStop != "" {
		fmt.Fprintf(&b, " --timestop %s", s.TimeStop)
	}
	if len(s.Days) > 0 {
		fmt.Fprintf(&b, " --weekdays %s", strings.Join(s.Days, ","))
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// nat
// ---------------------------------------------------------------------------

func (b *builder) nat(cfg *config.Config, zones zoneMap) {
	b.line("*nat")
	b.line(":PREROUTING ACCEPT [0:0]")
	b.line(":INPUT ACCEPT [0:0]")
	b.line(":OUTPUT ACCEPT [0:0]")
	b.line(":POSTROUTING ACCEPT [0:0]")
	// Explicit source NAT must see the packet before the catch-all egress rules.
	masqueraded := map[string]bool{}
	// Saved system catch-alls are the WAN/channel NAT switches. Keep their
	// desired state, but suspend them while their configured egress is disabled.
	egress := map[string]bool{}
	peerExits := map[string]config.Channel{}
	for _, wan := range cfg.WANs {
		iface := wanInterface(cfg, wan)
		if iface != "" {
			egress[iface] = egress[iface] || wan.Enabled
		}
	}
	for _, ch := range cfg.Channels {
		iface := channels.InterfaceName(ch)
		if iface != "" {
			egress[iface] = egress[iface] || ch.Enabled
			if ch.WireGuardPeer != nil {
				peerExits[iface] = ch
			}
		}
	}
	for _, n := range cfg.Firewall.NAT {
		if n.Direction != "destination" {
			// An explicit catch-all owns this interface's masquerade setting.
			// Disabling it must not silently recreate NAT via the WAN fallback.
			if n.Interface != "" && n.Source == "" && n.ToSource == "" {
				masqueraded[n.Interface] = true
				if enabled, known := egress[n.Interface]; n.System && known && !enabled {
					continue
				}
			}
			if n.Enabled {
				if ch, ok := peerExits[n.Interface]; ok && n.System && n.Source == "" && n.ToSource == "" {
					b.peerChannelNAT(ch)
					continue
				}
				b.natSource(n)
			}
		}
	}
	// A configured WAN is an Internet egress regardless of whether Multi-WAN
	// is enabled. Restricting automatic masquerade to Multi-WAN leaked private
	// client addresses (and made PPP/L2TP fail completely) in every sole-WAN
	// matrix other than the image's incidental eth0 path.
	for _, wan := range cfg.WANs {
		iface := wanInterface(cfg, wan)
		if wan.Enabled && !masqueraded[iface] {
			masqueraded[iface] = true
			b.line("-A POSTROUTING -o %s -m comment --comment %q -j MASQUERADE", wanInterface(cfg, wan), "NAT аплинка «"+wan.Name+"»")
		}
	}
	for _, ch := range cfg.Channels {
		iface := channels.InterfaceName(ch)
		if ch.Enabled && !masqueraded[iface] && (ch.Type == "wireguard" || ch.Type == "openconnect" || ch.Type == "xray" || ch.Type == "l2tp" || ch.Type == "ikev2") {
			masqueraded[iface] = true
			if ch.WireGuardPeer != nil {
				b.peerChannelNAT(ch)
				continue
			}
			b.line("-A POSTROUTING -o %s -m comment --comment %q -j MASQUERADE",
				iface, "NAT канала «"+ch.Name+"»")
		}
	}

	if cfg.DNS.Enabled && cfg.DNS.ForceLocal {
		for _, n := range cfg.Networks {
			if !n.Enabled {
				continue
			}
			routerIP := addressOf(n.RouterAddress)
			for _, proto := range []string{"udp", "tcp"} {
				// Keep the negated destination before the protocol selector. The
				// nft-backed iptables-save emits rules in this order, and Health
				// deliberately compares the live ruleset with the generated one.
				b.line("-A PREROUTING -s %s ! -d %s/32 -p %s --dport 53 -m comment --comment %q -j DNAT --to-destination %s:%d",
					subnetOf(n.RouterAddress), routerIP, proto, "перехват DNS", routerIP, cfg.DNS.Port)
			}
		}
	}

	for _, n := range cfg.Firewall.NAT {
		if !n.Enabled {
			continue
		}
		if n.Direction == "destination" {
			b.natDestination(n)
		}
	}
	// After the port forwards: they won over a local listener before as well.
	for _, server := range cfg.VPNServers {
		if address := vpnservers.XrayInternalAddress(server, cfg); server.Enabled && address != "" {
			b.line("-A PREROUTING -p udp --dport %d -m addrtype --dst-type LOCAL -m comment --comment %q -j DNAT --to-destination %s",
				server.Port, truncate("VPN-сервер «"+server.Name+"»", 240), address)
		}
	}

	b.line("COMMIT")
	_ = zones
}

// natSource — подмена адреса отправителя на выходе.
func (b *builder) natSource(n config.NATRule) {
	b.ruleID = n.ID
	defer func() { b.ruleID = "" }()
	if n.Interface == "" {
		return
	}
	var sel strings.Builder
	fmt.Fprintf(&sel, " -o %s", n.Interface)
	if n.Source != "" {
		fmt.Fprintf(&sel, " -s %s", n.Source)
	}
	fmt.Fprintf(&sel, " -m comment --comment %q", truncate(n.Name, 240))

	if n.ToSource != "" {
		b.line("-A POSTROUTING%s -j SNAT --to-source %s", sel.String(), n.ToSource)
		return
	}
	// Без указанного адреса подставится текущий адрес интерфейса — то, что
	// нужно на подключении с меняющимся адресом.
	b.line("-A POSTROUTING%s -j MASQUERADE", sel.String())
}

// natDestination — проброс обращения снаружи внутрь сети.
func (b *builder) natDestination(n config.NATRule) {
	b.ruleID = n.ID
	defer func() { b.ruleID = "" }()
	if n.DestIP == "" || n.ExtPort == "" {
		return
	}
	for _, proto := range protocols(n.Protocol) {
		var sel strings.Builder
		if n.Interface != "" {
			fmt.Fprintf(&sel, " -i %s", n.Interface)
		}
		if n.AllowFrom != "" {
			fmt.Fprintf(&sel, " -s %s", n.AllowFrom)
		}
		dest := n.DestIP
		if n.DestPort != "" {
			dest = n.DestIP + ":" + n.DestPort
			// Equal-sized ranges are a shifted port map, not a DNAT pool.
			// The baseport preserves each incoming port's offset in the range.
			if base := portMapBase(n.ExtPort, n.DestPort); base != "" {
				dest += "/" + base
			}
		}
		// Port forwarding addresses the router itself. Without this match an
		// unrestricted ingress also redirects ordinary LAN-to-Internet traffic.
		b.line("-A PREROUTING%s -p %s --dport %s -m addrtype --dst-type LOCAL -m comment --comment %q -j DNAT --to-destination %s",
			sel.String(), proto, iptablesPortSpec(n.ExtPort), truncate(n.Name, 240), dest)
	}
}

func portMapBase(external, destination string) string {
	extStart, extEnd, extRange := strings.Cut(external, "-")
	dstStart, dstEnd, dstRange := strings.Cut(destination, "-")
	if !extRange || !dstRange {
		return ""
	}
	a, e1 := strconv.Atoi(extStart)
	b, e2 := strconv.Atoi(extEnd)
	c, e3 := strconv.Atoi(dstStart)
	d, e4 := strconv.Atoi(dstEnd)
	if e1 == nil && e2 == nil && e3 == nil && e4 == nil && a > 0 && c > 0 && b <= 65535 && d <= 65535 && b > a && b-a == d-c {
		return extStart
	}
	return ""
}

// ---------------------------------------------------------------------------
// mangle
// ---------------------------------------------------------------------------

// IPCP assigns an authenticated address, but a peer can still send forged IP
// packets. Check the address against its pre-up interface before policy marks.
func (b *builder) l2tpPeerSources(cfg *config.Config) {
	created := false
	for _, server := range cfg.VPNServers {
		if server.Type != "l2tp" || !server.Enabled {
			continue
		}
		if !created {
			b.line(":NETOS-L2TP - [0:0]")
			created = true
		}
		b.line("-A PREROUTING -i %s+ -j NETOS-L2TP", config.L2TPInterfacePrefix(server.Index))
		for _, peer := range server.Peers {
			if peer.Enabled {
				b.line("-A NETOS-L2TP -i %s -s %s/32 -j RETURN", config.L2TPPeerInterface(server.Index, peer.Address), peer.Address)
			}
		}
	}
	if created {
		b.line("-A NETOS-L2TP -j DROP")
	}
}

// IPsec is part of the chosen transport, independent of optional zone rules.
// Inspect secpath before global ESTABLISHED or user ACCEPT can admit plaintext.
func (b *builder) l2tpIPsecTransport(cfg *config.Config) {
	for _, server := range cfg.VPNServers {
		if !server.Enabled || !server.UsesL2TPIPsec() {
			continue
		}
		match, rules := vpnservers.L2TPIPsecGuard(server)
		b.line(":%s - [0:0]", vpnservers.L2TPIPsecGuardChain)
		b.line("-A PREROUTING %s -j %s", match, vpnservers.L2TPIPsecGuardChain)
		for _, rule := range rules {
			b.line("%s", rule)
		}
		return // validation permits one active UDP1701 listener
	}
}

func (b *builder) mangle(cfg *config.Config, zones zoneMap) {
	b.line("*mangle")
	b.line(":PREROUTING ACCEPT [0:0]")
	b.line(":INPUT ACCEPT [0:0]")
	b.line(":FORWARD ACCEPT [0:0]")
	b.line(":OUTPUT ACCEPT [0:0]")
	b.line(":POSTROUTING ACCEPT [0:0]")

	b.l2tpIPsecTransport(cfg)
	for _, ch := range cfg.Channels {
		if ch.Enabled && ch.UsesL2TPIPsec() {
			for _, rule := range channels.L2TPChannelIPsecRules(ch) {
				b.line("%s", rule)
			}
		}
	}
	b.l2tpPeerSources(cfg)
	b.wireGuardExitSources(cfg)
	b.internetBlockClassification(cfg, false)
	b.channelPolicies(cfg)
	b.channelLocalReplies(cfg)
	b.dnsChannelPolicies(cfg)
	b.multiWANPolicies(cfg)
	b.reducedPathMSS(cfg)

	clamp := func(iface string) {
		b.line("-A FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -m comment --comment %q -j TCPMSS --clamp-mss-to-pmtu",
			iface, "подгонка размера пакетов")
	}
	clamped := map[string]bool{}
	for _, z := range cfg.Firewall.Zones {
		if !z.MSSClamp {
			continue
		}
		clamped[z.Name] = true
		for _, iface := range zones.members[z.Name] {
			clamp(iface)
		}
	}
	// A tunnel is narrower than any segment, whatever zone it was put in.
	for _, t := range cfg.Tunnels {
		if t.Enabled && !clamped[t.Zone] {
			clamp(config.TunnelInterface(t))
		}
	}

	b.line("COMMIT")
}

// Cloud and tunnel paths can have a lower effective MTU than the interface
// reports. Clamp both halves of the handshake, since a returning SYN-ACK
// advertises the server's receive MSS to the LAN client.
func (b *builder) reducedPathMSS(cfg *config.Config) {
	const safeMSS = 1200
	clampZone := map[string]bool{}
	for _, zone := range cfg.Firewall.Zones {
		clampZone[zone.Name] = zone.MSSClamp
	}
	clamp := func(iface string, mss int) {
		const rule = " %s -p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss %d:65535 -j TCPMSS --set-mss %d"
		args := []any{iface, mss + 1, mss}
		b.line("-A FORWARD -o"+rule, args...)
		b.line("-A FORWARD -i"+rule, args...)
	}
	for _, wan := range cfg.WANs {
		if wan.Enabled && (wan.Proto == "pppoe" || wan.Proto == "l2tp") && clampZone["wan"] {
			clamp(wanInterface(cfg, wan), safeMSS)
		}
	}
	for _, ch := range cfg.Channels {
		zone := "wan"
		if ch.WireGuardPeer != nil {
			zone = "vpn"
		}
		if ch.Enabled && clampZone[zone] && (ch.Type == "wireguard" || ch.Type == "openconnect" || ch.Type == "xray" || ch.Type == "l2tp" || ch.Type == "ikev2") {
			mss := safeMSS
			if ch.Type == "l2tp" {
				// PPP sets both MTU and MRU. A returning SYN-ACK exits via
				// the LAN, so its egress PMTU alone misses the PPP limit.
				var mtu int
				switch v := ch.Config["mtu"].(type) {
				case float64: // JSON
					mtu = int(v)
				case int:
					mtu = v
				}
				if mtu >= 576 {
					mss = min(mss, mtu-40) // IPv4 and TCP headers
				}
			}
			clamp(channelInterface(ch), mss)
		}
	}
	// IKEv2 road-warrior traffic enters through an XFRM server interface.
	// Its configured link MTU does not describe the full UDP-encapsulated
	// path, so PMTU-only clamping can leave TLS responses blackholed.
	for _, server := range cfg.VPNServers {
		if server.Enabled && server.Type == "ikev2" && clampZone["vpn"] {
			clamp(serverInterface(server), safeMSS)
		}
	}
}

func (b *builder) channelLocalReplies(cfg *config.Config) {
	for _, ch := range cfg.Channels {
		if ch.WireGuardPeer != nil || !ch.Enabled || (ch.Type != "wireguard" && ch.Type != "openconnect" && ch.Type != "ikev2") {
			continue
		}
		// INPUT only sees connections to the router itself. Remember the
		// incoming tunnel for replies without marking forwarded return traffic.
		b.line("-A INPUT -i %s -m conntrack --ctdir ORIGINAL -j CONNMARK --set-mark 0x%x", channels.InterfaceName(ch), uint32(channels.Mark(ch))|0x80000000)
	}
	for _, server := range cfg.VPNServers {
		address := vpnservers.XrayInternalAddress(server, cfg)
		if !server.Enabled || address == "" {
			continue
		}
		// The reply's source is the internal address, so the "from" rules of the
		// uplinks do not see it: the mark selects the uplink's table instead.
		for _, wan := range cfg.WANs {
			if iface := wanInterface(cfg, wan); wan.Enabled && wan.Index > 0 && iface != "" {
				b.line("-A INPUT -d %s/32 -i %s -m conntrack --ctdir ORIGINAL -j CONNMARK --set-mark 0x%x", address, iface, uint32(multiwan.Mark(wan))|0x80000000)
			}
		}
	}
	// The high connmark bit identifies connections accepted by INPUT. A
	// forwarded flow also has a channel mark, but its locally generated ICMP
	// errors must go back to the LAN sender, not follow that channel's default
	// route. Never copy the discriminator into the routing mark itself.
	b.line("-A OUTPUT -m conntrack --ctdir REPLY -m connmark --mark 0x80000000/0x80000000 -j CONNMARK --restore-mark --nfmask 0x7fffffff --ctmask 0x7fffffff")
}

func (b *builder) dnsChannelPolicies(cfg *config.Config) {
	channelByID := map[string]config.Channel{}
	for _, ch := range cfg.Channels {
		channelByID[ch.ID] = ch
	}
	bindings := cfg.DNSChannelBindings()
	if len(bindings) == 0 {
		return
	}
	// Preserve an explicit SO_MARK set by local services (for example Xray
	// Reality per-client outbounds). Restoring an empty connmark
	// unconditionally would erase that channel selection before policy routing.
	b.line("-A OUTPUT -m conntrack --ctdir ORIGINAL -m mark --mark 0 -j CONNMARK --restore-mark")
	for _, binding := range bindings {
		ch, ok := channelByID[binding.ChannelID]
		if !ok || !ch.Enabled || (ch.Type != "wireguard" && ch.Type != "openconnect" && ch.Type != "xray" && ch.Type != "l2tp" && ch.Type != "ikev2") {
			continue
		}
		mark := fmt.Sprintf("0x%x", channels.Mark(ch))
		comment := fmt.Sprintf("DNS %s через %s", binding.UpstreamID, ch.Name)
		b.line("-A OUTPUT -m mark --mark 0 -d %s -p %s --dport %d -m comment --comment %q -j MARK --set-mark %s", binding.Address, binding.Protocol, binding.Port, truncate(comment, 240), mark)
		b.line("-A OUTPUT -m mark --mark %s -d %s -p %s --dport %d -j CONNMARK --save-mark", mark, binding.Address, binding.Protocol, binding.Port)
	}
}

func (b *builder) multiWANPolicies(cfg *config.Config) {
	if cfg.MultiWAN.Enabled && cfg.MultiWAN.Mode == "failover" {
		// Remember the actual egress of a new direct connection. Restoring the
		// primary main-table route must not move an established backup flow.
		b.line("-A PREROUTING -m conntrack --ctdir ORIGINAL -m mark --mark 0 -j CONNMARK --restore-mark")
		b.line("-A OUTPUT -m conntrack --ctdir ORIGINAL -m mark --mark 0 -j CONNMARK --restore-mark")
		for _, wan := range cfg.WANs {
			if !wan.Enabled {
				continue
			}
			iface := wanInterface(cfg, wan)
			if iface == "" {
				continue
			}
			b.line("-A POSTROUTING -o %s -m conntrack --ctdir ORIGINAL -m mark --mark 0 -m connmark --mark 0 -j CONNMARK --set-mark 0x%x", iface, multiwan.Mark(wan))
		}
		return
	}
	if !cfg.MultiWAN.Enabled || cfg.MultiWAN.Mode != "balance" {
		return
	}
	var wans []config.WAN
	total := 0
	for _, wan := range cfg.WANs {
		if wan.Enabled {
			wans = append(wans, wan)
			total += wan.Weight
		}
	}
	if len(wans) < 2 || total <= 0 {
		return
	}
	b.line(":NETOS-MULTIWAN - [0:0]")
	if cfg.MultiWAN.StickyConnections {
		b.line("-A PREROUTING -m conntrack --ctdir ORIGINAL -j CONNMARK --restore-mark")
		b.line("-A PREROUTING -m conntrack --ctdir ORIGINAL -m mark --mark 0 -j NETOS-MULTIWAN")
	} else {
		// NAT mappings belong to one egress, including UDP/ICMP mappings.
		// Moving a masqueraded flow between WANs loses packets and changes
		// its external endpoint. Preserve translated flows even when optional
		// stickiness is off; keep TCP stable before NAT is established too.
		b.line("-A PREROUTING -m conntrack --ctstate SNAT --ctdir ORIGINAL -j CONNMARK --restore-mark")
		b.line("-A PREROUTING -m conntrack --ctproto 6 --ctdir ORIGINAL -j CONNMARK --restore-mark")
		b.line("-A PREROUTING -m conntrack --ctdir ORIGINAL -m mark --mark 0 -j NETOS-MULTIWAN")
	}
	for _, rule := range multiwan.ClassifierChain(cfg, wans) {
		b.line("%s", rule)
	}
}

func wanInterface(cfg *config.Config, wan config.WAN) string {
	if wan.Proto == "pppoe" || wan.Proto == "l2tp" {
		return "ppp-" + wan.ID
	}
	return cfg.InterfaceName(wan.Interface)
}

// channelPolicies присваивает новым соединениям fwmark канала, а следующим
// пакетам того же соединения восстанавливает его из conntrack. Явные политики
// имеют приоритет над настройкой клиента, а клиент — над настройкой сегмента.
func (b *builder) channelPolicies(cfg *config.Config) {
	channelByID := map[string]config.Channel{}
	for _, ch := range cfg.Channels {
		channelByID[ch.ID] = ch
	}

	type policyRule struct {
		portGroups []string
		priority   int
		id         string
		match      string
		channel    string
		comment    string
		explicit   bool // the administrator named the destination
	}
	var rules []policyRule
	for _, p := range cfg.Policies {
		if !p.Enabled {
			continue
		}
		if p.VPNServer != "" {
			xrayServer := false
			for _, server := range cfg.VPNServers {
				if server.ID == p.VPNServer && server.Type == "xray" {
					xrayServer = true
					break
				}
			}
			if xrayServer {
				continue // Xray применяет такие политики внутри своего routing-блока.
			}
		}
		inline, groups := splitPortMatch(p.DstPort)
		p.DstPort = inline
		// Names and geoip prefixes live in separate sets; a destination in
		// either one matches, so each set gets its own rule.
		sets := []string{""}
		if len(p.Domains) > 0 {
			sets = sets[:0]
			dest := p.Destinations()
			if dest.ByName() {
				sets = append(sets, policy.IPv4SetName(p.ID))
			}
			if len(dest.IPs) > 0 {
				sets = append(sets, policy.GeoSetName(p.ID))
			}
		}
		for _, set := range sets {
			match, possible := policySelectors(cfg, p, set)
			if !possible {
				break
			}
			rules = append(rules, policyRule{
				priority: p.Priority, id: p.ID, match: match, portGroups: groups,
				channel: p.Channel, comment: p.Name, explicit: p.DstIP != "" || len(p.Domains) > 0,
			})
		}
	}
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].priority != rules[j].priority {
			return rules[i].priority < rules[j].priority
		}
		return rules[i].id < rules[j].id
	})

	clients := append([]config.Client(nil), cfg.Clients...)
	sort.Slice(clients, func(i, j int) bool { return clients[i].ID < clients[j].ID })
	for _, client := range clients {
		if client.Blocked || client.Channel == "" || client.Channel == config.InternetBlockChannel {
			continue
		}
		rules = append(rules, policyRule{
			priority: 1_000_000, id: client.ID,
			match:   " -m mac --mac-source " + strings.ToLower(client.MAC),
			channel: client.Channel, comment: "канал клиента «" + client.Name + "»",
		})
	}

	servers := append([]config.VPNServer(nil), cfg.VPNServers...)
	sort.Slice(servers, func(i, j int) bool { return servers[i].ID < servers[j].ID })
	for _, server := range servers {
		if !server.Enabled || (server.Type != "wireguard" && server.Type != "ocserv" && server.Type != "ikev2" && server.Type != "l2tp") {
			continue
		}
		peers := append([]config.VPNPeer(nil), server.Peers...)
		sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })
		for _, peer := range peers {
			if !peer.Enabled || peer.Channel == "" || peer.Channel == config.InternetBlockChannel {
				continue
			}
			match := " -i " + vpnservers.MatchInterfaceName(server) + " -s " + peer.Address + "/32"
			if server.Type == "ikev2" {
				match = " -s " + peer.Address + "/32 -m policy --dir in --pol ipsec"
			}
			rules = append(rules, policyRule{
				priority: 1_500_000, id: server.ID + "/" + peer.ID,
				match: match, channel: peer.Channel,
				comment: "канал VPN-пира «" + peer.Name + "»",
			})
		}
		if server.DefaultChannel != "" && server.DefaultChannel != "direct" {
			match := " -i " + vpnservers.MatchInterfaceName(server)
			if server.Type == "ikev2" {
				match = " -s " + subnetOf(server.Subnet) + " -m policy --dir in --pol ipsec"
			}
			rules = append(rules, policyRule{
				priority: 1_600_000, id: server.ID, match: match,
				channel: server.DefaultChannel, comment: "канал VPN-сервера «" + server.Name + "»",
			})
		}
	}

	networks := append([]config.Network(nil), cfg.Networks...)
	sort.Slice(networks, func(i, j int) bool { return networks[i].ID < networks[j].ID })
	for _, network := range networks {
		if !network.Enabled || network.DefaultChannel == "" || network.DefaultChannel == "direct" {
			continue
		}
		rules = append(rules, policyRule{
			priority: 2_000_000, id: network.ID,
			match:   " -s " + subnetOf(network.RouterAddress),
			channel: network.DefaultChannel, comment: "канал сегмента «" + network.Name + "»",
		})
	}
	if len(rules) == 0 {
		return
	}

	b.line(":NETOS-POLICY - [0:0]")
	// A channel table holds only the exit, so a mark would send connections to
	// our own networks into the VPN. Clearing it lets later rules still apply.
	b.line(":NETOS-POLICY-OWN - [0:0]")
	for _, subnet := range cfg.OwnNetworks() {
		b.line("-A NETOS-POLICY-OWN -d %s -j MARK --set-mark 0", subnet)
	}

	b.line("-A PREROUTING -m conntrack --ctdir ORIGINAL -j CONNMARK --restore-mark")
	b.line("-A PREROUTING -m conntrack --ctdir ORIGINAL -m mark --mark 0 -j NETOS-POLICY")
	for _, rule := range rules {
		qualifier, action, mark := "", "RETURN", ""
		switch rule.channel {
		case config.InternetBlockChannel:
			qualifier, action = " -m addrtype ! --dst-type LOCAL", "DROP"
		case "", "direct":
		default:
			ch, ok := channelByID[rule.channel]
			if !ok || !ch.Enabled || (ch.Type != "wireguard" && ch.Type != "openconnect" && ch.Type != "xray" && ch.Type != "l2tp" && ch.Type != "ikev2") {
				continue
			}
			mark = fmt.Sprintf("0x%x", channels.Mark(ch))
			action = "MARK --set-mark " + mark
		}
		tail := fmt.Sprintf("%s -m comment --comment %q -j %s", qualifier, truncate(rule.comment, 240), action)
		groups := rule.portGroups
		if len(groups) == 0 {
			groups = []string{""}
		}
		for _, group := range groups {
			portMatch := ""
			if group != "" {
				portMatch = " -m multiport --dports " + group
			}
			b.line("-A NETOS-POLICY%s%s%s", rule.match, portMatch, tail)
			if mark != "" {
				if !rule.explicit {
					b.line("-A NETOS-POLICY -m mark --mark %s -j NETOS-POLICY-OWN", mark)
				}
				b.line("-A NETOS-POLICY -m mark --mark %s -j CONNMARK --save-mark", mark)
				b.line("-A NETOS-POLICY -m mark --mark %s -j RETURN", mark)
			}
		}
	}
}

func policySelectors(cfg *config.Config, p config.Policy, dstSet string) (string, bool) {
	var s strings.Builder
	var sources []string
	if p.VPNServer != "" {
		for _, server := range cfg.VPNServers {
			if server.ID != p.VPNServer {
				continue
			}
			if server.Type == "ikev2" {
				if p.VPNPeer == "" {
					sources = append(sources, subnetOf(server.Subnet))
				}
				fmt.Fprint(&s, " -m policy --dir in --pol ipsec")
			} else {
				fmt.Fprintf(&s, " -i %s", vpnservers.MatchInterfaceName(server))
			}
			if p.VPNPeer != "" {
				for _, peer := range server.Peers {
					if peer.ID == p.VPNPeer {
						sources = append(sources, peer.Address+"/32")
						break
					}
				}
			}
			break
		}
	}
	if p.Network != "" {
		for _, network := range cfg.Networks {
			if network.ID == p.Network {
				sources = append(sources, subnetOf(network.RouterAddress))
				break
			}
		}
	}
	if p.SrcIP != "" {
		sources = append(sources, p.SrcIP)
	}
	source, possible := intersectSourceSelectors(sources)
	if !possible {
		return "", false
	}
	s.WriteString(source)
	if p.SrcMAC != "" {
		fmt.Fprintf(&s, " -m mac --mac-source %s", strings.ToLower(filterMAC(p.SrcMAC)))
	}
	if p.Protocol != "" && p.Protocol != "any" {
		fmt.Fprintf(&s, " -p %s", p.Protocol)
	}
	if p.DstIP != "" {
		fmt.Fprintf(&s, " -d %s", p.DstIP)
	}
	if dstSet != "" {
		fmt.Fprintf(&s, " -m set --match-set %s dst", dstSet)
	}
	if p.DstPort != "" {
		fmt.Fprintf(&s, " -m multiport --dports %s", p.DstPort)
	}
	if p.Schedule != nil {
		s.WriteString(scheduleMatch(*p.Schedule))
	}
	return s.String(), true
}

// All source selectors are conjunctive. iptables accepts only one -s, so
// retain their CIDR intersection, never widen a network or VPN peer selector.
func intersectSourceSelectors(sources []string) (string, bool) {
	if len(sources) == 1 {
		return " -s " + sources[0], true
	}
	var selected netip.Prefix
	for _, source := range sources {
		prefix, err := netip.ParsePrefix(source)
		if err != nil {
			if address, parseErr := netip.ParseAddr(source); parseErr == nil {
				prefix, err = netip.PrefixFrom(address, address.BitLen()), nil
			}
		}
		if err != nil || !prefix.Addr().Is4() {
			return "", false
		}
		prefix = prefix.Masked()
		if selected.IsValid() && !selected.Overlaps(prefix) {
			// Empty intersection: keep the policy inert rather than matching
			// either of its disjoint source ranges.
			return "", false
		}
		if !selected.IsValid() || prefix.Bits() > selected.Bits() {
			selected = prefix
		}
	}
	if !selected.IsValid() {
		return "", true
	}
	return " -s " + selected.String(), true
}

// xt_multiport has fifteen slots; a range consumes two. Keep the ordinary
// case inline, returning alternatives only when more than one match is needed.
func splitPortMatch(spec string) (string, []string) {
	if spec == "" {
		return "", nil
	}
	const slots = 15
	var parts [slots]string
	var groups []string
	used, count := 0, 0
	for token := range strings.SplitSeq(spec, ",") {
		lo, hi, ranged := strings.Cut(strings.TrimSpace(token), "-")
		lo = decimalPort(lo)
		item, weight := lo, 1
		if ranged {
			hi = decimalPort(hi)
			if hi != lo {
				item, weight = lo+":"+hi, 2
			}
		}
		if used+weight > slots {
			groups = append(groups, strings.Join(parts[:count], ","))
			used, count = 0, 0
		}
		parts[count] = item
		used += weight
		count++
	}
	last := strings.Join(parts[:count], ",")
	if len(groups) == 0 {
		return last, nil
	}
	return "", append(groups, last)
}

func decimalPort(value string) string {
	if trimmed := strings.TrimLeft(value, "0"); trimmed != "" {
		return trimmed
	}
	return value
}

// В JSON диапазоны пишутся привычно как 8000-8010, а iptables в match
// ожидает двоеточие: 8000:8010. Для --to-destination исходная запись
// сохраняется, поскольку там синтаксис другой.
func iptablesPortSpec(spec string) string {
	return strings.ReplaceAll(trimListItems(spec), "-", ":")
}

// Validation permits whitespace around comma-separated states and ports.
// Keep the normalized list in one iptables argument.
func trimListItems(value string) string {
	items := strings.Split(value, ",")
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}
	return strings.Join(items, ",")
}

// ---------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------

func (b *builder) buildIPv6(cfg *config.Config) string {
	// Replace mangle even when blocking is removed or IPv6 is disabled.
	b.line("*mangle")
	for _, chain := range []string{"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"} {
		b.line(":%s ACCEPT [0:0]", chain)
	}
	if cfg.IPv6.Mode != "off" {
		b.internetBlockClassification(cfg, true)
	}
	b.line("COMMIT")
	b.line("*filter")
	if cfg.IPv6.Mode != "off" {
		if !cfg.Firewall.Enabled {
			// Выключенная защита сети — честно открытый роутер, как и в IPv4.
			// Набор всё равно применяется: так снимается DROP режима off.
			b.line(":INPUT ACCEPT [0:0]")
			b.line(":FORWARD ACCEPT [0:0]")
			b.line(":OUTPUT ACCEPT [0:0]")
			b.restrictLocalDNS()
			b.internetBlockedClients(cfg, true)
			b.ipv6SocksDrop(cfg)
			b.line("COMMIT")
			return b.String()
		}
		b.ipv6Filter(cfg)
		return b.String()
	}
	b.line(":INPUT DROP [0:0]")
	b.line(":FORWARD DROP [0:0]")
	b.line(":OUTPUT DROP [0:0]")
	b.line("# Локальная петля остаётся: часть системного софта ходит на ::1.")
	b.line("-A INPUT -i lo -j ACCEPT")
	b.line("-A OUTPUT -o lo -j ACCEPT")
	b.line("COMMIT")
	return b.String()
}

// Go/Xray may bind an IPv6 dual-stack wildcard even for 0.0.0.0.
// SOCKS access scopes are IPv4-only; never bypass them over IPv6.
func (b *builder) ipv6SocksDrop(cfg *config.Config) {
	if cfg.Socks.Enabled {
		b.line("-A INPUT -p tcp --dport %d -j DROP", cfg.Socks.Port)
	}
}

// ipv6Filter — базовая фильтрация IPv6 в режиме «Разрешить». Адресов и
// префиксов IPv6 конфигурация не описывает, поэтому правила IPv4 целиком не
// повторяются. Повторяется то, что от семейства адресов не зависит: политика
// зон по интерфейсам, ответы на свои соединения и автоматические разрешения.
// Без этого аплинк по IPv6 открывал роутер и устройства сети целиком, мимо
// выключенных правил SSH и панели.
func (b *builder) ipv6Filter(cfg *config.Config) {
	b.line(":INPUT DROP [0:0]")
	b.line(":FORWARD DROP [0:0]")
	b.line(":OUTPUT ACCEPT [0:0]")
	// Запреты стоят раньше любого разрешения, как и в IPv4.
	b.restrictLocalDNS()
	b.blockedClients(cfg)
	b.internetBlockedClients(cfg, true)
	b.ipv6SocksDrop(cfg)

	b.line("-A INPUT -i lo -j ACCEPT")
	b.line("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
	b.line("-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
	// Обнаружение соседей, объявления маршрутизатора (адрес аплинка по SLAAC)
	// и PMTU работают только при пропущенном ICMPv6.
	b.line("-A INPUT -p ipv6-icmp -j ACCEPT")

	if cfg.UsesACME() {
		b.line("-A INPUT -p tcp --dport 80 -m conntrack --ctstate NEW -m comment --comment %q -j ACCEPT", "ACME HTTP-01")
	}
	zones := buildZoneMap(cfg)
	for _, r := range cfg.Firewall.Rules {
		if r.ID != config.RuleSSH && r.ID != config.RulePanel {
			continue
		}
		if r.Flow != "in" && r.Flow != "any" {
			continue
		}
		// Адрес IPv4 в ip6tables не применить, а без него правило открыло бы
		// по IPv6 больше, чем по IPv4.
		if !r.Enabled || r.SrcIP != "" || r.DstIP != "" || r.SrcIPSet != "" || r.DstIPSet != "" {
			continue
		}
		if r.Zone == "global" {
			b.emitRule("INPUT", r, "")
			continue
		}
		// selectors не обрабатывает зону: в IPv4 её ограничивает переход
		// в цепочку. Здесь пересекаем зону с явным интерфейсом правила;
		// пустая зона не должна превращаться в глобальное разрешение.
		for _, iface := range zones.members[r.Zone] {
			if r.Interface != "" && r.Interface != iface {
				continue
			}
			copy := r
			copy.Interface = ""
			b.emitRule("INPUT", copy, " -i "+iface)
		}
	}
	b.vpnServerAccept(cfg, "INPUT")

	for _, z := range cfg.Firewall.Zones {
		if z.Policy != "accept" {
			continue
		}
		for _, iface := range zones.members[z.Name] {
			b.line("-A INPUT -i %s -j ACCEPT", iface)
			b.line("-A FORWARD -i %s -j ACCEPT", iface)
		}
	}
	b.line("COMMIT")
}

// ---------------------------------------------------------------------------

func target(action string) string {
	switch action {
	case "accept":
		return "ACCEPT"
	case "reject":
		return "REJECT --reject-with icmp-port-unreachable"
	case "continue":
		// Правило с этим действием печатает emitRule без -j вовсе; сюда
		// значение попадать не должно, но RETURN как запасной вариант остаётся
		// самым безобидным из существующих переходов.
		return "RETURN"
	default:
		return "DROP"
	}
}

func protocols(spec string) []string {
	if spec == "tcpudp" {
		return []string{"tcp", "udp"}
	}
	return []string{spec}
}

func addressOf(cidr string) string {
	if i := strings.IndexByte(cidr, '/'); i >= 0 {
		return cidr[:i]
	}
	return cidr
}

func subnetOf(cidr string) string {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !prefix.Addr().Is4() {
		return cidr
	}
	return prefix.Masked().String()
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.ValidString(s[:max]) {
		max--
	}
	return s[:max]
}

// A default AllowedIPs permits Internet replies from the exit peer. All other
// peers keep their cryptokey /32. Do not admit unsolicited spoofed LAN sources.
func (b *builder) wireGuardExitSources(cfg *config.Config) {
	for _, s := range cfg.VPNServers {
		chain, rules := vpnservers.WireGuardExitGuard(s)
		if chain == "" {
			continue
		}
		b.line(":%s - [0:0]", chain)
		b.line("-A PREROUTING -i %s -j %s", serverInterface(s), chain)
		for _, rule := range rules {
			b.line("%s", rule)
		}
	}
}

func (b *builder) peerChannelNAT(ch config.Channel) {
	b.line("-A POSTROUTING -o %s -m connmark --mark 0x%x -m conntrack --ctdir ORIGINAL -m comment --comment %q -j MASQUERADE", channels.InterfaceName(ch), channels.Mark(ch), "NAT канала «"+ch.Name+"»")
}
