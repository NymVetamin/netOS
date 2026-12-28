// Package render — каталог сгенерированных артефактов: что netOS кладёт на
// машину и во что превращается конфигурация.
//
// Каталог один на всех потребителей: `netos render`, `netosd -render` и
// раздел «Диагностика» в панели. Раньше список был у каждого свой, и они
// разошлись: CLI печатал десяток артефактов, а панель показывала жёстко
// зашитый конфиг dnsmasq — в том числе когда dnsmasq выключен, а работают
// unbound и ISC DHCP. Администратор при этом видел конфигурацию демона,
// которого на машине нет, вместо конфигурации того, который работает.
//
// Поэтому у каждого артефакта есть Active: он сообщает, участвует ли артефакт
// в текущей конфигурации. Панель показывает только участвующие.
package render

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/channels"
	"github.com/netos-router/netos/internal/subsys/firewall"
	"github.com/netos-router/netos/internal/subsys/monitor"
	"github.com/netos-router/netos/internal/subsys/netconf"
	"github.com/netos-router/netos/internal/subsys/netiface"
	"github.com/netos-router/netos/internal/subsys/samba"
	"github.com/netos-router/netos/internal/subsys/services"
	"github.com/netos-router/netos/internal/subsys/socks"
	"github.com/netos-router/netos/internal/subsys/sysctl"
	"github.com/netos-router/netos/internal/subsys/tunnels"
	"github.com/netos-router/netos/internal/subsys/vpnservers"
	"github.com/netos-router/netos/internal/subsys/wifi"
)

// Artifact — один сгенерированный файл или набор правил.
type Artifact struct {
	// ID — имя для `netos render <id>` и для запроса из панели.
	ID string
	// Title — как артефакт называется в панели.
	Title string
	// Active сообщает, работает ли этот артефакт при такой конфигурации.
	Active func(cfg *config.Config) bool
	// Render собирает содержимое.
	Render func(cfg *config.Config) (string, error)
}

// always — артефакты, которые netOS кладёт на любую машину.
func always(*config.Config) bool { return true }

// Предикаты берутся у самих подсистем, а не пишутся здесь заново: демон и
// артефакт обязаны включаться по одному и тому же условию. Раннер им не
// нужен — Needed смотрит только в конфигурацию.
var (
	dnsmasq  = services.NewDnsmasq(nil)
	isc      = services.NewISCDHCP(nil)
	kea      = services.NewKeaDHCP(nil)
	unbound  = services.NewUnbound(nil)
	dnsproxy = services.NewDnsproxy(nil)
	resolv   = services.NewSystemResolver(nil)

	channelFiles = channels.New(nil, "/var/lib/netos/generated")
	serverFiles  = vpnservers.New(nil, "/var/lib/netos/generated")

	firewallRules = &firewall.Subsystem{
		LNSAddresses:       netiface.NewWAN(nil).LNSAddresses,
		L2TPChannelServers: channelFiles.L2TPServerAddresses,
	}
)

// Firewall собирает правила для показа — те же, что загружает применение.
func Firewall(cfg *config.Config) (*firewall.Ruleset, error) { return firewallRules.Build(cfg) }

// orEmpty подставляет пояснение, когда артефакт ничего не содержит, и
// nonEmpty делает из той же отрисовки предикат Active: отбор у них один.
func orEmpty(render func(*config.Config) (string, error), empty string) func(*config.Config) (string, error) {
	return func(c *config.Config) (string, error) {
		text, err := render(c)
		if err == nil && text == "" {
			text = empty
		}
		return text, err
	}
}

func nonEmpty(render func(*config.Config) (string, error)) func(*config.Config) bool {
	return func(c *config.Config) bool {
		text, err := render(c)
		return err != nil || text != ""
	}
}

func renderPPP(c *config.Config) (string, error) { return netiface.RenderPPP(c), nil }

func hasWireGuardChannelConfig(ch config.Channel) bool {
	return ch.Enabled && ch.Type == "wireguard" && ch.WireGuardPeer == nil
}

func wireGuardActive(cfg *config.Config) bool {
	for _, ch := range cfg.Channels {
		if hasWireGuardChannelConfig(ch) {
			return true
		}
	}
	return false
}

func renderWireGuard(cfg *config.Config) (string, error) {
	var b bytes.Buffer
	for _, ch := range cfg.Channels {
		if !hasWireGuardChannelConfig(ch) {
			continue
		}
		text, err := channels.RenderWireGuard(ch)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "# --- %s (%s) ---\n%s\n", ch.Name, channels.InterfaceName(ch), text)
	}
	if b.Len() == 0 {
		b.WriteString("# Нет активных каналов WireGuard.\n")
	}
	return b.String(), nil
}

func wireGuardServersActive(cfg *config.Config) bool {
	for _, server := range cfg.VPNServers {
		if server.Enabled && server.Type == "wireguard" {
			return true
		}
	}
	return false
}

func renderWireGuardServers(cfg *config.Config) (string, error) {
	var b bytes.Buffer
	for _, server := range cfg.VPNServers {
		if !server.Enabled || server.Type != "wireguard" {
			continue
		}
		text, err := vpnservers.RenderWireGuard(server)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "# --- %s (%s) ---\n%s\n", server.Name, vpnservers.InterfaceName(server), text)
	}
	if b.Len() == 0 {
		b.WriteString("# Нет активных серверов WireGuard.\n")
	}
	return b.String(), nil
}

func xrayActive(cfg *config.Config) bool {
	for _, ch := range cfg.Channels {
		if ch.Enabled && ch.Type == "xray" {
			return true
		}
	}
	return false
}

func renderXray(cfg *config.Config) (string, error) {
	var b bytes.Buffer
	for _, ch := range cfg.Channels {
		if !ch.Enabled || ch.Type != "xray" {
			continue
		}
		text, err := channels.RenderXray(ch)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "# --- %s (%s) ---\n%s\n", ch.Name, channels.InterfaceName(ch), text)
	}
	if b.Len() == 0 {
		b.WriteString("# Нет активных каналов Xray.\n")
	}
	return b.String(), nil
}

func xrayServersActive(cfg *config.Config) bool {
	for _, server := range cfg.VPNServers {
		if server.Enabled && server.Type == "xray" {
			return true
		}
	}
	return false
}

func renderXrayServers(cfg *config.Config) (string, error) {
	var b bytes.Buffer
	for _, server := range cfg.VPNServers {
		if !server.Enabled || server.Type != "xray" {
			continue
		}
		text, err := vpnservers.RenderXray(server, cfg)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "# --- %s (TCP %d) ---\n%s\n", server.Name, server.Port, text)
	}
	if b.Len() == 0 {
		b.WriteString("# Нет активных входящих серверов Xray.\n")
	}
	return b.String(), nil
}

func wifiActive(cfg *config.Config) bool {
	for _, radio := range cfg.WiFi {
		if radio.Enabled {
			return true
		}
	}
	return false
}

func ocservActive(cfg *config.Config) bool {
	for _, server := range cfg.VPNServers {
		if server.Enabled && server.Type == "ocserv" {
			return true
		}
	}
	return false
}

func renderOcserv(cfg *config.Config) (string, error) {
	var b bytes.Buffer
	for _, server := range cfg.VPNServers {
		if !server.Enabled || server.Type != "ocserv" {
			continue
		}
		text, err := vpnservers.RenderOcserv(server, cfg, "/var/lib/netos/generated")
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "# --- %s (TCP/UDP %d) ---\n%s\n", server.Name, server.Port, text)
	}
	if b.Len() == 0 {
		b.WriteString("# Нет активных серверов OpenConnect.\n")
	}
	return b.String(), nil
}

func ikev2Active(cfg *config.Config) bool {
	for _, server := range cfg.VPNServers {
		if server.Enabled && (server.Type == "ikev2" || server.UsesL2TPIPsec()) {
			return true
		}
	}
	return false
}

func renderIKEv2(cfg *config.Config) (string, error) {
	text, err := vpnservers.RenderIPsec(cfg)
	return string(text), err
}

// artifacts перечислены в том порядке, в каком их показывает панель: сперва
// то, что определяет доступность машины, затем службы, затем система.
var artifacts = []Artifact{
	{ID: "iptv", Title: "IPTV (IGMP proxy)", Active: func(c *config.Config) bool { return c.IPTV.Enabled }, Render: func(c *config.Config) (string, error) {
		if !c.IPTV.Enabled {
			return "# IPTV выключено\n", nil
		}
		return string(services.RenderIPTV(c)), nil
	}},
	{ID: "samba", Title: "Сетевые папки Samba", Active: func(c *config.Config) bool { return c.Samba.Enabled }, Render: func(c *config.Config) (string, error) { return samba.Render(c, "/var/lib/netos/generated") }},
	{
		ID: "socks", Title: "Конфигурация SOCKS5",
		Active: func(c *config.Config) bool { return c.Socks.Enabled },
		Render: func(c *config.Config) (string, error) {
			if !c.Socks.Enabled {
				return "# SOCKS5 выключен\n", nil
			}
			data, err := socks.Render(c)
			return string(data), err
		},
	},
	{
		ID: "iptables", Title: "Правила iptables", Active: always,
		Render: func(cfg *config.Config) (string, error) {
			rs, err := Firewall(cfg.RuntimeNetworkConfig())
			if err != nil {
				return "", err
			}
			out := rs.IPv4
			if rs.IPv6 != "" {
				out += "\n# --- ip6tables ---\n" + rs.IPv6
			}
			return out, nil
		},
	},
	{
		ID: "traffic-monitor", Title: "Учёт трафика клиентов (nftables)",
		Active: func(c *config.Config) bool { return c.TrafficMonitor.Enabled },
		Render: func(c *config.Config) (string, error) {
			if !c.TrafficMonitor.Enabled {
				return "# Учёт трафика клиентов выключен\n", nil
			}
			return monitor.Render(c, false), nil
		},
	},
	{
		ID: "ip-tunnels", Title: "Туннели GRE и IPIP",
		Active: nonEmpty(tunnels.Render), Render: orEmpty(tunnels.Render, "# Нет включённых туннелей.\n"),
	},
	{
		ID: "wireguard", Title: "Конфигурация WireGuard",
		Active: wireGuardActive, Render: renderWireGuard,
	},
	{
		ID: "wireguard-servers", Title: "Входящие серверы WireGuard",
		Active: wireGuardServersActive, Render: renderWireGuardServers,
	},
	{
		ID: "xray", Title: "Конфигурация Xray",
		Active: xrayActive, Render: renderXray,
	},
	{
		ID: "xray-servers", Title: "Входящие серверы Xray",
		Active: xrayServersActive, Render: renderXrayServers,
	},
	{
		ID: "hostapd", Title: "Конфигурация Wi-Fi",
		Active: wifiActive, Render: wifi.RenderHostapd,
	},
	{
		ID: "ocserv", Title: "Сервер OpenConnect",
		Active: ocservActive, Render: renderOcserv,
	},
	{
		ID: "strongswan", Title: "Серверы IPsec (IKEv2, L2TP)",
		Active: ikev2Active, Render: renderIKEv2,
	},
	{
		ID: "l2tp-servers", Title: "Серверы L2TP (xl2tpd)",
		Active: nonEmpty(serverFiles.RenderL2TP), Render: orEmpty(serverFiles.RenderL2TP, "# Нет активных серверов L2TP.\n"),
	},
	{
		ID: "ppp", Title: "Аплинки PPPoE и L2TP",
		Active: nonEmpty(renderPPP), Render: orEmpty(renderPPP, "# Нет активных аплинков PPPoE и L2TP.\n"),
	},
	{
		ID: "tunnel-clients", Title: "Каналы L2TP, OpenConnect и IKEv2",
		Active: nonEmpty(channelFiles.RenderTunnelClients), Render: orEmpty(channelFiles.RenderTunnelClients, "# Нет активных каналов L2TP, OpenConnect и IKEv2.\n"),
	},
	{
		ID: "dnsmasq", Title: "Конфигурация dnsmasq",
		Active: dnsmasq.Needed,
		Render: func(cfg *config.Config) (string, error) { return dnsmasq.Render(cfg), nil },
	},
	{
		ID: "policy-dns", Title: "DNS-обработчик доменных политик",
		Active: func(cfg *config.Config) bool { return cfg.KernelDomainPolicies() },
		Render: services.RenderPolicyDNS,
	},
	{
		ID: "isc-dhcp", Title: "Конфигурация ISC DHCP",
		Active: isc.Needed,
		Render: func(cfg *config.Config) (string, error) { return isc.Render(cfg), nil },
	},
	{
		ID: "kea-dhcp4", Title: "Конфигурация Kea DHCP",
		Active: kea.Needed,
		Render: func(cfg *config.Config) (string, error) { return kea.Render(cfg), nil },
	},
	{
		ID: "unbound", Title: "Конфигурация unbound",
		Active: unbound.Needed,
		Render: func(cfg *config.Config) (string, error) { return unbound.Render(cfg), nil },
	},
	{
		ID: "dnsproxy", Title: "Конфигурация dnsproxy",
		Active: dnsproxy.Needed,
		Render: func(cfg *config.Config) (string, error) { return dnsproxy.Render(cfg), nil },
	},
	{
		ID: "resolv", Title: "Резолвер роутера",
		Active: resolv.Needed,
		Render: func(cfg *config.Config) (string, error) { return resolv.Render(cfg), nil },
	},
	{
		ID: "network", Title: "Конфигурация сети", Active: always,
		// Персистентная конфигурация сети зависит от выбранного механизма;
		// печатаем то, что реально будет записано.
		Render: netconf.RenderFor,
	},
	{
		ID: "sysctl", Title: "Параметры ядра", Active: always,
		Render: func(cfg *config.Config) (string, error) { return sysctl.Render(cfg), nil },
	},
	{
		ID: "config", Title: "Конфигурация netOS", Active: always,
		Render: func(cfg *config.Config) (string, error) {
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetIndent("", "  ")
			if err := enc.Encode(cfg); err != nil {
				return "", err
			}
			return b.String(), nil
		},
	},
}

// All возвращает каталог целиком — в том числе артефакты, не участвующие в
// текущей конфигурации: `netos render unbound` обязан отвечать и тогда, когда
// unbound ещё не выбран, иначе им нельзя было бы воспользоваться при настройке.
func All() []Artifact { return append([]Artifact(nil), artifacts...) }

// Active возвращает только то, что при такой конфигурации действительно
// работает на машине.
func Active(cfg *config.Config) []Artifact {
	var out []Artifact
	for _, a := range artifacts {
		if a.Active(cfg) {
			out = append(out, a)
		}
	}
	return out
}

// IDs перечисляет имена артефактов — для справки и дополнения команд.
func IDs() []string {
	out := make([]string, 0, len(artifacts))
	for _, a := range artifacts {
		out = append(out, a.ID)
	}
	return out
}

// ByID находит артефакт по имени.
func ByID(id string) (Artifact, bool) {
	// Keep the CLI/API alias out of the visible artifact catalog.
	if id == "ikev2" {
		id = "strongswan"
	}
	for _, a := range artifacts {
		if a.ID == id {
			return a, true
		}
	}
	return Artifact{}, false
}

// Render собирает артефакт по имени.
func Render(id string, cfg *config.Config) (string, error) {
	a, ok := ByID(id)
	if !ok {
		return "", fmt.Errorf("неизвестный артефакт %q", id)
	}
	return a.Render(cfg)
}
