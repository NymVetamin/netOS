package config

import (
	"fmt"
	"net"
	"net/netip"
)

// Tunnel — туннель GRE или IPIP до другой машины с известным адресом.
//
// Это не выход в интернет, как Channel, а прямая связь двух машин: через неё
// ходят статические маршруты и любой протокол, который провайдер иначе режет.
// Туннель не шифрует трафик.
type Tunnel struct {
	ID      string `json:"id" plan:"Идентификатор" sensitivity:"public" identity:"true"`
	Index   int    `json:"index" plan:"Номер" sensitivity:"public"`
	Name    string `json:"name" plan:"Название" sensitivity:"public"`
	Enabled bool   `json:"enabled" plan:"Состояние" sensitivity:"public" format:"switch"`
	Type    string `json:"type" plan:"Тип" sensitivity:"public"` // gre | ipip
	// Remote — внешний адрес другой стороны.
	Remote string `json:"remote" plan:"Адрес другой стороны" sensitivity:"public"`
	// Address — адрес роутера внутри туннеля вместе с маской.
	Address string `json:"address" plan:"Адрес в туннеле" sensitivity:"public"`
	Zone    string `json:"zone" plan:"Зона" sensitivity:"public"`
	// WAN закрепляет туннель за аплинком. Пусто — как решит маршрутизация.
	WAN string `json:"wan,omitempty" plan:"Аплинк" sensitivity:"public"`
	// MTU: 0 — рассчитать по аплинку.
	MTU     int    `json:"mtu,omitempty" plan:"MTU" sensitivity:"public"`
	Comment string `json:"comment,omitempty" plan:"Комментарий" sensitivity:"public"`
}

func TunnelInterface(t Tunnel) string { return fmt.Sprintf("tnl%d", t.Index) }

// Overhead — сколько байт пакета занимает обёртка.
func (t Tunnel) Overhead() int {
	if t.Type == "ipip" {
		return 20
	}
	return 24
}

func (c *Config) validateTunnels(r *ValidationResult) {
	zones := c.zoneNames()
	ids, indexes, remotes := map[string]bool{}, map[int]bool{}, map[string]string{}
	segments := c.InternalSegments()
	// Networks of the enabled tunnels already seen, with their names.
	type network struct {
		name   string
		prefix netip.Prefix
	}
	var seen []network
	taken := map[string]bool{}
	for _, iface := range c.Interfaces {
		taken[iface.Name] = true
	}
	for i, t := range c.Tunnels {
		path := fmt.Sprintf("tunnels[%d]", i)
		if t.ID == "" || ids[t.ID] {
			r.errf(path+".id", "пустой или повторяющийся идентификатор туннеля")
		}
		ids[t.ID] = true
		if t.Name == "" {
			r.errf(path+".name", "пустое название туннеля")
		}
		if t.Index < 1 || t.Index > 9999 || indexes[t.Index] {
			r.errf(path+".index", "номер туннеля должен быть уникальным числом 1-9999")
		}
		indexes[t.Index] = true
		if taken[TunnelInterface(t)] {
			r.errf(path+".index", "имя %s уже занято интерфейсом", TunnelInterface(t))
		}
		if t.Type != "gre" && t.Type != "ipip" {
			r.errf(path+".type", "неизвестный тип туннеля %q", t.Type)
		}
		if !zones[t.Zone] {
			r.errf(path+".zone", "неизвестная зона файрволла %q", t.Zone)
		}
		if t.MTU != 0 && (t.MTU < 576 || t.MTU > 9000) {
			r.errf(path+".mtu", "MTU вне диапазона 576-9000")
		}
		if t.WAN != "" {
			c.validateTunnelWAN(r, path, t)
		}
		// Недозаполненный выключенный туннель — обычный черновик: адрес в туннеле
		// панель предлагает сама, а внешний вписывает администратор.
		if !t.Enabled && (t.Remote == "" || t.Address == "") {
			continue
		}
		remote, err := netip.ParseAddr(t.Remote)
		if err != nil || !remote.Is4() || !remote.IsGlobalUnicast() {
			r.errf(path+".remote", "укажите внешний IPv4-адрес другой стороны, например 203.0.113.5")
			continue
		}
		prefix, err := netip.ParsePrefix(t.Address)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 31 {
			r.errf(path+".address", "укажите адрес роутера в туннеле с маской, например 10.255.0.1/30")
			continue
		}
		if prefix.Bits() < 31 && (prefix.Addr() == prefix.Masked().Addr() || prefix.Addr() == ipv4Broadcast(prefix)) {
			r.errf(path+".address", "это адрес сети или широковещательный: выберите адрес внутри %s", prefix.Masked())
		}
		if prefix.Contains(remote) {
			r.errf(path+".remote", "внешний адрес другой стороны не может лежать в сети самого туннеля %s", prefix.Masked())
		}
		if !t.Enabled {
			continue
		}
		// Ядро различает туннели только по типу и адресу другой стороны.
		if other, exists := remotes[t.Type+" "+remote.String()]; exists {
			r.errf(path+".remote", "туннель %q уже ведёт к этому адресу: два туннеля одного типа к одной машине ядро не создаёт", other)
		}
		remotes[t.Type+" "+remote.String()] = t.Name
		for _, segment := range segments {
			subnet := netip.MustParsePrefix(segment.Subnet)
			if subnet.Overlaps(prefix) {
				r.errf(path+".address", "сеть туннеля пересекается с сетью %q (%s)", segment.Name, segment.Subnet)
			}
		}
		// shortcut: every pair is compared, 0.01 ms for 10 tunnels and 12 ms for
		// 1000; sort the networks if a router ever needs thousands of tunnels.
		for _, other := range seen {
			if other.prefix.Overlaps(prefix) {
				r.errf(path+".address", "сеть туннеля пересекается с туннелем %q (%s)", other.name, other.prefix.Masked())
			}
		}
		seen = append(seen, network{t.Name, prefix})
		c.warnTunnelUse(r, path, t, remote, prefix)
	}
}

func (c *Config) validateTunnelWAN(r *ValidationResult, path string, t Tunnel) {
	for _, wan := range c.WANs {
		if wan.ID != t.WAN {
			continue
		}
		if t.Enabled && !wan.Enabled {
			r.errf(path+".wan", "аплинк %q выключен", wan.Name)
		} else if t.Enabled && !c.MultiWAN.Enabled {
			// Таблицы отдельных аплинков существуют только в Multi-WAN.
			r.errf(path+".wan", "закрепить туннель за аплинком можно только при включённом Multi-WAN")
		}
		return
	}
	r.errf(path+".wan", "аплинк %q не существует", t.WAN)
}

// warnTunnelUse предупреждает о двух настройках, с которыми туннель поднимется,
// но работать будет плохо или не будет вовсе.
func (c *Config) warnTunnelUse(r *ValidationResult, path string, t Tunnel, remote netip.Addr, prefix netip.Prefix) {
	mtu := t.MTU
	if mtu == 0 {
		mtu = 1500 - t.Overhead()
	}
	for i, ch := range c.Channels {
		if !ch.Enabled || ch.Type != "wireguard" || ch.WireGuardPeer != nil {
			continue
		}
		wg, err := ch.WireGuardConfig()
		if err != nil {
			continue
		}
		host, _, _ := net.SplitHostPort(wg.Endpoint)
		endpoint, err := netip.ParseAddr(host)
		if err != nil || !prefix.Contains(endpoint) {
			continue
		}
		inner := wg.MTU
		if inner == 0 {
			inner = 1420
		}
		if inner > mtu-60 {
			r.warnf(fmt.Sprintf("channels[%d].config.mtu", i), "канал %q идёт внутри туннеля %q: поставьте ему MTU не больше %d, иначе пакеты будут дробиться", ch.Name, t.Name, mtu-60)
		}
	}
	if t.WAN != "" {
		return // Внешние пакеты ищут путь в таблице аплинка, а не в main.
	}
	for i, route := range c.Routing.Static {
		if !route.Enabled || (route.Table != "" && route.Table != "main") {
			continue
		}
		gateway, err := netip.ParseAddr(route.Gateway)
		if route.Interface != TunnelInterface(t) && (err != nil || !prefix.Contains(gateway)) {
			continue
		}
		destination, err := netip.ParsePrefix(route.Destination)
		if route.Destination == "default" || route.Destination == remote.String() || err == nil && destination.Contains(remote) {
			r.warnf(fmt.Sprintf("routing.static[%d].destination", i), "маршрут отправляет в туннель %q и адрес его другой стороны %s: без отдельного маршрута до неё туннель замкнётся сам на себя", t.Name, t.Remote)
		}
	}
}
