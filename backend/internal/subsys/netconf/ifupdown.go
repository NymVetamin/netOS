package netconf

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/netos-router/netos/internal/config"
)

// renderIfupdown собирает /etc/network/interfaces.d/netos.conf.
//
// Файл кладётся в interfaces.d. Конфликтующие записи штатной конфигурации
// переносятся отдельно, с сохранением оригиналов для отката и удаления.
func renderIfupdown(cfg *config.Config) string {
	return renderIfupdownPlan(buildPlan(cfg))
}

func renderIfupdownPlan(p plan) string {

	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	w("# Сгенерировано netOS. Правки будут перезаписаны при следующем применении.")
	w("#")
	w("# Здесь описано только то, что статично: бриджи, VLAN, агрегаты и адреса")
	w("# сегментов. Аплинки подняты, но не настроены — их адресами, маршрутами и")
	w("# метриками управляет netOS.")

	for _, iface := range p.Order {
		w("")
		renderIfupdownStanza(&b, p, iface)
	}
	return b.String()
}

func renderIfupdownStanza(b *strings.Builder, p plan, iface config.Interface) {
	w := func(format string, args ...any) { fmt.Fprintf(b, format+"\n", args...) }

	// Подчинённый порт поднимает не auto, а сам агрегат: allow-hotplug дал бы
	// гонку между ними.
	master, isMember := p.Master[iface.Name]

	if isMember {
		w("# порт агрегата %s", master.Name)
		w("iface %s inet manual", iface.Name)
	} else {
		// Keep disabled interfaces in the generated inventory so conflicts are
		// visible, but never pull them into the boot transaction. A transient
		// Wi-Fi device may legitimately be absent after reboot; `auto` would make
		// networking.service fail and take unrelated management/LAN links down.
		if iface.Enabled {
			w("auto %s", iface.Name)
		}
		if addresses := p.Addresses[iface.Name]; len(addresses) > 0 {
			// netOS may already have applied the address before networking
			// starts (including at boot). inet static uses ip address add,
			// which fails on that existing address and fails the whole unit.
			w("iface %s inet manual", iface.Name)
			for _, address := range addresses {
				broadcast := ""
				if prefix, err := netip.ParsePrefix(address); err == nil && prefix.Addr().Is4() && prefix.Bits() <= 30 {
					broadcast = " broadcast +"
				}
				w("    up ip -4 address replace %s dev %s%s", address, iface.Name, broadcast)
				w("    down ip -4 address del %s dev %s 2>/dev/null || true", address, iface.Name)
			}
		} else {
			if p.managedByNetOS(iface) {
				w("# аплинк: адрес и маршрут назначает netOS")
			}
			w("iface %s inet manual", iface.Name)
		}
	}

	if dns := p.WANDNS[iface.ID]; iface.Enabled && len(dns) > 0 {
		w("    dns-nameservers %s", strings.Join(dns, " "))
	}

	switch iface.Type {
	case "bridge":
		members := p.enabledNamesOf(iface.Members)
		if len(members) == 0 {
			// Бридж без портов всё равно должен подняться: в него могут
			// добавляться интерфейсы каналов и точки доступа.
			w("    bridge_ports none")
		} else {
			w("    bridge_ports %s", strings.Join(members, " "))
		}
		w("    bridge_stp on")
		// With STP enabled the kernel requires a delay of at least 2 seconds.
		w("    bridge_fd 2")
	case "vlan":
		// The distro vlan hook derives the tag from names such as eth0.123.
		// netOS also permits arbitrary names, so create those explicitly.
		w("    pre-up test -d /sys/class/net/%s || ip link add link %s name %s type vlan id %d", iface.Name, p.name(iface.Parent), iface.Name, iface.VLANID)
		w("    vlan-raw-device %s", p.name(iface.Parent))
	case "bond":
		if slaves := p.enabledNamesOf(iface.Members); len(slaves) > 0 {
			w("    bond-slaves %s", strings.Join(slaves, " "))
		}
		w("    bond-mode %s", config.BondMode)
		w("    bond-miimon %d", config.BondMIIMonitorMS)
		// ifenslave takes every port down first, and only a newly added port comes
		// back by itself: ports of a live bond would stay down.
		for _, slave := range p.enabledNamesOf(iface.Members) {
			w("    up ip link set dev %s up", slave)
		}
	}

	if iface.MTU > 0 {
		w("    mtu %d", iface.MTU)
	}
	if iface.MAC != "" {
		w("    hwaddress ether %s", iface.MAC)
	}
	if iface.Enabled {
		w("    up ip link set dev %s up", iface.Name)
	}
}
