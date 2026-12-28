// Package netiface приводит канальный и сетевой уровень к описанному в
// конфигурации виду: создаёт бриджи, VLAN и bond, назначает адреса сегментам,
// поднимает аплинки.
//
// Работа идёт через команды ip из iproute2, а не через netlink напрямую.
// Причина практическая: каждое действие попадает в журнал ровно в том виде,
// в каком его можно повторить руками при разборе проблемы.
package netiface

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"github.com/netos-router/netos/internal/ethernet"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

// Interfaces управляет L2: бриджи, VLAN, bond, MTU, состояние up/down.
type Interfaces struct {
	Runner system.Runner
	// OwnedPath — файл со списком имён интерфейсов, которыми владеет netOS.
	//
	// Без него удаление моста и VLAN из панели не доходило до системы: понять,
	// что делать с интерфейсом, которого в конфигурации больше нет, можно
	// только помня, что он оттуда и взялся. Прежний код судил по префиксу
	// имени (br-, vl-), а имя задаёт администратор — мост «br1» под правило не
	// попадал и оставался в ip a навсегда.
	OwnedPath string
	// CurrentConfig supplies bridge identities still needed if Apply rolls back.
	CurrentConfig func() *config.Config

	// owned — список из OwnedPath, прочитанный в начале Apply.
	owned       map[string]bool
	mtuBaseline map[string]int
}

// DefaultOwnedPath — где хранится список интерфейсов, созданных netOS.
const DefaultOwnedPath = "/var/lib/netos/owned-links"

func NewInterfaces(r system.Runner) *Interfaces {
	return &Interfaces{Runner: r, OwnedPath: DefaultOwnedPath}
}

func (s *Interfaces) Name() string { return "interfaces" }

// PrepareOwnership runs before a persistent backend can create virtual links.
// Check collisions first, then persist the union so rollback can also remove
// links created by networkd/ifupdown before Interfaces.Apply is reached.
func (s *Interfaces) PrepareOwnership(cfg *config.Config) error {
	if _, err := s.Plan(nil, cfg); err != nil {
		return err
	}
	s.owned = s.loadOwned()
	return s.prepareOwned(cfg)
}

func (s *Interfaces) Plan(old, new *config.Config) ([]apply.Action, error) {
	var actions []apply.Action
	owned := s.loadOwned()
	for _, iface := range new.Interfaces {
		if iface.Type != "physical" && linkExists(iface.Name) && !owned[iface.Name] {
			return nil, fmt.Errorf("имя %s уже занято интерфейсом, который не создавал netOS", iface.Name)
		}
	}

	oldByID := map[string]config.Interface{}
	if old != nil {
		for _, i := range old.Interfaces {
			oldByID[i.ID] = i
		}
	}

	for _, iface := range new.Interfaces {
		prev, existed := oldByID[iface.ID]
		switch {
		case !existed && iface.Type != "physical":
			actions = append(actions, apply.Action{
				Kind: "create", Target: iface.Name,
				Detail: describeInterface(new, iface),
			})
		case existed && !sameInterfaceRuntime(prev, iface):
			actions = append(actions, apply.Action{
				Kind: "update", Target: iface.Name,
				Detail: describeInterface(new, iface),
				// Переименование рвёт связность так же, как смена типа:
				// интерфейс со старым именем удаляется целиком.
				Disruptive: prev.Type != iface.Type || prev.VLANID != iface.VLANID ||
					prev.Name != iface.Name || prev.Parent != iface.Parent || prev.Enabled != iface.Enabled || prev.LinkMode != iface.LinkMode,
			})
		}
		delete(oldByID, iface.ID)
	}

	for _, gone := range oldByID {
		if gone.Type == "physical" {
			continue // физические порты не удаляем, только перестаём использовать
		}
		actions = append(actions, apply.Action{
			Kind: "delete", Target: gone.Name, Disruptive: true,
		})
	}
	return actions, nil
}

func sameInterfaceRuntime(a, b config.Interface) bool {
	// Label is only a panel caption; Name remains the actual kernel link name.
	a.Label, b.Label = "", ""
	return reflect.DeepEqual(a, b)
}

func (s *Interfaces) Apply(ctx context.Context, cfg *config.Config) error {
	if err := s.loadMTUBaseline(); err != nil {
		return err
	}
	if err := s.captureMTUBaselines(ctx, cfg); err != nil {
		return err
	}
	// Preserve bridge identity across recreation/rename. A new random MAC leaves
	// clients sending to the old gateway until their ARP cache expires.
	stable, err := s.bridgeMACs(cfg)
	if err != nil {
		return err
	}
	copyConfig := *cfg
	copyConfig.Interfaces = append([]config.Interface(nil), cfg.Interfaces...)
	for i := range copyConfig.Interfaces {
		iface := &copyConfig.Interfaces[i]
		if iface.Type == "bridge" && iface.MAC == "" {
			iface.MAC = stable[iface.ID]
		}
	}
	cfg = &copyConfig
	// Лишнее убираем первым: переименованный мост занимает старое имя и держит
	// порты, а VLAN, у которого сменили номер или родителя, перевесить нельзя —
	// только пересоздать.
	if err := s.removeStale(ctx, cfg); err != nil {
		return err
	}
	// Record the union before creating anything. If a later ip command fails or
	// netosd is killed, every newly created virtual link remains discoverable
	// and removable on the next Apply instead of becoming an orphan.
	if err := s.prepareOwned(cfg); err != nil {
		return err
	}

	// Дальше порядок важен: bond и bridge должны существовать до того, как в
	// них добавят порты, а родитель VLAN — до создания самого VLAN.
	for _, kind := range []string{"bond", "bridge", "vlan"} {
		for _, iface := range cfg.Interfaces {
			if iface.Type != kind {
				continue
			}
			if err := s.ensure(ctx, cfg, iface); err != nil {
				return err
			}
		}
	}

	lookup := newInterfaceApplyLookup(cfg)
	for _, iface := range cfg.Interfaces {
		if err := s.configure(ctx, cfg, iface, lookup); err != nil {
			return err
		}
	}
	modes := map[string]string{}
	for _, iface := range cfg.Interfaces {
		if iface.Type == "physical" {
			modes[iface.Name] = iface.LinkMode
		}
	}
	if err := ethernet.Apply(ctx, s.Runner.Run, s.OwnedPath+".ethernet.json", modes); err != nil {
		return err
	}
	return s.rememberOwned(cfg)
}

// Remember the MTU before netOS changes it. A zero MTU in the config means
// that the interface should return to this value, including across restarts.
func (s *Interfaces) loadMTUBaseline() error {
	s.mtuBaseline = map[string]int{}
	if s.OwnedPath == "" {
		return nil
	}
	data, err := os.ReadFile(s.OwnedPath + ".mtu-baseline.json")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &s.mtuBaseline); err != nil {
		return fmt.Errorf("read interface MTU baselines: %w", err)
	}
	if s.mtuBaseline == nil {
		s.mtuBaseline = map[string]int{}
	}
	return nil
}

func (s *Interfaces) saveMTUBaseline() error {
	if s.OwnedPath == "" {
		return nil
	}
	data, err := json.Marshal(s.mtuBaseline)
	if err != nil {
		return err
	}
	_, err = system.WriteFileAtomicIfChanged(s.OwnedPath+".mtu-baseline.json", data, 0o600)
	return err
}

func (s *Interfaces) captureMTUBaselines(ctx context.Context, cfg *config.Config) error {
	changed := false
	var readErr error
	for _, iface := range cfg.Interfaces {
		if (iface.MTU <= 0 && !wanSetsMTU(cfg, iface.ID)) || s.mtuBaseline[iface.Name] > 0 || !linkExists(iface.Name) {
			continue
		}
		out, err := s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", iface.Name)
		if err != nil {
			readErr = fmt.Errorf("read MTU of %s: %w", iface.Name, err)
			break
		}
		_, mtu, _ := parseLinkState(out)
		if mtu > 0 && mtu != iface.MTU {
			s.mtuBaseline[iface.Name] = mtu
			changed = true
		}
	}
	// Preserve the captured prefix even when a later read fails.
	if changed {
		if err := s.saveMTUBaseline(); err != nil {
			return err
		}
	}
	return readErr
}

// wanSetsMTU сообщает, что MTU интерфейса задаёт включённый аплинк. Исходное
// значение запоминается и здесь: без этого снятый в панели MTU аплинка
// оставался в ядре до перезагрузки.
func wanSetsMTU(cfg *config.Config, id string) bool {
	for _, w := range cfg.WANs {
		if w.Enabled && w.MTU > 0 && w.Interface == id {
			return true
		}
	}
	return false
}

func (s *Interfaces) applyInterfaceMTU(ctx context.Context, iface config.Interface, wanOwned bool) error {
	if iface.MTU > 0 {
		if s.mtuBaseline[iface.Name] == 0 {
			out, err := s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", iface.Name)
			if err != nil {
				return fmt.Errorf("read MTU of %s: %w", iface.Name, err)
			}
			_, mtu, _ := parseLinkState(out)
			if mtu > 0 && mtu != iface.MTU {
				s.mtuBaseline[iface.Name] = mtu
				if err := s.saveMTUBaseline(); err != nil {
					return err
				}
			}
		}
		_, err := s.Runner.Run(ctx, "ip", "link", "set", iface.Name, "mtu", fmt.Sprint(iface.MTU))
		return err
	}
	if wanOwned {
		return nil // MTU поставит подсистема wan
	}
	if baseline := s.mtuBaseline[iface.Name]; baseline > 0 {
		if _, err := s.Runner.Run(ctx, "ip", "link", "set", iface.Name, "mtu", fmt.Sprint(baseline)); err != nil {
			return err
		}
		delete(s.mtuBaseline, iface.Name)
		return s.saveMTUBaseline()
	}
	return nil
}

func (s *Interfaces) bridgeMACs(cfg *config.Config) (map[string]string, error) {
	macs := map[string]string{}
	if s.OwnedPath == "" {
		return macs, nil
	}
	path := s.OwnedPath + ".macs"
	data, err := os.ReadFile(path)
	var saved map[string]string
	if err == nil {
		if err := json.Unmarshal(data, &saved); err != nil {
			return nil, fmt.Errorf("чтение MAC мостов: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.CurrentConfig != nil {
		if current := s.CurrentConfig(); current != nil {
			for _, iface := range current.Interfaces {
				if mac, ok := saved[iface.ID]; ok && iface.Type == "bridge" && iface.ID != "" {
					macs[iface.ID] = mac
				}
			}
		}
	}
	for _, iface := range cfg.Interfaces {
		if iface.Type != "bridge" || iface.ID == "" {
			continue
		}
		if mac, ok := saved[iface.ID]; ok {
			macs[iface.ID] = mac
		}
		if iface.MAC != "" {
			continue
		}
		if _, err := net.ParseMAC(macs[iface.ID]); err == nil {
			continue
		}
		// Adopt the existing address on upgrade before allocating a new one.
		live, _ := os.ReadFile(filepath.Join(sysClassNet, iface.Name, "address"))
		address := strings.TrimSpace(string(live))
		if _, err := net.ParseMAC(address); err != nil {
			bytes := make([]byte, 6)
			if _, err := rand.Read(bytes); err != nil {
				return nil, err
			}
			bytes[0] = (bytes[0] | 2) & 0xfe
			address = net.HardwareAddr(bytes).String()
		}
		macs[iface.ID] = address
	}
	encoded, err := json.Marshal(macs)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(data, encoded) {
		if err := system.WriteFileAtomic(path, encoded, 0o600); err != nil {
			return nil, err
		}
	}
	return macs, nil
}

// ensure создаёт виртуальный интерфейс, если его ещё нет.
func (s *Interfaces) ensure(ctx context.Context, cfg *config.Config, iface config.Interface) error {
	if linkExists(iface.Name) {
		if !s.owned[iface.Name] {
			return fmt.Errorf("имя %s уже занято интерфейсом, который не создавал netOS", iface.Name)
		}
		mismatch := describeMismatch(cfg, iface)
		if mismatch == "" {
			return nil
		}
		// Имя занято интерфейсом, который не соответствует настройке. Свой —
		// пересоздаём: у VLAN нельзя на ходу сменить ни номер, ни родителя, и
		// без пересоздания панель показывала бы одно, а ip a другое.
		if !s.owned[iface.Name] {
			return fmt.Errorf("имя %s уже занято интерфейсом, который не создавал netOS (%s)",
				iface.Name, mismatch)
		}
		if _, err := s.Runner.Run(ctx, "ip", "link", "delete", iface.Name); err != nil {
			return fmt.Errorf("пересоздание %s (%s): %w", iface.Name, mismatch, err)
		}
	}
	switch iface.Type {
	case "bridge":
		if _, err := s.Runner.Run(ctx, "ip", "link", "add", "name", iface.Name, "type", "bridge"); err != nil {
			return fmt.Errorf("создание бриджа %s: %w", iface.Name, err)
		}
	case "vlan":
		parent := cfg.InterfaceName(iface.Parent)
		if parent == "" {
			return fmt.Errorf("VLAN %s: родительский интерфейс не выбран", iface.Name)
		}
		if !linkExists(parent) {
			return fmt.Errorf("родительский интерфейс %s для VLAN %s не существует", parent, iface.Name)
		}
		if _, err := s.Runner.Run(ctx, "ip", "link", "add", "link", parent,
			"name", iface.Name, "type", "vlan", "id", fmt.Sprint(iface.VLANID)); err != nil {
			return fmt.Errorf("создание VLAN %s: %w", iface.Name, err)
		}
	case "bond":
		if _, err := s.Runner.Run(ctx, "ip", "link", "add", "name", iface.Name, "type", "bond", "mode", config.BondMode, "miimon", fmt.Sprint(config.BondMIIMonitorMS)); err != nil {
			return fmt.Errorf("создание bond %s: %w", iface.Name, err)
		}
	}
	return nil
}

// configure применяет параметры и членство в бридже/bond.
func (s *Interfaces) configure(ctx context.Context, cfg *config.Config, iface config.Interface, lookup interfaceApplyLookup) error {
	if !linkExists(iface.Name) {
		// Физический порт может отсутствовать: сетевую карту вынули или
		// переименовали. Это не повод валить всё применение.
		return nil
	}

	if err := s.applyInterfaceMTU(ctx, iface, wanSetsMTU(cfg, iface.ID)); err != nil {
		return err
	}
	if iface.Type == "bond" {
		path := filepath.Join(sysClassNet, iface.Name, "bonding", "miimon")
		if current, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(current)) != fmt.Sprint(config.BondMIIMonitorMS) {
			if _, err := s.Runner.Run(ctx, "ip", "link", "set", iface.Name, "type", "bond", "miimon", fmt.Sprint(config.BondMIIMonitorMS)); err != nil {
				return fmt.Errorf("настройка мониторинга агрегации %s: %w", iface.Name, err)
			}
		}
	}
	if iface.Type == "bridge" {
		// STP protects against loops, while the kernel's 15-second default
		// forward delay leaves wired clients offline for roughly 30 seconds
		// after every boot. Use the same two-second minimum emitted by the
		// systemd-networkd and ifupdown renderers. Apply it to existing bridges
		// too, so upgrades repair the live setting without recreating the link.
		if _, err := s.Runner.Run(ctx, "ip", "link", "set", iface.Name, "type", "bridge",
			"stp_state", "1", "forward_delay", "200"); err != nil {
			return fmt.Errorf("настройка STP на %s: %w", iface.Name, err)
		}
	}
	// Пустое поле означает «заводской адрес», и вернуть его обязаны мы: пока
	// адрес просто не трогали, откат конфигурации оставлял на порту MAC,
	// который администратор уже отменил.
	//
	// Только для свободного физического порта. У порта в агрегации адрес
	// подменяет само ядро — оно ставит ему MAC агрегации и показывает прежний
	// как permaddr. Возврат «заводского» значения там сломал бы bond, а не
	// восстановил бы состояние.
	if iface.MAC == "" && iface.Type == "physical" && masterOf(iface.Name) == "" {
		if permanent := s.permanentMAC(ctx, iface.Name); permanent != "" {
			if _, err := s.Runner.Run(ctx, "ip", "link", "set", iface.Name, "down"); err != nil {
				return fmt.Errorf("остановка %s перед возвратом заводского MAC: %w", iface.Name, err)
			}
			if _, err := s.Runner.Run(ctx, "ip", "link", "set", iface.Name, "address", permanent); err != nil {
				return fmt.Errorf("возврат заводского MAC для %s: %w", iface.Name, err)
			}
		}
	}
	if iface.MAC != "" {
		out, err := s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", iface.Name)
		if err != nil {
			return fmt.Errorf("чтение текущего MAC для %s: %w", iface.Name, err)
		}
		_, _, currentMAC := parseLinkState(out)
		if !strings.EqualFold(currentMAC, iface.MAC) {
			// Physical drivers and bond devices commonly reject a MAC change
			// while the link is administratively UP. The requested final state
			// is restored at the end of configure.
			if _, err := s.Runner.Run(ctx, "ip", "link", "set", iface.Name, "down"); err != nil {
				return fmt.Errorf("остановка %s перед сменой MAC: %w", iface.Name, err)
			}
			if _, err := s.Runner.Run(ctx, "ip", "link", "set", iface.Name, "address", iface.MAC); err != nil {
				return fmt.Errorf("установка MAC для %s: %w", iface.Name, err)
			}
		}
	}

	members := lookup.names(iface.Members)
	for _, member := range members {
		if !linkExists(member) {
			continue
		}
		// Порт нельзя добавить в бридж, пока он состоит в другом; повторное
		// добавление в тот же безвредно.
		if current := masterOf(member); current == iface.Name {
			continue
		} else if current != "" {
			if _, err := s.Runner.Run(ctx, "ip", "link", "set", member, "down"); err != nil {
				return fmt.Errorf("остановка %s перед выводом из %s: %w", member, current, err)
			}
			if _, err := s.Runner.Run(ctx, "ip", "link", "set", member, "nomaster"); err != nil {
				return fmt.Errorf("вывод %s из %s: %w", member, current, err)
			}
		} else {
			if _, err := s.Runner.Run(ctx, "ip", "link", "set", member, "down"); err != nil {
				return fmt.Errorf("остановка %s перед добавлением в %s: %w", member, iface.Name, err)
			}
		}
		if _, err := s.Runner.Run(ctx, "ip", "link", "set", member, "master", iface.Name); err != nil {
			return fmt.Errorf("добавление %s в %s: %w", member, iface.Name, err)
		}
		memberState := "down"
		if lookup.enabledNames[member] {
			memberState = "up"
		}
		if _, err := s.Runner.Run(ctx, "ip", "link", "set", member, memberState); err != nil {
			return err
		}
	}

	// Бридж без единого порта не получает carrier и остаётся в состоянии
	// DOWN — значит, его адрес нерабочий, а DHCP на нём не поднимется. Так
	// бывает на машине с одной сетевой картой, где локальный сегмент нужен
	// для VPN-клиентов. Подставляем dummy-порт: он даёт бриджу carrier и
	// ничего больше не делает.
	if iface.Type == "bridge" && len(iface.Members) == 0 {
		if err := s.ensureBridgeCarrier(ctx, iface.Name); err != nil {
			return err
		}
	}

	// Порт, выведенный из моста в панели, обязан из него выйти и в системе:
	// иначе он остаётся подчинённым, его адрес не работает, а администратор
	// видит в панели свободный порт.
	if err := s.releaseFormerMembers(ctx, cfg, iface, members); err != nil {
		return err
	}

	state := "up"
	if !lookup.enabled[iface.ID] {
		state = "down"
	}
	if _, err := s.Runner.Run(ctx, "ip", "link", "set", iface.Name, state); err != nil {
		return fmt.Errorf("перевод %s в состояние %s: %w", iface.Name, state, err)
	}
	return nil
}

// permanentMAC возвращает заводской адрес порта, если текущий от него
// отличается.
//
// iproute2 печатает permaddr только тогда, когда адрес был изменён: совпадение
// он опускает. Пустой ответ поэтому означает «менять нечего», а не ошибку, и
// для интерфейсов без заводского адреса — мостов, VLAN, агрегаций — он пуст
// всегда.
func (s *Interfaces) permanentMAC(ctx context.Context, name string) string {
	out, err := s.Runner.Run(ctx, "ip", "-d", "-o", "link", "show", "dev", name)
	if err != nil {
		return ""
	}
	fields := strings.Fields(out)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "permaddr" {
			return fields[i+1]
		}
	}
	return ""
}

// ensureBridgeCarrier создаёт dummy-порт для пустого бриджа.
func (s *Interfaces) ensureBridgeCarrier(ctx context.Context, bridge string) error {
	dummy := dummyNameFor(bridge)
	peer := carrierPeerNameFor(bridge)
	dummyExists, peerExists := linkExists(dummy), linkExists(peer)
	if dummyExists && !peerExists {
		if !s.owned[dummy] {
			return fmt.Errorf("интерфейс %s уже существует и не принадлежит netOS", dummy)
		}
		if _, err := s.Runner.Run(ctx, "ip", "link", "delete", dummy); err != nil {
			return fmt.Errorf("замена устаревшего carrier-порта %s: %w", dummy, err)
		}
		dummyExists = false
	}
	if peerExists && !dummyExists {
		return fmt.Errorf("интерфейс %s уже существует без парного %s", peer, dummy)
	}
	if dummyExists && (!s.owned[dummy] || !s.owned[peer]) {
		return fmt.Errorf("carrier-пара %s/%s не принадлежит netOS", dummy, peer)
	}
	if !dummyExists {
		if _, err := s.Runner.Run(ctx, "ip", "link", "add", "name", dummy, "type", "veth", "peer", "name", peer); err != nil {
			return fmt.Errorf("создание carrier-пары для %s: %w", bridge, err)
		}
	}
	if masterOf(dummy) != bridge {
		if _, err := s.Runner.Run(ctx, "ip", "link", "set", dummy, "master", bridge); err != nil {
			return fmt.Errorf("подключение dummy-порта к %s: %w", bridge, err)
		}
	}
	if _, err := s.Runner.Run(ctx, "ip", "link", "set", peer, "up"); err != nil {
		return err
	}
	_, err := s.Runner.Run(ctx, "ip", "link", "set", dummy, "up")
	return err
}

// dummyNameFor строит имя dummy-порта, укладываясь в лимит ядра в 15 символов.
func dummyNameFor(bridge string) string {
	dummy, _ := config.BridgeCarrierNames(bridge)
	return dummy
}

func carrierPeerNameFor(bridge string) string {
	_, peer := config.BridgeCarrierNames(bridge)
	return peer
}

// removeStale удаляет интерфейсы, которыми netOS владеет, но которых больше
// нет в конфигурации. Чужие интерфейсы не трогаем.
//
// Владение определяется не по имени, а по списку в OwnedPath: имя задаёт
// администратор, и мост «br1» под шаблон «br-*» не попадал — удаление из
// панели до системы не доходило вовсе.
func (s *Interfaces) removeStale(ctx context.Context, cfg *config.Config) error {
	_, ownedStatErr := os.Stat(s.OwnedPath)
	migrateLegacy := s.OwnedPath != "" && os.IsNotExist(ownedStatErr)
	s.owned = s.loadOwned()
	wanted := wantedLinks(cfg)

	stale := map[string]bool{}
	for name := range s.owned {
		if !wanted[name] {
			stale[name] = true
		}
	}
	// Установки прежних версий списка не имеют: там владение определялось
	// префиксом имени. Эту миграцию выполняем ровно один раз, пока файла ещё
	// нет. Пустой существующий файл — полноценный маркер завершённой миграции.
	// Иначе Interfaces при каждом Apply удаляла живые TUN других подсистем,
	// после чего неизменённый Xray/OpenConnect не перезапускался.
	if migrateLegacy {
		names, err := listLinks()
		if err != nil {
			return err
		}
		for _, name := range names {
			if !wanted[name] && isLegacyManagedName(name) {
				stale[name] = true
			}
		}
	}

	for name := range stale {
		if !linkExists(name) {
			continue
		}
		if _, err := s.Runner.Run(ctx, "ip", "link", "delete", name); err != nil {
			// Интерфейс мог исчезнуть сам: вынули карту, ушёл модуль. Валить
			// из-за этого всё применение незачем.
			if linkExists(name) {
				return fmt.Errorf("удаление старого интерфейса %s: %w", name, err)
			}
		}
	}
	return nil
}

// releaseFormerMembers выводит из моста или агрегации порты, которых больше нет
// в её составе. Без этого снятая в панели галочка не доходила до системы:
// порт оставался подчинённым, а его собственный адрес не работал.
func (s *Interfaces) releaseFormerMembers(ctx context.Context, cfg *config.Config, iface config.Interface, members []string) error {
	if iface.Type != "bridge" && iface.Type != "bond" {
		return nil
	}
	keep := map[string]bool{}
	for _, name := range members {
		keep[name] = true
	}
	if len(iface.Members) == 0 {
		keep[dummyNameFor(iface.Name)] = true
	}
	// Точку доступа в мост включает сам hostapd, и в составе моста её нет.
	// Пока эти устройства не попадали в список сохраняемых, любое применение
	// конфигурации — даже никак не связанное с Wi-Fi — выводило работающую
	// точку из моста: клиенты оставались подключёнными к сети, но теряли и
	// шлюз, и остальной сегмент.
	for _, device := range wifiDevicesOn(cfg, iface.ID) {
		keep[device] = true
	}
	for _, port := range slavesOf(iface.Name) {
		if keep[port] {
			continue
		}
		if _, err := s.Runner.Run(ctx, "ip", "link", "set", port, "nomaster"); err != nil {
			return fmt.Errorf("вывод %s из %s: %w", port, iface.Name, err)
		}
	}
	return nil
}

// wifiDevicesOn перечисляет радиоустройства, чьи включённые сети сидят в
// сегменте на указанном интерфейсе. Именно их hostapd подчиняет мосту.
func wifiDevicesOn(cfg *config.Config, ifaceID string) []string {
	networks := map[string]bool{}
	for _, network := range cfg.Networks {
		if network.Enabled && network.Interface == ifaceID {
			networks[network.ID] = true
		}
	}
	if len(networks) == 0 {
		return nil
	}
	var out []string
	for _, radio := range cfg.WiFi {
		if !radio.Enabled || radio.Device == "" {
			continue
		}
		index := 0
		for _, ssid := range radio.SSIDs {
			if !ssid.Enabled {
				continue
			}
			if networks[ssid.Network] {
				if index == 0 {
					out = append(out, radio.Device)
				} else {
					out = append(out, fmt.Sprintf("%s-n%d", radio.Device, index))
				}
			}
			index++
		}
	}
	return out
}

// wantedLinks — имена, которые обязаны существовать после применения.
func wantedLinks(cfg *config.Config) map[string]bool {
	wanted := map[string]bool{}
	for _, i := range cfg.Interfaces {
		wanted[i.Name] = true
		// Dummy-порт живёт ровно столько, сколько бридж остаётся пустым: как
		// только в него добавят настоящий порт, dummy будет удалён.
		if i.Type == "bridge" && len(i.Members) == 0 {
			wanted[dummyNameFor(i.Name)] = true
			wanted[carrierPeerNameFor(i.Name)] = true
		}
	}
	return wanted
}

// rememberOwned записывает, какими интерфейсами netOS владеет сейчас. Список
// переживает перезагрузку и обновление: без него удаление из панели опять
// перестало бы доходить до системы.
func (s *Interfaces) rememberOwned(cfg *config.Config) error {
	if s.OwnedPath == "" {
		return nil
	}
	var names []string
	for _, i := range cfg.Interfaces {
		if i.Type == "physical" {
			continue // порт существует и без нас
		}
		names = append(names, i.Name)
		if i.Type == "bridge" && len(i.Members) == 0 {
			names = append(names, dummyNameFor(i.Name))
			names = append(names, carrierPeerNameFor(i.Name))
		}
	}
	return s.writeOwnedNames(names)
}

func (s *Interfaces) prepareOwned(cfg *config.Config) error {
	byName := map[string]bool{}
	for name := range s.owned {
		byName[name] = true
	}
	for _, iface := range cfg.Interfaces {
		if iface.Type == "physical" {
			continue
		}
		// Never adopt an existing foreign link merely because the desired
		// configuration uses the same name. ensure must reject that collision.
		if !linkExists(iface.Name) {
			byName[iface.Name] = true
		}
		if iface.Type == "bridge" && len(iface.Members) == 0 {
			dummy, peer := dummyNameFor(iface.Name), carrierPeerNameFor(iface.Name)
			if !linkExists(dummy) {
				byName[dummy] = true
			}
			if !linkExists(peer) {
				byName[peer] = true
			}
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	return s.writeOwnedNames(names)
}

func (s *Interfaces) writeOwnedNames(names []string) error {
	if s.OwnedPath == "" {
		return nil
	}
	sort.Strings(names)
	s.owned = map[string]bool{}
	for _, name := range names {
		s.owned[name] = true
	}
	data := []byte(strings.Join(names, "\n"))
	if len(names) > 0 {
		data = append(data, '\n')
	}
	if _, err := system.WriteFileAtomicIfChanged(s.OwnedPath, data, 0o644); err != nil {
		return fmt.Errorf("запись списка интерфейсов netOS: %w", err)
	}
	return nil
}

func (s *Interfaces) loadOwned() map[string]bool {
	owned := map[string]bool{}
	if s.OwnedPath == "" {
		return owned
	}
	data, err := os.ReadFile(s.OwnedPath)
	if err != nil {
		// Файла нет при первом применении и на установке прежней версии.
		return owned
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			owned[line] = true
		}
	}
	return owned
}

func (s *Interfaces) Health(ctx context.Context, cfg *config.Config) error {
	// WAN may override MTU, but must never override administrative DOWN.
	wanMTU := map[string]int{}
	// Минимально допустимый MTU физического интерфейса: у PPPoE он обязан быть
	// больше MTU сессии на заголовок, иначе полезный размер пакета окажется
	// меньше заказанного.
	wanMinMTU := map[string]int{}
	for _, w := range cfg.WANs {
		if !w.Enabled {
			continue
		}
		if w.MTU <= 0 {
			continue
		}
		if w.Proto == "pppoe" {
			wanMinMTU[w.Interface] = w.MTU + PPPoEUnderlayOverhead
			continue
		}
		wanMTU[w.Interface] = w.MTU
	}
	var enabled map[string]bool
	for _, iface := range cfg.Interfaces {
		if !linkExists(iface.Name) {
			if iface.Type == "physical" {
				continue // вынутый физический порт допустим так же, как в Apply
			}
			return fmt.Errorf("интерфейс %s не создан", iface.Name)
		}
		if mismatch := describeMismatch(cfg, iface); mismatch != "" {
			return fmt.Errorf("интерфейс %s не соответствует конфигурации: %s", iface.Name, mismatch)
		}
		out, err := s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", iface.Name)
		if err != nil {
			return fmt.Errorf("проверка интерфейса %s: %w", iface.Name, err)
		}
		up, mtu, mac := parseLinkState(out)
		if enabled == nil {
			enabled = cfg.InterfaceStates()
		}
		expectedUp := enabled[iface.ID]
		if up != expectedUp {
			want := "down"
			if expectedUp {
				want = "up"
			}
			return fmt.Errorf("интерфейс %s не находится в состоянии %s", iface.Name, want)
		}
		expectedMTU := iface.MTU
		if override := wanMTU[iface.ID]; override > 0 {
			expectedMTU = override
		}
		if minimum := wanMinMTU[iface.ID]; minimum > 0 {
			if mtu < minimum {
				return fmt.Errorf("интерфейс %s: MTU %d меньше %d, необходимых сессии PPPoE", iface.Name, mtu, minimum)
			}
			expectedMTU = 0
		}
		if expectedMTU > 0 && mtu != expectedMTU {
			return fmt.Errorf("интерфейс %s: MTU %d вместо %d", iface.Name, mtu, expectedMTU)
		}
		if iface.MAC != "" && !strings.EqualFold(mac, iface.MAC) {
			return fmt.Errorf("интерфейс %s: MAC %s вместо %s", iface.Name, mac, iface.MAC)
		}
		if iface.Type == "bridge" || iface.Type == "bond" {
			for _, member := range cfg.InterfaceNames(iface.Members) {
				if linkExists(member) && masterOf(member) != iface.Name {
					return fmt.Errorf("интерфейс %s не включён в %s", member, iface.Name)
				}
			}
		}
		if iface.Type == "bridge" && len(iface.Members) == 0 {
			dummy, peer := dummyNameFor(iface.Name), carrierPeerNameFor(iface.Name)
			if !linkExists(dummy) || !linkExists(peer) || masterOf(dummy) != iface.Name {
				return fmt.Errorf("carrier-пара %s/%s пустого моста %s неисправна", dummy, peer, iface.Name)
			}
		}
	}
	return nil
}

func parseLinkState(out string) (up bool, mtu int, mac string) {
	fields := strings.Fields(out)
	for i, field := range fields {
		if strings.HasPrefix(field, "<") && strings.HasSuffix(field, ">") {
			for _, flag := range strings.Split(strings.Trim(field, "<>"), ",") {
				if flag == "UP" {
					up = true
				}
			}
		}
		if field == "mtu" && i+1 < len(fields) {
			_, _ = fmt.Sscan(fields[i+1], &mtu)
		}
		if (field == "link/ether" || field == "link/loopback") && i+1 < len(fields) {
			mac = fields[i+1]
		}
	}
	return up, mtu, mac
}

// ---------------------------------------------------------------------------
// Networks — адреса L3-сегментов
// ---------------------------------------------------------------------------

type Networks struct {
	Runner           system.Runner
	OwnedAddressPath string
}

func NewNetworks(r system.Runner) *Networks {
	return &Networks{Runner: r, OwnedAddressPath: "/var/lib/netos/generated/owned-network-addresses.json"}
}

func (s *Networks) Name() string { return "networks" }

func (s *Networks) Plan(old, new *config.Config) ([]apply.Action, error) {
	var actions []apply.Action
	oldByID := map[string]config.Network{}
	if old != nil {
		for _, n := range old.Networks {
			oldByID[n.ID] = n
		}
	}
	for _, n := range new.Networks {
		prev, existed := oldByID[n.ID]
		if !existed {
			actions = append(actions, apply.Action{
				Kind: "create", Target: n.Name, Detail: n.RouterAddress,
			})
		} else if prev.RouterAddress != n.RouterAddress || prev.Interface != n.Interface || prev.Enabled != n.Enabled {
			actions = append(actions, apply.Action{
				Kind: "update", Target: n.Name,
				Detail:     fmt.Sprintf("%s → %s", prev.RouterAddress, n.RouterAddress),
				Disruptive: true,
			})
		}
		delete(oldByID, n.ID)
	}
	for _, gone := range oldByID {
		actions = append(actions, apply.Action{
			Kind: "delete", Target: gone.Name, Detail: gone.RouterAddress, Disruptive: true,
		})
	}
	return actions, nil
}

func (s *Networks) Apply(ctx context.Context, cfg *config.Config) error {
	ifaceName := map[string]string{}
	for _, i := range cfg.Interfaces {
		ifaceName[i.ID] = i.Name
	}

	// Собираем желаемые адреса по интерфейсам, чтобы за один проход снять
	// лишние и добавить недостающие.
	wanted := map[string]map[string]bool{}
	wanIfaces := map[string]bool{}
	for _, w := range cfg.WANs {
		if w.Enabled {
			wanIfaces[w.Interface] = true
		}
	}
	// Пустой желаемый набор тоже значим: если с интерфейса удалили последний
	// LAN-сегмент, старый адрес должен быть снят. Аплинки обработает WAN ниже.
	for _, iface := range cfg.Interfaces {
		if !iface.Enabled || wanIfaces[iface.ID] || !linkExists(iface.Name) {
			continue
		}
		wanted[iface.Name] = map[string]bool{}
	}
	for _, n := range cfg.Networks {
		if !n.Enabled {
			continue
		}
		name := ifaceName[n.Interface]
		if name == "" || !linkExists(name) {
			continue
		}
		if wanted[name] == nil {
			wanted[name] = map[string]bool{}
		}
		wanted[name][n.RouterAddress] = true
	}
	owned := make([]ownedWANAddress, 0, len(cfg.Networks))
	for iface, addrs := range wanted {
		for addr := range addrs {
			owned = append(owned, ownedWANAddress{Interface: iface, Address: addr})
		}
	}
	sort.Slice(owned, func(i, j int) bool {
		if owned[i].Interface == owned[j].Interface {
			return owned[i].Address < owned[j].Address
		}
		return owned[i].Interface < owned[j].Interface
	})
	// Persist ownership before touching addresses. If a later subsystem fails,
	// rollback can then remove every address added during this attempt.
	if err := s.syncAddressOwnership(ctx, owned); err != nil {
		return err
	}

	for iface, addrs := range wanted {
		current, err := s.Runner.Run(ctx, "ip", "-4", "-o", "addr", "show", "dev", iface)
		if err != nil {
			return err
		}
		for addr := range addrs {
			if networkAddressMatches(current, addr) {
				continue
			}
			// Linux addr replace updates lifetimes but retains the old broadcast.
			// Recreate only this configured address when its metadata differs.
			if networkAddressPresent(current, addr) {
				if _, err := s.Runner.Run(ctx, "ip", "addr", "del", addr, "dev", iface); err != nil {
					return err
				}
			}
			args := []string{"addr", "replace", addr, "dev", iface}
			if networkBroadcast(addr) != "" {
				args = append(args, "broadcast", "+")
			}
			if _, err := s.Runner.Run(ctx, "ip", args...); err != nil {
				return fmt.Errorf("назначение адреса %s на %s: %w", addr, iface, err)
			}
		}
		if cfg.InterfaceNameEnabled(iface) {
			if err := ensureLinkUp(ctx, s.Runner, iface); err != nil {
				return err
			}
		}
	}
	return nil
}

// Match networkd's IPv4 broadcast policy on immediate apply and after reboot.
func networkBroadcast(address string) string {
	ip, subnet, err := net.ParseCIDR(address)
	if err != nil || ip.To4() == nil {
		return ""
	}
	ones, _ := subnet.Mask.Size()
	if ones > 30 {
		return ""
	}
	broadcast := ip.To4()
	for i := range broadcast {
		broadcast[i] |= ^subnet.Mask[i]
	}
	return broadcast.String()
}

func networkAddressMatches(output, address string) bool {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		found, broadcast := false, ""
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "inet" && fields[i+1] == address {
				found = true
			}
			if fields[i] == "brd" {
				broadcast = fields[i+1]
			}
		}
		if found {
			return broadcast == networkBroadcast(address)
		}
	}
	return false
}

func networkAddressPresent(output, address string) bool {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "inet" && fields[i+1] == address {
				return true
			}
		}
	}
	return false
}

func (s *Networks) syncAddressOwnership(ctx context.Context, wanted []ownedWANAddress) error {
	var previous []ownedWANAddress
	if s.OwnedAddressPath == "" {
		return nil
	}
	data, err := os.ReadFile(s.OwnedAddressPath)
	if err == nil {
		if err := json.Unmarshal(data, &previous); err != nil {
			return fmt.Errorf("чтение списка адресов сегментов netOS: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("чтение списка адресов сегментов netOS: %w", err)
	}
	// Сначала сохраняем объединение старого и нового ownership. Новые адреса
	// должны быть известны rollback до их добавления, а старые нельзя забывать
	// до подтверждённого удаления.
	provisionalByKey := map[string]ownedWANAddress{}
	for _, item := range append(append([]ownedWANAddress{}, previous...), wanted...) {
		provisionalByKey[item.Interface+"\x00"+item.Address] = item
	}
	provisional := make([]ownedWANAddress, 0, len(provisionalByKey))
	for _, item := range provisionalByKey {
		provisional = append(provisional, item)
	}
	sortOwnedAddresses(provisional)
	if err := writeOwnedAddresses(s.OwnedAddressPath, provisional); err != nil {
		return fmt.Errorf("запись списка адресов сегментов netOS: %w", err)
	}
	wantedKeys := map[string]bool{}
	for _, item := range wanted {
		wantedKeys[item.Interface+"\x00"+item.Address] = true
	}
	for _, item := range previous {
		if wantedKeys[item.Interface+"\x00"+item.Address] || !linkExists(item.Interface) {
			continue
		}
		current, err := addressesOf(ctx, s.Runner, item.Interface)
		if err != nil {
			return err
		}
		if !current[item.Address] {
			continue
		}
		if _, err := s.Runner.Run(ctx, "ip", "addr", "del", item.Address, "dev", item.Interface); err != nil {
			return fmt.Errorf("удаление старого адреса сегмента %s с %s: %w", item.Address, item.Interface, err)
		}
	}
	if err := writeOwnedAddresses(s.OwnedAddressPath, wanted); err != nil {
		return fmt.Errorf("запись итогового списка адресов сегментов netOS: %w", err)
	}
	return nil
}

func sortOwnedAddresses(items []ownedWANAddress) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Interface == items[j].Interface {
			return items[i].Address < items[j].Address
		}
		return items[i].Interface < items[j].Interface
	})
}

func writeOwnedAddresses(path string, items []ownedWANAddress) error {
	encoded, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	_, err = system.WriteFileAtomicIfChanged(path, append(encoded, '\n'), 0o600)
	return err
}

func ensureLinkUp(ctx context.Context, runner system.Runner, iface string) error {
	out, err := runner.Run(ctx, "ip", "-o", "link", "show", "dev", iface)
	if err != nil {
		return fmt.Errorf("проверка интерфейса %s: %w", iface, err)
	}
	up, _, _ := parseLinkState(out)
	if up {
		return nil
	}
	if _, err := runner.Run(ctx, "ip", "link", "set", iface, "up"); err != nil {
		return err
	}
	return nil
}

func (s *Networks) Health(ctx context.Context, cfg *config.Config) error {
	ifaceName := map[string]string{}
	for _, i := range cfg.Interfaces {
		ifaceName[i.ID] = i.Name
	}
	for _, n := range cfg.Networks {
		if !n.Enabled {
			continue
		}
		name := ifaceName[n.Interface]
		if name == "" {
			return fmt.Errorf("для сегмента %s не выбран интерфейс", n.Name)
		}
		if !linkExists(name) {
			return fmt.Errorf("интерфейс %s сегмента %s отсутствует", name, n.Name)
		}
		current, err := addressesOf(ctx, s.Runner, name)
		if err != nil {
			return err
		}
		if !current[n.RouterAddress] {
			return fmt.Errorf("адрес %s не назначен на %s", n.RouterAddress, name)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// WAN — аплинки
// ---------------------------------------------------------------------------

type WAN struct {
	Runner            system.Runner
	OwnedLNSRoutePath string
	lnsRouteWanted    map[string]ownedLNSRoute
	lnsResolved       map[string][]string
	// OwnedAddressPath persists the exact static addresses assigned by the WAN
	// subsystem. Physical links are not owned by netOS, so their addresses must
	// be tracked explicitly to remove them when an uplink is deleted or changes
	// protocol, including after a netosd restart.
	OwnedAddressPath string
	// OwnedRoutePath persists only the default routes created by this WAN
	// subsystem. RouteProto is shared with the Routing subsystem, so protocol
	// number alone must never be used as an ownership marker.
	OwnedRoutePath string
	// PPPoETimeout ограничивает ожидание сессии после применения, PPPoePoll —
	// как часто проверять. Значения по умолчанию подставляются на месте;
	// поля существуют, чтобы тесты не ждали десятки секунд.
	PPPoETimeout time.Duration
	PPPoePoll    time.Duration
	DHCPTimeout  time.Duration
	DHCPPoll     time.Duration
	// balancing повторяет состояние Multi-WAN текущего применения: в режиме
	// балансировки маршруты по умолчанию живут в отдельных таблицах, и судить
	// по таблице main о работоспособности аплинка нельзя.
	balancing bool
}

func NewWAN(r system.Runner) *WAN {
	return &WAN{
		Runner: r, OwnedAddressPath: "/var/lib/netos/generated/owned-wan-addresses.json",
		OwnedRoutePath:    "/var/lib/netos/generated/owned-wan-routes.json",
		OwnedLNSRoutePath: "/var/lib/netos/generated/owned-l2tp-routes.json",
	}
}

type ownedWANAddress struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
}

type ownedWANRoute struct {
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
	Metric    int    `json:"metric"`
}

type ownedLNSRoute struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	DHCP        bool   `json:"dhcp,omitempty"`
}

func (s *WAN) Name() string { return "wan" }

func (s *WAN) Plan(old, new *config.Config) ([]apply.Action, error) {
	var actions []apply.Action
	oldByID := map[string]config.WAN{}
	if old != nil {
		for _, w := range old.WANs {
			oldByID[w.ID] = w
		}
	}
	for _, w := range new.WANs {
		prev, existed := oldByID[w.ID]
		if !existed {
			actions = append(actions, apply.Action{
				Kind: "create", Target: w.Name, Detail: w.Proto, Disruptive: true,
			})
		} else if !reflect.DeepEqual(prev, w) {
			actions = append(actions, apply.Action{
				Kind: "update", Target: w.Name, Detail: w.Proto, Disruptive: true,
			})
		}
		delete(oldByID, w.ID)
	}
	for _, gone := range oldByID {
		actions = append(actions, apply.Action{Kind: "delete", Target: gone.Name, Disruptive: true})
	}
	return actions, nil
}

func (s *WAN) Apply(ctx context.Context, cfg *config.Config) error {
	s.lnsRouteWanted = map[string]ownedLNSRoute{}
	s.lnsResolved = nil
	s.balancing = cfg.MultiWAN.Enabled
	l2tpBase := cfg.L2TPMetricBase()
	underlayMetrics := map[string]int{}
	// Fail before looking at host interfaces. Besides producing a useful error
	// on incomplete/test systems, this prevents an unsupported enabled uplink
	// from being silently skipped merely because its link is currently absent.
	for _, w := range cfg.WANs {
		if !w.Enabled {
			continue
		}
		switch w.Proto {
		case "static", "dhcp", "pppoe":
		case "l2tp":
			metric, err := w.L2TPUnderlayMetric(l2tpBase)
			if err != nil {
				return fmt.Errorf("аплинк %s: %w", w.Name, err)
			}
			underlayMetrics[w.ID] = metric
		default:
			return fmt.Errorf("аплинк %s: неизвестный тип подключения %q", w.Name, w.Proto)
		}
	}
	ifaceName := map[string]string{}
	for _, i := range cfg.Interfaces {
		ifaceName[i.ID] = i.Name
	}
	// An enabled uplink with no live physical link cannot be applied. Fail
	// before cleanup or ownership writes: otherwise a first-boot failure could
	// claim addresses/routes that were never installed and later delete foreign
	// state during retry or uninstall.
	for _, w := range cfg.WANs {
		if !w.Enabled {
			continue
		}
		name := ifaceName[w.Interface]
		if name == "" {
			return fmt.Errorf("аплинк %s: не выбран физический интерфейс", w.Name)
		}
		if !linkExists(name) {
			err := fmt.Errorf("аплинк %s: интерфейс %s отсутствует", w.Name, name)
			if !apply.Tolerate(apply.ForLink(ctx, apply.WANKey(w.ID)), err) {
				return err
			}
		}
	}
	wantedAddresses := make([]ownedWANAddress, 0, len(cfg.WANs))
	staticWanted := make([]ownedWANRoute, 0, len(cfg.WANs))
	pppWanted, err := s.preparePPPDefaultRouteOwnership(cfg)
	if err != nil {
		return err
	}
	ownedPPPRoutes, err := s.readPPPDefaultRoutes()
	if err != nil {
		return err
	}
	changingPPPMetric := changedPPPMetrics(cfg.WANs, ownedPPPRoutes)
	for _, w := range cfg.WANs {
		name := ifaceName[w.Interface]
		if !w.Enabled || name == "" {
			continue
		}
		if w.Address != "" && (w.Proto == "static" || (w.Proto == "l2tp" && w.Underlay == "static")) {
			wantedAddresses = append(wantedAddresses, ownedWANAddress{Interface: name, Address: w.Address})
		}
		if w.Gateway != "" && w.Proto == "static" {
			staticWanted = append(staticWanted, ownedWANRoute{Gateway: w.Gateway, Interface: name, Metric: w.Metric})
		}
		if w.Gateway != "" && w.Proto == "l2tp" && w.Underlay == "static" {
			staticWanted = append(staticWanted, ownedWANRoute{Gateway: w.Gateway, Interface: name, Metric: underlayMetrics[w.ID]})
		}
	}
	dhcpWanted := map[string]bool{}
	pppoeWanted := map[string]bool{}
	l2tpWanted := map[string]bool{}
	for _, w := range cfg.WANs {
		if !w.Enabled || ifaceName[w.Interface] == "" {
			continue
		}
		switch w.Proto {
		case "dhcp":
			dhcpWanted[ifaceName[w.Interface]] = true
		case "pppoe":
			pppoeWanted[w.ID] = true
		case "l2tp":
			l2tpWanted[w.ID] = true
			// Туннель идёт поверх адреса в сети провайдера. Если тот приходит
			// по DHCP, клиент на этом интерфейсе нужен так же, как и обычному
			// аплинку.
			if w.Underlay != "static" {
				dhcpWanted[ifaceName[w.Interface]] = true
			}
		}
	}
	if err := s.cleanupDHCPClients(ctx, dhcpWanted); err != nil {
		return err
	}
	if err := s.cleanupPPPoE(ctx, pppoeWanted); err != nil {
		return err
	}
	if err := s.cleanupL2TP(ctx, l2tpWanted); err != nil {
		return err
	}
	// The provider may lease the very address that was static here. Remove the
	// static one before the DHCP client starts: later the two are the same
	// kernel address, and removing the old would take away the fresh lease.
	owned, err := s.readOwnedWANAddresses()
	if err != nil {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(owned), func(item ownedWANAddress) bool { return dhcpWanted[item.Interface] })
	if len(kept) != len(owned) {
		if err := s.syncStaticAddressOwnership(ctx, kept); err != nil {
			return err
		}
	}
	for _, w := range cfg.WANs {
		name := ifaceName[w.Interface]
		if name == "" || !linkExists(name) {
			continue
		}
		if !w.Enabled {
			if err := s.stopDHCPClient(ctx, name); err != nil {
				return err
			}
			continue
		}

		if err := s.ensureWANLink(ctx, w, name); err != nil {
			return err
		}

		switch w.Proto {
		case "static":
			if err := s.stopDHCPClient(ctx, name); err != nil {
				return err
			}
			if err := s.applyStaticOwned(ctx, w, name); err != nil {
				return err
			}
		case "dhcp":
			// Клиент DHCP поднимается отдельным юнитом на интерфейс, чтобы
			// перезапуск netosd не ронял аренду.
			if err := s.ensureDHCPClient(ctx, w, name); err != nil {
				return err
			}
		case "pppoe":
			// Соединение держит pppd: адрес и маршрут по умолчанию приходят
			// от провайдера, поэтому назначать здесь нечего.
			if err := s.stopDHCPClient(ctx, name); err != nil {
				return err
			}
			if err := s.ensurePPPoE(ctx, w, name); err != nil {
				return err
			}
		case "l2tp":
			// Сначала адрес в сети провайдера, и только поверх него туннель:
			// без адреса не найти ни концентратор, ни маршрут до него.
			if w.Underlay == "static" {
				if err := s.stopDHCPClient(ctx, name); err != nil {
					return err
				}
				if err := s.applyStaticOwned(ctx, underlayWAN(w, underlayMetrics[w.ID]), name); err != nil {
					return err
				}
			} else if err := s.ensureDHCPClient(ctx, underlayWAN(w, underlayMetrics[w.ID]), name); err != nil {
				return err
			}
			if err := s.ensureL2TP(ctx, w, name, underlayMetrics[w.ID]); err != nil {
				return err
			}
		default:
			return fmt.Errorf("аплинк %s: неизвестный тип подключения %q", w.Name, w.Proto)
		}
	}
	if err := s.syncStaticAddressOwnership(ctx, wantedAddresses); err != nil {
		return err
	}
	if err := s.syncStaticRouteOwnership(ctx, staticWanted); err != nil {
		return err
	}
	if err := s.syncLNSRouteOwnership(ctx); err != nil {
		return err
	}
	// The apply engine configures dependent routing before its final Health
	// pass. Starting udhcpc only starts lease acquisition: do not let routing
	// use a gateway until the lease is present in the kernel. Check after
	// removing former static addresses, which can also affect connected routes.
	for _, w := range cfg.WANs {
		if !w.Enabled || !linkExists(ifaceName[w.Interface]) {
			continue
		}
		linkCtx := apply.ForLink(ctx, apply.WANKey(w.ID))
		if w.Proto == "dhcp" || (w.Proto == "l2tp" && w.Underlay != "static") {
			if err := s.waitDHCP(linkCtx, ifaceName[w.Interface], w.Name); err != nil {
				if apply.Tolerate(linkCtx, err) {
					continue
				}
				return err
			}
		}
		// PPP negotiation continues after systemctl reports the service as
		// started. Multi-WAN and routing run immediately after WAN.Apply and
		// require the PPP interface to exist, so expose no half-created uplink.
		if w.Proto == "pppoe" || w.Proto == "l2tp" {
			if err := s.waitPPPoE(linkCtx, w); err != nil {
				if apply.Tolerate(linkCtx, err) {
					continue
				}
				return err
			}
			if !cfg.MultiWAN.Enabled {
				if err := s.ensurePPPDefaultRoute(ctx, pppDefaultRoute{Interface: PPPoEInterface(w.ID), Metric: w.Metric}); err != nil {
					return err
				}
			}
			// On a restart the old PPP interface can keep its address briefly.
			// Wait for the default with the new metric before retiring the old
			// owned route; an address alone does not prove the new session is ready.
			if changingPPPMetric[w.ID] && !cfg.MultiWAN.Enabled && !s.waitDefaultRouteWithin(ctx, PPPoEInterface(w.ID), "", w.Metric, s.PPPoETimeout) {
				return fmt.Errorf("аплинк %s: нет нового PPP default metric %d после подключения", w.Name, w.Metric)
			}
		}
	}
	if err := s.syncPPPDefaultRouteOwnership(ctx, pppWanted); err != nil {
		return err
	}
	return nil
}

func (s *WAN) setWANMTU(ctx context.Context, w config.WAN, name string, mtu int) error {
	if _, err := s.Runner.Run(ctx, "ip", "link", "set", name, "mtu", fmt.Sprint(mtu)); err != nil {
		return fmt.Errorf("задать MTU %d для аплинка %s: %w", mtu, w.ID, err)
	}
	return nil
}

// PPPoEUnderlayOverhead — заголовок PPPoE поверх кадра Ethernet: 6 байт PPPoE
// и 2 байта PPP.
const PPPoEUnderlayOverhead = 8

// underlayMTU — MTU, который обязан иметь физический интерфейс аплинка.
//
// Для PPPoE заданное значение относится к сессии, а не к кадру под ней:
// плагин rp-pppoe вычитает из физического MTU восемь байт заголовка. Пока то
// же число ставилось и физическому интерфейсу, полезный MTU выходил ещё на
// восемь меньше заказанного — запрошенные 1492 превращались в 1484, и пакеты
// нормального размера отбрасывались локально. Поэтому под сессией держим
// MTU+8 и никогда не опускаем физический интерфейс ниже уже имеющегося.
func underlayMTU(w config.WAN, current int) int {
	if w.MTU <= 0 {
		return 0
	}
	if w.Proto != "pppoe" {
		return w.MTU
	}
	needed := w.MTU + PPPoEUnderlayOverhead
	if current > needed {
		return 0 // запаса и так достаточно, чужой MTU не занижаем
	}
	return needed
}

func (s *WAN) ensureWANLink(ctx context.Context, w config.WAN, name string) error {
	out, err := s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", name)
	if err != nil {
		return fmt.Errorf("проверка интерфейса аплинка %s: %w", name, err)
	}
	up, mtu, _ := parseLinkState(out)
	if !up {
		if _, err := s.Runner.Run(ctx, "ip", "link", "set", name, "up"); err != nil {
			return err
		}
	}
	if want := underlayMTU(w, mtu); want > 0 && mtu != want {
		return s.setWANMTU(ctx, w, name, want)
	}
	return nil
}

func (s *WAN) syncStaticAddressOwnership(ctx context.Context, wanted []ownedWANAddress) error {
	previous, err := s.readOwnedWANAddresses()
	if err != nil {
		return err
	}
	wantedKeys := map[string]bool{}
	for _, item := range wanted {
		wantedKeys[item.Interface+"\x00"+item.Address] = true
	}
	for _, item := range previous {
		if wantedKeys[item.Interface+"\x00"+item.Address] {
			continue
		}
		if _, err := s.Runner.Run(ctx, "ip", "addr", "del", item.Address, "dev", item.Interface); err != nil {
			// A removed physical link already removed all of its addresses.
			if !linkExists(item.Interface) {
				continue
			}
			current, readErr := addressesOf(ctx, s.Runner, item.Interface)
			if readErr != nil || current[item.Address] {
				return fmt.Errorf("удаление старого адреса WAN %s с %s: %w", item.Address, item.Interface, err)
			}
		}
	}
	return s.writeOwnedWANAddresses(wanted)
}

func (s *WAN) prepareStaticAddressOwnership(wanted []ownedWANAddress) error {
	previous, err := s.readOwnedWANAddresses()
	if err != nil {
		return err
	}
	byKey := map[string]ownedWANAddress{}
	for _, item := range previous {
		byKey[item.Interface+"\x00"+item.Address] = item
	}
	for _, item := range wanted {
		byKey[item.Interface+"\x00"+item.Address] = item
	}
	items := make([]ownedWANAddress, 0, len(byKey))
	for _, item := range byKey {
		items = append(items, item)
	}
	return s.writeOwnedWANAddresses(items)
}

func (s *WAN) readOwnedWANAddresses() ([]ownedWANAddress, error) {
	if s.OwnedAddressPath == "" {
		return nil, nil
	}
	data, err := os.ReadFile(s.OwnedAddressPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("чтение списка адресов WAN netOS: %w", err)
	}
	var items []ownedWANAddress
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, fmt.Errorf("чтение списка адресов WAN netOS: %w", err)
	}
	return items, nil
}

func (s *WAN) writeOwnedWANAddresses(items []ownedWANAddress) error {
	if s.OwnedAddressPath == "" {
		return nil
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Interface+"\x00"+items[i].Address < items[j].Interface+"\x00"+items[j].Address
	})
	encoded, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	if _, err := system.WriteFileAtomicIfChanged(s.OwnedAddressPath, append(encoded, '\n'), 0o600); err != nil {
		return fmt.Errorf("запись списка адресов WAN netOS: %w", err)
	}
	return nil
}

func wanRouteKey(gateway, iface string, metric int) string {
	return fmt.Sprintf("%s|%s|%d", gateway, iface, metric)
}

func (s *WAN) syncStaticRouteOwnership(ctx context.Context, wanted []ownedWANRoute) error {
	previous, err := s.readOwnedWANRoutes()
	if err != nil {
		return err
	}
	wantedByKey := map[string]ownedWANRoute{}
	for _, item := range wanted {
		wantedByKey[wanRouteKey(item.Gateway, item.Interface, item.Metric)] = item
	}
	// Publish the union first. If deletion fails, the next Apply must still
	// know both the old route and the newly installed routes belong to WAN.
	union := map[string]ownedWANRoute{}
	for _, item := range previous {
		union[wanRouteKey(item.Gateway, item.Interface, item.Metric)] = item
	}
	for key, item := range wantedByKey {
		union[key] = item
	}
	if err := s.writeOwnedWANRoutes(routeValues(union)); err != nil {
		return err
	}
	for _, item := range previous {
		if _, keep := wantedByKey[wanRouteKey(item.Gateway, item.Interface, item.Metric)]; keep {
			continue
		}
		_, deleteErr := s.Runner.Run(ctx, "ip", "-4", "route", "del", "default",
			"via", item.Gateway, "dev", item.Interface, "metric", fmt.Sprint(item.Metric),
			"proto", fmt.Sprint(config.RouteProto))
		if deleteErr != nil {
			out, showErr := s.Runner.Run(ctx, "ip", "-4", "route", "show", "default")
			if showErr != nil || ownedDefaultRouteMatches(out, item.Interface, item.Gateway, item.Metric) {
				return fmt.Errorf("удаление старого маршрута WAN через %s dev %s metric %d: %w",
					item.Gateway, item.Interface, item.Metric, deleteErr)
			}
		}
	}
	return s.writeOwnedWANRoutes(routeValues(wantedByKey))
}

func (s *WAN) prepareStaticRouteOwnership(wanted []ownedWANRoute) error {
	previous, err := s.readOwnedWANRoutes()
	if err != nil {
		return err
	}
	byKey := map[string]ownedWANRoute{}
	for _, item := range previous {
		byKey[wanRouteKey(item.Gateway, item.Interface, item.Metric)] = item
	}
	for _, item := range wanted {
		byKey[wanRouteKey(item.Gateway, item.Interface, item.Metric)] = item
	}
	return s.writeOwnedWANRoutes(routeValues(byKey))
}

func (s *WAN) readOwnedWANRoutes() ([]ownedWANRoute, error) {
	if s.OwnedRoutePath == "" {
		return nil, nil
	}
	data, err := os.ReadFile(s.OwnedRoutePath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("чтение списка маршрутов WAN netOS: %w", err)
	}
	var items []ownedWANRoute
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, fmt.Errorf("чтение списка маршрутов WAN netOS: %w", err)
	}
	return items, nil
}

func (s *WAN) writeOwnedWANRoutes(items []ownedWANRoute) error {
	if s.OwnedRoutePath == "" {
		return nil
	}
	sort.Slice(items, func(i, j int) bool {
		return wanRouteKey(items[i].Gateway, items[i].Interface, items[i].Metric) <
			wanRouteKey(items[j].Gateway, items[j].Interface, items[j].Metric)
	})
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	if _, err := system.WriteFileAtomicIfChanged(s.OwnedRoutePath, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("запись списка маршрутов WAN netOS: %w", err)
	}
	return nil
}

func routeValues(items map[string]ownedWANRoute) []ownedWANRoute {
	result := make([]ownedWANRoute, 0, len(items))
	for _, item := range items {
		result = append(result, item)
	}
	return result
}

func (s *WAN) applyStatic(ctx context.Context, w config.WAN, iface string) error {
	if err := s.applyStaticAddress(ctx, w, iface); err != nil {
		return err
	}
	return s.applyStaticRoute(ctx, w, iface)
}

// applyStaticOwned publishes each ownership record immediately before the
// corresponding kernel mutation. If a later mutation fails, anything already
// changed remains discoverable for rollback/retry, while operations that were
// never attempted are never falsely claimed.
func (s *WAN) applyStaticOwned(ctx context.Context, w config.WAN, iface string) error {
	if w.Address != "" {
		if err := s.prepareStaticAddressOwnership([]ownedWANAddress{{Interface: iface, Address: w.Address}}); err != nil {
			return err
		}
	}
	if err := s.applyStaticAddress(ctx, w, iface); err != nil {
		return err
	}
	if w.Gateway != "" {
		if err := s.prepareStaticRouteOwnership([]ownedWANRoute{{Gateway: w.Gateway, Interface: iface, Metric: w.Metric}}); err != nil {
			return err
		}
	}
	return s.applyStaticRoute(ctx, w, iface)
}

func (s *WAN) applyStaticAddress(ctx context.Context, w config.WAN, iface string) error {
	// replace, а не add: адрес с тем же значением мог быть выдан чужим клиентом
	// DHCP и жить с ограниченным сроком. Тогда add молча ничего не делал бы, а
	// netOS считал бы адрес своим статическим — до истечения аренды, после
	// которой аплинк тихо остался бы без адреса. replace делает адрес
	// постоянным и не разрывает установленные соединения.
	if out, err := s.Runner.Run(ctx, "ip", "-4", "-o", "addr", "show", "dev", iface); err == nil && permanentAddress(out, w.Address) {
		return nil
	}
	if _, err := s.Runner.Run(ctx, "ip", "addr", "replace", w.Address, "dev", iface); err != nil {
		return fmt.Errorf("назначение адреса аплинка %s: %w", w.Address, err)
	}
	return nil
}

func permanentAddress(output, address string) bool {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i, field := range fields {
			if field != "inet" || i+1 >= len(fields) || fields[i+1] != address {
				continue
			}
			for j, token := range fields {
				if token == "dynamic" || token == "valid_lft" && j+1 < len(fields) && fields[j+1] != "forever" {
					return false
				}
			}
			return true
		}
	}
	return false
}

func (s *WAN) applyStaticRoute(ctx context.Context, w config.WAN, iface string) error {
	if w.Gateway != "" {
		out, err := s.Runner.Run(ctx, "ip", "-4", "route", "show", "default")
		if err == nil && ownedDefaultRouteMatches(out, iface, w.Gateway, w.Metric) {
			return nil
		}
		metric := fmt.Sprint(w.Metric)
		// Маршрут по умолчанию заменяем, а не добавляем: иначе при повторном
		// применении накопится несколько шлюзов с одной метрикой.
		// Метка владельца ставится числом: имя протокола появляется в системе
		// только после того, как подсистема маршрутизации запишет файл, а она
		// выполняется позже — команда с именем просто не прошла бы.
		if _, err := s.Runner.Run(ctx, "ip", "route", "replace", "default",
			"via", w.Gateway, "dev", iface, "metric", metric,
			"proto", fmt.Sprint(config.RouteProto)); err != nil {
			return fmt.Errorf("маршрут по умолчанию через %s: %w", w.Gateway, err)
		}
	}
	return nil
}

// dhcpLeaseLost сообщает, что работающий клиент DHCP считает аренду выданной,
// а в ядре её следов нет.
//
// Так выглядит интерфейс после смены MAC или MTU: подсистема интерфейсов
// опускает и поднимает линк, ядро вычищает адреса и маршруты, а клиент об этом
// не узнаёт — он не перезапускался, файлы его настроек не менялись. Аплинк
// остаётся без маршрута по умолчанию до следующего продления аренды, то есть
// на минуты. Перезапуск клиента возвращает связность за секунды.
func (s *WAN) dhcpLeaseLost(ctx context.Context, w config.WAN, iface string) bool {
	state, err := os.ReadFile(filepath.Join(dhcpRuntimeDir, "netos-dhcp-"+iface+".address"))
	if err != nil {
		return false // аренды ещё не было — клиент как раз её и добывает
	}
	address := strings.TrimSpace(string(state))
	if address == "" {
		return false
	}
	if addrs, err := addressesOf(ctx, s.Runner, iface); err == nil && !addrs[address] {
		return true
	}
	if s.balancing {
		// В режиме балансировки маршрут по умолчанию живёт в таблицах
		// Multi-WAN, и его отсутствие в main ничего не означает.
		return false
	}
	return !s.defaultRouteHealthy(ctx, iface, "", w.Metric)
}

func (s *WAN) ensureDHCPClient(ctx context.Context, w config.WAN, iface string) error {
	unit, changed, err := s.ensureDHCPClientFiles(ctx, w, iface)
	if err != nil {
		return err
	}

	// Уже работающего клиента не трогаем: перезапуск приводит к отпусканию
	// аренды и кратковременной потере аплинка.
	out, err := s.Runner.Run(ctx, "systemctl", "is-active", unit)
	active := err == nil && strings.TrimSpace(out) == "active"
	enabled := s.unitEnabled(ctx, unit)
	if active && !changed && !s.dhcpLeaseLost(ctx, w, iface) {
		if !enabled {
			if _, err := s.Runner.Run(ctx, "systemctl", "enable", unit); err != nil {
				return fmt.Errorf("включение автозапуска DHCP-клиента на %s: %w", iface, err)
			}
		}
		return nil
	}
	if active {
		if !enabled {
			if _, err := s.Runner.Run(ctx, "systemctl", "enable", unit); err != nil {
				return fmt.Errorf("включение автозапуска DHCP-клиента на %s: %w", iface, err)
			}
		}
		if _, err := s.Runner.Run(ctx, "systemctl", "restart", unit); err != nil {
			return fmt.Errorf("перезапуск клиента DHCP на %s после изменения настроек: %w", iface, err)
		}
		return nil
	}
	if _, err := s.Runner.Run(ctx, "systemctl", "enable", "--now", unit); err != nil {
		return fmt.Errorf("запуск клиента DHCP на %s: %w", iface, err)
	}
	return nil
}

// stopDHCPClient гасит клиента, когда аплинк перевели на статику или выключили.
// Иначе он продолжит переназначать адрес поверх заданного вручную.
func (s *WAN) stopDHCPClient(ctx context.Context, iface string) error {
	unit := "netos-dhcp-" + iface + ".service"
	if !s.unitActive(ctx, unit) && !s.unitEnabled(ctx, unit) {
		return nil
	}
	_, stopErr := s.Runner.Run(ctx, "systemctl", "disable", "--now", unit)
	if s.unitActive(ctx, unit) {
		if stopErr != nil {
			return fmt.Errorf("остановка DHCP-клиента на %s: %w", iface, stopErr)
		}
		return fmt.Errorf("DHCP-клиент на %s остался активен", iface)
	}
	return nil
}

func (s *WAN) Health(ctx context.Context, cfg *config.Config) error {
	ifaceName := map[string]string{}
	for _, iface := range cfg.Interfaces {
		ifaceName[iface.ID] = iface.Name
	}
	for _, w := range cfg.WANs {
		if !w.Enabled {
			continue
		}
		physical := ifaceName[w.Interface]
		if physical == "" {
			return fmt.Errorf("аплинк %s: не выбран физический интерфейс", w.Name)
		}
		linkCtx := apply.ForLink(ctx, apply.WANKey(w.ID))
		if err := s.healthWAN(linkCtx, cfg, w, physical); err != nil && !apply.Tolerate(linkCtx, err) {
			return err
		}
	}
	return nil
}

// Unready перечисляет аплинки, у которых прямо сейчас нет аренды, сессии или
// самого порта.
func (s *WAN) Unready(ctx context.Context, cfg *config.Config) map[string]bool {
	out := map[string]bool{}
	for _, w := range cfg.WANs {
		if !w.Enabled {
			continue
		}
		iface := cfg.InterfaceName(w.Interface)
		ready := linkExists(iface)
		if ready && (w.Proto == "dhcp" || (w.Proto == "l2tp" && w.Underlay != "static")) {
			ready = s.leaseReady(ctx, iface)
		}
		if ready && (w.Proto == "pppoe" || w.Proto == "l2tp") {
			if ready = s.pppReady(ctx, w.ID); !ready && w.Proto == "l2tp" && !s.lnsReachable(ctx, w, iface) {
				out[apply.WANSetupKey(w.ID)] = true
			}
		} else if !ready && w.Proto == "l2tp" {
			out[apply.WANSetupKey(w.ID)] = true
		}
		if !ready {
			out[apply.WANKey(w.ID)] = true
		}
	}
	return out
}

func (s *WAN) healthWAN(ctx context.Context, cfg *config.Config, w config.WAN, physical string) error {
	if !linkExists(physical) {
		return fmt.Errorf("аплинк %s: интерфейс %s отсутствует", w.Name, physical)
	}
	switch w.Proto {
	case "static":
		if err := s.healthAddress(ctx, physical, w.Address, w.Name); err != nil {
			return err
		}
		if !cfg.MultiWAN.Enabled && !s.defaultRouteHealthy(ctx, physical, w.Gateway, w.Metric) {
			return fmt.Errorf("аплинк %s: нет точного default-маршрута через %s dev %s metric %d", w.Name, w.Gateway, physical, w.Metric)
		}
	case "dhcp":
		if !s.unitActive(ctx, "netos-dhcp-"+physical+".service") {
			return fmt.Errorf("аплинк %s: DHCP-клиент на %s не активен", w.Name, physical)
		}
		if !s.unitEnabled(ctx, "netos-dhcp-"+physical+".service") {
			return fmt.Errorf("аплинк %s: DHCP-клиент на %s не включён для автозапуска", w.Name, physical)
		}
		if err := s.waitDHCP(ctx, physical, w.Name); err != nil {
			return err
		}
		if !cfg.MultiWAN.Enabled && !s.defaultRouteHealthy(ctx, physical, "", w.Metric) {
			return fmt.Errorf("аплинк %s: нет DHCP default-маршрута dev %s metric %d", w.Name, physical, w.Metric)
		}
	case "pppoe":
		if !s.unitActive(ctx, pppoeUnitName(w.ID)) {
			return fmt.Errorf("аплинк %s: служба PPPoE не активна", w.Name)
		}
		if !s.unitEnabled(ctx, pppoeUnitName(w.ID)) {
			return fmt.Errorf("аплинк %s: служба PPPoE не включена для автозапуска", w.Name)
		}
		if err := s.waitPPPoE(ctx, w); err != nil {
			return err
		}
		if !cfg.MultiWAN.Enabled && !s.waitDefaultRoute(ctx, PPPoEInterface(w.ID), "", w.Metric) {
			return fmt.Errorf("аплинк %s: нет default-маршрута через %s metric %d", w.Name, PPPoEInterface(w.ID), w.Metric)
		}
	case "l2tp":
		if w.Underlay == "static" {
			if err := s.healthAddress(ctx, physical, w.Address, w.Name); err != nil {
				return err
			}
		} else {
			if !s.unitActive(ctx, "netos-dhcp-"+physical+".service") {
				return fmt.Errorf("аплинк %s: DHCP подложки на %s не активен", w.Name, physical)
			}
			if !s.unitEnabled(ctx, "netos-dhcp-"+physical+".service") {
				return fmt.Errorf("аплинк %s: DHCP подложки на %s не включён для автозапуска", w.Name, physical)
			}
			if err := s.waitDHCP(ctx, physical, w.Name); err != nil {
				return err
			}
		}
		if err := s.healthLNSRoutes(ctx, w, physical); err != nil {
			return err
		}
		if !s.unitActive(ctx, l2tpUnitName(w.ID)) {
			return fmt.Errorf("аплинк %s: служба L2TP не активна", w.Name)
		}
		if !s.unitEnabled(ctx, l2tpUnitName(w.ID)) {
			return fmt.Errorf("аплинк %s: служба L2TP не включена для автозапуска", w.Name)
		}
		if err := s.waitPPPoE(ctx, w); err != nil {
			return err
		}
		if !cfg.MultiWAN.Enabled && !s.waitDefaultRoute(ctx, L2TPInterface(w.ID), "", w.Metric) {
			return fmt.Errorf("аплинк %s: нет default-маршрута через %s metric %d", w.Name, L2TPInterface(w.ID), w.Metric)
		}
	default:
		return fmt.Errorf("аплинк %s: неизвестный тип подключения %q", w.Name, w.Proto)
	}
	return nil
}

func (s *WAN) waitDHCP(ctx context.Context, iface, wanName string) error {
	timeout := s.DHCPTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	interval := s.DHCPPoll
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	deadline := time.Now().Add(apply.WaitTimeout(ctx, timeout))
	for {
		if s.leaseReady(ctx, iface) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("аплинк %s: DHCP на %s не получил адрес за %s", wanName, iface, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func (s *WAN) leaseReady(ctx context.Context, iface string) bool {
	data, err := os.ReadFile(filepath.Join(dhcpRuntimeDir, "netos-dhcp-"+iface+".address"))
	lease := strings.TrimSpace(string(data))
	if err != nil || lease == "" {
		return false
	}
	addresses, err := addressesOf(ctx, s.Runner, iface)
	return err == nil && addresses[lease]
}

// waitDefaultRoute ждёт появления маршрута по умолчанию.
//
// Адрес и маршрут pppd ставит не одной операцией: сессия успевает получить
// адрес на доли секунды раньше маршрута. Единственная проверка сразу за
// ожиданием адреса заставала эту щель и объявляла поднявшийся аплинк
// неудачным — вплоть до сообщения «откат не удался» при полностью рабочем
// соединении.
func (s *WAN) waitDefaultRoute(ctx context.Context, iface, gateway string, metric int) bool {
	timeout := s.PPPoETimeout
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	if timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	return s.waitDefaultRouteWithin(ctx, iface, gateway, metric, timeout)
}

func (s *WAN) waitDefaultRouteWithin(ctx context.Context, iface, gateway string, metric int, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	interval := s.PPPoePoll
	if interval <= 0 {
		interval = time.Second
	}
	if interval > 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	for {
		if s.defaultRouteHealthy(ctx, iface, gateway, metric) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}

func (s *WAN) defaultRouteHealthy(ctx context.Context, iface, gateway string, metric int) bool {
	out, err := s.Runner.Run(ctx, "ip", "-4", "route", "show", "default")
	return err == nil && defaultRouteMatches(out, iface, gateway, metric)
}

func (s *WAN) healthAddress(ctx context.Context, iface, expected, wanName string) error {
	addresses, err := addressesOf(ctx, s.Runner, iface)
	if err != nil {
		return err
	}
	if expected != "" {
		if !addresses[expected] {
			return fmt.Errorf("аплинк %s: адрес %s отсутствует на %s", wanName, expected, iface)
		}
		return nil
	}
	if len(addresses) == 0 {
		return fmt.Errorf("аплинк %s: на %s нет IPv4-адреса", wanName, iface)
	}
	return nil
}

func defaultRouteMatches(out, iface, gateway string, metric int) bool {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		gotIface, gotGateway, gotMetric := "", "", 0
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "dev":
				gotIface = fields[i+1]
			case "via":
				gotGateway = fields[i+1]
			case "metric":
				_, _ = fmt.Sscan(fields[i+1], &gotMetric)
			}
		}
		if gotIface == iface && gotMetric == metric && (gateway == "" || gotGateway == gateway) {
			return true
		}
	}
	return false
}

func ownedDefaultRouteMatches(out, iface, gateway string, metric int) bool {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		protocol := ""
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "proto" {
				protocol = fields[i+1]
				break
			}
		}
		if protocol != "netos" && protocol != fmt.Sprint(config.RouteProto) {
			continue
		}
		if defaultRouteMatches(line, iface, gateway, metric) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// вспомогательное
// ---------------------------------------------------------------------------

// Пути к sysfs и procfs вынесены в переменные, чтобы тесты могли подсунуть
// вместо них каталог с вымышленными интерфейсами: настоящие мосты и VLAN на
// машине разработчика создавать незачем.
var (
	sysClassNet = "/sys/class/net"
	procNetVLAN = "/proc/net/vlan"
)

// linkExists проверяет наличие интерфейса через sysfs — это дешевле запуска ip
// и не требует контекста.
func linkExists(name string) bool {
	if name == "" {
		return false
	}
	_, err := os.Stat(sysClassNet + "/" + name)
	return err == nil
}

func listLinks() ([]string, error) {
	entries, err := os.ReadDir(sysClassNet)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out, nil
}

// masterOf возвращает имя бриджа или bond, в который включён порт.
func masterOf(name string) string {
	link, err := os.Readlink(sysClassNet + "/" + name + "/master")
	if err != nil {
		return ""
	}
	parts := strings.Split(link, "/")
	return parts[len(parts)-1]
}

// slavesOf возвращает порты, подчинённые бриджу или агрегации прямо сейчас.
// Список берётся из системы, а не из конфигурации: нас интересует именно то,
// что в конфигурации не описано и подлежит выводу.
func slavesOf(master string) []string {
	entries, err := os.ReadDir(sysClassNet + "/" + master + "/brif")
	if err == nil {
		out := make([]string, 0, len(entries))
		for _, e := range entries {
			out = append(out, e.Name())
		}
		return out
	}
	names, err := listLinks()
	if err != nil {
		return nil
	}
	var out []string
	for _, name := range names {
		if masterOf(name) == master {
			out = append(out, name)
		}
	}
	return out
}

// linkKind определяет, чем интерфейс является на самом деле: bridge, bond,
// vlan или physical. Пустая строка означает «определить не удалось» — тогда
// выводов о несоответствии не делаем.
func linkKind(name string) string {
	if _, err := os.Stat(sysClassNet + "/" + name + "/bridge"); err == nil {
		return "bridge"
	}
	if _, err := os.Stat(sysClassNet + "/" + name + "/bonding"); err == nil {
		return "bond"
	}
	if _, err := os.Stat(procNetVLAN + "/" + name); err == nil {
		return "vlan"
	}
	if _, err := os.Stat(sysClassNet + "/" + name + "/device"); err == nil {
		return "physical"
	}
	return ""
}

// vlanOf возвращает номер и родителя существующего VLAN. Данные берутся из
// /proc/net/vlan, который создаёт модуль 8021q; строки там выглядят так:
//
//	eth0.100  VID: 100	 REORDER_HDR: 1  dev->priv_flags: 1
//	Device: eth0
func vlanOf(name string) (id int, parent string, ok bool) {
	data, err := os.ReadFile(procNetVLAN + "/" + name)
	if err != nil {
		return 0, "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "VID:":
				_, _ = fmt.Sscan(fields[i+1], &id)
			case "Device:":
				parent = fields[i+1]
			}
		}
	}
	return id, parent, id > 0
}

// describeMismatch объясняет, чем существующий интерфейс отличается от
// описанного в конфигурации. Пустая строка означает, что различий нет.
//
// Без этой проверки смена номера VLAN или его родителя в панели не доходила до
// системы: интерфейс с нужным именем уже был, и его молча оставляли как есть.
// Администратор видел в панели одно, а в ip a — другое.
func describeMismatch(cfg *config.Config, iface config.Interface) string {
	if iface.Type == "physical" {
		return ""
	}
	kind := linkKind(iface.Name)
	if kind == "" {
		return "" // определить не удалось — не выдумываем
	}
	if kind != iface.Type {
		return fmt.Sprintf("это %s, а не %s", kind, iface.Type)
	}
	if iface.Type == "bond" {
		if data, err := os.ReadFile(filepath.Join(sysClassNet, iface.Name, "bonding", "mode")); err == nil {
			if fields := strings.Fields(string(data)); len(fields) > 0 && fields[0] != config.BondMode {
				return fmt.Sprintf("режим агрегации %s вместо %s", fields[0], config.BondMode)
			}
		}
	}
	if iface.Type != "vlan" {
		return ""
	}
	id, parent, ok := vlanOf(iface.Name)
	if !ok {
		return ""
	}
	if id != iface.VLANID {
		return fmt.Sprintf("номер VLAN %d вместо %d", id, iface.VLANID)
	}
	if want := cfg.InterfaceName(iface.Parent); want != "" && parent != want {
		return fmt.Sprintf("поднят над %s вместо %s", parent, want)
	}
	return ""
}

// isLegacyManagedName сообщает, похоже ли имя на созданное netOS прежних
// версий, когда владение определялось префиксом. Ныне владение хранится в
// OwnedPath; шаблон остался только чтобы убрать за старой установкой.
func isLegacyManagedName(name string) bool {
	// Только типы, которыми владеет подсистема Interfaces. Каналы и VPN-
	// серверы имеют отдельные реестры владения и сами отвечают за wg-ch*,
	// tun-ch* и wg-srv*; удалять их отсюда нельзя даже во время миграции.
	for _, prefix := range []string{"br-", "vl-", "bond-", "d-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// addressesOf возвращает адреса IPv4, назначенные интерфейсу.
func addressesOf(ctx context.Context, r system.Runner, iface string) (map[string]bool, error) {
	out, err := r.Run(ctx, "ip", "-4", "-o", "addr", "show", "dev", iface)
	if err != nil {
		return nil, err
	}
	result := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "inet" && i+1 < len(fields) {
				result[fields[i+1]] = true
			}
		}
	}
	return result, nil
}

func describeInterface(cfg *config.Config, i config.Interface) string {
	switch i.Type {
	case "vlan":
		parent := cfg.InterfaceName(i.Parent)
		if parent == "" {
			parent = "(не выбран)"
		}
		return fmt.Sprintf("VLAN %d на %s", i.VLANID, parent)
	case "bridge":
		return "бридж: " + strings.Join(cfg.InterfaceNames(i.Members), ", ")
	case "bond":
		return "агрегация: " + strings.Join(cfg.InterfaceNames(i.Members), ", ")
	}
	return i.Type
}
