// Package tunnels управляет туннелями GRE и IPIP: чистыми интерфейсами ядра
// без демона, ключей и собственного файла конфигурации.
package tunnels

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/multiwan"
	"github.com/netos-router/netos/internal/system"
)

type Subsystem struct {
	Runner   system.Runner
	StateDir string
}

func New(r system.Runner, stateDir string) *Subsystem {
	return &Subsystem{Runner: r, StateDir: stateDir}
}

func (*Subsystem) Name() string { return "ip-tunnels" }

// link — состояние интерфейса из «ip -d -j addr show».
type link struct {
	Name  string   `json:"ifname"`
	Flags []string `json:"flags"`
	MTU   int      `json:"mtu"`
	Info  struct {
		Kind string `json:"info_kind"`
		Data struct {
			Remote string `json:"remote"`
			TTL    int    `json:"ttl"`
			FwMark string `json:"fwmark"`
		} `json:"info_data"`
	} `json:"linkinfo"`
	Addresses []struct {
		Family string `json:"family"`
		Local  string `json:"local"`
		Bits   int    `json:"prefixlen"`
	} `json:"addr_info"`
}

func (l link) up() bool {
	for _, flag := range l.Flags {
		if flag == "UP" {
			return true
		}
	}
	return false
}

func (l link) ipv4() []string {
	var out []string
	for _, a := range l.Addresses {
		if a.Family == "inet" {
			out = append(out, fmt.Sprintf("%s/%d", a.Local, a.Bits))
		}
	}
	return out
}

// owned — запись журнала владения. Формат общий с каналами и QoS: по нему
// интерфейсы убирает netos uninstall.
type owned struct {
	Name string `json:"name"`
}

func (s *Subsystem) ownedPath() string { return filepath.Join(s.StateDir, "owned-tunnels.json") }

func (s *Subsystem) readOwned() (map[string]bool, error) {
	data, err := os.ReadFile(s.ownedPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records []owned
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, fmt.Errorf("%s: %w", s.ownedPath(), err)
	}
	names := map[string]bool{}
	for _, record := range records {
		names[record.Name] = true
	}
	return names, nil
}

func (s *Subsystem) writeOwned(names ...string) error {
	records := []owned{}
	seen := map[string]bool{}
	for _, name := range names {
		if !seen[name] {
			seen[name] = true
			records = append(records, owned{name})
		}
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return system.WriteFileAtomic(s.ownedPath(), append(data, '\n'), 0o600)
}

func enabled(cfg *config.Config) []config.Tunnel {
	var out []config.Tunnel
	if cfg != nil {
		for _, t := range cfg.Tunnels {
			if t.Enabled {
				out = append(out, t)
			}
		}
	}
	return out
}

// snapshot читает все интерфейсы одной командой, сколько бы туннелей ни было.
func (s *Subsystem) snapshot(ctx context.Context) (map[string]link, error) {
	out, err := s.Runner.Run(ctx, "ip", "-d", "-j", "addr", "show")
	if err != nil {
		return nil, fmt.Errorf("чтение интерфейсов: %w", err)
	}
	var list []link
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil, fmt.Errorf("разбор интерфейсов: %w", err)
	}
	links := make(map[string]link, len(list))
	for _, l := range list {
		links[l.Name] = l
	}
	return links, nil
}

// mark направляет внешние пакеты туннеля в таблицу выбранного аплинка.
func mark(cfg *config.Config, t config.Tunnel) string {
	for _, wan := range cfg.WANs {
		if t.WAN != "" && wan.ID == t.WAN {
			return fmt.Sprintf("0x%x", multiwan.Mark(wan))
		}
	}
	return ""
}

const ttl = 255

// addCommand — аргументы ip, создающие интерфейс.
func addCommand(cfg *config.Config, t config.Tunnel) []string {
	args := []string{"link", "add", config.TunnelInterface(t), "type", t.Type, "remote", t.Remote, "ttl", strconv.Itoa(ttl)}
	if m := mark(cfg, t); m != "" {
		args = append(args, "fwmark", m)
	}
	return args
}

// matches сравнивает то, что нельзя менять у туннеля любого типа на ходу.
func matches(cfg *config.Config, t config.Tunnel, l link) bool {
	live := l.Info.Data
	return l.Info.Kind == t.Type && live.Remote == t.Remote && live.TTL == ttl && live.FwMark == mark(cfg, t)
}

func hasOnlyAddress(l link, address string) bool {
	live := l.ipv4()
	return len(live) == 1 && live[0] == address
}

func (s *Subsystem) Plan(old, new *config.Config) ([]apply.Action, error) {
	return s.PlanContext(context.Background(), old, new)
}

func (s *Subsystem) PlanContext(ctx context.Context, _, new *config.Config) ([]apply.Action, error) {
	wanted := enabled(new)
	journal, err := s.readOwned()
	if err != nil {
		return nil, err
	}
	if len(wanted) == 0 && len(journal) == 0 {
		return nil, nil
	}
	links, err := s.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	var actions []apply.Action
	for _, t := range wanted {
		name := config.TunnelInterface(t)
		detail := fmt.Sprintf("%s: %s до %s", t.Name, strings.ToUpper(t.Type), t.Remote)
		l, exists := links[name]
		delete(journal, name)
		switch {
		case !exists:
			// Новый туннель ничего не рвёт: маршруты и правила планируют свои подсистемы.
			actions = append(actions, apply.Action{Kind: "create", Target: name, Detail: detail, Confirmation: apply.ConfirmationSafe})
		case !matches(new, t, l) || !hasOnlyAddress(l, t.Address) || !l.up() || l.MTU != s.mtu(ctx, new, t, links):
			actions = append(actions, apply.Action{Kind: "update", Target: name, Detail: detail, Disruptive: true})
		}
	}
	for name := range journal {
		if _, exists := links[name]; exists {
			actions = append(actions, apply.Action{Kind: "delete", Target: name, Disruptive: true})
		}
	}
	return actions, nil
}

func (s *Subsystem) Apply(ctx context.Context, cfg *config.Config) error {
	wanted := enabled(cfg)
	journal, err := s.readOwned()
	if err != nil {
		return err
	}
	if len(wanted) == 0 && len(journal) == 0 {
		return nil
	}
	links, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	var names []string
	keep := map[string]bool{}
	for _, t := range wanted {
		name := config.TunnelInterface(t)
		if _, exists := links[name]; exists && !journal[name] {
			return fmt.Errorf("интерфейс %s уже существует и создан не netOS", name)
		}
		names = append(names, name)
		keep[name] = matches(cfg, t, links[name])
	}
	// Журнал опережает систему: после сбоя на полпути повтор и откат узнают
	// всё, что успели создать.
	all := append([]string(nil), names...)
	for name := range journal {
		all = append(all, name)
	}
	if err := s.writeOwned(all...); err != nil {
		return err
	}
	// Сначала удаляем: два туннеля одного типа к одному адресу ядро не держит,
	// и обмен адресами между туннелями иначе не прошёл бы.
	for name := range journal {
		if _, exists := links[name]; exists && !keep[name] {
			if _, err := s.Runner.Run(ctx, "ip", "link", "del", name); err != nil {
				return fmt.Errorf("удаление туннеля %s: %w", name, err)
			}
			delete(links, name)
		}
	}
	for _, t := range wanted {
		if err := s.ensure(ctx, cfg, t, links); err != nil {
			return fmt.Errorf("туннель %s: %w", t.Name, err)
		}
	}
	if len(names) == 0 {
		return os.Remove(s.ownedPath())
	}
	return s.writeOwned(names...)
}

func (s *Subsystem) ensure(ctx context.Context, cfg *config.Config, t config.Tunnel, links map[string]link) error {
	name := config.TunnelInterface(t)
	l, exists := links[name]
	if !exists {
		if _, err := s.Runner.Run(ctx, "ip", addCommand(cfg, t)...); err != nil {
			return err
		}
	}
	if mtu := s.mtu(ctx, cfg, t, links); l.MTU != mtu || !l.up() {
		if _, err := s.Runner.Run(ctx, "ip", "link", "set", name, "mtu", strconv.Itoa(mtu), "up"); err != nil {
			return err
		}
	}
	if hasOnlyAddress(l, t.Address) {
		return nil
	}
	for _, address := range l.ipv4() {
		if address != t.Address {
			if _, err := s.Runner.Run(ctx, "ip", "-4", "addr", "del", address, "dev", name); err != nil {
				return err
			}
		}
	}
	_, err := s.Runner.Run(ctx, "ip", "-4", "addr", "replace", t.Address, "dev", name)
	return err
}

// mtu — размер пакета, который помещается в аплинк вместе с обёрткой. Ядро
// считает его само, но только при создании интерфейса, когда PPPoE ещё может
// быть не поднят.
func (s *Subsystem) mtu(ctx context.Context, cfg *config.Config, t config.Tunnel, links map[string]link) int {
	if t.MTU != 0 {
		return t.MTU
	}
	args := []string{"-4", "-j", "route", "get", t.Remote}
	if m := mark(cfg, t); m != "" {
		args = append(args, "mark", m)
	}
	underlay := 1500
	if out, err := s.Runner.Run(ctx, "ip", args...); err == nil {
		var routes []struct {
			Dev string `json:"dev"`
		}
		if json.Unmarshal([]byte(out), &routes) == nil && len(routes) == 1 {
			if l := links[routes[0].Dev]; l.MTU >= 576 && l.Name != config.TunnelInterface(t) && l.MTU < underlay {
				underlay = l.MTU
			}
		}
	}
	return underlay - t.Overhead()
}

// MTU finishes automatic tunnel sizes once every route is in place: the tunnel
// is created before the static route that may lead to its remote side.
type MTU struct{ S *Subsystem }

func (MTU) Name() string                                     { return "tunnel-mtu" }
func (MTU) Plan(_, _ *config.Config) ([]apply.Action, error) { return nil, nil } // reported by ip-tunnels
func (MTU) Health(context.Context, *config.Config) error     { return nil }
func (m MTU) Apply(ctx context.Context, cfg *config.Config) error {
	var links map[string]link
	for _, t := range enabled(cfg) {
		if t.MTU != 0 {
			continue
		}
		if links == nil {
			var err error
			if links, err = m.S.snapshot(ctx); err != nil {
				return err
			}
		}
		name := config.TunnelInterface(t)
		if mtu := m.S.mtu(ctx, cfg, t, links); links[name].MTU != mtu {
			if _, err := m.S.Runner.Run(ctx, "ip", "link", "set", name, "mtu", strconv.Itoa(mtu)); err != nil {
				return fmt.Errorf("туннель %s: %w", t.Name, err)
			}
		}
	}
	return nil
}

func (s *Subsystem) Health(ctx context.Context, cfg *config.Config) error {
	wanted := enabled(cfg)
	if len(wanted) == 0 {
		return nil
	}
	links, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	for _, t := range wanted {
		l, exists := links[config.TunnelInterface(t)]
		// An automatic MTU follows the uplink, which may reconnect at any moment:
		// that is a reason to plan an update, not to roll the configuration back.
		if !exists || !matches(cfg, t, l) || !l.up() || !hasOnlyAddress(l, t.Address) || t.MTU != 0 && t.MTU != l.MTU {
			return fmt.Errorf("туннель %s (%s) не соответствует конфигурации", t.Name, config.TunnelInterface(t))
		}
	}
	return nil
}

// Render показывает команды, которыми netOS создаёт туннели.
func Render(cfg *config.Config) (string, error) {
	var b strings.Builder
	for _, t := range enabled(cfg) {
		name := config.TunnelInterface(t)
		mtu := "по аплинку"
		if t.MTU != 0 {
			mtu = strconv.Itoa(t.MTU)
		}
		fmt.Fprintf(&b, "# --- %s ---\nip %s\nip link set %s up  # MTU: %s\nip addr add %s dev %s\n",
			t.Name, strings.Join(addCommand(cfg, t), " "), name, mtu, t.Address, name)
	}
	return b.String(), nil
}
