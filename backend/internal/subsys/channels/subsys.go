// Package channels поднимает исходящие VPN-каналы и их таблицы маршрутизации.
package channels

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	goruntime "runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

const (
	tableBase    = 1000
	markBase     = 0x1000
	priorityBase = 10000
)

type ownedChannel struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
	Type  string `json:"type,omitempty"`
	Unit  string `json:"unit,omitempty"`
}

type channelFileSnapshot struct {
	path    string
	existed bool
	data    []byte
	mode    os.FileMode
}

type removedChannelSnapshot struct {
	owned     ownedChannel
	files     []channelFileSnapshot
	addresses string
	link      string
}

func captureChannelFiles(paths ...string) ([]channelFileSnapshot, error) {
	snapshots := make([]channelFileSnapshot, 0, len(paths))
	for _, path := range paths {
		snapshot := channelFileSnapshot{path: path}
		info, err := os.Stat(path)
		if os.IsNotExist(err) {
			snapshots = append(snapshots, snapshot)
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("артефакт канала %s не является обычным файлом", path)
		}
		snapshot.existed = true
		snapshot.mode = info.Mode().Perm()
		snapshot.data, err = os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, nil
}

func restoreChannelFiles(snapshots []channelFileSnapshot) error {
	for _, snapshot := range snapshots {
		if !snapshot.existed {
			if err := os.Remove(snapshot.path); err != nil && !os.IsNotExist(err) {
				return err
			}
			continue
		}
		if err := system.WriteFileAtomic(snapshot.path, snapshot.data, snapshot.mode); err != nil {
			return err
		}
	}
	return nil
}

func (s *Subsystem) captureRemovedChannel(ctx context.Context, owned ownedChannel) (removedChannelSnapshot, error) {
	snapshot := removedChannelSnapshot{owned: owned}
	var paths []string
	switch owned.Type {
	case "wireguard-peer":
		return snapshot, nil
	case "openconnect":
		conf, password, script, unit := s.openConnectPaths(config.Channel{Index: owned.Index})
		paths = []string{conf, password, script, unit, openConnectCertificatePath(script)}
	case "xray":
		conf, unit := s.xrayPaths(config.Channel{Index: owned.Index})
		paths = []string{conf, unit}
	case "l2tp":
		conf, ppp, unit := s.l2tpPaths(config.Channel{Index: owned.Index})
		ic, id, iu := s.l2tpIPsecPaths(config.Channel{Index: owned.Index})
		paths = []string{conf, ppp, unit, ic, id, iu, s.l2tpIPsecGuardPath(config.Channel{Index: owned.Index}), s.l2tpServerPath(config.Channel{Index: owned.Index})}
	case "ikev2":
		p := s.ikev2Paths(config.Channel{Index: owned.Index})
		paths = []string{p.conf, p.daemon, p.ca, p.unit, filepath.Join(p.root, "dns-update")}
	default:
		paths = []string{filepath.Join(s.StateDir, owned.Name+".conf")}
		snapshot.addresses, _ = s.Runner.Run(ctx, "ip", "-o", "-4", "addr", "show", "dev", owned.Name)
		snapshot.link, _ = s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", owned.Name)
	}
	var err error
	snapshot.files, err = captureChannelFiles(paths...)
	return snapshot, err
}

func (s *Subsystem) restoreRemovedChannels(snapshots []removedChannelSnapshot) error {
	ctx := context.Background()
	for i := len(snapshots) - 1; i >= 0; i-- {
		snapshot := snapshots[i]
		if snapshot.owned.Type == "ikev2" {
			p := s.ikev2Paths(config.Channel{Index: snapshot.owned.Index})
			if err := os.MkdirAll(filepath.Dir(p.ca), 0o700); err != nil {
				return err
			}
		}
		if snapshot.owned.Type == "l2tp" {
			for _, file := range snapshot.files {
				if strings.HasSuffix(file.path, "-daemon.conf") && file.existed {
					if err := s.l2tpIPsecGuard(ctx, config.Channel{Index: snapshot.owned.Index}, true); err != nil {
						return err
					}
				}
			}
		}
		if err := restoreChannelFiles(snapshot.files); err != nil {
			return err
		}
		owned := snapshot.owned
		ch := config.Channel{Index: owned.Index, Type: owned.Type}
		switch owned.Type {
		case "wireguard-peer": // shared server interface is never owned by this channel
		case "openconnect", "xray", "l2tp", "ikev2":
			if owned.Type == "ikev2" {
				if _, err := s.ensureIKEv2ClientInterface(ctx, ch, true); err != nil {
					return err
				}
			}
			unit := owned.Unit
			if unit == "" && owned.Type == "openconnect" {
				unit = openConnectUnitName(ch)
			} else if unit == "" && owned.Type == "l2tp" {
				unit = l2tpUnitName(ch)
			} else if unit == "" && owned.Type == "ikev2" {
				unit = ikev2UnitName(ch)
			} else if unit == "" {
				unit = xrayUnitName(ch)
			}
			_, _ = s.Runner.Run(ctx, "systemctl", "daemon-reload")
			if err := s.ensureUnitEnabled(ctx, unit); err != nil {
				return err
			}
			if _, err := s.Runner.Run(ctx, "systemctl", "restart", unit); err != nil {
				return err
			}
			deadline := time.Now().Add(20 * time.Second)
			for !s.linkExists(owned.Name) && time.Now().Before(deadline) {
				time.Sleep(250 * time.Millisecond)
			}
			if !s.linkExists(owned.Name) {
				return fmt.Errorf("служба %s не восстановила интерфейс %s", unit, owned.Name)
			}
		default:
			linkType, tool := wireGuardKind(owned.Type == "amneziawg")
			if !s.linkExists(owned.Name) {
				if _, err := s.Runner.Run(ctx, "ip", "link", "add", "name", owned.Name, "type", linkType); err != nil {
					return err
				}
			}
			conf := filepath.Join(s.StateDir, owned.Name+".conf")
			if err := system.EnsureWireGuardAppArmor(ctx, s.AppArmorDir, s.AppArmorProfiles, s.StateDir, s.Runner.Run); err != nil {
				return err
			}
			if _, err := s.Runner.Run(ctx, tool, "syncconf", owned.Name, conf); err != nil {
				return err
			}
			addresses := inetAddresses(snapshot.addresses)
			if len(addresses) > 0 {
				_, _ = s.Runner.Run(ctx, "ip", "-4", "addr", "flush", "dev", owned.Name)
				for _, address := range addresses {
					_, _ = s.Runner.Run(ctx, "ip", "-4", "addr", "add", address, "dev", owned.Name)
				}
			}
			if mtu := linkMTU(snapshot.link); mtu != "" {
				_, _ = s.Runner.Run(ctx, "ip", "link", "set", "dev", owned.Name, "mtu", mtu, "up")
			}
		}
		if err := s.ensureRoutes(ctx, ch, owned.Name); err != nil {
			return err
		}
		if err := s.ensureRule(ctx, ch); err != nil {
			return err
		}
	}
	return nil
}

type Subsystem struct {
	// Notify reports a channel becoming unavailable or available again; optional.
	Notify           func(up bool, name, detail string)
	Runner           system.Runner
	StateDir         string
	RTTablesPath     string
	SysClassNet      string
	ProcSysNet       string
	UnitDir          string
	AppArmorDir      string
	AppArmorProfiles string
	Logger           Logger
	Probe            func(context.Context, config.Channel, string) bool

	mu          sync.Mutex
	probeMu     sync.RWMutex
	probeDown   map[string]bool
	states      map[string]*channelState
	pendingUDP  map[string]bool
	ipsecCheck  map[string]time.Time // next allowed followL2TPRoute check
	pausedUntil time.Time
}

type Logger interface {
	Infof(string, ...any)
	Warnf(string, ...any)
}

func New(r system.Runner, stateDir string, loggers ...Logger) *Subsystem {
	s := &Subsystem{
		Runner:           r,
		StateDir:         stateDir,
		RTTablesPath:     "/etc/iproute2/rt_tables.d/netos-channels.conf",
		SysClassNet:      "/sys/class/net",
		ProcSysNet:       "/proc/sys/net",
		UnitDir:          "/etc/systemd/system",
		AppArmorDir:      "/etc/apparmor.d",
		AppArmorProfiles: "/sys/kernel/security/apparmor/profiles",
		states:           map[string]*channelState{},
		ipsecCheck:       map[string]time.Time{},
	}
	if len(loggers) > 0 {
		s.Logger = loggers[0]
	}
	s.Probe = s.probe
	return s
}

func (s *Subsystem) Name() string { return "channels" }

func ownedType(ch config.Channel) string {
	if ch.WireGuardPeer != nil {
		return "wireguard-peer"
	}
	// The owned record keeps the link kind: rollback must recreate an
	// AmneziaWG interface as such, and switching kinds replaces the link.
	if ch.IsAmneziaWG() {
		return "amneziawg"
	}
	return ch.Type
}

// wireGuardKind returns the link type and the userspace tool of a WireGuard
// channel. AmneziaWG has its own module and tool; everything else is shared.
func wireGuardKind(amnezia bool) (linkType, tool string) {
	if amnezia {
		return "amneziawg", "awg"
	}
	return "wireguard", "wg"
}

func InterfaceName(ch config.Channel) string {
	if ch.WireGuardPeer != nil {
		return fmt.Sprintf("wg-srv%d", ch.WireGuardPeer.ServerIndex)
	}
	switch ch.Type {
	case "wireguard":
		return fmt.Sprintf("wg-ch%d", ch.Index)
	case "openconnect", "xray":
		return fmt.Sprintf("tun-ch%d", ch.Index)
	case "l2tp":
		return fmt.Sprintf("ppp-ch%d", ch.Index)
	case "ikev2":
		return fmt.Sprintf("xfrm-ch%d", ch.Index)
	}
	return fmt.Sprintf("ch%d", ch.Index)
}
func TableNumber(ch config.Channel) int { return tableBase + ch.Index }
func Mark(ch config.Channel) int        { return markBase + ch.Index }
func Priority(ch config.Channel) int    { return priorityBase + ch.Index }

func enabledChannels(cfg *config.Config) []config.Channel {
	var out []config.Channel
	for _, ch := range cfg.Channels {
		if ch.Enabled && (ch.Type == "wireguard" || ch.Type == "openconnect" || ch.Type == "xray" || ch.Type == "l2tp" || ch.Type == "ikev2") {
			out = append(out, ch)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

func (s *Subsystem) Plan(old, new *config.Config) ([]apply.Action, error) {
	return s.PlanContext(context.Background(), old, new)
}

func (s *Subsystem) PlanContext(ctx context.Context, old, new *config.Config) ([]apply.Action, error) {
	wanted := enabledChannels(new)
	if old == nil {
		var actions []apply.Action
		for _, ch := range wanted {
			actions = append(actions, apply.Action{
				Kind: "create", Target: ch.Name, Detail: InterfaceName(ch), Disruptive: true,
			})
		}
		return actions, nil
	}
	previous := map[string]config.Channel{}
	for _, ch := range enabledChannels(old) {
		previous[ch.ID] = ch
	}
	var actions []apply.Action
	var healthChecked, oldHealthy bool
	for _, ch := range wanted {
		before, ok := previous[ch.ID]
		// Transit permission changes the firewall only. Health still detects channel drift.
		before.AcceptInbound = ch.AcceptInbound
		delete(previous, ch.ID)
		if !ok {
			actions = append(actions, apply.Action{Kind: "create", Target: ch.Name, Detail: InterfaceName(ch), Disruptive: true})
		} else if !reflect.DeepEqual(before, ch) {
			action := apply.Action{Kind: "update", Target: ch.Name, Detail: InterfaceName(ch), Disruptive: true}
			comparison := before
			comparison.Name = ch.Name
			if (ch.Type == "xray" || ch.Type == "wireguard" || ch.Type == "l2tp" || ((ch.Type == "openconnect" || ch.Type == "ikev2") && old.IPv6.Mode == new.IPv6.Mode)) && reflect.DeepEqual(comparison, ch) {
				if !healthChecked {
					oldHealthy = s.Health(ctx, old) == nil
					healthChecked = true
				}
				if oldHealthy {
					action.Disruptive = false
					action.Confirmation = apply.ConfirmationSafe
				}
			}
			actions = append(actions, action)
		}
	}
	for _, ch := range previous {
		actions = append(actions, apply.Action{Kind: "delete", Target: ch.Name, Detail: InterfaceName(ch), Disruptive: true})
	}
	if len(actions) == 0 {
		if err := s.Health(ctx, new); err != nil {
			actions = append(actions, apply.Action{Kind: "update", Target: "channels", Detail: err.Error(), Disruptive: true})
		}
	}
	return actions, nil
}

func (s *Subsystem) Apply(ctx context.Context, cfg *config.Config) (retErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishProbeStatus()
	wanted := enabledChannels(cfg)
	if err := preflightChannels(wanted); err != nil {
		return err
	}
	owned, err := s.readOwned()
	if err != nil {
		return err
	}
	hasIKE, hadIKE := false, false
	for _, ch := range wanted {
		hasIKE = hasIKE || ch.Type == "ikev2" || ch.UsesL2TPIPsec()
	}
	for _, ch := range owned {
		hadIKE = hadIKE || ch.Type == "ikev2"
		if ch.Type == "l2tp" {
			_, daemon, _ := s.l2tpIPsecPaths(config.Channel{Index: ch.Index})
			if _, err := os.Stat(daemon); err == nil {
				hadIKE = true
			}
		}
	}
	if hasIKE {
		defer func() {
			if retErr != nil && !hadIKE {
				if err := RemoveIKEv2ChannelAppArmor(context.Background(), s.AppArmorDir, s.AppArmorProfiles, s.Runner.Run); err != nil {
					retErr = fmt.Errorf("%v; очистка AppArmor: %w", retErr, err)
				}
			}
		}()
		if err := syncChannelArmor(ctx, s.AppArmorDir, s.AppArmorProfiles, s.StateDir, true, s.Runner.Run); err != nil {
			return err
		}
	}
	tableSnapshot, err := captureChannelFiles(s.RTTablesPath)
	if err != nil {
		return err
	}
	wantedOwned := map[string]ownedChannel{}
	for _, ch := range wanted {
		name := InterfaceName(ch)
		unit := ""
		if ch.Type == "openconnect" {
			unit = openConnectUnitName(ch)
		} else if ch.Type == "xray" {
			unit = xrayUnitName(ch)
		} else if ch.Type == "l2tp" {
			unit = l2tpUnitName(ch)
		} else if ch.Type == "ikev2" {
			unit = ikev2UnitName(ch)
		}
		wantedOwned[name] = ownedChannel{Name: name, Index: ch.Index, Type: ownedType(ch), Unit: unit}
	}
	retained := map[string]bool{}
	var removed []removedChannelSnapshot
	rollbackRemoved := func(cause error) error {
		var rollbackErrors []string
		if err := restoreChannelFiles(tableSnapshot); err != nil {
			rollbackErrors = append(rollbackErrors, "каталог таблиц: "+err.Error())
		}
		if len(removed) > 0 {
			if err := s.restoreRemovedChannels(removed); err != nil {
				rollbackErrors = append(rollbackErrors, "ранее удалённые каналы: "+err.Error())
			}
		}
		if len(rollbackErrors) > 0 {
			return fmt.Errorf("%v; восстановление Apply: %s", cause, strings.Join(rollbackErrors, "; "))
		}
		return cause
	}
	for _, previous := range owned {
		expected, exists := wantedOwned[previous.Name]
		if exists && previous.Index == expected.Index && previous.Type == expected.Type && previous.Unit == expected.Unit {
			retained[previous.Name] = true
			continue
		}
		snapshot, err := s.captureRemovedChannel(ctx, previous)
		if err != nil {
			return rollbackRemoved(err)
		}
		removed = append(removed, snapshot)
		if err := s.removeChannel(ctx, previous); err != nil {
			return rollbackRemoved(fmt.Errorf("удаление старого канала %s: %w", previous.Name, err))
		}
	}

	if err := s.writeTables(wanted); err != nil {
		return rollbackRemoved(err)
	}
	var nextOwned []ownedChannel
	var created []ownedChannel
	var failures []error
	for _, ch := range wanted {
		name := InterfaceName(ch)
		var createdNow bool
		var unit string
		switch ch.Type {
		case "wireguard":
			if ch.WireGuardPeer != nil {
				_, err = s.Runner.Run(ctx, "ip", "-4", "route", "replace", "blackhole", "default", "metric", "1000", "table", fmt.Sprint(TableNumber(ch)), "proto", fmt.Sprint(config.RouteProto))
				if err == nil {
					err = s.ensureRule(ctx, ch)
				}
				createdNow = !retained[name]
			} else {
				createdNow, err = s.applyWireGuard(ctx, ch, retained[name], cfg.IPv6.Mode == "off")
			}
		case "openconnect":
			unit = openConnectUnitName(ch)
			createdNow, err = s.applyOpenConnect(ctx, ch, retained[name], cfg.IPv6.Mode == "off")
		case "xray":
			unit = xrayUnitName(ch)
			createdNow, err = s.applyXray(ctx, ch, retained[name], cfg.IPv6.Mode == "off")
		case "l2tp":
			unit = l2tpUnitName(ch)
			createdNow, err = s.applyL2TP(ctx, ch, retained[name], cfg.IPv6.Mode == "off")
		case "ikev2":
			unit = ikev2UnitName(ch)
			createdNow, err = s.applyIKEv2(ctx, ch, retained[name], cfg.IPv6.Mode == "off")
		}
		if err != nil && apply.Tolerable(apply.ForLink(ctx, apply.ChannelKey(ch.ID))) {
			// Сломанный канал не должен оставить остальные без туннеля, а
			// собственный трафик — без kill-switch.
			failures = append(failures, fmt.Errorf("канал %s: %w", ch.Name, err), s.holdChannel(ctx, ch, false))
			if retained[name] {
				nextOwned = append(nextOwned, ownedChannel{Name: name, Index: ch.Index, Type: ownedType(ch), Unit: unit})
			}
			continue
		}
		if err != nil {
			for _, provisional := range created {
				_ = s.removeChannel(ctx, provisional)
			}
			return rollbackRemoved(fmt.Errorf("канал %s: %w", ch.Name, err))
		}
		if createdNow {
			created = append(created, ownedChannel{Name: name, Index: ch.Index, Type: ownedType(ch), Unit: unit})
		}
		nextOwned = append(nextOwned, ownedChannel{Name: name, Index: ch.Index, Type: ownedType(ch), Unit: unit})
	}
	if err := s.writeOwned(nextOwned); err != nil {
		for _, provisional := range created {
			_ = s.removeChannel(ctx, provisional)
		}
		return rollbackRemoved(err)
	}
	s.states = map[string]*channelState{}
	clear(s.ipsecCheck)
	s.pausedUntil = time.Now().Add(15 * time.Second)
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if !hasIKE && hadIKE {
		return RemoveIKEv2ChannelAppArmor(ctx, s.AppArmorDir, s.AppArmorProfiles, s.Runner.Run)
	}
	return nil
}

func preflightChannels(channels []config.Channel) error {
	for _, ch := range channels {
		if ch.WireGuardPeer != nil {
			continue
		}
		var err error
		switch ch.Type {
		case "wireguard":
			_, err = RenderWireGuard(ch)
		case "openconnect":
			_, err = ch.OpenConnectConfig()
		case "xray":
			_, err = RenderXray(ch)
		case "l2tp":
			_, err = ch.L2TPConfig()
		case "ikev2":
			_, err = ch.IKEv2Config()
		}
		if err != nil {
			return fmt.Errorf("канал %s: %w", ch.Name, err)
		}
	}
	return nil
}

func RenderWireGuard(ch config.Channel) (string, error) {
	wg, err := ch.WireGuardConfig()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# Сгенерировано netOS. Файл содержит секреты; права 0600.")
	fmt.Fprintln(&b, "[Interface]")
	fmt.Fprintf(&b, "PrivateKey = %s\n", wg.PrivateKey)
	if wg.AmneziaWG != nil {
		b.WriteString(wg.AmneziaWG.NativeLines())
	}
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "[Peer]")
	fmt.Fprintf(&b, "PublicKey = %s\n", wg.PeerPublicKey)
	// Пустое значение пишем явно нулевым ключом, а не пропуском строки:
	// wg syncconf меняет только то, что в файле названо, а отсутствующий
	// параметр оставляет в ядре как есть. Очищенный в панели ключ продолжал
	// действовать на живом интерфейсе.
	fmt.Fprintf(&b, "PresharedKey = %s\n", presharedKeyOrZero(wg.PresharedKey))
	fmt.Fprintf(&b, "Endpoint = %s\n", wg.Endpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(wg.AllowedIPs, ", "))
	// Ноль означает «периодических пакетов нет», и сказать это надо вслух: без
	// строки прежнее значение keepalive оставалось в ядре навсегда.
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", max(wg.PersistentKeepalive, 0))
	return b.String(), nil
}

// zeroWireGuardKey — 32 нулевых байта в base64. Для WireGuard такой общий ключ
// равнозначен его отсутствию, и это единственный способ снять уже заданный:
// строки «PresharedKey =» без значения формат не допускает.
const zeroWireGuardKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func presharedKeyOrZero(key string) string {
	if key == "" {
		return zeroWireGuardKey
	}
	return key
}

func (s *Subsystem) applyWireGuard(ctx context.Context, ch config.Channel, wasOwned, disableIPv6 bool) (created bool, retErr error) {
	name := InterfaceName(ch)
	existedBefore := s.linkExists(InterfaceName(ch))
	confPath := filepath.Join(s.StateDir, name+".conf")
	snapshots, err := captureChannelFiles(confPath)
	if err != nil {
		return false, err
	}
	oldAddresses, _ := s.Runner.Run(ctx, "ip", "-o", "-4", "addr", "show", "dev", name)
	oldLink, _ := s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", name)
	retErr = s.applyWireGuardInner(ctx, ch, wasOwned, disableIPv6)
	created = !existedBefore && s.linkExists(name)
	if retErr == nil {
		return created, nil
	}
	rollbackCtx := context.Background()
	if !wasOwned {
		if !existedBefore {
			_ = s.removeChannel(rollbackCtx, ownedChannel{Name: name, Index: ch.Index})
			_ = os.Remove(confPath)
		}
		return false, retErr
	}
	previousObfuscation := ""
	if len(snapshots) > 0 && snapshots[0].existed {
		previousObfuscation = config.AmneziaWGConfLines(string(snapshots[0].data))
	}
	previousAmnezia := previousObfuscation != ""
	resetObfuscation := false
	if previousAmnezia {
		current, err := os.ReadFile(confPath)
		resetObfuscation = err != nil || config.AmneziaWGConfLines(string(current)) != previousObfuscation
	}
	linkType, tool := wireGuardKind(previousAmnezia)
	if s.linkExists(name) && (resetObfuscation || s.linkKind(rollbackCtx, name) != linkType) {
		// Missing AWG parameters survive syncconf. Clear them before restoring
		// the old file; if deletion fails, keep the changed file so a retry
		// still detects the difference instead of accepting stale kernel state.
		if _, err := s.Runner.Run(rollbackCtx, "ip", "link", "delete", name); err != nil {
			return false, fmt.Errorf("%v; rollback WireGuard delete: %w", retErr, err)
		}
	}
	if err := restoreChannelFiles(snapshots); err != nil {
		return false, fmt.Errorf("%v; rollback WireGuard: %w", retErr, err)
	}
	if !s.linkExists(name) {
		if _, err := s.Runner.Run(rollbackCtx, "ip", "link", "add", "name", name, "type", linkType); err != nil {
			return false, fmt.Errorf("%v; rollback WireGuard interface: %w", retErr, err)
		}
	}
	if len(snapshots) > 0 && snapshots[0].existed {
		if err := s.syncWireGuard(rollbackCtx, tool, name, confPath); err != nil {
			return false, fmt.Errorf("%v; rollback WireGuard config: %w", retErr, err)
		}
	}
	var restoreErrors []error
	addresses := inetAddresses(oldAddresses)
	if len(addresses) > 0 {
		if _, err := s.Runner.Run(rollbackCtx, "ip", "-4", "addr", "flush", "dev", name); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("очистка адресов: %w", err))
		}
		for _, address := range addresses {
			if _, err := s.Runner.Run(rollbackCtx, "ip", "-4", "addr", "add", address, "dev", name); err != nil {
				restoreErrors = append(restoreErrors, fmt.Errorf("возврат адреса %s: %w", address, err))
			}
		}
	}
	if mtu := linkMTU(oldLink); mtu != "" {
		if _, err := s.Runner.Run(rollbackCtx, "ip", "link", "set", "dev", name, "mtu", mtu, "up"); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("возврат MTU %s и поднятие интерфейса: %w", mtu, err))
		}
	}
	if err := s.ensureRoutes(rollbackCtx, ch, name); err != nil {
		restoreErrors = append(restoreErrors, err)
	}
	if err := s.ensureRule(rollbackCtx, ch); err != nil {
		restoreErrors = append(restoreErrors, err)
	}
	if err := errors.Join(restoreErrors...); err != nil {
		return false, fmt.Errorf("%w; неполный откат WireGuard %s: %w", retErr, name, err)
	}
	return false, retErr
}

func inetAddresses(output string) []string {
	var addresses []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "inet" {
				addresses = append(addresses, fields[i+1])
			}
		}
	}
	return addresses
}

func linkMTU(output string) string {
	fields := strings.Fields(output)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "mtu" {
			return fields[i+1]
		}
	}
	return ""
}

func (s *Subsystem) applyWireGuardInner(ctx context.Context, ch config.Channel, wasOwned, disableIPv6 bool) error {
	name := InterfaceName(ch)
	wg, err := ch.WireGuardConfig()
	if err != nil {
		return err
	}
	conf, err := RenderWireGuard(ch)
	if err != nil {
		return err
	}
	linkType, tool := wireGuardKind(wg.AmneziaWG != nil)
	exists := s.linkExists(name)
	if exists && !wasOwned {
		return fmt.Errorf("интерфейс %s уже существует и не принадлежит netOS", name)
	}
	confPath := filepath.Join(s.StateDir, name+".conf")
	if exists {
		if _, err := s.Runner.Run(ctx, tool, "show", name); err != nil {
			if _, delErr := s.Runner.Run(ctx, "ip", "link", "delete", name); delErr != nil {
				return fmt.Errorf("чужой тип интерфейса %s: %w", name, delErr)
			}
			exists = false
		} else if wg.AmneziaWG != nil {
			// syncconf leaves parameters absent from the file in the kernel, so
			// a removed signature would keep being sent. Changed obfuscation
			// recreates the link; unchanged settings keep the tunnel up.
			previous, _ := os.ReadFile(confPath)
			if config.AmneziaWGConfLines(string(previous)) != config.AmneziaWGConfLines(conf) {
				if _, err := s.Runner.Run(ctx, "ip", "link", "delete", name); err != nil {
					return fmt.Errorf("пересоздание интерфейса %s: %w", name, err)
				}
				exists = false
			}
		}
	}
	if err := writeFileIfChanged(confPath, []byte(conf), 0o600); err != nil {
		return fmt.Errorf("сохранение конфигурации: %w", err)
	}
	if !exists {
		if _, err := s.Runner.Run(ctx, "ip", "link", "add", "name", name, "type", linkType); err != nil {
			return fmt.Errorf("создание интерфейса: %w", err)
		}
	}
	// Без имени сервера интерфейс остаётся без пира и ничего не пропускает.
	linkCtx := apply.ForLink(ctx, apply.ChannelKey(ch.ID))
	resolved := true
	if apply.Tolerable(linkCtx) {
		err := waitEndpoint(linkCtx, ch, wg.Endpoint)
		resolved = !apply.Tolerate(linkCtx, err)
	}
	if resolved {
		if err := s.syncWireGuard(ctx, tool, name, confPath); err != nil {
			return fmt.Errorf("настройка WireGuard: %w", err)
		}
	}
	if err := s.ensureAddress(ctx, name, wg.Address); err != nil {
		return err
	}
	mtu := wg.MTU
	if mtu == 0 {
		mtu = 1420
	}
	if _, err := s.Runner.Run(ctx, "ip", "link", "set", "dev", name, "mtu", fmt.Sprint(mtu), "up"); err != nil {
		return fmt.Errorf("поднятие интерфейса: %w", err)
	}
	if disableIPv6 {
		if err := s.suppressIPv6(name); err != nil {
			return err
		}
	}
	if err := s.ensureRoutes(ctx, ch, name); err != nil {
		return err
	}
	return s.ensureRule(ctx, ch)
}

func (s *Subsystem) ensureAddress(ctx context.Context, name, address string) error {
	out, _ := s.Runner.Run(ctx, "ip", "-o", "-4", "addr", "show", "dev", name)
	fields := strings.Fields(out)
	count := 0
	for _, field := range fields {
		if field == address {
			count++
		}
	}
	if count == 1 && strings.Count(out, " inet ") == 1 {
		return nil
	}
	if _, err := s.Runner.Run(ctx, "ip", "-4", "addr", "flush", "dev", name); err != nil {
		return fmt.Errorf("очистка адресов: %w", err)
	}
	if _, err := s.Runner.Run(ctx, "ip", "-4", "addr", "add", address, "dev", name); err != nil {
		return fmt.Errorf("назначение адреса: %w", err)
	}
	return nil
}

func (s *Subsystem) ensureRoutes(ctx context.Context, ch config.Channel, name string) error {
	table := fmt.Sprint(TableNumber(ch))
	var normal, blackhole bool
	reader, native := s.Runner.(interface {
		ChannelRouteState(context.Context, int, string) (bool, bool, error)
	})
	var readErr error
	if native {
		normal, blackhole, readErr = reader.ChannelRouteState(ctx, TableNumber(ch), name)
	}
	if !native || readErr != nil {
		// Preserve the command path on unsupported systems or a failed dump.
		out, _ := s.Runner.Run(ctx, "ip", "-4", "route", "show", "table", table)
		normal, blackhole = hasDefaultRoute(out, name), hasBlackholeDefault(out)
	}
	if !normal {
		if err := s.replaceChannelDefaultWhenReady(ctx, name, table); err != nil {
			return fmt.Errorf("маршрут канала: %w", err)
		}
	}
	if !blackhole {
		if _, err := s.Runner.Run(ctx, "ip", "-4", "route", "replace", "blackhole", "default",
			"metric", "1000", "table", table, "proto", fmt.Sprint(config.RouteProto)); err != nil {
			return fmt.Errorf("kill-switch канала: %w", err)
		}
	}
	return nil
}

func (s *Subsystem) replaceChannelDefaultWhenReady(ctx context.Context, name, table string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := s.Runner.Run(ctx, "ip", "-4", "route", "replace", "default", "dev", name,
			"metric", "100", "table", table, "proto", fmt.Sprint(config.RouteProto))
		if err == nil {
			return nil
		}
		if !strings.Contains(err.Error(), "Device for nexthop is not up") || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func hasDefaultRoute(out, name string) bool {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "dev" && fields[i+1] == name {
				return true
			}
		}
	}
	return false
}

func hasBlackholeDefault(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "blackhole" && fields[1] == "default" {
			return true
		}
	}
	return false
}

func (s *Subsystem) ensureRule(ctx context.Context, ch config.Channel) error {
	return s.ensureRuleTable(ctx, ch, TableNumber(ch))
}

func (s *Subsystem) ensureRuleTable(ctx context.Context, ch config.Channel, lookup int) error {
	priority := fmt.Sprint(Priority(ch))
	table := fmt.Sprint(lookup)
	mark := fmt.Sprintf("0x%x", Mark(ch))
	tableName := "netos-ch" + fmt.Sprint(lookup-tableBase)
	out, err := s.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return fmt.Errorf("чтение правил: %w", err)
	}
	for _, line := range strings.Split(out, "\n") {
		if hasChannelRuleLine(line, priority, mark, table, tableName) {
			return s.refreshChannelUDP(ctx, ch, false)
		}
	}
	if hasRulePriority(out, priority) {
		if _, err := s.Runner.Run(ctx, "ip", "-4", "rule", "del", "priority", priority); err != nil {
			return fmt.Errorf("удаление старого правила канала: %w", err)
		}
	}
	if _, err := s.Runner.Run(ctx, "ip", "-4", "rule", "add", "fwmark", mark,
		"priority", priority, "lookup", table); err != nil {
		return fmt.Errorf("правило канала: %w", err)
	}
	return s.refreshChannelUDP(ctx, ch, true)
}

func hasRulePriority(out, priority string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), priority+":") {
			return true
		}
	}
	return false
}

func hasChannelRuleLine(line, priority, mark, table, tableName string) bool {
	if !strings.HasPrefix(strings.TrimSpace(line), priority+":") {
		return false
	}
	fields := strings.Fields(line)
	foundMark, foundTable := false, false
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "fwmark":
			foundMark = fields[i+1] == mark
		case "lookup", "table":
			foundTable = fields[i+1] == table || fields[i+1] == tableName
		}
	}
	return foundMark && foundTable
}

func (s *Subsystem) suppressIPv6(name string) error {
	path := filepath.Join(s.ProcSysNet, "ipv6", "conf", name, "disable_ipv6")
	if err := os.WriteFile(path, []byte("1"), 0o644); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("подавление IPv6 на %s: %w", name, err)
	}
	return nil
}

func (s *Subsystem) Health(ctx context.Context, cfg *config.Config) error {
	channels := enabledChannels(cfg)
	var expectedOwned []ownedChannel
	for _, ch := range channels {
		unit := ""
		if ch.Type == "openconnect" {
			unit = openConnectUnitName(ch)
		} else if ch.Type == "xray" {
			unit = xrayUnitName(ch)
		} else if ch.Type == "l2tp" {
			unit = l2tpUnitName(ch)
		} else if ch.Type == "ikev2" {
			unit = ikev2UnitName(ch)
		}
		expectedOwned = append(expectedOwned, ownedChannel{Name: InterfaceName(ch), Index: ch.Index, Type: ownedType(ch), Unit: unit})
	}
	owned, err := s.readOwned()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(owned, expectedOwned) {
		return fmt.Errorf("список owned-каналов расходится с конфигурацией")
	}
	if err := healthyChannelFile(s.RTTablesPath, renderTables(channels), 0o644); err != nil {
		return err
	}
	if len(channels) == 0 {
		return nil
	}
	rules, err := s.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	rulesByPriority := make(map[string][]string, len(channels))
	for line := range strings.SplitSeq(rules, "\n") {
		if priority, _, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			rulesByPriority[priority] = append(rulesByPriority[priority], line)
		}
	}
	for _, ch := range channels {
		linkCtx := apply.ForLink(ctx, apply.ChannelKey(ch.ID))
		if err := s.healthChannel(ctx, cfg, ch, rulesByPriority); err != nil && !apply.Tolerate(linkCtx, err) {
			return err
		}
	}
	return nil
}

func (s *Subsystem) healthChannel(ctx context.Context, cfg *config.Config, ch config.Channel, rulesByPriority map[string][]string) error {
	name := InterfaceName(ch)
	if !s.linkExists(name) {
		return fmt.Errorf("интерфейс %s отсутствует", name)
	}
	if ch.Type == "wireguard" && ch.WireGuardPeer == nil {
		_, tool := wireGuardKind(ch.IsAmneziaWG())
		if _, err := s.Runner.Run(ctx, tool, "show", name); err != nil {
			return fmt.Errorf("интерфейс %s не принят %s: %w", name, tool, err)
		}
		wg, err := ch.WireGuardConfig()
		if err != nil {
			return err
		}
		addrs, err := s.Runner.Run(ctx, "ip", "-o", "-4", "addr", "show", "dev", name)
		if err != nil || !hasExactAddress(addrs, wg.Address) {
			return fmt.Errorf("на %s нет адреса %s", name, wg.Address)
		}
		conf, err := RenderWireGuard(ch)
		if err != nil {
			return err
		}
		if err := healthyChannelFile(filepath.Join(s.StateDir, name+".conf"), []byte(conf), 0o600); err != nil {
			return err
		}
	} else if ch.Type == "openconnect" || ch.Type == "xray" || ch.Type == "l2tp" || ch.Type == "ikev2" {
		unit := openConnectUnitName(ch)
		if ch.Type == "xray" {
			unit = xrayUnitName(ch)
		} else if ch.Type == "l2tp" {
			unit = l2tpUnitName(ch)
		} else if ch.Type == "ikev2" {
			unit = ikev2UnitName(ch)
		}
		if err := s.unitActiveEnabled(ctx, unit); err != nil {
			return fmt.Errorf("служба канала %s: %w", ch.Name, err)
		}
		if ch.Type == "ikev2" && !s.openConnectReady(ctx, name) {
			return fmt.Errorf("канал %s не получил виртуальный IPv4-адрес IKEv2", ch.Name)
		}
		if ch.Type == "ikev2" && !s.ikev2Established(ctx, ch) {
			return fmt.Errorf("канал %s не имеет установленной IKE_SA/CHILD_SA", ch.Name)
		}
		if ch.Type == "openconnect" {
			oc, err := ch.OpenConnectConfig()
			if err != nil {
				return err
			}
			conf, password, script, unitPath := s.openConnectPaths(ch)
			certificate, err := oc.CertificateBytes()
			if err != nil {
				return err
			}
			certificatePath := openConnectCertificatePath(script)
			if len(certificate) > 0 {
				if err := healthyChannelFile(certificatePath, certificate, 0o600); err != nil {
					return err
				}
			} else if _, err := os.Stat(certificatePath); !os.IsNotExist(err) {
				return fmt.Errorf("лишний файл сертификата OpenConnect")
			}

			files := []struct {
				path string
				data []byte
				mode os.FileMode
			}{
				{conf, []byte(renderOpenConnect(ch, oc, script, cfg.IPv6.Mode == "off")), 0o600},
				{password, []byte(oc.Password + "\n"), 0o600},
				{script, []byte(renderOpenConnectScript(oc.MTU)), 0o700},
				{unitPath, []byte(renderOpenConnectUnit(ch, conf, password)), 0o644},
			}
			for _, file := range files {
				if err := healthyChannelFile(file.path, file.data, file.mode); err != nil {
					return err
				}
			}
		} else if ch.Type == "xray" {
			conf, unitPath := s.xrayPaths(ch)
			data, err := RenderXray(ch)
			if err != nil {
				return err
			}
			if err := healthyChannelFile(conf, data, 0o600); err != nil {
				return err
			}
			if err := healthyChannelFile(unitPath, []byte(renderXrayUnit(ch, conf)), 0o644); err != nil {
				return err
			}
		} else if ch.Type == "l2tp" {
			l2tp, err := ch.L2TPConfig()
			if err != nil {
				return err
			}
			if err := s.healthL2TPIPsec(ctx, ch, l2tp); err != nil {
				return err
			}
			conf, ppp, unitPath := s.l2tpPaths(ch)
			for _, file := range []struct {
				path string
				data []byte
				mode os.FileMode
			}{
				{conf, []byte(renderL2TPConf(ch, l2tp, ppp)), 0o600},
				{ppp, []byte(renderL2TPPPP(ch, l2tp)), 0o600},
				{unitPath, []byte(renderL2TPUnit(ch, conf)), 0o644},
			} {
				if err := healthyChannelFile(file.path, file.data, file.mode); err != nil {
					return err
				}
			}
		} else {
			ike, err := ch.IKEv2Config()
			if err != nil {
				return err
			}
			p := s.ikev2Paths(ch)
			for _, file := range []struct {
				path string
				data []byte
				mode os.FileMode
			}{
				{p.conf, renderIKEv2Client(ch, ike), 0o600},
				{p.daemon, renderIKEv2ClientDaemon(ch), 0o600},
				{p.ca, []byte(ike.CACert), 0o644},
				{p.unit, renderIKEv2ClientUnit(ch, p), 0o644},
				{filepath.Join(p.root, "dns-update"), renderIKEv2DNSUpdate(ch), 0o700},
			} {
				if err := healthyChannelFile(file.path, file.data, file.mode); err != nil {
					return err
				}
			}
		}
	}
	routes, err := s.Runner.Run(ctx, "ip", "-4", "route", "show", "table", fmt.Sprint(TableNumber(ch)))
	if err != nil || !hasDefaultRoute(routes, name) || !hasBlackholeDefault(routes) {
		return fmt.Errorf("таблица канала %s неполна", ch.Name)
	}
	priority := fmt.Sprint(Priority(ch))
	mark := fmt.Sprintf("0x%x", Mark(ch))
	table := fmt.Sprint(TableNumber(ch))
	tableName := "netos-ch" + fmt.Sprint(ch.Index)
	found := false
	for _, line := range rulesByPriority[priority] {
		if hasChannelRuleLine(line, priority, mark, table, tableName) {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("правило fwmark канала %s отсутствует", ch.Name)
	}
	return nil
}

func hasExactAddress(output, address string) bool {
	count := 0
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "inet" && fields[i+1] == address {
				count++
			}
		}
	}
	return count == 1
}

func healthyChannelFile(path string, expected []byte, mode os.FileMode) error {
	if system.FileChanged(path, expected) {
		return fmt.Errorf("артефакт канала %s расходится с конфигурацией", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if goruntime.GOOS != "windows" && info.Mode().Perm() != mode.Perm() {
		return fmt.Errorf("права артефакта канала %s: %04o, ожидалось %04o", path, info.Mode().Perm(), mode.Perm())
	}
	return nil
}

func (s *Subsystem) unitActiveEnabled(ctx context.Context, unit string) error {
	active, _ := s.Runner.Run(ctx, "systemctl", "is-active", unit)
	if strings.TrimSpace(active) != "active" {
		return fmt.Errorf("%s не активна", unit)
	}
	enabled, _ := s.Runner.Run(ctx, "systemctl", "is-enabled", unit)
	if strings.TrimSpace(enabled) != "enabled" {
		return fmt.Errorf("%s не включена", unit)
	}
	return nil
}

func (s *Subsystem) ensureUnitEnabled(ctx context.Context, unit string) error {
	enabled, _ := s.Runner.Run(ctx, "systemctl", "is-enabled", unit)
	if strings.TrimSpace(enabled) == "enabled" {
		return nil
	}
	_, err := s.Runner.Run(ctx, "systemctl", "enable", unit)
	return err
}

func (s *Subsystem) linkExists(name string) bool {
	_, err := os.Stat(filepath.Join(s.SysClassNet, name))
	return err == nil
}

func (s *Subsystem) writeTables(channels []config.Channel) error {
	return writeFileIfChanged(s.RTTablesPath, renderTables(channels), 0o644)
}

func renderTables(channels []config.Channel) []byte {
	var b strings.Builder
	b.WriteString("# Сгенерировано netOS. Правки будут перезаписаны.\n")
	for _, ch := range channels {
		fmt.Fprintf(&b, "%d\tnetos-ch%d\n", TableNumber(ch), ch.Index)
	}
	return []byte(b.String())
}

func (s *Subsystem) ownedPath() string { return filepath.Join(s.StateDir, "owned-channels.json") }

func (s *Subsystem) readOwned() ([]ownedChannel, error) {
	data, err := os.ReadFile(s.ownedPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("чтение списка каналов: %w", err)
	}
	var owned []ownedChannel
	if err := json.Unmarshal(data, &owned); err != nil {
		return nil, fmt.Errorf("разбор списка каналов: %w", err)
	}
	return owned, nil
}

func (s *Subsystem) writeOwned(owned []ownedChannel) error {
	data, err := json.MarshalIndent(owned, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileIfChanged(s.ownedPath(), data, 0o600)
}

func writeFileIfChanged(path string, data []byte, perm os.FileMode) error {
	_, _, err := updateChannelFile(path, data, perm)
	return err
}

func updateChannelFile(path string, data []byte, perm os.FileMode) ([]byte, bool, error) {
	before, err := os.ReadFile(path)
	if err != nil {
		before = nil // Partial reads cannot establish a description-only unit change.
	}
	if err != nil || !bytes.Equal(before, data) {
		return before, true, system.WriteFileAtomic(path, data, perm)
	}
	// Секретный файл мог быть создан старой версией с более широкими правами.
	return before, false, os.Chmod(path, perm)
}

func (s *Subsystem) removeChannel(ctx context.Context, ch ownedChannel) error {
	var deactivatedUnit string
	if ch.Unit != "" && ch.Type != "openconnect" && ch.Type != "xray" {
		_, disableErr := s.Runner.Run(ctx, "systemctl", "disable", ch.Unit)
		_, stopErr := s.Runner.Run(ctx, "systemctl", "stop", ch.Unit)
		if disableErr == nil && stopErr == nil {
			deactivatedUnit = ch.Unit
		}
	}
	_, _ = s.Runner.Run(ctx, "ip", "-4", "rule", "del", "priority", fmt.Sprint(priorityBase+ch.Index))
	_, _ = s.Runner.Run(ctx, "ip", "-4", "route", "flush", "table", fmt.Sprint(tableBase+ch.Index))
	if ch.Type != "wireguard-peer" {
		if s.linkExists(ch.Name) {
			_, _ = s.Runner.Run(ctx, "ip", "link", "delete", ch.Name)
		}
		_ = os.Remove(filepath.Join(s.StateDir, ch.Name+".conf"))
	}
	if ch.Type == "openconnect" {
		placeholder := config.Channel{Index: ch.Index, Type: "openconnect"}
		s.cleanupOpenConnect(ctx, placeholder)
	}
	if ch.Type == "xray" {
		placeholder := config.Channel{Index: ch.Index, Type: "xray"}
		s.cleanupXray(ctx, placeholder)
	}
	if ch.Type == "l2tp" {
		placeholder := config.Channel{Index: ch.Index, Type: "l2tp"}
		s.cleanupL2TP(ctx, placeholder)
	}
	if ch.Type == "ikev2" {
		placeholder := config.Channel{Index: ch.Index, Type: "ikev2"}
		s.cleanupIKEv2(ctx, placeholder, deactivatedUnit)
	}
	if ch.Unit != "" {
		active, _ := s.Runner.Run(ctx, "systemctl", "is-active", ch.Unit)
		if strings.TrimSpace(active) == "active" {
			return fmt.Errorf("служба %s осталась активной", ch.Unit)
		}
	}
	if ch.Type != "wireguard-peer" && s.linkExists(ch.Name) {
		return fmt.Errorf("интерфейс %s остался в системе", ch.Name)
	}
	rules, err := s.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return fmt.Errorf("проверка удаления правила: %w", err)
	}
	if hasRulePriority(rules, fmt.Sprint(priorityBase+ch.Index)) {
		return fmt.Errorf("правило канала с приоритетом %d осталось", priorityBase+ch.Index)
	}
	routes, err := s.Runner.Run(ctx, "ip", "-4", "route", "show", "table", fmt.Sprint(tableBase+ch.Index))
	if err != nil {
		return fmt.Errorf("проверка очистки таблицы: %w", err)
	}
	if strings.TrimSpace(routes) != "" {
		return fmt.Errorf("таблица %d не очищена", tableBase+ch.Index)
	}
	return nil
}
