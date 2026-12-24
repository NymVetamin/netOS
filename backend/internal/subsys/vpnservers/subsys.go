// Package vpnservers manages inbound VPN interfaces.
package vpnservers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	goruntime "runtime"
	"sort"
	"strings"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/certificates"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
	"github.com/netos-router/netos/internal/tlsutil"
	"github.com/netos-router/netos/internal/vpnpki"
)

type ownedServer struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
	Type  string `json:"type,omitempty"`
	Unit  string `json:"unit,omitempty"`
	IPsec bool   `json:"ipsec,omitempty"`
}

type snapshotEntry struct {
	rel    string
	mode   os.FileMode
	data   []byte
	link   string
	isDir  bool
	isLink bool
}

type pathSnapshot struct {
	path    string
	existed bool
	entries []snapshotEntry
}

func capturePaths(paths ...string) ([]pathSnapshot, error) {
	result := make([]pathSnapshot, 0, len(paths))
	for _, path := range paths {
		snapshot := pathSnapshot{path: path}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			result = append(result, snapshot)
			continue
		}
		if err != nil {
			return nil, err
		}
		snapshot.existed = true
		add := func(fullPath, rel string, info os.FileInfo) error {
			entry := snapshotEntry{rel: rel, mode: info.Mode(), isDir: info.IsDir()}
			if info.Mode()&os.ModeSymlink != 0 {
				entry.isLink = true
				entry.link, err = os.Readlink(fullPath)
			} else if !info.IsDir() {
				entry.data, err = os.ReadFile(fullPath)
			}
			if err == nil {
				snapshot.entries = append(snapshot.entries, entry)
			}
			return err
		}
		if !info.IsDir() {
			if err := add(path, ".", info); err != nil {
				return nil, err
			}
		} else if err := filepath.Walk(path, func(current string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(path, current)
			if err != nil {
				return err
			}
			return add(current, rel, info)
		}); err != nil {
			return nil, err
		}
		result = append(result, snapshot)
	}
	return result, nil
}

func restorePaths(snapshots []pathSnapshot) error {
	for _, snapshot := range snapshots {
		if err := os.RemoveAll(snapshot.path); err != nil {
			return err
		}
		if !snapshot.existed {
			continue
		}
		for _, entry := range snapshot.entries {
			target := snapshot.path
			if entry.rel != "." {
				target = filepath.Join(snapshot.path, entry.rel)
			}
			switch {
			case entry.isDir:
				if err := os.MkdirAll(target, entry.mode.Perm()); err != nil {
					return err
				}
			case entry.isLink:
				if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
					return err
				}
				if err := os.Symlink(entry.link, target); err != nil {
					return err
				}
			default:
				if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(target, entry.data, entry.mode.Perm()); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

type Subsystem struct {
	Certificates     *certificates.Manager
	PKI              *vpnpki.Store
	Runner           system.Runner
	StateDir         string
	SysClassNet      string
	ProcSysNet       string
	UnitDir          string
	PreUpDir         string
	AppArmorDir      string
	AppArmorProfiles string
}

func New(r system.Runner, stateDir string) *Subsystem {
	return &Subsystem{Runner: r, StateDir: stateDir, SysClassNet: "/sys/class/net", ProcSysNet: "/proc/sys/net", UnitDir: "/etc/systemd/system", PreUpDir: "/etc/ppp/ip-pre-up.d", AppArmorDir: "/etc/apparmor.d", AppArmorProfiles: "/sys/kernel/security/apparmor/profiles"}
}

func (s *Subsystem) Name() string { return "vpn-servers" }

func InterfaceName(server config.VPNServer) string {
	switch server.Type {
	case "ocserv":
		return fmt.Sprintf("vpns%d", server.Index)
	case "ikev2":
		return fmt.Sprintf("xfrm-srv%d", server.Index)
	case "l2tp":
		return l2tpPPPName(server)
	default:
		return fmt.Sprintf("wg-srv%d", server.Index)
	}
}

// MatchInterfaceName возвращает имя интерфейса для селекторов файрволла.
//
// У ocserv настройка device задаёт не имя устройства, а его начало: рабочий
// процесс дописывает свой номер, и первое же соединение приходит на vpns30, а
// не на vpns3. Точный селектор не совпадал ни с чем, и разрешённый трафик
// VPN-клиента упирался в запрет по умолчанию. Шаблон iptables с «+» покрывает
// все процессы сервера. У L2TP отдельный PPP-интерфейс каждого клиента
// получает префикс сервера в синхронном pre-up hook.
func MatchInterfaceName(server config.VPNServer) string {
	if server.Type == "ocserv" || server.Type == "l2tp" {
		return InterfaceName(server) + "+"
	}
	return InterfaceName(server)
}

func resourceName(server config.VPNServer) string {
	if server.Type == "xray" {
		return fmt.Sprintf("xray-srv%d", server.Index)
	}
	if server.Type == "ocserv" {
		return fmt.Sprintf("ocserv-srv%d", server.Index)
	}
	if server.Type == "l2tp" {
		return fmt.Sprintf("l2tp-srv%d", server.Index)
	}
	return InterfaceName(server)
}

func enabledServers(cfg *config.Config) []config.VPNServer {
	var out []config.VPNServer
	for _, server := range cfg.VPNServers {
		if server.Enabled && (server.Type == "wireguard" || server.Type == "xray" || server.Type == "ocserv" || server.Type == "ikev2" || server.Type == "l2tp") {
			out = append(out, server)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

// ownedServerType keeps the link kind in the owned record: switching a
// WireGuard server to AmneziaWG (or back) replaces its interface.
func ownedServerType(server config.VPNServer) string {
	if server.IsAmneziaWG() {
		return "amneziawg"
	}
	return server.Type
}

// wireGuardKind returns the link type and tool of a WireGuard server.
func wireGuardKind(server config.VPNServer) (linkType, tool string) {
	if server.IsAmneziaWG() {
		return "amneziawg", "awg"
	}
	return "wireguard", "wg"
}

func ownedServersFor(servers []config.VPNServer) []ownedServer {
	items := make([]ownedServer, 0, len(servers))
	for _, server := range servers {
		item := ownedServer{Name: resourceName(server), Index: server.Index, Type: ownedServerType(server)}
		switch server.Type {
		case "xray":
			item.Unit = xrayUnitName(server)
		case "ocserv":
			item.Unit = ocservUnitName(server)
		case "ikev2":
			item.Unit = ikev2Unit
		case "l2tp":
			item.Unit = l2tpUnitName(server)
			item.IPsec = server.UsesL2TPIPsec()
		}
		items = append(items, item)
	}
	return items
}

func ownedServersEqual(left, right []ownedServer) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// Client TLS fingerprints affect exported profiles, not the server process.
func sameServerRuntime(a, b config.VPNServer) bool {
	if a.Type == "l2tp" && b.Type == "l2tp" {
		// Connection instructions do not change xl2tpd/PPP or IPsec listeners.
		a.Config, b.Config = maps.Clone(a.Config), maps.Clone(b.Config)
		delete(a.Config, "public_endpoint")
		delete(b.Config, "public_endpoint")
	}
	if a.Type == "ikev2" && b.Type == "ikev2" {
		a.Name, b.Name = "", ""
	}
	if a.Type == b.Type && (a.Type == "ocserv" || a.Type == "ikev2" || a.Type == "l2tp") {
		a.DefaultChannel, b.DefaultChannel = "", ""
		a.Peers = peersWithoutExitChannels(a.Peers)
		b.Peers = peersWithoutExitChannels(b.Peers)
	}
	if a.Type == "wireguard" && b.Type == "wireguard" {
		a = wireGuardRuntimeSettings(a)
		b = wireGuardRuntimeSettings(b)
	}
	if a.Type == "xray" && b.Type == "xray" {
		a.Peers = append([]config.VPNPeer(nil), a.Peers...)
		b.Peers = append([]config.VPNPeer(nil), b.Peers...)
		for i := range a.Peers {
			a.Peers[i].TLSFingerprint = ""
		}
		for i := range b.Peers {
			b.Peers[i].TLSFingerprint = ""
		}
	}
	return reflect.DeepEqual(a, b)
}

func wireGuardRuntimeSettings(server config.VPNServer) config.VPNServer {
	server.Name = ""
	// Kernel routing is reconciled by firewall, not by wg syncconf.
	server.DefaultChannel = ""
	var active []config.VPNPeer
	for _, peer := range server.Peers {
		if !peer.Enabled {
			continue
		}
		peer.WireGuardProfile = nil
		peer.Channel = ""
		active = append(active, peer)
	}
	server.Peers = active
	settings := make(map[string]any, len(server.Config))
	for key, value := range server.Config {
		switch key {
		case "public_endpoint", "client_dns", "client_allowed_ips":
			// Used only when exporting the client profile.
		default:
			settings[key] = value
		}
	}
	server.Config = settings
	return server
}

func (s *Subsystem) Plan(old, next *config.Config) ([]apply.Action, error) {
	return s.PlanContext(context.Background(), old, next)
}

func (s *Subsystem) PlanContext(ctx context.Context, old, next *config.Config) ([]apply.Action, error) {
	wanted := enabledServers(next)
	previous := map[string]config.VPNServer{}
	if old != nil {
		for _, server := range enabledServers(old) {
			previous[server.ID] = server
		}
	}
	var actions []apply.Action
	var healthChecked, oldHealthy bool
	for _, server := range wanted {
		before, exists := previous[server.ID]
		delete(previous, server.ID)
		kind := "create"
		if exists {
			if sameServerRuntime(before, server) && (server.Type != "xray" || (old.TrafficMonitor.Enabled == next.TrafficMonitor.Enabled && reflect.DeepEqual(old.IsolationDestinations(before), next.IsolationDestinations(server)))) {
				continue
			}
			kind = "update"
		}
		action := apply.Action{Kind: kind, Target: server.Name, Detail: resourceName(server), Disruptive: true}
		comparison := before
		comparison.Name = server.Name
		if exists && reflect.DeepEqual(comparison, server) {
			unchanged := server.Type == "l2tp"
			if server.Type == "ocserv" && old.System.Hostname == next.System.Hostname {
				oc, err := server.OcservConfig()
				if err == nil && (oc.TLS == nil || oc.TLS.Mode == "" || oc.TLS.Mode == "selfsigned") {
					oldConfig, oldErr := RenderOcserv(before, old, s.StateDir)
					newConfig, newErr := RenderOcserv(server, next, s.StateDir)
					unchanged = oldErr == nil && newErr == nil && bytes.Equal(oldConfig, newConfig) &&
						bytes.Equal(renderOcservConnect(before, old, s.StateDir), renderOcservConnect(server, next, s.StateDir))
				}
			}
			if server.Type == "xray" {
				oldConfig, oldErr := RenderXray(before, old)
				newConfig, newErr := RenderXray(server, next)
				unchanged = oldErr == nil && newErr == nil && bytes.Equal(oldConfig, newConfig)
			}
			if unchanged {
				if !healthChecked {
					oldHealthy = s.Health(ctx, old) == nil
					healthChecked = true
				}
				if oldHealthy {
					action.Disruptive = false
					action.Confirmation = apply.ConfirmationSafe
				}
			}
		}
		actions = append(actions, action)
	}
	for _, server := range previous {
		actions = append(actions, apply.Action{Kind: "delete", Target: server.Name, Detail: resourceName(server), Disruptive: true})
	}
	if old != nil && len(actions) == 0 {
		if err := s.Health(ctx, next); err != nil {
			actions = append(actions, apply.Action{
				Kind: "update", Target: "живое состояние VPN-серверов", Detail: err.Error(), Disruptive: true,
			})
		}
	}
	return actions, nil
}

func (s *Subsystem) Apply(ctx context.Context, cfg *config.Config) error {
	if s.PKI != nil {
		if err := s.PKI.Reconcile(ctx, cfg); err != nil {
			return err
		}
	}
	wanted := enabledServers(cfg)
	owned, err := s.readOwned()
	if err != nil {
		return err
	}
	wantedOwned := map[string]ownedServer{}
	for _, item := range ownedServersFor(wanted) {
		wantedOwned[item.Name] = item
	}
	retained := map[string]bool{}
	ikeUnitOwned := false
	for _, item := range owned {
		if (item.Type == "ikev2" && (item.Unit == "" || item.Unit == ikev2Unit)) || (item.Type == "l2tp" && item.IPsec) {
			ikeUnitOwned = true
		}
		expected, exists := wantedOwned[item.Name]
		if exists && item.Type == expected.Type && item.Unit == expected.Unit {
			retained[item.Name] = true
			continue
		}
		if err := s.remove(ctx, item); err != nil {
			return fmt.Errorf("удаление старого VPN-сервера %s: %w", item.Name, err)
		}
	}
	var nextOwned []ownedServer
	var created []ownedServer
	for _, server := range wanted {
		item := ownedServer{Name: resourceName(server), Index: server.Index, Type: ownedServerType(server)}
		var createdNow bool
		switch server.Type {
		case "wireguard":
			createdNow, err = s.applyWireGuard(ctx, server, retained[item.Name], cfg.IPv6.Mode == "off")
		case "xray":
			item.Unit = xrayUnitName(server)
			createdNow, err = s.applyXray(ctx, cfg, server, retained[item.Name])
		case "ocserv":
			item.Unit = ocservUnitName(server)
			createdNow, err = s.applyOcserv(ctx, cfg, server, retained[item.Name])
		case "ikev2":
			item.Unit = ikev2Unit
			createdNow, err = s.ensureIKEv2Interface(ctx, server, retained[item.Name])
		case "l2tp":
			item.Unit = l2tpUnitName(server)
			item.IPsec = server.UsesL2TPIPsec()
			createdNow, err = s.applyL2TP(ctx, server, cfg, retained[item.Name])
		}
		if err != nil {
			for _, provisional := range created {
				s.remove(ctx, provisional)
			}
			return fmt.Errorf("VPN-сервер %s: %w", server.Name, err)
		}
		if createdNow {
			created = append(created, item)
		}
		nextOwned = append(nextOwned, item)
	}
	if err := s.applyIKEv2(ctx, cfg, ikev2Servers(cfg), ikeUnitOwned); err != nil {
		for _, provisional := range created {
			s.remove(ctx, provisional)
		}
		return fmt.Errorf("сервер IPsec: %w", err)
	}
	if err := s.writeOwned(nextOwned); err != nil {
		for _, provisional := range created {
			s.remove(ctx, provisional)
		}
		return err
	}
	return nil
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

func RenderWireGuard(server config.VPNServer) (string, error) {
	wg, err := server.WireGuardConfig()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# Сгенерировано netOS. Файл содержит секреты; права 0600.")
	fmt.Fprintln(&b, "[Interface]")
	fmt.Fprintf(&b, "PrivateKey = %s\n", wg.PrivateKey)
	fmt.Fprintf(&b, "ListenPort = %d\n", server.Port)
	if wg.AmneziaWG != nil {
		b.WriteString(wg.AmneziaWG.NativeLines())
	}
	for _, peer := range server.Peers {
		if !peer.Enabled {
			continue
		}
		fmt.Fprintln(&b)
		fmt.Fprintln(&b, "[Peer]")
		fmt.Fprintf(&b, "# %s\n", strings.ReplaceAll(peer.Name, "\n", " "))
		fmt.Fprintf(&b, "PublicKey = %s\n", peer.Credentials["public_key"])
		// Ключ пишем всегда, в том числе нулевым: wg syncconf не сбрасывает то,
		// чего нет в файле, и снятый в панели общий ключ продолжал бы
		// действовать на живом интерфейсе.
		fmt.Fprintf(&b, "PresharedKey = %s\n", presharedKeyOrZero(peer.Credentials["preshared_key"]))
		if peer.UseAsChannel {
			fmt.Fprintln(&b, "AllowedIPs = 0.0.0.0/0")
		} else {
			fmt.Fprintf(&b, "AllowedIPs = %s/32\n", peer.Address)
		}
	}
	return b.String(), nil
}

func (s *Subsystem) applyWireGuard(ctx context.Context, server config.VPNServer, wasOwned, disableIPv6 bool) (bool, error) {
	if err := s.protectWireGuardExit(ctx, server); err != nil {
		return false, fmt.Errorf("защита WG-выхода: %w", err)
	}
	name := InterfaceName(server)
	linkType, tool := wireGuardKind(server)
	existed := s.linkExists(name)
	if existed && !wasOwned {
		return false, fmt.Errorf("интерфейс %s существует и не принадлежит netOS", name)
	}
	if existed {
		if _, err := s.Runner.Run(ctx, tool, "show", name); err != nil {
			return false, fmt.Errorf("интерфейс %s не является %s", name, linkType)
		}
	}
	conf, err := RenderWireGuard(server)
	if err != nil {
		return false, err
	}
	path := filepath.Join(s.StateDir, name+".conf")
	if existed && server.IsAmneziaWG() {
		// syncconf keeps parameters absent from the file (a removed signature
		// would stay in effect); changed obfuscation recreates the interface.
		previous, _ := os.ReadFile(path)
		if config.AmneziaWGConfLines(string(previous)) != config.AmneziaWGConfLines(conf) {
			if _, err := s.Runner.Run(ctx, "ip", "link", "delete", name); err != nil {
				return false, fmt.Errorf("пересоздание интерфейса %s: %w", name, err)
			}
			existed = false
		}
	}
	if err := writeFile(path, []byte(conf), 0o600); err != nil {
		return false, fmt.Errorf("сохранение конфигурации: %w", err)
	}
	if !existed {
		if _, err := s.Runner.Run(ctx, "ip", "link", "add", "name", name, "type", linkType); err != nil {
			_ = os.Remove(path)
			return false, fmt.Errorf("создание интерфейса: %w", err)
		}
	}
	created := !existed
	fail := func(err error) (bool, error) {
		if created {
			s.remove(ctx, ownedServer{Name: name, Index: server.Index})
		}
		return false, err
	}
	if err := system.EnsureWireGuardAppArmor(ctx, s.AppArmorDir, s.AppArmorProfiles, s.StateDir, s.Runner.Run); err != nil {
		return fail(fmt.Errorf("AppArmor WireGuard: %w", err))
	}
	if _, err := s.Runner.Run(ctx, tool, "syncconf", name, path); err != nil {
		return fail(fmt.Errorf("настройка WireGuard: %w", err))
	}
	if err := s.ensureAddress(ctx, name, server.Subnet); err != nil {
		return fail(err)
	}
	wg, _ := server.WireGuardConfig()
	mtu := wg.MTU
	if mtu == 0 {
		mtu = 1420
	}
	linkOut, linkErr := s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", name)
	up, currentMTU := vpnLinkState(linkOut)
	if linkErr != nil || !up || currentMTU != mtu {
		if _, err := s.Runner.Run(ctx, "ip", "link", "set", "dev", name, "mtu", fmt.Sprint(mtu), "up"); err != nil {
			return fail(fmt.Errorf("поднятие интерфейса: %w", err))
		}
	}
	desiredIPv6Disable := "0"
	if disableIPv6 {
		desiredIPv6Disable = "1"
	}
	ipv6Path := filepath.Join(s.ProcSysNet, "ipv6", "conf", name, "disable_ipv6")
	current, readErr := os.ReadFile(ipv6Path)
	if readErr == nil && strings.TrimSpace(string(current)) != desiredIPv6Disable {
		if err := os.WriteFile(ipv6Path, []byte(desiredIPv6Disable), 0o644); err != nil {
			return fail(fmt.Errorf("настройка IPv6 на %s: %w", name, err))
		}
	} else if readErr != nil && !os.IsNotExist(readErr) {
		return fail(fmt.Errorf("чтение настройки IPv6 на %s: %w", name, readErr))
	}
	return created, nil
}

func vpnLinkState(out string) (up bool, mtu int) {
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
	}
	return up, mtu
}

func (s *Subsystem) ensureAddress(ctx context.Context, name, address string) error {
	out, _ := s.Runner.Run(ctx, "ip", "-o", "-4", "addr", "show", "dev", name)
	if hasAddress(out, address) {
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

func hasAddress(out, address string) bool {
	for _, field := range strings.Fields(out) {
		if field == address {
			return true
		}
	}
	return false
}

func (s *Subsystem) Health(ctx context.Context, cfg *config.Config) error {
	wanted := enabledServers(cfg)
	owned, err := s.readOwned()
	if err != nil {
		return err
	}
	if !ownedServersEqual(owned, ownedServersFor(wanted)) {
		return fmt.Errorf("список принадлежащих netOS VPN-серверов расходится с конфигурацией")
	}
	if len(ikev2Servers(cfg)) > 0 || len(l2tpIPsecServers(cfg)) > 0 {
		if err := s.healthIPsec(ctx, cfg); err != nil {
			return err
		}
	}
	ikeChecked := false
	for _, server := range wanted {
		if server.Type == "l2tp" {
			if err := s.unitActiveEnabled(ctx, l2tpUnitName(server)); err != nil {
				return fmt.Errorf("L2TP-сервер %s не работает: %w", server.Name, err)
			}
			l2tp, err := server.L2TPConfig()
			if err != nil {
				return err
			}
			conf, ppp, unit := s.l2tpPaths(server)
			if l2tp.IPsec {
				if err := healthyFile(conf+".ipsec-guard", renderL2TPIPsecGuard(server), 0o700); err != nil {
					return err
				}
			}
			for _, file := range []struct {
				path string
				data []byte
				mode os.FileMode
			}{
				{conf, []byte(renderL2TPConf(server, l2tp, ppp)), 0o600},
				{ppp, []byte(renderL2TPPPP(server, l2tp)), 0o600},
				{s.l2tpPreUpPath(server), renderL2TPPreUp(server, cfg), 0o700},
				{unit, []byte(renderL2TPUnit(server, conf)), 0o644},
			} {
				if err := healthyFile(file.path, file.data, file.mode); err != nil {
					return err
				}
			}
			chap, err := os.ReadFile(l2tpChapSecrets)
			if target, linkErr := os.Readlink(s.l2tpPreUpLink(server)); linkErr != nil || target != s.l2tpPreUpPath(server) {
				return fmt.Errorf("L2TP pre-up hook %s отсутствует или не принадлежит netOS", s.l2tpPreUpLink(server))
			}
			if err != nil || !strings.Contains(string(chap), l2tpChapBlock(server)) {
				return fmt.Errorf("учётная запись L2TP-сервера %s отсутствует", server.Name)
			}
			continue
		}
		if server.Type == "xray" {
			if err := s.unitActiveEnabled(ctx, xrayUnitName(server)); err != nil {
				return fmt.Errorf("сервер %s не работает", server.Name)
			}
			conf, err := RenderXray(server, cfg)
			if err != nil {
				return err
			}
			confPath, unitPath := s.xrayPaths(server)
			if err := healthyFile(confPath, conf, 0o600); err != nil {
				return err
			}
			if err := healthyFile(unitPath, []byte(renderXrayUnit(server, confPath, XrayInternalAddress(server, cfg), xrayGeoKinds(cfg, server))), 0o644); err != nil {
				return err
			}
			continue
		}
		if server.Type == "ocserv" {
			if err := s.unitActiveEnabled(ctx, ocservUnitName(server)); err != nil {
				return fmt.Errorf("сервер %s не работает", server.Name)
			}
			paths := s.ocservPaths(server)
			conf, err := RenderOcserv(server, cfg, s.StateDir)
			if err != nil {
				return err
			}
			if err := healthyFile(paths.conf, conf, 0o600); err != nil {
				return err
			}
			if err := healthyFile(paths.connect, renderOcservConnect(server, cfg, s.StateDir), 0o700); err != nil {
				return err
			}
			if err := healthyFile(paths.unit, []byte(renderOcservUnit(server, paths.conf)), 0o644); err != nil {
				return err
			}
			if err := ocservAuthHealth(paths, server); err != nil {
				return fmt.Errorf("учётные записи OpenConnect: %w", err)
			}
			oc, _ := server.OcservConfig()
			if oc.TLS != nil && oc.TLS.Mode != "" && oc.TLS.Mode != "selfsigned" {
				if _, err := certificates.ReadPair(filepath.Join(paths.tls, "server.pem"), filepath.Join(paths.tls, "server.pem"), ""); err != nil {
					return fmt.Errorf("TLS OpenConnect: %w", err)
				}
			} else {
				if _, err := tlsutil.ValidatePairForNames(filepath.Join(paths.tls, "panel.crt"), filepath.Join(paths.tls, "panel.key"), cfg.System.Hostname); err != nil {
					return fmt.Errorf("TLS OpenConnect: %w", err)
				}
			}
			continue
		}
		if server.Type == "ikev2" {
			if err := s.unitActiveEnabled(ctx, ikev2Unit); err != nil {
				return fmt.Errorf("сервер %s не работает", server.Name)
			}
			name := InterfaceName(server)
			if !s.linkExists(name) {
				return fmt.Errorf("интерфейс %s отсутствует", name)
			}
			ike, err := server.IKEv2Config()
			if err != nil {
				return err
			}
			expectedMTU := ike.MTU
			if expectedMTU == 0 {
				expectedMTU = 1400
			}
			linkOut, linkErr := s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", name)
			up, mtu := vpnLinkState(linkOut)
			if linkErr != nil || !up || mtu != expectedMTU {
				return fmt.Errorf("интерфейс %s: ожидаются UP и MTU %d", name, expectedMTU)
			}
			addrs, err := s.Runner.Run(ctx, "ip", "-o", "-4", "addr", "show", "dev", name)
			if err != nil || !hasAddress(addrs, server.Subnet) {
				return fmt.Errorf("на %s нет адреса %s", name, server.Subnet)
			}
			if !ikeChecked {
				servers := ikev2Servers(cfg)

				paths := s.ikev2Paths()
				secret, err := readIKEv2AuthSecret(paths.root)
				if err != nil {
					return err
				}
				authUsers, err := renderIKEv2AuthUsers(servers)
				if err != nil {
					return err
				}
				if err := s.unitActiveEnabled(ctx, ikev2AuthUnit); err != nil {
					return fmt.Errorf("авторизация IKEv2 не работает: %w", err)
				}
				for _, check := range []struct {
					path string
					data []byte
					mode os.FileMode
				}{
					{paths.authUnit, renderIKEv2AuthUnit(paths.authRoot), 0o644},
					{filepath.Join(paths.authRoot, "radiusd.conf"), renderIKEv2AuthConfig(paths.authRoot, secret), 0o600},
					{filepath.Join(paths.authRoot, "users"), authUsers, 0o600},
					{filepath.Join(paths.authRoot, "dictionary"), []byte(ikev2AuthDictionary), 0o600},
				} {
					if err := healthyFile(check.path, check.data, check.mode); err != nil {
						return err
					}
				}
				names := []string{cfg.System.Hostname}
				for _, item := range servers {
					names = append(names, ikev2Identity(item, cfg))
				}
				if _, err := tlsutil.ValidatePairForNames(paths.cert, paths.key, names...); err != nil {
					return fmt.Errorf("TLS IKEv2: %w", err)
				}
				ikeChecked = true
			}
			continue
		}
		name := InterfaceName(server)
		if !s.linkExists(name) {
			return fmt.Errorf("интерфейс %s отсутствует", name)
		}
		wg, err := server.WireGuardConfig()
		if err != nil {
			return err
		}
		expectedMTU := wg.MTU
		if expectedMTU == 0 {
			expectedMTU = 1420
		}
		linkOut, linkErr := s.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", name)
		up, mtu := vpnLinkState(linkOut)
		if linkErr != nil || !up || mtu != expectedMTU {
			return fmt.Errorf("интерфейс %s: ожидаются UP и MTU %d", name, expectedMTU)
		}
		desiredIPv6Disable := "0"
		if cfg.IPv6.Mode == "off" {
			desiredIPv6Disable = "1"
		}
		ipv6Path := filepath.Join(s.ProcSysNet, "ipv6", "conf", name, "disable_ipv6")
		if current, err := os.ReadFile(ipv6Path); err == nil {
			if strings.TrimSpace(string(current)) != desiredIPv6Disable {
				return fmt.Errorf("интерфейс %s: disable_ipv6=%s вместо %s", name, strings.TrimSpace(string(current)), desiredIPv6Disable)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("интерфейс %s: чтение disable_ipv6: %w", name, err)
		}
		_, tool := wireGuardKind(server)
		show, err := s.Runner.Run(ctx, tool, "show", name, "listen-port")
		if err != nil || strings.TrimSpace(show) != fmt.Sprint(server.Port) {
			return fmt.Errorf("сервер %s не слушает UDP-порт %d", server.Name, server.Port)
		}
		addrs, err := s.Runner.Run(ctx, "ip", "-o", "-4", "addr", "show", "dev", name)
		if err != nil || !hasAddress(addrs, server.Subnet) {
			return fmt.Errorf("на %s нет адреса %s", name, server.Subnet)
		}
		conf, err := RenderWireGuard(server)
		if err != nil {
			return err
		}
		if err := healthyFile(filepath.Join(s.StateDir, name+".conf"), []byte(conf), 0o600); err != nil {
			return err
		}
		peers, err := s.Runner.Run(ctx, tool, "show", name, "peers")
		if err != nil {
			return fmt.Errorf("проверка peers на %s: %w", name, err)
		}
		if !wireGuardPeerKeysMatch(server, peers) {
			return fmt.Errorf("на %s набор peers не соответствует конфигурации", name)
		}
	}
	return nil
}

func wireGuardPeerKeysMatch(server config.VPNServer, output string) bool {
	wanted := make(map[string]struct{}, len(server.Peers))
	for _, peer := range server.Peers {
		if peer.Enabled {
			wanted[peer.Credentials["public_key"]] = struct{}{}
		}
	}
	for key := range strings.FieldsSeq(output) {
		if _, ok := wanted[key]; !ok {
			return false
		}
		delete(wanted, key)
	}
	return len(wanted) == 0
}

func healthyFile(path string, expected []byte, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("артефакт VPN %s не является обычным файлом без symlink", path)
	}
	if system.FileChanged(path, expected) {
		return fmt.Errorf("артефакт VPN %s расходится с конфигурацией", path)
	}
	if goruntime.GOOS != "windows" && info.Mode().Perm() != mode.Perm() {
		return fmt.Errorf("права VPN-артефакта %s: %04o, ожидалось %04o", path, info.Mode().Perm(), mode.Perm())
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

func (s *Subsystem) unitActiveEnabled(ctx context.Context, unit string) error {
	active, _ := s.Runner.Run(ctx, "systemctl", "is-active", unit)
	if strings.TrimSpace(active) != "active" {
		return fmt.Errorf("служба %s не активна", unit)
	}
	enabled, _ := s.Runner.Run(ctx, "systemctl", "is-enabled", unit)
	if strings.TrimSpace(enabled) != "enabled" {
		return fmt.Errorf("служба %s не включена", unit)
	}
	return nil
}

func (s *Subsystem) remove(ctx context.Context, item ownedServer) error {
	if item.Type == "l2tp" {
		server := config.VPNServer{Index: item.Index, Type: "l2tp"}
		if err := s.cleanupL2TP(ctx, server); err != nil {
			return err
		}
		if err := s.verifyUnitStopped(ctx, l2tpUnitName(server)); err != nil {
			return err
		}
		conf, ppp, unit := s.l2tpPaths(server)
		return pathsAbsent(conf, conf+".ipsec-guard", ppp, unit, s.l2tpPreUpPath(server), s.l2tpPreUpLink(server))
	}
	if item.Type == "xray" {
		server := config.VPNServer{Index: item.Index, Type: "xray"}
		s.cleanupXray(ctx, server)
		unitName := item.Unit
		if unitName == "" {
			unitName = xrayUnitName(server)
		}
		if err := s.verifyUnitStopped(ctx, unitName); err != nil {
			return err
		}
		conf, unit := s.xrayPaths(server)
		if err := pathsAbsent(conf, unit); err != nil {
			return err
		}
		return nil
	}
	if item.Type == "ocserv" {
		server := config.VPNServer{Index: item.Index, Type: "ocserv"}
		s.cleanupOcserv(ctx, server)
		unitName := item.Unit
		if unitName == "" {
			unitName = ocservUnitName(server)
		}
		if err := s.verifyUnitStopped(ctx, unitName); err != nil {
			return err
		}
		if s.linkExists(InterfaceName(server)) {
			return fmt.Errorf("интерфейс %s остался в системе", InterfaceName(server))
		}
		paths := s.ocservPaths(server)
		if err := pathsAbsent(paths.conf, paths.passwd, paths.auth, paths.unit, paths.users, paths.tls, paths.connect); err != nil {
			return err
		}
		return nil
	}
	if item.Type == "ikev2" {
		if s.linkExists(item.Name) {
			_, _ = s.Runner.Run(ctx, "ip", "link", "delete", item.Name)
		}
		if s.linkExists(item.Name) {
			return fmt.Errorf("интерфейс %s остался в системе", item.Name)
		}
		return nil
	}
	if s.linkExists(item.Name) {
		_, _ = s.Runner.Run(ctx, "ip", "link", "delete", item.Name)
	}
	_ = os.Remove(filepath.Join(s.StateDir, item.Name+".conf"))
	if s.linkExists(item.Name) {
		return fmt.Errorf("интерфейс %s остался в системе", item.Name)
	}
	return pathsAbsent(filepath.Join(s.StateDir, item.Name+".conf"))
}

func (s *Subsystem) verifyUnitStopped(ctx context.Context, unit string) error {
	active, err := s.Runner.Run(ctx, "systemctl", "is-active", unit)
	switch state := strings.TrimSpace(active); state {
	case "inactive", "failed":
		return nil // systemctl also returns a nonzero exit status for these states.
	case "active":
		return fmt.Errorf("служба %s осталась активной", unit)
	default:
		if err != nil {
			return fmt.Errorf("проверка остановки службы %s: %w", unit, err)
		}
		return fmt.Errorf("остановка службы %s не подтверждена: %q", unit, state)
	}
}

func pathsAbsent(paths ...string) error {
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("артефакт %s остался в системе", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (s *Subsystem) linkExists(name string) bool {
	_, err := os.Stat(filepath.Join(s.SysClassNet, name))
	return err == nil
}

func (s *Subsystem) ownedPath() string { return filepath.Join(s.StateDir, "owned-vpn-servers.json") }

func (s *Subsystem) readOwned() ([]ownedServer, error) {
	data, err := os.ReadFile(s.ownedPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ownedServer
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("разбор списка VPN-серверов: %w", err)
	}
	return out, nil
}

func (s *Subsystem) writeOwned(items []ownedServer) error {
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(s.ownedPath(), append(data, '\n'), 0o600)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	_, err := system.WriteFileAtomicIfChanged(path, data, mode)
	return err
}

func PeerCIDR(peer config.VPNPeer) string {
	addr, err := netip.ParseAddr(peer.Address)
	if err != nil {
		return ""
	}
	return netip.PrefixFrom(addr, 32).String()
}
