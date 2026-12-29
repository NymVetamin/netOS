package manage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/netos-router/netos/internal/subsys/sysctl"
	"github.com/netos-router/netos/internal/system"
)

const systemBaselineDir = "/var/lib/netos-system-baseline"

type serviceBaseline struct {
	Enabled string `json:"enabled,omitempty"`
	Active  string `json:"active,omitempty"`
}

type fileBaseline struct {
	LinkTarget []byte `json:"link_target,omitempty"`
	Exists     bool   `json:"exists"`
	Mode       uint32 `json:"mode,omitempty"`
	Data       []byte `json:"data,omitempty"`
}

type systemBaseline struct {
	IfupdownInterfaces []string                   `json:"ifupdown_interfaces,omitempty"`
	NetworkServices    map[string]serviceBaseline `json:"network_services,omitempty"`
	Version            int                        `json:"version"`
	IPTables4          string                     `json:"iptables4"`
	IPTables6          string                     `json:"iptables6,omitempty"`
	IPTables6Exists    bool                       `json:"iptables6_exists"`
	StaticRoutes4      []string                   `json:"static_routes4,omitempty"`
	StaticRoutes6      []string                   `json:"static_routes6,omitempty"`
	DefaultRoutes4     []string                   `json:"default_routes4,omitempty"`
	DefaultRoutes6     []string                   `json:"default_routes6,omitempty"`
	PolicyRules4       []string                   `json:"policy_rules4,omitempty"`
	Sysctl             map[string]string          `json:"sysctl"`
	Tuned              serviceBaseline            `json:"tuned"`
	Timesyncd          serviceBaseline            `json:"timesyncd"`
	Resolved           serviceBaseline            `json:"resolved"`
	TimesyncdConfig    fileBaseline               `json:"timesyncd_config"`
	Hostname           string                     `json:"hostname"`
	Timezone           string                     `json:"timezone"`
}

// CaptureSystemBaseline records host state before the first netOS Apply. It is
// deliberately a separate explicit installer step: automatically taking a
// snapshot on an upgrade from an old release would preserve netOS-mutated
// state and later misrepresent it as the pre-install state.
func CaptureSystemBaseline(ctx context.Context, runner system.Runner) error {
	return captureSystemBaseline(ctx, runner, "")
}

func captureSystemBaseline(ctx context.Context, runner system.Runner, root string) error {
	dir := rooted(root, systemBaselineDir)
	path := filepath.Join(dir, "state.json")
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("проверка системного baseline: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("создание системного baseline: %w", err)
	}

	b := systemBaseline{Version: 1, Sysctl: map[string]string{}}
	var err error
	if b.IPTables4, err = runner.Run(ctx, "iptables-save"); err != nil {
		return fmt.Errorf("снимок IPv4 firewall: %w", err)
	}
	if b.IPTables6, err = runner.Run(ctx, "ip6tables-save"); err == nil {
		b.IPTables6Exists = true
	}
	if out, routeErr := runner.Run(ctx, "ip", "-4", "route", "show", "table", "all", "proto", "static"); routeErr == nil {
		b.StaticRoutes4 = nonemptyLines(out)
	} else {
		return fmt.Errorf("снимок статических маршрутов IPv4: %w", routeErr)
	}
	if out, routeErr := runner.Run(ctx, "ip", "-6", "route", "show", "table", "all", "proto", "static"); routeErr == nil {
		b.StaticRoutes6 = nonemptyLines(out)
	}
	if out, routeErr := runner.Run(ctx, "ip", "-4", "route", "show", "default"); routeErr == nil {
		b.DefaultRoutes4 = nonemptyLines(out)
	} else {
		return fmt.Errorf("снимок default routes IPv4: %w", routeErr)
	}
	if out, routeErr := runner.Run(ctx, "ip", "-6", "route", "show", "default"); routeErr == nil {
		b.DefaultRoutes6 = nonemptyLines(out)
	}
	if out, ruleErr := runner.Run(ctx, "ip", "-4", "rule", "show"); ruleErr == nil {
		for _, line := range nonemptyLines(out) {
			if priority := baselineRulePriority(line); priority >= 10000 && priority <= 29999 {
				b.PolicyRules4 = append(b.PolicyRules4, line)
			}
		}
	} else {
		return fmt.Errorf("снимок policy rules IPv4: %w", ruleErr)
	}

	for _, key := range sysctl.ManagedKeys() {
		captureSysctlValue(root, key, b.Sysctl)
	}
	confRoot := rooted(root, "/proc/sys/net/ipv6/conf")
	entries, readErr := os.ReadDir(confRoot)
	if readErr == nil {
		for _, entry := range entries {
			if !entry.IsDir() || entry.Name() == "all" || entry.Name() == "default" {
				continue
			}
			for _, key := range sysctl.ManagedPerInterfaceIPv6Keys() {
				captureSysctlPath(root, filepath.Join("net", "ipv6", "conf", entry.Name(), key), b.Sysctl)
			}
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("снимок IPv6 sysctl интерфейсов: %w", readErr)
	}
	b.Tuned.Enabled = commandState(ctx, runner, "is-enabled", "tuned.service")
	b.Tuned.Active = commandState(ctx, runner, "is-active", "tuned.service")
	b.Timesyncd.Enabled = commandState(ctx, runner, "is-enabled", "systemd-timesyncd.service")
	b.Timesyncd.Active = commandState(ctx, runner, "is-active", "systemd-timesyncd.service")
	b.Resolved.Enabled = commandState(ctx, runner, "is-enabled", "systemd-resolved.service")
	b.Resolved.Active = commandState(ctx, runner, "is-active", "systemd-resolved.service")
	b.NetworkServices = map[string]serviceBaseline{}
	for _, unit := range networkBaselineUnits {
		b.NetworkServices[unit] = serviceBaseline{
			Enabled: commandState(ctx, runner, "is-enabled", unit),
			Active:  commandState(ctx, runner, "is-active", unit),
		}
	}
	// Hotplug interfaces can be configured by ifup@ even when networking.service
	// is inactive. Record live ifupdown ownership separately from unit state.
	if out, queryErr := runner.Run(ctx, "ifquery", "--list"); queryErr == nil {
		for _, name := range strings.Fields(out) {
			if !validLinkName(name) || strings.HasPrefix(name, "-") {
				continue
			}
			if _, stateErr := runner.Run(ctx, "ifquery", "--state", name); stateErr == nil {
				b.IfupdownInterfaces = append(b.IfupdownInterfaces, name)
			}
		}
	}
	if b.Hostname, err = runner.Run(ctx, "hostnamectl", "--static"); err != nil {
		return fmt.Errorf("снимок имени машины: %w", err)
	}
	b.Hostname = strings.TrimSpace(b.Hostname)
	if b.Timezone, err = runner.Run(ctx, "timedatectl", "show", "--property=Timezone", "--value"); err != nil {
		return fmt.Errorf("снимок часового пояса: %w", err)
	}
	b.Timezone = strings.TrimSpace(b.Timezone)
	if b.TimesyncdConfig, err = captureFileBaseline(rooted(root, "/etc/systemd/timesyncd.conf.d/90-netos.conf")); err != nil {
		return fmt.Errorf("снимок конфигурации timesyncd: %w", err)
	}
	if len(b.TimesyncdConfig.LinkTarget) != 0 {
		// Older uninstallers must reject this snapshot before changing the host.
		b.Version = 2
	}

	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := system.WriteFileAtomic(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("запись системного baseline: %w", err)
	}
	return nil
}

func rooted(root, path string) string {
	if root == "" {
		return path
	}
	return filepath.Join(root, path)
}

func captureSysctlValue(root, key string, dst map[string]string) {
	captureSysctlPath(root, filepath.Join(strings.Split(key, ".")...), dst)
}

func captureSysctlPath(root, relative string, dst map[string]string) {
	path := rooted(root, filepath.Join("/proc/sys", relative))
	if data, err := os.ReadFile(path); err == nil {
		dst[filepath.ToSlash(relative)] = strings.TrimSpace(string(data))
	}
}

func commandState(ctx context.Context, runner system.Runner, verb, unit string) string {
	out, _ := runner.Run(ctx, "systemctl", verb, unit)
	return strings.TrimSpace(out)
}

func captureFileBaseline(path string) (fileBaseline, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return fileBaseline{}, nil
	}
	if err != nil {
		return fileBaseline{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return fileBaseline{}, err
		}
		return fileBaseline{Exists: true, LinkTarget: []byte(target)}, nil
	}
	if !info.Mode().IsRegular() {
		return fileBaseline{}, fmt.Errorf("%s не является обычным файлом", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileBaseline{}, err
	}
	return fileBaseline{Exists: true, Mode: uint32(info.Mode().Perm()), Data: data}, nil
}

func nonemptyLines(value string) []string {
	var out []string
	for _, line := range strings.Split(value, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func baselineRulePriority(line string) int {
	first, _, _ := strings.Cut(strings.TrimSpace(line), ":")
	value, err := strconv.Atoi(first)
	if err != nil {
		return -1
	}
	return value
}

func (m *Manager) readSystemBaseline() (*systemBaseline, error) {
	data, err := os.ReadFile(filepath.Join(m.sys(systemBaselineDir), "state.json"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var b systemBaseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("разбор системного baseline: %w", err)
	}
	var fields struct {
		IPTables4 *string `json:"iptables4"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	file := b.TimesyncdConfig
	validVersion := b.Version == 1 && len(file.LinkTarget) == 0 ||
		b.Version == 2 && file.Exists && len(file.LinkTarget) > 0 && bytes.IndexByte(file.LinkTarget, 0) < 0 && len(file.Data) == 0
	if !validVersion || fields.IPTables4 == nil || b.Sysctl == nil {
		return nil, errors.New("системный baseline неполон или имеет неизвестную версию")
	}
	return &b, nil
}

// iptables-restore only flushes tables mentioned in its input.
func missingFirewallTables(snapshot string, ipv4 bool) (filter, nat, mangle string) {
	filter, nat, mangle = emptyFilter, emptyNAT, emptyMangle
	if !ipv4 {
		nat = ""
	}
	for line := range strings.Lines(snapshot) {
		switch strings.TrimSpace(line) {
		case "*filter":
			filter = ""
		case "*nat":
			nat = ""
		case "*mangle":
			mangle = ""
		default:
			continue
		}
		if filter == "" && nat == "" && mangle == "" {
			break
		}
	}
	return filter, nat, mangle
}

func baselineFirewallRules(snapshot string, ipv4 bool) string {
	filter, nat, mangle := missingFirewallTables(snapshot, ipv4)
	if filter == "" && nat == "" && mangle == "" {
		return snapshot
	}
	separator := ""
	if snapshot != "" && !strings.HasSuffix(snapshot, "\n") {
		separator = "\n"
	}
	return snapshot + separator + filter + nat + mangle
}

func (m *Manager) restoreBaselineFirewall(ctx context.Context, b *systemBaseline) error {
	rules4 := baselineFirewallRules(b.IPTables4, true)
	if err := m.Run(ctx, command{name: "iptables-restore", stdin: rules4, feedStdin: true}); err != nil {
		return m.uninstallFirewallFailure(ctx, b, "восстановление IPv4 firewall", err)
	}
	if b.IPTables6Exists {
		rules6 := baselineFirewallRules(b.IPTables6, false)
		if err := m.Run(ctx, command{name: "ip6tables-restore", stdin: rules6, feedStdin: true}); err != nil {
			return fmt.Errorf("восстановление IPv6 firewall: %w", err)
		}
	}
	return nil
}

func (m *Manager) restoreBaselineRouting(ctx context.Context, b *systemBaseline) error {
	for _, item := range []struct {
		family string
		lines  []string
	}{
		{"-4", append(append([]string(nil), b.StaticRoutes4...), b.DefaultRoutes4...)},
		{"-6", append(append([]string(nil), b.StaticRoutes6...), b.DefaultRoutes6...)},
	} {
		seen := map[string]bool{}
		for _, line := range item.lines {
			if seen[line] {
				continue
			}
			seen[line] = true
			fields, restorable := baselineRouteFields(line)
			if !restorable {
				continue
			}
			args := append([]string{item.family, "route", "replace"}, fields...)
			if err := m.run(ctx, "ip", args...); err != nil {
				// Маршрут, который не удалось вернуть, — не повод бросить
				// удаление на середине: unit к этому моменту уже выключен, и
				// прерывание оставило бы систему без остального baseline.
				fmt.Fprintf(m.Out, "Предупреждение: маршрут %q не восстановлен: %v\n", line, err)
			}
		}
	}
	for _, line := range b.PolicyRules4 {
		priority := baselineRulePriority(line)
		if priority < 10000 || priority > 29999 {
			continue
		}
		_, tail, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		args := []string{"-4", "rule", "add", "priority", strconv.Itoa(priority)}
		args = append(args, strings.Fields(tail)...)
		if err := m.run(ctx, "ip", args...); err != nil {
			return fmt.Errorf("восстановление policy rule %q: %w", line, err)
		}
	}
	return nil
}

// baselineRouteFields готовит сохранённую строку «ip route show» к обратной
// подстановке через «ip route replace».
//
// Динамические маршруты не восстанавливаются вовсе: их ставит не netOS, а
// ядро, RA или клиент DHCP, и после удаления они появятся сами. Попытка
// вернуть такой маршрут не просто лишняя — она проваливалась: вывод содержит
// «expires 1621sec», а на входе это не атрибут, а ошибка «expires value is
// invalid». Удаление обрывалось с уже выключенным юнитом и наполовину
// возвращённой системой.
func baselineRouteFields(line string) ([]string, bool) {
	fields := strings.Fields(line)
	for i, field := range fields {
		if field == "expires" {
			return nil, false
		}
		if field == "proto" && i+1 < len(fields) {
			switch fields[i+1] {
			case "ra", "dhcp", "kernel", "redirect":
				return nil, false
			}
		}
	}
	if len(fields) == 0 {
		return nil, false
	}
	return fields, true
}

func (m *Manager) restoreBaselineSysctl(b *systemBaseline) error {
	keys := make([]string, 0, len(b.Sysctl))
	for key := range b.Sysctl {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		path := filepath.Join(m.sys("/proc/sys"), filepath.FromSlash(key))
		if err := os.WriteFile(path, []byte(b.Sysctl[key]), 0o644); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("восстановление sysctl %s: %w", key, err)
		}
	}
	return nil
}

func (m *Manager) restoreBaselineTuned(ctx context.Context, b *systemBaseline) error {
	_, err := m.restoreHostService(ctx, "tuned.service", b.Tuned)
	return err
}

func (m *Manager) restoreBaselineHostSettings(ctx context.Context, b *systemBaseline) error {
	if b.Hostname != "" {
		if err := m.run(ctx, "hostnamectl", "set-hostname", b.Hostname); err != nil {
			return fmt.Errorf("восстановление имени машины: %w", err)
		}
	}
	if b.Timezone != "" {
		if err := m.run(ctx, "timedatectl", "set-timezone", b.Timezone); err != nil {
			return fmt.Errorf("восстановление часового пояса: %w", err)
		}
	}
	path := m.sys("/etc/systemd/timesyncd.conf.d/90-netos.conf")
	if target := b.TimesyncdConfig.LinkTarget; len(target) > 0 {
		if err := system.RestoreSymlinkAtomic(path, string(target)); err != nil {
			return fmt.Errorf("восстановление ссылки timesyncd: %w", err)
		}
	} else if b.TimesyncdConfig.Exists {
		mode := os.FileMode(b.TimesyncdConfig.Mode)
		if mode == 0 {
			mode = 0o644
		}
		if err := system.WriteFileAtomic(path, b.TimesyncdConfig.Data, mode); err != nil {
			return fmt.Errorf("восстановление конфигурации timesyncd: %w", err)
		}
	} else if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("удаление конфигурации timesyncd netOS: %w", err)
	}
	present, err := m.restoreHostService(ctx, "systemd-timesyncd.service", b.Timesyncd)
	if err != nil {
		return fmt.Errorf("восстановление timesyncd: %w", err)
	}
	if present && b.Timesyncd.Active == "active" {
		if err := m.run(ctx, "systemctl", "restart", "systemd-timesyncd.service"); err != nil {
			return fmt.Errorf("перечитывание восстановленной конфигурации timesyncd: %w", err)
		}
	}
	return nil
}

func (m *Manager) restoreBaselineResolved(ctx context.Context, b *systemBaseline) error {
	_, err := m.restoreHostService(ctx, "systemd-resolved.service", b.Resolved)
	return err
}

// restoreHostService skips a service whose package was removed after netOS was
// installed: resolvconf replaces systemd-resolved, chrony replaces timesyncd.
// Failing here would stop uninstall before the original network is returned.
func (m *Manager) restoreHostService(ctx context.Context, unit string, state serviceBaseline) (present bool, err error) {
	load, err := m.Output(ctx, "systemctl", "show", "--property=LoadState", "--value", unit)
	if err == nil && strings.TrimSpace(load) == "not-found" {
		if state.Enabled != "not-found" {
			fmt.Fprintf(m.Err, "Предупреждение: %s больше не установлена, её состояние не восстанавливается\n", unit)
		}
		return false, nil
	}
	return true, m.restoreServiceBaseline(ctx, unit, state)
}

// The final daemon-reload of uninstall covers these unit file changes, and
// start or stop of an already loaded unit does not need one.
func (m *Manager) restoreServiceBaseline(ctx context.Context, unit string, state serviceBaseline) error {
	switch state.Enabled {
	case "enabled":
		if err := m.run(ctx, "systemctl", "enable", "--no-reload", unit); err != nil {
			return err
		}
	case "enabled-runtime":
		if err := m.run(ctx, "systemctl", "enable", "--no-reload", "--runtime", unit); err != nil {
			return err
		}
	case "disabled":
		if err := m.run(ctx, "systemctl", "disable", "--no-reload", unit); err != nil {
			return err
		}
	case "masked":
		if err := m.run(ctx, "systemctl", "mask", "--no-reload", unit); err != nil {
			return err
		}
	case "masked-runtime":
		if err := m.run(ctx, "systemctl", "mask", "--no-reload", "--runtime", unit); err != nil {
			return err
		}
	}
	switch state.Active {
	case "active", "activating", "reloading":
		return m.run(ctx, "systemctl", "start", unit)
	case "inactive", "failed", "deactivating":
		// is-active reports inactive even for a unit that does not exist.
		// Such a unit is already stopped; systemctl stop would fail and abort
		// uninstall. Check the current load state rather than skipping based
		// on the baseline: a previously absent unit may now be installed.
		loadState, err := m.Output(ctx, "systemctl", "show", "--property=LoadState", "--value", unit)
		if err != nil {
			return fmt.Errorf("проверка состояния %s: %w", unit, err)
		}
		if strings.TrimSpace(loadState) == "not-found" {
			return nil
		}
		return m.run(ctx, "systemctl", "stop", unit)
	}
	return nil
}

type ownedLinkRecord struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	IFB       string `json:"ifb"`
}

// ownedVirtualInterfaceNames reads the exact ownership journals maintained by
// the interface, channel, VPN-server and QoS subsystems. A name prefix is not
// ownership: administrators and container runtimes commonly create br-* and
// bond-* links of their own.
func (m *Manager) ownedVirtualInterfaceNames() (map[string]bool, error) {
	names := map[string]bool{}
	var problems []string
	ownedLinks := filepath.Join(m.StateDir, "owned-links")
	if data, err := os.ReadFile(ownedLinks); err == nil {
		for _, name := range nonemptyLines(string(data)) {
			if validLinkName(name) {
				names[name] = true
			} else {
				problems = append(problems, fmt.Sprintf("некорректное имя в %s: %q", ownedLinks, name))
			}
		}
	} else if !os.IsNotExist(err) {
		problems = append(problems, fmt.Sprintf("%s: %v", ownedLinks, err))
	}

	for _, path := range []string{
		filepath.Join(m.StateDir, "generated", "owned-channels.json"),
		filepath.Join(m.StateDir, "generated", "owned-vpn-servers.json"),
		filepath.Join(m.StateDir, "generated", "owned-qos.json"),
		filepath.Join(m.StateDir, "generated", "owned-tunnels.json"),
	} {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		var records []ownedLinkRecord
		if err := json.Unmarshal(data, &records); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		for _, record := range records {
			for _, name := range []string{record.Name, record.IFB} {
				if name == "" {
					continue
				}
				if validLinkName(name) {
					names[name] = true
				} else {
					problems = append(problems, fmt.Sprintf("некорректное имя в %s: %q", path, name))
				}
			}
		}
	}
	if len(problems) > 0 {
		return names, errors.New(strings.Join(problems, "; "))
	}
	return names, nil
}

func validLinkName(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) <= 15 &&
		!strings.ContainsAny(name, "/\\\x00\r\n\t ")
}

func legacyUnambiguousNetOSLink(name string) bool {
	for _, prefix := range []string{"wg-ch", "tun-ch", "wg-srv", "xfrm-ch", "xfrm-srv", "ifb-netos-"} {
		if suffix := strings.TrimPrefix(name, prefix); suffix != name && suffix != "" {
			if _, err := strconv.Atoi(suffix); err == nil {
				return true
			}
		}
	}
	return false
}

// Remove exact owned addresses, preserving unrelated management addresses.
func (m *Manager) removeOwnedAddresses(ctx context.Context) error {
	return m.removeOwnedAddressesExcept(ctx, "", "", nil)
}

func (m *Manager) removeOwnedAddressesExcept(ctx context.Context, keepInterface, keepAddress string, recordLink func(string)) error {
	for _, filename := range []string{"owned-network-addresses.json", "owned-wan-addresses.json"} {
		data, err := os.ReadFile(filepath.Join(m.StateDir, "generated", filename))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		var records []struct {
			Interface string `json:"interface"`
			Address   string `json:"address"`
		}
		if err := json.Unmarshal(data, &records); err != nil {
			return err
		}
		for _, item := range records {
			prefix, err := netip.ParsePrefix(item.Address)
			if err != nil || !validLinkName(item.Interface) {
				return fmt.Errorf("invalid address ownership in %s", filename)
			}
			if item.Interface == keepInterface && item.Address == keepAddress {
				continue
			}
			if recordLink != nil {
				recordLink(item.Interface)
			}
			family := "-4"
			if prefix.Addr().Is6() {
				family = "-6"
			}
			if err := m.run(ctx, "ip", family, "addr", "del", item.Address, "dev", item.Interface); err != nil {
				text := strings.ToLower(err.Error())
				if !strings.Contains(text, "cannot assign requested address") && !strings.Contains(text, "ipv4: address not found") && !strings.Contains(text, "ipv6: address not found") && !strings.Contains(text, "cannot find device") && !strings.Contains(text, "no such") {
					return err
				}
			}
		}
	}
	return nil
}

func (m *Manager) removeOwnedQoS(ctx context.Context) error {
	interfaces := map[string]bool{}
	wanPath := filepath.Join(m.StateDir, "generated", "owned-qos.json")
	if data, err := os.ReadFile(wanPath); err == nil {
		var records []ownedLinkRecord
		if err := json.Unmarshal(data, &records); err != nil {
			return fmt.Errorf("чтение QoS ownership %s: %w", wanPath, err)
		} else {
			for _, record := range records {
				if !validLinkName(record.Interface) {
					return fmt.Errorf("invalid QoS interface in %s", wanPath)
				}
				interfaces[record.Interface] = true
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	clientPath := filepath.Join(m.StateDir, "generated", "owned-qos-clients.json")
	if data, err := os.ReadFile(clientPath); err == nil {
		var names []string
		if err := json.Unmarshal(data, &names); err != nil {
			return fmt.Errorf("чтение QoS ownership %s: %w", clientPath, err)
		} else {
			for _, name := range names {
				if !validLinkName(name) {
					return fmt.Errorf("invalid QoS interface in %s", clientPath)
				}
				interfaces[name] = true
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for name := range interfaces {
		// Delete redirect filters before their destination IFB can be removed.
		for _, kind := range []string{"ingress", "root"} {
			if err := m.run(ctx, "tc", "qdisc", "del", "dev", name, kind); err != nil {
				text := strings.ToLower(err.Error())
				if !strings.Contains(text, "no such") && !strings.Contains(text, "not found") && !strings.Contains(text, "cannot find") && !strings.Contains(text, "handle of zero") && !strings.Contains(text, "error: invalid handle.") {
					return err
				}
			}
		}
	}
	return nil
}
