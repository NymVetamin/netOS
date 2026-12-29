package channels

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

// L2TPLocalPort — UDP-порт клиента L2TP этого канала.
func L2TPLocalPort(ch config.Channel) int { return 20000 + ch.Index }

func l2tpUnitName(ch config.Channel) string {
	return fmt.Sprintf("netos-vpn-l2tp-ch%d.service", ch.Index)
}

func (s *Subsystem) l2tpPaths(ch config.Channel) (conf, ppp, unit string) {
	base := filepath.Join(s.StateDir, fmt.Sprintf("vpn-l2tp-ch%d", ch.Index))
	return base + ".conf", base + ".ppp", filepath.Join(s.UnitDir, l2tpUnitName(ch))
}

func (s *Subsystem) l2tpServerPath(ch config.Channel) string {
	return filepath.Join(s.StateDir, fmt.Sprintf("vpn-l2tp-ch%d.server", ch.Index))
}

// rememberL2TPServer сохраняет адреса сервера для firewall: в настройке может
// быть имя, а загрузка правил не должна зависеть от DNS. Если имя сейчас не
// разрешается, остаются прежние адреса.
func (s *Subsystem) rememberL2TPServer(ctx context.Context, ch config.Channel, server string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", server)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	lines := make([]string, len(addrs))
	for i, addr := range addrs {
		lines[i] = addr.Unmap().String()
	}
	slices.Sort(lines)
	return writeFileIfChanged(s.l2tpServerPath(ch), []byte(strings.Join(slices.Compact(lines), "\n")+"\n"), 0o600)
}

// L2TPServerAddresses возвращает адреса сервера канала: IP из настройки или
// сохранённые для этого имени. У другого имени в черновике адреса ещё нет.
func (s *Subsystem) L2TPServerAddresses(ch config.Channel) []string {
	l2tp, err := ch.L2TPConfig()
	if err != nil {
		return nil
	}
	if ip := net.ParseIP(l2tp.Server).To4(); ip != nil {
		return []string{ip.String()}
	}
	confPath, _, _ := s.l2tpPaths(ch)
	if conf, _ := os.ReadFile(confPath); !strings.Contains(string(conf), "\nlns = "+l2tp.Server+"\n") {
		return nil
	}
	data, _ := os.ReadFile(s.l2tpServerPath(ch))
	return strings.Fields(string(data))
}

func renderL2TPConf(ch config.Channel, l2tp config.L2TPChannelConfig, ppp string) string {
	return fmt.Sprintf("[global]\nport = %d\naccess control = no\n\n[lac netos-ch%d]\nlns = %s\nname = %s\npppoptfile = %s\nrequire authentication = no\nautodial = yes\nredial = yes\nredial timeout = 5\nmax redials = 2000000000\nlength bit = yes\n", 20000+ch.Index, ch.Index, l2tp.Server, l2tp.Username, ppp)
}

func renderL2TPPPP(ch config.Channel, l2tp config.L2TPChannelConfig) string {
	mtu := l2tp.MTU
	if mtu == 0 {
		mtu = 1400
	}
	return fmt.Sprintf("ifname %s\nuser %q\npassword %q\nhide-password\nnoauth\nnoipdefault\nnodefaultroute\nmtu %d\nmru %d\nnoipv6\nlcp-echo-interval 20\nlcp-echo-failure 3\n", InterfaceName(ch), l2tp.Username, l2tp.Password, mtu, mtu)
}

func renderL2TPUnit(ch config.Channel, conf string) string {
	unit := fmt.Sprintf(`[Unit]
Description=netOS: L2TP channel %s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/sbin/xl2tpd -D -c %s -p /run/netos-l2tp-ch%d.pid -C /run/netos-l2tp-ch%d.ctl
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, ch.Name, conf, ch.Index, ch.Index)
	if ch.UsesL2TPIPsec() {
		unit = strings.Replace(unit, "Wants=network-online.target", "Wants=network-online.target "+l2tpIPsecName(ch)+".service\nAfter="+l2tpIPsecName(ch)+".service", 1)
		unit = strings.Replace(unit, "ExecStart=", fmt.Sprintf("ExecStartPre=/bin/sh %s\nExecStartPre=/usr/sbin/swanctl --initiate --child netos-l2tp-ch%d --uri %s --timeout 30\nExecStart=", filepath.Join(filepath.Dir(conf), l2tpIPsecName(ch)+"-guard.sh"), ch.Index, l2tpIPsecVICI(ch)), 1)
	}
	return unit
}

func (s *Subsystem) applyL2TP(ctx context.Context, ch config.Channel, wasOwned, disableIPv6 bool) (created bool, retErr error) {
	name := InterfaceName(ch)
	existedBefore := s.linkExists(name)
	if existedBefore && !wasOwned {
		return false, fmt.Errorf("интерфейс %s уже существует и не принадлежит netOS", name)
	}
	l2tp, err := ch.L2TPConfig()
	if err != nil {
		return false, err
	}
	confPath, pppPath, unitPath := s.l2tpPaths(ch)
	ipsecConf, ipsecDaemon, ipsecUnit := s.l2tpIPsecPaths(ch)
	oldUnit, _ := os.ReadFile(unitPath)
	wasSecure := strings.Contains(string(oldUnit), l2tpIPsecName(ch)+".service")
	snapshots, err := captureChannelFiles(confPath, pppPath, unitPath, ipsecConf, ipsecDaemon, ipsecUnit, s.l2tpIPsecGuardPath(ch), s.l2tpServerPath(ch))
	if err != nil {
		return false, err
	}
	mutated := false
	defer func() {
		if retErr == nil || !mutated {
			return
		}
		rollbackCtx := context.Background()
		if !wasOwned {
			s.cleanupL2TP(rollbackCtx, ch)
			_, _ = s.Runner.Run(rollbackCtx, "ip", "-4", "rule", "del", "priority", fmt.Sprint(Priority(ch)))
			_, _ = s.Runner.Run(rollbackCtx, "ip", "-4", "route", "flush", "table", fmt.Sprint(TableNumber(ch)))
			return
		}
		_, _ = s.Runner.Run(rollbackCtx, "systemctl", "stop", l2tpUnitName(ch))
		s.stopL2TPIPsec(rollbackCtx, ch)
		if err := restoreChannelFiles(snapshots); err != nil {
			retErr = fmt.Errorf("%v; rollback L2TP: %w", retErr, err)
			return
		}
		if err := s.l2tpIPsecGuard(rollbackCtx, ch, wasSecure); err != nil {
			retErr = fmt.Errorf("%v; rollback IPsec guard: %w", retErr, err)
			return
		}
		_, _ = s.Runner.Run(rollbackCtx, "systemctl", "daemon-reload")
		if _, err := s.Runner.Run(rollbackCtx, "systemctl", "restart", l2tpUnitName(ch)); err != nil {
			retErr = fmt.Errorf("%v; rollback L2TP restart: %w", retErr, err)
			return
		}
		if wasSecure {
			deadline := time.Now().Add(45 * time.Second)
			for !s.openConnectReady(rollbackCtx, name) {
				if !time.Now().Before(deadline) {
					retErr = fmt.Errorf("%v; rollback L2TP: интерфейс не восстановлен", retErr)
					return
				}
				time.Sleep(250 * time.Millisecond)
			}
		}
	}()
	conf := []byte(renderL2TPConf(ch, l2tp, pppPath))
	ppp := []byte(renderL2TPPPP(ch, l2tp))
	unit := []byte(renderL2TPUnit(ch, confPath))
	changed := system.FileChanged(confPath, conf) || system.FileChanged(pppPath, ppp) || system.FileChanged(unitPath, unit)
	restart := system.FileChanged(confPath, conf) || system.FileChanged(pppPath, ppp) || system.UnitRuntimeChanged(unitPath, unit)
	files := []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{confPath, conf, 0o600}, {pppPath, ppp, 0o600}, {unitPath, unit, 0o644},
	}
	if l2tp.IPsec {
		for _, file := range []struct {
			path string
			data []byte
			mode os.FileMode
		}{
			{s.l2tpIPsecGuardPath(ch), renderL2TPIPsecGuard(ch), 0700}, {ipsecConf, renderL2TPIPsec(ch, l2tp), 0600}, {ipsecDaemon, renderL2TPIPsecDaemon(ch), 0600}, {ipsecUnit, renderL2TPIPsecUnit(ch, ipsecConf, ipsecDaemon), 0644},
		} {
			changed = changed || system.FileChanged(file.path, file.data)
			restart = restart || system.FileChanged(file.path, file.data)
			files = append(files, file)
		}
	}
	// Stop PPP before changing protection; no unprotected reconnect in the transition.
	if restart && len(oldUnit) > 0 {
		mutated = true
		if _, err := s.Runner.Run(ctx, "systemctl", "stop", l2tpUnitName(ch)); err != nil {
			return false, err
		}
	}
	if l2tp.IPsec || wasSecure {
		mutated = true
		if err := s.l2tpIPsecGuard(ctx, ch, l2tp.IPsec); err != nil {
			return false, err
		}
	}
	if wasSecure && !l2tp.IPsec {
		s.stopL2TPIPsec(ctx, ch)
		changed = true
	}
	for _, file := range files {
		if err := writeFileIfChanged(file.path, file.data, file.mode); err != nil {
			return false, err
		}
		mutated = true
	}
	if changed {
		if _, err := s.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return false, err
		}
	}
	if l2tp.IPsec && restart {
		if _, err := s.Runner.Run(ctx, "systemctl", "restart", l2tpIPsecName(ch)+".service"); err != nil {
			return false, err
		}
	}
	unitName := l2tpUnitName(ch)
	if err := s.ensureUnitEnabled(ctx, unitName); err != nil {
		return false, err
	}
	if err := s.startTunnelUnit(ctx, ch, unitName, restart); err != nil {
		return false, fmt.Errorf("запуск L2TP: %w", err)
	}
	if err := s.waitTunnel(ctx, ch, 45*time.Second); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		err = fmt.Errorf("L2TP не подготовил интерфейс %s (UP и IPv4-адрес)", name)
		if apply.Tolerate(apply.ForLink(ctx, apply.ChannelKey(ch.ID)), err) {
			return !existedBefore && s.linkExists(name), s.holdChannel(ctx, ch, disableIPv6)
		}
		return false, err
	}
	created = !existedBefore
	if err := s.rememberL2TPServer(ctx, ch, l2tp.Server); err != nil {
		return created, err
	}
	if disableIPv6 {
		if err := s.suppressIPv6(name); err != nil {
			return created, err
		}
	}
	if err := s.ensureRoutes(ctx, ch, name); err != nil {
		return created, err
	}
	if err := s.ensureRule(ctx, ch); err != nil {
		return created, err
	}
	return created, nil
}

func (s *Subsystem) cleanupL2TP(ctx context.Context, ch config.Channel) {
	unitName := l2tpUnitName(ch)
	_, _ = s.Runner.Run(ctx, "systemctl", "disable", unitName)
	_, _ = s.Runner.Run(ctx, "systemctl", "stop", unitName)
	ipsecConf, _, _ := s.l2tpIPsecPaths(ch)
	if _, err := os.Stat(ipsecConf); err == nil || ch.UsesL2TPIPsec() {
		s.stopL2TPIPsec(ctx, ch)
		_ = s.l2tpIPsecGuard(ctx, ch, false)
	}
	conf, ppp, unit := s.l2tpPaths(ch)
	for _, path := range []string{conf, ppp, unit, s.l2tpServerPath(ch), s.l2tpIPsecGuardPath(ch)} {
		_ = os.Remove(path)
	}
	_, _ = s.Runner.Run(ctx, "systemctl", "daemon-reload")
	// xl2tpd can exit with status 1 on normal stop. Once the removed unit is
	// unloaded, clear only its failed state instead of leaving failed/not-found.
	_, _ = s.Runner.Run(ctx, "systemctl", "reset-failed", unitName)
}

// RenderTunnelClients собирает для `netos render` конфигурации включённых
// каналов L2TP, OpenConnect и IKEv2 — те же, что пишет Apply.
func (s *Subsystem) RenderTunnelClients(cfg *config.Config) (string, error) {
	var b strings.Builder
	file := func(path string, data []byte) { fmt.Fprintf(&b, "# --- %s ---\n%s\n", path, data) }
	for _, ch := range cfg.Channels {
		if !ch.Enabled {
			continue
		}
		switch ch.Type {
		case "l2tp":
			l2tp, err := ch.L2TPConfig()
			if err != nil {
				return "", err
			}
			conf, ppp, _ := s.l2tpPaths(ch)
			file(conf, []byte(renderL2TPConf(ch, l2tp, ppp)))
			file(ppp, []byte(renderL2TPPPP(ch, l2tp)))
			if l2tp.IPsec {
				ipsecConf, ipsecDaemon, _ := s.l2tpIPsecPaths(ch)
				file(ipsecConf, renderL2TPIPsec(ch, l2tp))
				file(ipsecDaemon, renderL2TPIPsecDaemon(ch))
			}
		case "openconnect":
			oc, err := ch.OpenConnectConfig()
			if err != nil {
				return "", err
			}
			conf, _, script, _ := s.openConnectPaths(ch)
			file(conf, []byte(renderOpenConnect(ch, oc, script, cfg.IPv6.Mode == "off")))
		case "ikev2":
			ike, err := ch.IKEv2Config()
			if err != nil {
				return "", err
			}
			p := s.ikev2Paths(ch)
			file(p.conf, renderIKEv2Client(ch, ike))
			file(p.daemon, renderIKEv2ClientDaemon(ch))
		}
	}
	return b.String(), nil
}
