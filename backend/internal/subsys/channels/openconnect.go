package channels

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

func openConnectUnitName(ch config.Channel) string {
	return fmt.Sprintf("netos-openconnect-ch%d.service", ch.Index)
}

func (s *Subsystem) openConnectPaths(ch config.Channel) (conf, password, script, unit string) {
	base := filepath.Join(s.StateDir, fmt.Sprintf("openconnect-ch%d", ch.Index))
	return base + ".conf", base + ".password", base + "-script", filepath.Join(s.UnitDir, openConnectUnitName(ch))
}

func openConnectCertificatePath(script string) string {
	return strings.TrimSuffix(script, "-script") + ".p12"
}

func renderOpenConnect(ch config.Channel, oc config.OpenConnectChannelConfig, script string, disableIPv6 bool) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("# Сгенерировано netOS. Пароль хранится отдельно; права файла 0600.")
	line("server=%s", oc.Server)
	if oc.AuthMode != "certificate" && oc.Username != "" {
		line("user=%s", oc.Username)
	}
	if oc.AuthMode == "certificate" || oc.AuthMode == "both" {
		line("certificate=%s", openConnectCertificatePath(script))
		line("key-password=%s", oc.CertificatePassword)
	}
	if oc.AuthMode == "certificate" {
		line("no-passwd")
	}
	line("protocol=anyconnect")
	line("interface=%s", InterfaceName(ch))
	line("script=%s", script)
	line("non-inter")
	line("syslog")
	if disableIPv6 {
		line("disable-ipv6")
	}
	if oc.AuthGroup != "" {
		line("authgroup=%s", oc.AuthGroup)
	}
	if oc.ServerCert != "" {
		line("servercert=%s", oc.ServerCert)
	}
	if oc.MTU > 0 {
		line("mtu=%d", oc.MTU)
	}
	if oc.NoDTLS {
		line("no-dtls")
	}
	if oc.NoSystemTrust {
		line("no-system-trust")
	}
	return b.String()
}

func renderOpenConnectScript(defaultMTU int) string {
	if defaultMTU == 0 {
		defaultMTU = 1400
	}
	return fmt.Sprintf(`#!/bin/sh
set -eu
case "${reason:-}" in
  connect|reconnect)
    prefix="${INTERNAL_IP4_NETMASKLEN:-32}"
    mtu=%d
    # The server may ignore the requested MTU. Keep the configured upper
    # bound while respecting a smaller negotiated tunnel MTU.
    if [ -n "${INTERNAL_IP4_MTU:-}" ] && [ "$INTERNAL_IP4_MTU" -gt 0 ] && [ "$INTERNAL_IP4_MTU" -lt "$mtu" ]; then
      mtu="$INTERNAL_IP4_MTU"
    fi
    ip link set dev "$TUNDEV" mtu "$mtu" up
    ip -4 addr flush dev "$TUNDEV"
    # Channel routes belong to its policy table. A connected route in main
    # would keep direct/fallback traffic inside this tunnel after probe failure.
    ip -4 addr add "$INTERNAL_IP4_ADDRESS/$prefix" dev "$TUNDEV" noprefixroute
    ;;
  disconnect)
    ;;
esac
`, defaultMTU)
}

func renderOpenConnectUnit(ch config.Channel, conf, password string) string {
	return `[Unit]
Description=netOS: OpenConnect-канал ` + ch.Name + `
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
StandardInput=file:` + password + `
ExecStart=/usr/sbin/openconnect --config=` + conf + ` --passwd-on-stdin
Restart=always
RestartSec=5
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
`
}

func (s *Subsystem) applyOpenConnect(ctx context.Context, ch config.Channel, wasOwned, disableIPv6 bool) (created bool, retErr error) {
	existedBefore := s.linkExists(InterfaceName(ch))
	if existedBefore && !wasOwned {
		return false, fmt.Errorf("интерфейс %s уже существует и не принадлежит netOS", InterfaceName(ch))
	}
	oc, err := ch.OpenConnectConfig()
	if err != nil {
		return false, err
	}
	confPath, passwordPath, scriptPath, unitPath := s.openConnectPaths(ch)
	certificatePath := openConnectCertificatePath(scriptPath)
	certificate, err := oc.CertificateBytes()
	if err != nil {
		return false, err
	}
	snapshots, err := captureChannelFiles(confPath, passwordPath, scriptPath, unitPath, certificatePath)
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
			s.cleanupOpenConnect(rollbackCtx, ch)
			_, _ = s.Runner.Run(rollbackCtx, "ip", "-4", "rule", "del", "priority", fmt.Sprint(Priority(ch)))
			_, _ = s.Runner.Run(rollbackCtx, "ip", "-4", "route", "flush", "table", fmt.Sprint(TableNumber(ch)))
			if s.linkExists(InterfaceName(ch)) {
				_, _ = s.Runner.Run(rollbackCtx, "ip", "link", "delete", InterfaceName(ch))
			}
			return
		}
		if err := restoreChannelFiles(snapshots); err != nil {
			retErr = fmt.Errorf("%v; rollback OpenConnect: %w", retErr, err)
			return
		}
		_, _ = s.Runner.Run(rollbackCtx, "systemctl", "daemon-reload")
		_, _ = s.Runner.Run(rollbackCtx, "systemctl", "restart", openConnectUnitName(ch))
	}()
	conf := []byte(renderOpenConnect(ch, oc, scriptPath, disableIPv6))
	password := []byte(oc.Password + "\n")
	script := []byte(renderOpenConnectScript(oc.MTU))
	unit := []byte(renderOpenConnectUnit(ch, confPath, passwordPath))
	changed := system.FileChanged(confPath, conf) || system.FileChanged(passwordPath, password) ||
		system.FileChanged(scriptPath, script) || system.FileChanged(unitPath, unit)
	_, certificateStatErr := os.Stat(certificatePath)
	certificateChanged := len(certificate) > 0 && system.FileChanged(certificatePath, certificate) || len(certificate) == 0 && !os.IsNotExist(certificateStatErr)
	restart := certificateChanged || system.FileChanged(confPath, conf) || system.FileChanged(passwordPath, password) ||
		system.FileChanged(scriptPath, script) || system.UnitRuntimeChanged(unitPath, unit)
	for _, file := range []struct {
		path string
		data []byte
		perm os.FileMode
	}{{confPath, conf, 0o600}, {passwordPath, password, 0o600}, {scriptPath, script, 0o700}, {unitPath, unit, 0o644}} {
		if err := writeFileIfChanged(file.path, file.data, file.perm); err != nil {
			return false, err
		}
		mutated = true
	}
	if len(certificate) > 0 {
		if err := writeFileIfChanged(certificatePath, certificate, 0o600); err != nil {
			return false, err
		}
	} else if err := os.Remove(certificatePath); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	unitName := openConnectUnitName(ch)
	if changed {
		if _, err := s.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return false, err
		}
	}
	if err := s.ensureUnitEnabled(ctx, unitName); err != nil {
		return false, err
	}
	active, _ := s.Runner.Run(ctx, "systemctl", "is-active", unitName)
	if restart || strings.TrimSpace(active) != "active" {
		if _, err := s.Runner.Run(ctx, "systemctl", "restart", unitName); err != nil {
			return false, fmt.Errorf("запуск OpenConnect: %w", err)
		}
	}
	if err := s.waitTunnel(ctx, ch, 20*time.Second); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		err = fmt.Errorf("OpenConnect не подготовил интерфейс %s (UP и IPv4-адрес)", InterfaceName(ch))
		if apply.Tolerate(apply.ForLink(ctx, apply.ChannelKey(ch.ID)), err) {
			return !existedBefore && s.linkExists(InterfaceName(ch)), s.holdChannel(ctx, ch, disableIPv6)
		}
		return false, err
	}
	created = !existedBefore
	if disableIPv6 {
		if err := s.suppressIPv6(InterfaceName(ch)); err != nil {
			return created, err
		}
	}
	if err := s.ensureRoutes(ctx, ch, InterfaceName(ch)); err != nil {
		return created, err
	}
	if err := s.ensureRule(ctx, ch); err != nil {
		return created, err
	}
	return created, nil
}

// startTunnelUnit запускает службу туннеля. Службы с IPsec считаются
// запущенными только после ответа сервера, поэтому там, где сервер вправе не
// отвечать, systemd их не ждёт и не перезапускает уже идущую попытку.
func (s *Subsystem) startTunnelUnit(ctx context.Context, ch config.Channel, unit string, changed bool) error {
	out, _ := s.Runner.Run(ctx, "systemctl", "is-active", unit)
	state := strings.TrimSpace(out)
	if !changed && state == "active" {
		return nil
	}
	args := []string{"restart", unit}
	if apply.Tolerable(apply.ForLink(ctx, apply.ChannelKey(ch.ID))) {
		if !changed && state == "activating" {
			return nil
		}
		args = []string{"restart", "--no-block", unit}
	}
	_, err := s.Runner.Run(ctx, "systemctl", args...)
	return err
}

// waitTunnel ждёт, пока удалённая сторона выдаст каналу адрес.
func (s *Subsystem) waitTunnel(ctx context.Context, ch config.Channel, timeout time.Duration) error {
	deadline := time.Now().Add(apply.WaitTimeout(apply.ForLink(ctx, apply.ChannelKey(ch.ID)), timeout))
	for !s.openConnectReady(ctx, InterfaceName(ch)) {
		if !time.Now().Before(deadline) {
			return fmt.Errorf("канал %s не подключился", ch.Name)
		}
		s.followL2TPRoute(ctx, ch)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return nil
}

// holdChannel закрывает трафик неподключённого канала: правило направляет его
// в таблицу канала, где до появления туннеля есть только blackhole. Маршрут
// через туннель добавит монитор канала.
func (s *Subsystem) holdChannel(ctx context.Context, ch config.Channel, disableIPv6 bool) error {
	if disableIPv6 {
		if err := s.suppressIPv6(InterfaceName(ch)); err != nil {
			return err
		}
	}
	if _, err := s.Runner.Run(ctx, "ip", "-4", "route", "replace", "blackhole", "default",
		"metric", "1000", "table", fmt.Sprint(TableNumber(ch)), "proto", fmt.Sprint(config.RouteProto)); err != nil {
		return fmt.Errorf("kill-switch канала: %w", err)
	}
	return s.ensureRule(ctx, ch)
}

// Unready перечисляет каналы, которым удалённая сторона сейчас не выдала
// адрес, и каналы WireGuard, чей сервер не определяется по имени.
func (s *Subsystem) Unready(ctx context.Context, cfg *config.Config) map[string]bool {
	out := map[string]bool{}
	for _, ch := range enabledChannels(cfg) {
		ready := true
		switch ch.Type {
		case "openconnect", "l2tp":
			ready = s.openConnectReady(ctx, InterfaceName(ch))
		case "ikev2":
			ready = s.openConnectReady(ctx, InterfaceName(ch)) && s.ikev2Established(ctx, ch)
		case "wireguard":
			if ch.WireGuardPeer == nil {
				wg, err := ch.WireGuardConfig()
				ready = err != nil || endpointResolves(ctx, wg.Endpoint)
			}
		}
		if !ready {
			out[apply.ChannelKey(ch.ID)] = true
		}
	}
	return out
}

func (s *Subsystem) ikev2Established(ctx context.Context, ch config.Channel) bool {
	sa, err := s.Runner.Run(ctx, "/usr/sbin/swanctl", "--list-sas", "--uri", ikev2ClientVICI(ch))
	return err == nil && strings.Contains(sa, "ESTABLISHED") && strings.Contains(sa, "INSTALLED")
}

// endpointResolves не обращается к DNS, когда сервер задан адресом.
func endpointResolves(ctx context.Context, endpoint string) bool {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil || net.ParseIP(host) != nil {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err = net.DefaultResolver.LookupHost(ctx, host)
	return err == nil
}

// waitEndpoint ждёт имя сервера WireGuard: wg syncconf отвергает весь файл,
// когда оно не определяется, и сам повторяет запрос больше минуты.
func waitEndpoint(ctx context.Context, ch config.Channel, endpoint string) error {
	deadline := time.Now().Add(apply.WaitTimeout(ctx, 10*time.Second))
	for !endpointResolves(ctx, endpoint) {
		if !time.Now().Before(deadline) {
			return fmt.Errorf("канал %s: имя сервера %s не определяется", ch.Name, endpoint)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return nil
}

// OpenConnect creates the TUN before its connect script brings it up and
// assigns an address. Existence alone is not sufficient to install routes.
func (s *Subsystem) openConnectReady(ctx context.Context, name string) bool {
	out, err := s.Runner.Run(ctx, "ip", "-j", "-4", "addr", "show", "dev", name)
	if err != nil {
		return false
	}
	var links []struct {
		Flags     []string `json:"flags"`
		Addresses []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(out), &links) != nil || len(links) != 1 {
		return false
	}
	up := false
	for _, flag := range links[0].Flags {
		up = up || flag == "UP"
	}
	for _, addr := range links[0].Addresses {
		if up && addr.Family == "inet" && addr.Local != "" {
			return true
		}
	}
	return false
}

func (s *Subsystem) cleanupOpenConnect(ctx context.Context, ch config.Channel) {
	unitName := openConnectUnitName(ch)
	_, _ = s.Runner.Run(ctx, "systemctl", "disable", unitName)
	_, _ = s.Runner.Run(ctx, "systemctl", "stop", unitName)
	conf, password, script, unit := s.openConnectPaths(ch)
	for _, path := range []string{conf, password, script, unit, openConnectCertificatePath(script)} {
		_ = os.Remove(path)
	}
	_, _ = s.Runner.Run(ctx, "systemctl", "daemon-reload")
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
