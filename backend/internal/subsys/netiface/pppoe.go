package netiface

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

// Клиент PPPoE для аплинка.
//
// Провайдер, выдающий интернет по логину и паролю, — самый обычный случай для
// домашнего подключения, и без него netOS на такой линии просто не поднимется.
//
// Соединение держит pppd с плагином rp-pppoe: он работает в ядре и не требует
// отдельного демона поверх. Как и клиент DHCP, каждый аплинк получает свой
// systemd-юнит, чтобы перезапуск netosd не рвал установленную сессию.
var pppoeConfDir = "/var/lib/netos/generated"

// PPPoEInterface возвращает имя интерфейса, который поднимет аплинк.
//
// Имя обязано быть предсказуемым: на него ссылаются зоны файрволла, и
// «какой-нибудь ppp0» здесь не годится — при двух аплинках номера зависели бы
// от порядка подключения.
func PPPoEInterface(wanID string) string { return "ppp-" + wanID }

// renderPPPoEConf собирает файл параметров pppd для одного аплинка.
func renderPPPoEConf(w config.WAN, iface string) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("# Сгенерировано netOS. Правки будут перезаписаны при следующем применении.")
	line("")
	line("plugin rp-pppoe.so")
	// Физический интерфейс, на котором идёт разговор с концентратором.
	line("nic-%s", iface)
	line("ifname %s", PPPoEInterface(w.ID))
	line("")

	line("user %q", w.Username)
	// Пароль лежит здесь, а не в общесистемном /etc/ppp/pap-secrets: этот файл
	// netOS перезаписывает целиком и держит с правами 0600, а общий разделяется
	// с другими потребителями ppp, и вычищать оттуда свои строки надёжно нельзя.
	line("password %q", w.Password)
	// Пароль не должен попадать в журнал.
	line("hide-password")
	// Себя провайдеру доказываем, а от него аутентификации не требуем: её
	// запрос сломал бы соединение с большинством концентраторов.
	line("noauth")
	line("")

	if w.Service != "" {
		line("rp_pppoe_service %q", w.Service)
	}
	if w.AC != "" {
		line("rp_pppoe_ac %q", w.AC)
	}

	// Адрес выдаёт провайдер, свой не предлагаем.
	line("noipdefault")
	line("defaultroute")
	// Метрика решает, какой аплинк станет основным при нескольких подключениях.
	line("defaultroute-metric %d", w.Metric)
	// replacedefaultroute намеренно не используется: он затирает маршруты
	// других аплинков, а приоритет между ними — дело метрики.
	line("")

	// resolv.conf роутера принадлежит netOS: провайдерские серверы имён
	// подставляются через конфигурацию резолвера, а не поверх неё.
	line("# usepeerdns не указан намеренно: резолвером роутера владеет netOS")

	// IPv6 подавляется на всех уровнях — не даём поднять его и здесь.
	if w.MTU > 0 {
		line("mtu %d", w.MTU)
		line("mru %d", w.MTU)
	} else {
		// 1492 = 1500 минус 8 байт заголовка PPPoE.
		line("mtu 1492")
		line("mru 1492")
	}
	line("noipv6")
	line("")

	// Обрыв линии обнаруживаем сами: без echo pppd будет считать мёртвую
	// сессию живой, пока провайдер не пришлёт что-нибудь.
	line("lcp-echo-interval 20")
	line("lcp-echo-failure 3")
	// Переподключаемся бесконечно: аплинк не должен требовать вмешательства
	// человека после ночного обрыва у провайдера.
	line("persist")
	line("maxfail 0")
	line("holdoff 5")
	return b.String()
}

// pppoeUnit собирает systemd-юнит клиента для одного аплинка.
func pppoeUnit(w config.WAN, iface, confPath string) string {
	return `[Unit]
Description=netOS: PPPoE-аплинк ` + w.Name + ` на интерфейсе ` + iface + `
After=network-pre.target
BindsTo=sys-subsystem-net-devices-` + systemdEscape(iface) + `.device
After=sys-subsystem-net-devices-` + systemdEscape(iface) + `.device

[Service]
Type=simple
# nodetach оставляет pppd на переднем плане, чтобы за перезапуском следил
# systemd, а не встроенный в pppd механизм демонизации.
ExecStart=/usr/sbin/pppd file ` + confPath + ` nodetach
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`
}

// ensurePPPoE создаёт файлы и поднимает клиента для одного аплинка.
func (s *WAN) ensurePPPoE(ctx context.Context, w config.WAN, iface string) error {
	confPath := pppoeConfPath(w.ID)
	conf := []byte(renderPPPoEConf(w, iface))
	unitName := pppoeUnitName(w.ID)
	unitPath := filepath.Join(systemdUnitDir, unitName)
	unit := []byte(pppoeUnit(w, iface, confPath))
	confChanged := !system.AtomicFileMatches(confPath, conf, 0600)
	unitChanged := !system.AtomicFileMatches(unitPath, unit, 0644)
	// Файлы могут совпадать уже после неудачного reload или restart.
	// Маркер переживает перезапуск netosd и не содержит параметров провайдера.
	pendingPath := confPath + ".pending"
	info, err := os.Lstat(pendingPath)
	pending := err == nil
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if pending && !info.Mode().IsRegular() {
		return fmt.Errorf("маркер применения PPPoE %s не является обычным файлом", pendingPath)
	}
	needsRestart := pending || confChanged || unitChanged
	if needsRestart && !pending {
		if err := system.WriteFileAtomic(pendingPath, nil, 0600); err != nil {
			return fmt.Errorf("подготовка применения PPPoE: %w", err)
		}
	}
	if confChanged {
		if err := system.WriteFileAtomic(confPath, conf, 0600); err != nil {
			return fmt.Errorf("запись конфигурации PPPoE: %w", err)
		}
	}
	if unitChanged {
		if err := system.WriteFileAtomic(unitPath, unit, 0644); err != nil {
			return fmt.Errorf("запись юнита PPPoE: %w", err)
		}
	}
	if unitChanged || pending {
		if _, err := s.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}

	if !s.unitEnabled(ctx, unitName) {
		if _, err := s.Runner.Run(ctx, "systemctl", "enable", unitName); err != nil {
			return err
		}
	}
	// Рвать установленную сессию без причины нельзя: переподключение к
	// провайдеру занимает секунды и меняет внешний адрес. Перезапускаем только
	// когда изменились параметры или клиент не работает.
	if !needsRestart && s.unitActive(ctx, unitName) {
		return nil
	}
	if _, err := s.Runner.Run(ctx, "systemctl", "restart", unitName); err != nil {
		return fmt.Errorf("запуск PPPoE на %s: %w", iface, err)
	}
	if needsRestart {
		return os.Remove(pendingPath)
	}
	return nil
}

func (s *WAN) unitActive(ctx context.Context, unit string) bool {
	out, err := s.Runner.Run(ctx, "systemctl", "is-active", unit)
	if err != nil {
		return false
	}
	return strings.TrimSpace(out) == "active"
}

func (s *WAN) unitEnabled(ctx context.Context, unit string) bool {
	out, err := s.Runner.Run(ctx, "systemctl", "is-enabled", unit)
	return err == nil && strings.TrimSpace(out) == "enabled"
}

func pppoeConfPath(wanID string) string {
	return filepath.Join(pppoeConfDir, "pppoe-"+wanID+".conf")
}

func pppoeUnitName(wanID string) string { return "netos-pppoe-" + wanID + ".service" }

// cleanupPPPoE останавливает и удаляет клиентов аплинков, которых больше нет в
// конфигурации.
func (s *WAN) cleanupPPPoE(ctx context.Context, wanted map[string]bool) error {
	units, err := filepath.Glob(filepath.Join(systemdUnitDir, "netos-pppoe-*.service"))
	if err != nil {
		return err
	}
	changed := false
	for _, unitPath := range units {
		base := filepath.Base(unitPath)
		id := strings.TrimSuffix(strings.TrimPrefix(base, "netos-pppoe-"), ".service")
		if wanted[id] {
			continue
		}
		// Отсутствующий юнит не ошибка: до него мог не дойти прошлый запуск.
		_, stopErr := s.Runner.Run(ctx, "systemctl", "disable", "--now", base)
		if s.unitActive(ctx, base) {
			if stopErr != nil {
				return fmt.Errorf("остановка %s: %w", base, stopErr)
			}
			return fmt.Errorf("служба %s осталась активной", base)
		}
		if linkExists(PPPoEInterface(id)) {
			return fmt.Errorf("интерфейс %s остался после остановки %s", PPPoEInterface(id), base)
		}
		if err := system.NewSystemd(s.Runner).ResetFailed(ctx, base); err != nil {
			return fmt.Errorf("очистка failed-state %s: %w", base, err)
		}
		if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("удаление %s: %w", unitPath, err)
		}
		if err := os.Remove(pppoeConfPath(id)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("удаление %s: %w", pppoeConfPath(id), err)
		}
		changed = true
	}
	confs, err := filepath.Glob(filepath.Join(pppoeConfDir, "pppoe-*.conf*"))
	if err != nil {
		return err
	}
	for _, confPath := range confs {
		base := filepath.Base(confPath)
		id, owned := strings.CutSuffix(strings.TrimSuffix(strings.TrimPrefix(base, "pppoe-"), ".pending"), ".conf")
		if !owned {
			continue
		}
		if wanted[id] {
			continue
		}
		if err := os.Remove(confPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("удаление %s: %w", confPath, err)
		}
	}
	if changed {
		if _, err := s.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	return nil
}

// waitPPPoE ждёт, пока сессия установится.
//
// Дозвон до концентратора занимает секунды, а проверка после применения идёт
// сразу за ним. Без ожидания движок счёл бы верную конфигурацию неудачной и
// откатил её — то есть PPPoE нельзя было бы включить в принципе.
func (s *WAN) waitPPPoE(ctx context.Context, w config.WAN) error {
	timeout := s.PPPoETimeout
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	interval := s.PPPoePoll
	if interval <= 0 {
		interval = time.Second
	}

	// До установки компонентов (запуск после переустановки) сессию держать
	// нечему. Проверка идёт до WaitTimeout: иначе это ожидание засчиталось бы
	// провайдеру, и после установки сессию уже не ждали бы.
	daemon := "/usr/sbin/pppd"
	if w.Proto == "l2tp" {
		daemon = "/usr/sbin/xl2tpd"
	}
	if daemonMissing(daemon) && !s.pppReady(ctx, w.ID) {
		return fmt.Errorf("аплинк %s не поднят: программа %s ещё не установлена", w.Name, daemon)
	}

	deadline := time.Now().Add(apply.WaitTimeout(ctx, timeout))
	for {
		if s.pppReady(ctx, w.ID) {
			return nil
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
	return fmt.Errorf(
		"аплинк %s не поднялся за %s: проверьте логин, пароль и то, что кабель провайдера включён в нужный порт",
		w.Name, timeout)
}

// daemonMissing подменяется в тестах.
var daemonMissing = func(path string) bool {
	_, err := os.Stat(path)
	return os.IsNotExist(err)
}

// pppReady: pppd sets the address before bringing the link up (ipcp_up: sifaddr,
// ip-pre-up, sifup). A default route added in between fails with
// "Device for nexthop is not up", so "up" is part of readiness.
func (s *WAN) pppReady(ctx context.Context, id string) bool {
	out, err := s.Runner.Run(ctx, "ip", "-4", "-o", "addr", "show", "dev", PPPoEInterface(id), "up")
	return err == nil && strings.Contains(out, " inet ")
}

// RenderPPP собирает для `netos render` файлы аплинков PPPoE и L2TP.
// Отбор совпадает с Apply: включённый аплинк с известным интерфейсом.
func RenderPPP(cfg *config.Config) string {
	var b strings.Builder
	for _, w := range cfg.WANs {
		// Поиск интерфейса линейный: только для аплинков PPP, а не для каждого DHCP.
		if !w.Enabled || (w.Proto != "pppoe" && w.Proto != "l2tp") {
			continue
		}
		iface := cfg.InterfaceName(w.Interface)
		if iface == "" {
			continue
		}
		switch w.Proto {
		case "pppoe":
			fmt.Fprintf(&b, "# --- %s ---\n%s\n", pppoeConfPath(w.ID), renderPPPoEConf(w, iface))
		case "l2tp":
			fmt.Fprintf(&b, "# --- %s ---\n%s\n", l2tpConfPath(w.ID), renderL2TPConf(w))
			fmt.Fprintf(&b, "# --- %s ---\n%s\n", l2tpPPPPath(w.ID), renderL2TPPPP(w))
		}
	}
	return b.String()
}
