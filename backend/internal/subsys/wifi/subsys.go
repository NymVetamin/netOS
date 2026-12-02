// Package wifi manages hostapd instances owned by netOS.
package wifi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/system"
)

type ownedRadio struct {
	ID   string `json:"id"`
	Unit string `json:"unit"`
}

type Subsystem struct {
	Runner      system.Runner
	StateDir    string
	UnitDir     string
	SysClassNet string
}

func New(r system.Runner, stateDir string) *Subsystem {
	return &Subsystem{Runner: r, StateDir: stateDir, UnitDir: "/etc/systemd/system"}
}

func (s *Subsystem) Name() string { return "wifi" }

func enabledRadios(cfg *config.Config) []config.WiFiRadio {
	var out []config.WiFiRadio
	for _, radio := range cfg.WiFi {
		if radio.Enabled {
			out = append(out, radio)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func radioToken(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:6])
}

func unitName(radio config.WiFiRadio) string {
	return "netos-hostapd-" + radioToken(radio.ID) + ".service"
}

func (s *Subsystem) paths(radio config.WiFiRadio) (string, string) {
	token := radioToken(radio.ID)
	return filepath.Join(s.StateDir, "hostapd-"+token+".conf"), filepath.Join(s.UnitDir, "netos-hostapd-"+token+".service")
}

func (s *Subsystem) Plan(old, next *config.Config) ([]apply.Action, error) {
	return s.PlanContext(context.Background(), old, next)
}

// Keep disabled SSIDs in the saved configuration, but exclude them from the
// runtime comparison just as RenderRadio does. Preserve active BSS ordering.
func plannedRadios(cfg *config.Config) []config.WiFiRadio {
	radios := enabledRadios(cfg)
	for i := range radios {
		var active []config.WiFiSSID
		for _, ssid := range radios[i].SSIDs {
			if ssid.Enabled {
				active = append(active, ssid)
			}
		}
		radios[i].SSIDs = active
	}
	return radios
}

func (s *Subsystem) PlanContext(ctx context.Context, old, next *config.Config) ([]apply.Action, error) {
	var before []config.WiFiRadio
	if old != nil {
		before = plannedRadios(old)
	}
	after := plannedRadios(next)
	if reflect.DeepEqual(before, after) {
		if err := s.health(ctx, next, 1, true); err != nil {
			return []apply.Action{{Subsystem: s.Name(), Kind: "restart", Target: "Wi-Fi", Detail: "исправление расхождения с живыми точками доступа", Disruptive: true}}, nil
		}
		return nil, nil
	}
	return []apply.Action{{Kind: "restart", Target: "Wi-Fi", Detail: "конфигурация точек доступа", Disruptive: true}}, nil
}

func (s *Subsystem) Apply(ctx context.Context, cfg *config.Config) error {
	owned, err := s.readOwned()
	if err != nil {
		return err
	}
	wanted := map[string]config.WiFiRadio{}
	radios := enabledRadios(cfg)
	configs := make([][]byte, len(radios))
	var bridges map[string]networkBridge
	if len(radios) > 0 {
		bridges = radioBridges(cfg)
	}
	ownedIDs := map[string]ownedRadio{}
	for _, item := range owned {
		ownedIDs[item.ID] = item
	}
	for i, radio := range radios {
		wanted[radio.ID] = radio
		conf, err := renderRadio(radio, bridges)
		if err != nil {
			return fmt.Errorf("радио %s: %w", radio.Device, err)
		}
		configs[i] = conf
		confPath, unitPath := s.paths(radio)
		if previous, ok := ownedIDs[radio.ID]; ok {
			if previous.Unit != unitName(radio) {
				return fmt.Errorf("радио %s имеет противоречивый ownership unit %s", radio.ID, previous.Unit)
			}
		} else if pathExists(confPath) || pathExists(unitPath) {
			return fmt.Errorf("артефакты радио %s уже существуют и не принадлежат netOS", radio.ID)
		}
	}
	for _, item := range owned {
		if _, ok := wanted[item.ID]; !ok {
			if err := s.remove(ctx, item); err != nil {
				return fmt.Errorf("удаление Wi-Fi %s: %w", item.ID, err)
			}
		}
	}
	next := make([]ownedRadio, 0, len(wanted))
	powerLimits := &radioPowerLimits{}
	for i, radio := range radios {
		next = append(next, ownedRadio{ID: radio.ID, Unit: unitName(radio)})
		if err := s.applyRadio(ctx, bridges, radio, configs[i], powerLimits); err != nil {
			return s.cleanupNewRadios(ctx, next, owned, ownedIDs, fmt.Errorf("радио %s: %w", radio.Device, err))
		}
	}
	if sameOwnedRadios(owned, next) {
		return nil
	}
	if err := s.writeOwned(next); err != nil {
		return s.cleanupNewRadios(ctx, next, owned, ownedIDs, err)
	}
	return nil
}

func (s *Subsystem) cleanupNewRadios(ctx context.Context, attempted, owned []ownedRadio, ownedIDs map[string]ownedRadio, cause error) error {
	var residual []ownedRadio
	failures := []error{cause}
	for i := len(attempted) - 1; i >= 0; i-- {
		item := attempted[i]
		if _, existed := ownedIDs[item.ID]; existed {
			continue
		}
		if err := s.remove(ctx, item); err != nil {
			residual = append(residual, item)
			failures = append(failures, fmt.Errorf("уборка Wi-Fi %s: %w", item.ID, err))
		}
	}
	if len(residual) > 0 {
		if err := s.writeOwned(append(owned, residual...)); err != nil {
			failures = append(failures, fmt.Errorf("сохранение списка Wi-Fi: %w", err))
		}
	}
	return errors.Join(failures...)
}

func (s *Subsystem) applyRadio(ctx context.Context, bridges map[string]networkBridge, radio config.WiFiRadio, conf []byte, powerLimits *radioPowerLimits) error {
	confPath, unitPath := s.paths(radio)
	unit := []byte(renderUnit(radio, confPath, bridges))
	confReady := wifiFileReady(confPath, conf, 0o600)
	unitReady := wifiFileReady(unitPath, unit, 0o644)
	changed := !confReady || !unitReady
	if !confReady {
		if err := system.WriteFileAtomic(confPath, conf, 0o600); err != nil {
			return err
		}
	}
	if !unitReady {
		if err := system.WriteFileAtomic(unitPath, unit, 0o644); err != nil {
			return err
		}
	}
	if changed {
		if _, err := s.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	name := unitName(radio)
	enabled, _ := s.Runner.Run(ctx, "systemctl", "is-enabled", name)
	if strings.TrimSpace(enabled) != "enabled" {
		if _, err := s.Runner.Run(ctx, "systemctl", "enable", name); err != nil {
			return err
		}
	}
	if s.deviceAbsent(radio) && tolerateAbsent(ctx, radio, conf, unit) {
		return nil
	}
	apReady, info := s.radioRuntimeMatches(ctx, bridges, radio)
	powerTarget := radioPowerTarget(info, radio.Device)
	switch {
	case radio.TxPower > 0 && !txPowerMatches(info, radio.TxPower):
		if _, err := s.Runner.Run(ctx, "iw", append(powerTarget, "set", "txpower", "fixed", fmt.Sprint(radio.TxPower*100))...); err != nil {
			return fmt.Errorf("мощность передатчика: %w", err)
		}
	case radio.TxPower == 0 && radio.PowerPercent == 0:
		// Ноль означает «как решит драйвер», и вернуть это состояние обязаны
		// мы: раньше значение просто не трогали, и после отката конфигурации
		// радио оставалось на мощности, которую администратор уже отменил.
		//
		// Отказ драйвера вернуться в автоматический режим не повод откатывать
		// всю конфигурацию: мощность — не связность, а команда идемпотентна и
		// повторится при следующем применении.
		_, _ = s.Runner.Run(ctx, "iw", append(powerTarget, "set", "txpower", "auto")...)
	}
	active, _ := s.Runner.Run(ctx, "systemctl", "is-active", name)
	if changed || strings.TrimSpace(active) != "active" || !apReady {
		// cfg80211 caches a failed regulatory.db load. Installing wireless-regdb
		// after the driver is loaded needs an explicit reload before hostapd
		// can apply the configured country without rebooting the router.
		if _, err := s.Runner.Run(ctx, "iw", "reg", "reload"); err != nil {
			return fmt.Errorf("обновление базы региональных правил Wi-Fi: %w", err)
		}
		if _, err := s.Runner.Run(ctx, "systemctl", "restart", name); err != nil {
			return fmt.Errorf("запуск hostapd: %w", err)
		}
	}
	if radio.PowerPercent > 0 {
		power, err := powerLimits.percentPower(ctx, s.Runner, radio)
		if err != nil {
			return err
		}
		if _, err := s.Runner.Run(ctx, "iw", append(powerTarget, "set", "txpower", "limit", fmt.Sprint(power))...); err != nil {
			return fmt.Errorf("мощность передатчика: %w", err)
		}
	}
	return nil
}

// Power belongs to the radio, including all its BSSes. Per-interface changes
// can leave mac80211's shared hardware power unchanged until a channel restart.
// Address the wiphy by index: its name can differ from the usual "phyN".
func radioPowerTarget(info, device string) []string {
	for _, line := range strings.Split(info, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "wiphy" {
			if index, err := strconv.ParseUint(fields[1], 10, 32); err == nil {
				return []string{fmt.Sprintf("phy#%d", index)}
			}
		}
	}
	// An unavailable interface may not have supplied an identity yet. Keep
	// the command scoped to that device so its normal startup error is retained.
	return []string{"dev", device}
}

func (s *Subsystem) Health(ctx context.Context, cfg *config.Config) error {
	// STP ports need two forward-delay intervals (normally 30 seconds)
	// after hostapd attaches them. Association alone is not connectivity.
	return s.health(ctx, cfg, 400, false)
}

func (s *Subsystem) health(ctx context.Context, cfg *config.Config, attempts int, planning bool) error {
	radios := enabledRadios(cfg)
	var bridges map[string]networkBridge
	if len(radios) > 0 {
		bridges = radioBridges(cfg)
	}
	owned, err := s.readOwned()
	if err != nil {
		return err
	}
	expectedOwned := make([]ownedRadio, 0, len(radios))
	for _, radio := range radios {
		expectedOwned = append(expectedOwned, ownedRadio{ID: radio.ID, Unit: unitName(radio)})
	}
	if !sameOwnedRadios(owned, expectedOwned) {
		return fmt.Errorf("список принадлежащих netOS Wi-Fi units не соответствует конфигурации")
	}
	powerLimits := &radioPowerLimits{}
	for _, radio := range radios {
		confPath, unitPath := s.paths(radio)
		conf, err := renderRadio(radio, bridges)
		if err != nil {
			return err
		}
		unit := []byte(renderUnit(radio, confPath, bridges))
		if !wifiFileReady(confPath, conf, 0o600) || !wifiFileReady(unitPath, unit, 0o644) {
			return fmt.Errorf("артефакты hostapd для %s не соответствуют конфигурации", radio.Device)
		}
		enabled, err := s.Runner.Run(ctx, "systemctl", "is-enabled", unitName(radio))
		if err != nil || strings.TrimSpace(enabled) != "enabled" {
			return fmt.Errorf("unit hostapd для %s не включён", radio.Device)
		}
		if s.deviceAbsent(radio) && (planning || tolerateAbsent(ctx, radio, conf, unit)) {
			continue
		}
		ready := false
		powerLimit := -1
		if radio.PowerPercent > 0 {
			powerLimit, err = powerLimits.percentPower(ctx, s.Runner, radio)
			if err != nil {
				return err
			}
		}
		for attempt := 0; attempt < attempts; attempt++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			active, _ := s.Runner.Run(ctx, "systemctl", "is-active", unitName(radio))
			allReady, primaryInfo := s.radioRuntimeMatches(ctx, bridges, radio)
			allReady = strings.TrimSpace(active) == "active" && allReady && s.bridgePortsForwarding(radio) && (radio.TxPower == 0 || txPowerMatches(primaryInfo, radio.TxPower))
			if powerLimit >= 0 {
				allReady = allReady && txPowerWithinLimit(primaryInfo, powerLimit)
			}
			if allReady {
				ready = true
				break
			}
			if attempt+1 == attempts {
				break
			}
			timer := time.NewTimer(150 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		if !ready {
			return fmt.Errorf("hostapd не поднял все Wi-Fi-сети на %s", radio.Device)
		}
	}
	return nil
}

// Пропавший адаптер — то же, что недоступный провайдер: изменения, не
// затронувшие радио, применяются без него, а Converge повторит применение,
// когда адаптер вернётся. Новое и изменённое радио проверяется строго.
// Ключ включает всю конфигурацию радио; она содержит пароль, а ключ пишется
// в журнал, поэтому сумма солится случайным значением процесса.
var radioKeySalt = func() []byte {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	return salt
}()

func radioKey(radio config.WiFiRadio, conf, unit []byte) string {
	mac := hmac.New(sha256.New, radioKeySalt)
	mac.Write(conf)
	mac.Write(unit)
	// Мощность применяется через iw и отсутствует в файлах hostapd и systemd.
	fmt.Fprintf(mac, "\x00%d/%d", radio.TxPower, radio.PowerPercent)
	return "wifi:" + radio.ID + ":" + hex.EncodeToString(mac.Sum(nil)[:8])
}

func (s *Subsystem) deviceAbsent(radio config.WiFiRadio) bool {
	root := s.SysClassNet
	if root == "" {
		root = "/sys/class/net"
	}
	_, err := os.Stat(filepath.Join(root, radio.Device))
	return os.IsNotExist(err)
}

func tolerateAbsent(ctx context.Context, radio config.WiFiRadio, conf, unit []byte) bool {
	return apply.Tolerate(apply.ForLink(ctx, radioKey(radio, conf, unit)), fmt.Errorf("Wi-Fi-адаптер %s отсутствует", radio.Device))
}

// Unready перечисляет включённые радио, адаптера которых сейчас нет.
func (s *Subsystem) Unready(_ context.Context, cfg *config.Config) map[string]bool {
	out := map[string]bool{}
	var bridges map[string]networkBridge
	for _, radio := range enabledRadios(cfg) {
		if s.deviceAbsent(radio) {
			if bridges == nil {
				bridges = radioBridges(cfg)
			}
			conf, _ := renderRadio(radio, bridges)
			confPath, _ := s.paths(radio)
			out[radioKey(radio, conf, []byte(renderUnit(radio, confPath, bridges)))] = true
		}
	}
	return out
}

func (s *Subsystem) bridgePortsForwarding(radio config.WiFiRadio) bool {
	root := s.SysClassNet
	if root == "" {
		root = "/sys/class/net"
	}
	index := 0
	for _, ssid := range radio.SSIDs {
		if !ssid.Enabled {
			continue
		}
		device := radio.Device
		if index > 0 {
			device = fmt.Sprintf("%s-n%d", radio.Device, index)
		}
		index++
		// As with radioRuntimeMatches, absent devices are handled by the
		// runner in tests on hosts without Wi-Fi hardware.
		if _, err := os.Stat(filepath.Join(root, device)); os.IsNotExist(err) {
			continue
		}
		state, err := os.ReadFile(filepath.Join(root, device, "brport", "state"))
		if err != nil || strings.TrimSpace(string(state)) != "3" {
			return false
		}
	}
	return true
}

func (s *Subsystem) remove(ctx context.Context, item ownedRadio) error {
	for _, action := range []string{"stop", "disable"} {
		if _, err := s.Runner.Run(ctx, "systemctl", action, item.Unit); err != nil && !missingWiFiObject(err) {
			return err
		}
	}
	token := radioToken(item.ID)
	for _, path := range []string{filepath.Join(s.StateDir, "hostapd-"+token+".conf"), filepath.Join(s.UnitDir, item.Unit)} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if _, err := s.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if active, _ := s.Runner.Run(ctx, "systemctl", "is-active", item.Unit); strings.TrimSpace(active) == "active" {
		return fmt.Errorf("unit %s остался активным", item.Unit)
	}
	if pathExists(filepath.Join(s.StateDir, "hostapd-"+token+".conf")) || pathExists(filepath.Join(s.UnitDir, item.Unit)) {
		return fmt.Errorf("артефакты %s остались после удаления", item.Unit)
	}
	return nil
}

func sameOwnedRadios(left, right []ownedRadio) bool {
	key := func(items []ownedRadio) []string {
		out := make([]string, 0, len(items))
		for _, item := range items {
			out = append(out, item.ID+"\x00"+item.Unit)
		}
		sort.Strings(out)
		return out
	}
	return reflect.DeepEqual(key(left), key(right))
}

func wifiFileReady(path string, expected []byte, mode os.FileMode) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm() != mode) {
		return false
	}
	data, err := os.ReadFile(path)
	return err == nil && string(data) == string(expected)
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func (s *Subsystem) radioRuntimeMatches(ctx context.Context, bridges map[string]networkBridge, radio config.WiFiRadio) (bool, string) {
	allReady := true
	primaryInfo := ""
	bssIndex := 0
	for _, ssid := range radio.SSIDs {
		if !ssid.Enabled {
			continue
		}
		device := radio.Device
		if bssIndex > 0 {
			device = fmt.Sprintf("%s-n%d", radio.Device, bssIndex)
		}
		info, err := s.Runner.Run(ctx, "iw", "dev", device, "info")
		if bssIndex == 0 {
			primaryInfo = info
		}
		if err != nil || !radioInfoMatches(info, device, radio.Channel, ssid.SSID) {
			allReady = false
		}
		if radio.Channel == 0 && !radioBandMatches(info, radio.Band) {
			allReady = false
		}
		// Точка доступа без моста — это работающая сеть без сегмента:
		// клиент подключается к SSID, но не видит ни шлюза, ни соседей.
		// Проверять состояние радио и не проверять мост означало считать
		// такую сеть исправной, а её надо поднимать заново.
		if bridge := bridges[ssid.Network].active; bridge != "" && linkExists(device) && masterOf(device) != bridge {
			allReady = false
		}
		bssIndex++
	}
	return allReady && bssIndex > 0, primaryInfo
}

// linkExists сообщает, есть ли устройство в системе. Проверять членство в
// мосте имеет смысл только для настоящего радио: на машине без него (сборка,
// тесты) отсутствие устройства не значит, что сеть собрана неправильно.
func linkExists(name string) bool {
	_, err := os.Stat(filepath.Join("/sys/class/net", name))
	return err == nil
}

// masterOf возвращает мост или агрегацию, которой подчинён интерфейс.
func masterOf(name string) string {
	target, err := os.Readlink(filepath.Join("/sys/class/net", name, "master"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

func radioInfoMatches(info, device string, channel int, ssid string) bool {
	var gotDevice, gotType, gotSSID string
	gotChannel := -1
	for _, raw := range strings.Split(strings.ReplaceAll(info, "\r\n", "\n"), "\n") {
		line := strings.TrimLeft(raw, " \t")
		switch {
		case strings.HasPrefix(line, "Interface "):
			gotDevice = strings.TrimSpace(strings.TrimPrefix(line, "Interface "))
		case strings.HasPrefix(line, "type "):
			gotType = strings.TrimSpace(strings.TrimPrefix(line, "type "))
		case strings.HasPrefix(line, "ssid "):
			gotSSID = strings.TrimSuffix(strings.TrimPrefix(line, "ssid "), "\r")
		case strings.HasPrefix(line, "channel "):
			fields := strings.Fields(strings.TrimPrefix(line, "channel "))
			if len(fields) > 0 {
				gotChannel, _ = strconv.Atoi(fields[0])
			}
		}
	}
	return gotDevice == device && gotType == "AP" && (gotChannel == channel || channel == 0 && gotChannel > 0) && iwSSIDMatches(gotSSID, ssid)
}

// iw print_ssid_escaped emits backslashes, non-printable bytes and edge
// spaces as \xHH. Compare decoded bytes once, so a literal "\x41" stays literal.
func iwSSIDMatches(printed, wanted string) bool {
	pos := 0
	for i := 0; i < len(wanted); i++ {
		if pos >= len(printed) {
			return false
		}
		value := printed[pos]
		pos++
		if value == '\\' {
			if len(printed)-pos < 3 || printed[pos] != 'x' {
				return false
			}
			var decoded [1]byte
			_, err := hex.Decode(decoded[:], []byte(printed[pos+1:pos+3]))
			if err != nil {
				return false
			}
			value = decoded[0]
			pos += 3
		}
		if value != wanted[i] {
			return false
		}
	}
	return pos == len(printed)
}

func txPowerMatches(info string, wanted int) bool {
	for _, raw := range strings.Split(info, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "txpower ") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "txpower "))
		if len(fields) > 0 {
			value, err := strconv.ParseFloat(fields[0], 64)
			return err == nil && value == float64(wanted)
		}
	}
	return false
}

func missingWiFiObject(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "not found") || strings.Contains(text, "not loaded") || strings.Contains(text, "no such")
}

func (s *Subsystem) ownedPath() string { return filepath.Join(s.StateDir, "owned-wifi.json") }

func (s *Subsystem) readOwned() ([]ownedRadio, error) {
	data, err := os.ReadFile(s.ownedPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ownedRadio
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("разбор списка Wi-Fi: %w", err)
	}
	return out, nil
}

func (s *Subsystem) writeOwned(items []ownedRadio) error {
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return system.WriteFileAtomic(s.ownedPath(), append(data, '\n'), 0o600)
}
