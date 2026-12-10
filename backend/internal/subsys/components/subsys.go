// Package components устанавливает и удаляет части роутера по списку из
// конфигурации.
//
// Базовая установка netOS ставит только панель. Всё остальное появляется на
// машине тогда, когда администратор явно этого попросит, и исчезает, когда
// перестанет быть нужным. Это не только про дисковое место: каждая лишняя
// служба — это ещё один открытый порт и ещё один демон, который может упасть.
package components

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/services"
	"github.com/netos-router/netos/internal/system"
)

type Subsystem struct {
	OnChange              func(string)
	Progress              *Progress
	Runner                system.Runner
	Packages              *system.Packages
	Systemd               *system.Systemd
	Logger                Logger
	ExternalMigrationPath string
	StateDir              string
	// Keep ipset available until firewall and policy cleanup release its sets.
	DeferIPSetRemoval bool
	DeferSambaRemoval bool
	DeferPPPRemoval   bool
}

type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

var externalVersionTimeout = 10 * time.Second

func New(r system.Runner, logger Logger) *Subsystem {
	return &Subsystem{
		Progress: &Progress{},
		Runner:   r,
		Packages: system.NewPackages(r),
		Systemd:  system.NewSystemd(r),
		Logger:   logger,
		StateDir: "/var/lib/netos/generated",
	}
}

func (s *Subsystem) Name() string { return "components" }

func (s *Subsystem) Plan(old, new *config.Config) ([]apply.Action, error) {
	return s.PlanContext(context.Background(), old, new)
}

// PlanContext keeps the live package/unit probes attached to the caller. The
// API gives preview a latency budget; using context.Background here used to
// leave dozens of probes running after the browser had already timed out.
func (s *Subsystem) PlanContext(ctx context.Context, old, new *config.Config) ([]apply.Action, error) {
	var actions []apply.Action
	desired := desiredComponentState(new)
	protected, err := s.removalProtection(desired)
	if err != nil {
		return nil, err
	}
	snapshot, snapshotErr := s.liveSnapshot(ctx)
	if snapshotErr != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	for _, info := range config.Catalog {
		want := desired[info.ID]
		if info.Essential && !want {
			continue
		}
		if want {
			_, allInstalled := s.componentStateFrom(ctx, info, snapshot, snapshotErr == nil)
			if allInstalled {
				continue
			}
			actions = append(actions, apply.Action{
				Kind: "create", Target: info.Title,
				Detail: "установка, " + info.SizeHint,
			})
		} else {
			if !s.componentRemovableFrom(ctx, info, protected, snapshot, snapshotErr == nil) {
				continue
			}
			actions = append(actions, apply.Action{
				Kind: "delete", Target: info.Title, Detail: "удаление", Disruptive: true,
			})
		}
	}
	return actions, nil
}

type componentLiveSnapshot struct {
	packages      map[string]bool
	disabled      map[string]bool
	kernelRelease string
}

// liveSnapshot collapses the catalog-wide state check to one dpkg-query and
// two systemctl calls. On a saturated single-core router the old per-item loop
// multiplied process scheduling latency into minutes.
func (s *Subsystem) liveSnapshot(ctx context.Context, availability ...bool) (componentLiveSnapshot, error) {
	var packages, units []string
	seenPackages, seenUnits := map[string]bool{}, map[string]bool{}
	for _, info := range config.Catalog {
		for _, pkg := range info.Packages {
			if !seenPackages[pkg] {
				seenPackages[pkg] = true
				packages = append(packages, pkg)
			}
		}
		for _, unit := range info.Units {
			if !seenUnits[unit] {
				seenUnits[unit] = true
				units = append(units, unit)
			}
		}
	}
	// The full catalog also checks whether the running kernel can build AWG.
	// dpkg already returns every package; retain the header result in this snapshot.
	release := ""
	if len(availability) > 0 && availability[0] {
		release = kernelRelease()
		if headers := "linux-headers-" + release; release != "" && !seenPackages[headers] {
			packages = append(packages, headers)
		}
	}
	installed, err := s.Packages.InstalledPackages(ctx, packages)
	if err != nil {
		return componentLiveSnapshot{}, err
	}
	disabled, err := s.Systemd.DisabledUnits(ctx, units)
	if err != nil {
		return componentLiveSnapshot{}, err
	}
	return componentLiveSnapshot{packages: installed, disabled: disabled, kernelRelease: release}, nil
}

// Apply доводит состав установленного до описанного в конфигурации.
//
// Установка требует сети и может занять минуты, поэтому ошибка одного
// компонента не отменяет применение целиком: остальная конфигурация всё равно
// должна примениться, а о неудаче администратор узнает из журнала и панели.
func (s *Subsystem) Apply(ctx context.Context, cfg *config.Config) error {
	var failures []string
	aptRefreshed := false
	var aptRefreshErr error
	desired := desiredComponentState(cfg)
	// Компонент, нужный и откатываемой конфигурации, это применение не
	// удаляло, а поставить уже пыталось. Повтор в откате без сети ждал apt,
	// съедал срок отката и обрывал его целиком (QA 2.22).
	var keptByFailing map[string]bool
	if failing := apply.RestoringFrom(ctx); failing != nil {
		keptByFailing = desiredComponentState(failing)
	}
	protected, err := s.removalProtection(desired)
	if err != nil {
		return err
	}
	if err := s.migrateLegacyExternalOwnership(ctx, desired); err != nil {
		return fmt.Errorf("миграция владения внешними компонентами: %w", err)
	}

	// Save every component this Apply will touch before changing any package.
	// Purging a shared dependency can also purge a later component (ppp in
	// L2TP removes pppoe), so capturing only just before each purge is too late.
	selectedPackages := protectedComponentPackages(desired)
	for _, info := range config.Catalog {
		if info.Essential || info.External {
			continue
		}
		if desired[info.ID] || s.componentRemovable(ctx, info, selectedPackages) {
			if err := s.captureOriginalComponent(ctx, info); err != nil {
				return err
			}
		}
	}
	// A purge of an unrelated component also runs autoremove. Keep PPP
	// available until WAN and VPN have stopped their dependent units.
	if s.DeferPPPRemoval {
		for _, id := range []string{"pppoe", "l2tp"} {
			info, _ := config.ComponentByID(id)
			for _, pkg := range info.Packages {
				protected[pkg] = true
			}
		}
	}
	// The third-party source must exist before the first shared apt-get update
	// of this Apply, whichever component triggers it.
	if desired[amneziaWGID] {
		if err := ensureAmneziaRepo(); err != nil {
			return err
		}
	}

	for _, info := range config.Catalog {
		want := desired[info.ID]
		if info.Essential && !want {
			continue
		}

		if want {
			_, allInstalled := s.componentState(ctx, info)
			if allInstalled {
				continue
			}
			if keptByFailing[info.ID] {
				s.Logger.Warnf("компонент %s установлен не полностью; откат оставляет его как было до применения", info.Title)
				continue
			}
			refresh := func() error {
				if !aptRefreshed {
					s.Progress.Stage(info.ID, "Проверка репозиториев Debian")
					_, aptRefreshErr = s.Runner.Run(ctx, "apt-get", "-o", "APT::Update::Error-Mode=any", "update")
					aptRefreshed = true
				}
				s.Progress.Stage(info.ID, "Загрузка и установка пакетов")
				return aptRefreshErr
			}
			if err := s.install(ctx, info, refresh); err != nil {
				s.Logger.Warnf("компонент %s: %v", info.Title, err)
				failures = append(failures, info.Title+": "+err.Error())
			}
			continue
		}
		if s.DeferPPPRemoval && (info.ID == "pppoe" || info.ID == "l2tp") {
			continue
		}
		if !s.componentRemovable(ctx, info, protected) {
			continue
		}
		if info.ID == "ipset" && s.DeferIPSetRemoval {
			continue
		}
		if info.ID == "samba" && s.DeferSambaRemoval {
			continue
		}
		if err := s.removeProtected(ctx, info, protected); err != nil {
			s.Logger.Warnf("удаление компонента %s: %v", info.Title, err)
			failures = append(failures, "удалить "+info.Title+": "+err.Error())
		}
	}

	// Also covers an installation that failed before any package arrived.
	if !desired[amneziaWGID] {
		if err := removeAmneziaRepo(); err != nil {
			failures = append(failures, "удалить репозиторий AmneziaWG: "+err.Error())
		}
	}

	if len(failures) > 0 {
		return fmt.Errorf("не удалось изменить компоненты: %s", strings.Join(failures, ", "))
	}
	return nil
}

// migrateLegacyExternalOwnership bridges installations made before adjacent
// ownership markers existed.  Old netOS versions already treated a current
// binary at the catalog target as managed (including deleting it when the
// component was disabled), so adopting that exact legacy state preserves the
// previous contract.  The sentinel makes this a one-shot migration: a foreign
// binary placed at the target later is never silently adopted.
func (s *Subsystem) migrateLegacyExternalOwnership(ctx context.Context, desired map[string]bool) error {
	if s.ExternalMigrationPath == "" {
		return nil
	}
	data, err := os.ReadFile(s.ExternalMigrationPath)
	if err == nil {
		if string(data) != externalMigrationMark {
			return fmt.Errorf("неверный marker %s", s.ExternalMigrationPath)
		}
		info, statErr := os.Lstat(s.ExternalMigrationPath)
		if statErr != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("marker %s не является обычным файлом", s.ExternalMigrationPath)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			return fmt.Errorf("marker %s имеет права %04o вместо 0600", s.ExternalMigrationPath, info.Mode().Perm())
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}

	var created []string
	rollback := func() {
		for _, marker := range created {
			_ = os.Remove(marker)
		}
	}
	for _, info := range config.Catalog {
		if !info.External || !desired[info.ID] {
			continue
		}
		rel, ok := externalReleases[info.ID]
		if !ok || externalOwned(rel) || !externalTargetPresent(rel) || !s.legacyExternalCurrent(ctx, rel) {
			continue
		}
		marker := externalOwnerPath(rel)
		if err := system.WriteFileAtomic(marker, []byte(externalOwnerMark), 0o600); err != nil {
			rollback()
			return fmt.Errorf("marker %s: %w", info.ID, err)
		}
		created = append(created, marker)
		s.Logger.Infof("принято владение legacy-компонентом %s", info.Title)
	}
	if err := system.WriteFileAtomic(s.ExternalMigrationPath, []byte(externalMigrationMark), 0o600); err != nil {
		rollback()
		return err
	}
	return nil
}

func desiredComponentState(cfg *config.Config) map[string]bool {
	desired := map[string]bool{}
	if cfg == nil {
		return desired
	}
	for _, component := range cfg.Components {
		desired[component.ID] = component.Installed
	}
	for id := range Dependencies(cfg) {
		desired[id] = true
	}
	return desired
}

// Dependencies — компоненты, которые конфигурация держит установленными, даже
// когда они не выбраны в «Компонентах», с объяснением для панели: иначе снятая
// галочка обещала бы удаление, которого не будет.
func Dependencies(cfg *config.Config) map[string]string {
	required := map[string]string{}
	if cfg == nil {
		return required
	}
	// Domain policies create kernel ipsets even when the optional ipset
	// component was not selected in the UI. Keep that package for as long as
	// one of those policies is active, including the final cleanup phase.
	xrayServers := map[string]bool{}
	for _, server := range cfg.VPNServers {
		if server.Type == "xray" {
			xrayServers[server.ID] = true
		}
	}
	for _, policy := range cfg.Policies {
		if policy.Enabled && len(policy.Domains) > 0 && !xrayServers[policy.VPNServer] {
			required["ipset"] = "доменным политикам"
			break
		}
	}
	// Внутренний DNS для VPN-клиентов и доменных политик — это dnsmasq, даже
	// когда он не выбран в «Компонентах». Иначе каждое применение удаляло бы
	// пакет, а подсистема DNS ставила его обратно.
	if services.DNSFrontendNeeded(cfg) {
		required["dnsmasq"] = "внутреннему DNS для VPN-клиентов, доменных политик или мониторинга трафика"
	}
	return required
}

func protectedComponentPackages(desired map[string]bool) map[string]bool {
	protected := map[string]bool{}
	// These are dependencies of netOS itself, including OpenSSL used by the
	// system CA bundle. A partially installed optional component must never
	// claim them as exclusively its own and purge the router's TLS trust.
	for _, pkg := range []string{"iptables", "iproute2", "iputils-ping", "conntrack", "ca-certificates", "openssl", "curl", "busybox", "procps", "kmod", "bash-completion", "systemd-timesyncd"} {
		protected[pkg] = true
	}
	for _, info := range config.Catalog {
		if !desired[info.ID] && !info.Essential {
			continue
		}
		for _, pkg := range info.Packages {
			protected[pkg] = true
		}
	}
	return protected
}

func (s *Subsystem) removalProtection(desired map[string]bool) (map[string]bool, error) {
	protected := protectedComponentPackages(desired)
	if dir := s.Packages.OwnershipDir; dir != "" {
		initial, err := system.ReadPackageNames(filepath.Join(dir, "initial.txt"))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		for name := range initial {
			pkg, _, _ := strings.Cut(name, ":")
			protected[pkg] = true
		}
	}
	return protected, nil
}

func (s *Subsystem) componentRemovable(ctx context.Context, info config.ComponentInfo, protected map[string]bool) bool {
	return s.componentRemovableFrom(ctx, info, protected, componentLiveSnapshot{}, false)
}

func (s *Subsystem) componentRemovableFrom(ctx context.Context, info config.ComponentInfo, protected map[string]bool, snapshot componentLiveSnapshot, useSnapshot bool) bool {
	if info.ID == amneziaWGID {
		if s.amneziaCapturePending() {
			return true
		}
		// A failed cleanup can outlive the top-level packages. Read errors
		// must reach removeProtected instead of hiding a pending operation.
		if _, err := os.Stat(s.amneziaRecord()); !os.IsNotExist(err) {
			return true
		}
	}
	if info.External {
		rel, ok := externalReleases[info.ID]
		return ok && externalOwned(rel)
	}
	for _, unit := range info.Units {
		disabled := snapshot.disabled[unit]
		if !useSnapshot {
			disabled = s.Systemd.IsDisabled(ctx, unit)
		}
		if !disabled {
			return true
		}
	}
	for _, pkg := range info.Packages {
		if protected[pkg] {
			continue
		}
		installed := snapshot.packages[pkg]
		if !useSnapshot {
			installed = s.Packages.Installed(ctx, pkg)
		}
		if installed {
			return true
		}
	}
	return false
}

// componentState distinguishes a complete installation from a partial one.
// The latter must be completed when selected and fully purged when omitted.
func (s *Subsystem) componentState(ctx context.Context, info config.ComponentInfo) (anyInstalled, allInstalled bool) {
	return s.componentStateFrom(ctx, info, componentLiveSnapshot{}, false)
}

func (s *Subsystem) componentStateFrom(ctx context.Context, info config.ComponentInfo, snapshot componentLiveSnapshot, useSnapshot bool) (anyInstalled, allInstalled bool) {
	if info.External {
		rel, ok := externalReleases[info.ID]
		if !ok {
			return false, false
		}
		present := externalTargetPresent(rel)
		if !present {
			return false, false
		}
		return true, externalOwned(rel) && s.externalCurrent(ctx, rel)
	}
	if len(info.Packages) == 0 {
		return false, false
	}
	allInstalled = true
	for _, pkg := range info.Packages {
		installed := snapshot.packages[pkg]
		if !useSnapshot {
			installed = s.Packages.Installed(ctx, pkg)
		}
		anyInstalled = anyInstalled || installed
		allInstalled = allInstalled && installed
	}
	for _, unit := range info.Units {
		disabled := snapshot.disabled[unit]
		if !useSnapshot {
			disabled = s.Systemd.IsDisabled(ctx, unit)
		}
		allInstalled = allInstalled && disabled
	}
	if info.ID == amneziaWGID && s.amneziaCapturePending() {
		allInstalled = false
	}
	return anyInstalled, allInstalled
}

func (s *Subsystem) install(ctx context.Context, info config.ComponentInfo, refresh func() error) (resultErr error) {
	if s.OnChange != nil {
		defer s.OnChange(info.ID)
	}
	s.Progress.Start("install", info.ID)
	defer func() { s.Progress.Finish(resultErr) }()
	s.Progress.Stage(info.ID, "Установка")
	if info.External {
		return s.installExternal(ctx, info)
	}
	if info.ID == amneziaWGID {
		return s.installAmneziaWG(ctx, info, refresh)
	}
	if len(info.Packages) == 0 {
		return nil
	}
	installed, err := s.Packages.EnsureWithRefresh(ctx, refresh, info.Packages...)
	if err != nil {
		return err
	}
	if len(installed) > 0 {
		s.Logger.Infof("установлен компонент %s (%s)", info.Title, strings.Join(installed, ", "))
	}

	// Штатные юниты отключаем: службами управляет netOS через собственные
	// юниты с генерируемыми конфигами. Иначе после установки пакета демон
	// поднимется со своим конфигом и займёт порт.
	for _, unit := range info.Units {
		if err := s.Systemd.Disable(ctx, unit); err != nil {
			return fmt.Errorf("disable stock unit %s: %w", unit, err)
		}
	}
	return nil
}

// installExternal ставит то, чего нет в репозиториях Debian.
//
// Такие компоненты качаются с сайта разработчика, поэтому установка вынесена
// в отдельный путь: она требует сети наружу и проверки подписи или суммы, а
// не просто apt-get install.
func (s *Subsystem) installExternal(ctx context.Context, info config.ComponentInfo) error {
	if rel, ok := externalReleases[info.ID]; ok {
		owned := externalOwned(rel)
		if s.externalCurrent(ctx, rel) && owned {
			return nil
		}
		if externalTargetPresent(rel) && !owned {
			return fmt.Errorf("target %s уже существует и не принадлежит netOS", rel.Target)
		}
		resolved, err := latestRelease(ctx, rel)
		if err != nil {
			return err
		}
		rel = resolved
		backup := rel.Target + ".netos-rollback"
		hadPrevious, err := backupExternalTarget(rel.Target, backup)
		if err != nil {
			return fmt.Errorf("backup existing %s: %w", info.ID, err)
		}
		cleanupBackup := func() { _ = os.Remove(backup) }
		if err := s.installRelease(ctx, info.ID, rel); err != nil {
			cleanupBackup()
			return err
		}
		if !s.externalCurrent(ctx, rel) {
			if hadPrevious {
				if err := restoreExternalTarget(rel.Target, backup); err != nil {
					return fmt.Errorf("installed %s does not report pinned version %s; restore previous binary: %w", info.ID, rel.Version, err)
				}
			} else if err := os.Remove(rel.Target); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("installed %s does not report pinned version %s; remove invalid binary: %w", info.ID, rel.Version, err)
			}
			return fmt.Errorf("installed %s does not report pinned version %s", info.ID, rel.Version)
		}
		if err := system.WriteFileAtomic(externalOwnerPath(rel), []byte(externalOwnerMark), 0o600); err != nil {
			if hadPrevious {
				if restoreErr := restoreExternalTarget(rel.Target, backup); restoreErr != nil {
					return fmt.Errorf("write ownership for %s: %v; restore previous binary: %w", info.ID, err, restoreErr)
				}
			} else {
				_ = os.Remove(rel.Target)
			}
			return fmt.Errorf("write ownership for %s: %w", info.ID, err)
		}
		cleanupBackup()
		return nil
	}
	switch info.ID {
	case "xray":
		return fmt.Errorf("установка компонента %s появится вместе с поддержкой самого компонента", info.Title)
	}
	return fmt.Errorf("неизвестный внешний компонент %s", info.ID)
}

func backupExternalTarget(target, backup string) (bool, error) {
	info, err := os.Lstat(target)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("target %s is not a regular file", target)
	}
	if err := os.Remove(backup); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if err := os.Link(target, backup); err != nil {
		return false, err
	}
	return true, nil
}

func restoreExternalTarget(target, backup string) error {
	if err := os.Rename(backup, target); err == nil {
		return nil
	}
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Rename(backup, target)
}

// externalCurrent probes a working binary offline. A resolved release additionally
// requires the exact version, for verification immediately after installation.
func (s *Subsystem) externalCurrent(ctx context.Context, rel externalRelease) bool {
	info, err := os.Stat(rel.Target)
	if err != nil || !info.Mode().IsRegular() || s.Runner == nil || len(rel.VersionArgs) == 0 {
		return false
	}
	if rel.Version == "" {
		_, err := s.installedExternalVersion(ctx, rel)
		return err == nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, externalVersionTimeout)
	defer cancel()
	out, err := s.Runner.Run(probeCtx, rel.Target, rel.VersionArgs...)
	if err != nil {
		return false
	}
	return versionOutputMatches(out, rel.Version)
}

func versionOutputMatches(out, version string) bool {
	want := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(version), "v"), "V")
	if want == "" {
		return false
	}
	pattern := `(?i)(^|[^0-9a-z.])v?` + regexp.QuoteMeta(want) + `($|[^0-9a-z.+-])`
	return regexp.MustCompile(pattern).MatchString(out)
}

func (s *Subsystem) remove(ctx context.Context, info config.ComponentInfo) error {
	return s.removeProtected(ctx, info, nil)
}

func (s *Subsystem) removeProtected(ctx context.Context, info config.ComponentInfo, protected map[string]bool) error {
	if info.ID == amneziaWGID {
		if err := s.finishAmneziaCapture(); err != nil {
			return fmt.Errorf("учёт установки AmneziaWG перед удалением: %w", err)
		}
	}
	if info.Essential {
		// Отключается функция, а не базовый инструмент, которым пользуется сам
		// netOS. В частности, iproute2 нельзя удалять вместе с QoS.
		return nil
	}
	if s.OnChange != nil {
		defer s.OnChange(info.ID)
	}
	if protected == nil {
		var err error
		protected, err = s.removalProtection(nil)
		if err != nil {
			return err
		}
	}
	if err := s.captureOriginalComponent(ctx, info); err != nil {
		return err
	}
	// Check the recovery copy before changing packages or units.
	if dir := s.Packages.OwnershipDir; dir != "" {
		if _, err := system.ReadComponentBaseline(dir); err != nil {
			return err
		}
	}
	for _, unit := range info.Units {
		if err := s.Systemd.Disable(ctx, unit); err != nil {
			return fmt.Errorf("disable stock unit %s: %w", unit, err)
		}
	}
	if info.External {
		// Удаляем только файл с явным ownership-маркером. Само имя в
		// /usr/local/bin не доказывает, что бинарник положил netOS.
		if rel, ok := externalReleases[info.ID]; ok {
			if !externalOwned(rel) {
				return nil
			}
			if err := os.Remove(rel.Target); err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := os.Remove(externalOwnerPath(rel)); err != nil && !os.IsNotExist(err) {
				return err
			}
			s.Logger.Infof("удалён компонент %s", info.Title)
		}
		return nil
	}
	if len(info.Packages) == 0 {
		return nil
	}

	var recorded []string
	var amneziaPresent map[string]bool
	if info.ID == amneziaWGID {
		data, err := os.ReadFile(s.amneziaRecord())
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("чтение списка пакетов AmneziaWG: %w", err)
		}
		recorded = strings.Fields(string(data))
		amneziaPresent, err = s.installedPackageNames(ctx)
		if err != nil {
			return err
		}
	}
	// Удаляем только то, что реально стоит: apt-get purge на отсутствующем
	// пакете возвращает ошибку и засоряет журнал.
	var present []string
	for _, p := range info.Packages {
		if protected[p] {
			continue
		}
		installed := amneziaPresent[p]
		if info.ID != amneziaWGID {
			installed = s.Packages.Installed(ctx, p)
		}
		if installed {
			present = append(present, p)
		}
	}
	// The running kernel's headers are never autoremoved; purge them by name
	// when this installation brought them.
	if info.ID == amneziaWGID {
		for _, name := range recorded {
			if strings.HasPrefix(name, "linux-headers-") && !protected[name] && amneziaPresent[name] {
				present = append(present, name)
			}
		}
	}
	if len(present) == 0 && info.ID != amneziaWGID {
		return nil
	}

	// Dependencies installed by apt are marked automatic. Purging only the
	// top-level package leaves those binaries behind, so the component does not
	// really disappear and the attack surface remains. Let apt remove automatic
	// packages that are no longer needed by anything else.
	if len(present) > 0 {
		args := []string{"-o", "DPkg::Lock::Timeout=60"}
		var names []string
		for pkg := range protected {
			names = append(names, pkg)
		}
		sort.Strings(names)
		for _, pkg := range names {
			args = append(args, "-o", "APT::NeverAutoRemove::=^"+regexp.QuoteMeta(pkg)+"$")
		}
		if info.ID == amneziaWGID {
			// Unload while the module file exists: after the purge modprobe cannot
			// find it and the module stays in memory until reboot. A module still
			// in use refuses, which is harmless.
			_, _ = s.Runner.Run(ctx, "modprobe", "-r", "amneziawg")
		}
		args = append(args, "purge", "--autoremove", "-y")
		args = append(args, present...)
		if _, err := s.Runner.Run(ctx, "apt-get", args...); err != nil {
			return err
		}
		amneziaPresent = nil // dpkg state changed; leftovers need a fresh snapshot.
	}
	if info.ID == amneziaWGID {
		if err := s.removeAmneziaLeftovers(ctx, recorded, protected, amneziaPresent); err != nil {
			return fmt.Errorf("удаление пакетов сборки модуля: %w", err)
		}
		if err := os.Remove(s.amneziaRecord()); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("удаление списка пакетов AmneziaWG: %w", err)
		}
	}
	s.Logger.Infof("удалён компонент %s", info.Title)
	return nil
}

func (s *Subsystem) captureOriginalComponent(ctx context.Context, info config.ComponentInfo) error {
	if info.External || s.Packages.OwnershipDir == "" {
		return nil
	}
	protected := protectedComponentPackages(nil)
	var packages []string
	for _, name := range info.Packages {
		if !protected[name] {
			packages = append(packages, name)
		}
	}
	return system.CaptureComponentBaseline(ctx, s.Runner, "", s.Packages.OwnershipDir, []system.BaselineComponent{{ID: info.ID, Packages: packages, Units: info.Units}})
}

// Health не проверяет ничего: неустановленный компонент не повод откатывать
// всю конфигурацию, а о неудаче установки уже сообщил Apply.
func (s *Subsystem) Health(ctx context.Context, cfg *config.Config) error { return nil }

// Status сообщает, что из каталога реально присутствует на машине. Панель
// показывает это рядом с желаемым состоянием, чтобы расхождение было видно.
func (s *Subsystem) Status(ctx context.Context, ids ...string) map[string]bool {
	installed, _, _ := s.statusSnapshot(ctx, false, ids...)
	return installed
}

// CatalogStatus shares one OS snapshot between installation and availability.
func (s *Subsystem) CatalogStatus(ctx context.Context) (map[string]bool, map[string]string) {
	installed, snapshot, err := s.statusSnapshot(ctx, true)
	var availableSnapshot *componentLiveSnapshot
	if err == nil && snapshot.packages != nil {
		availableSnapshot = &snapshot
	}
	return installed, s.unavailableFrom(ctx, installed, availableSnapshot)
}

func (s *Subsystem) statusSnapshot(ctx context.Context, availability bool, ids ...string) (map[string]bool, componentLiveSnapshot, error) {
	out := map[string]bool{}
	catalog := config.Catalog
	if len(ids) > 0 {
		catalog = nil
		for _, info := range config.Catalog {
			if slices.Contains(ids, info.ID) {
				catalog = append(catalog, info)
			}
		}
	}
	var snapshot componentLiveSnapshot
	var snapshotErr error
	for _, info := range catalog {
		if !info.External && len(info.Packages) > 0 {
			// Keep the established batched OS snapshot. Narrowing the unit-file
			// query to absent optional units triggers systemd's costly fallback.
			snapshot, snapshotErr = s.liveSnapshot(ctx, availability)
			break
		}
	}
	if snapshotErr != nil && ctx.Err() != nil {
		return out, snapshot, snapshotErr
	}
	for _, info := range catalog {
		if !info.External && len(info.Packages) == 0 {
			continue
		}
		_, out[info.ID] = s.componentStateFrom(ctx, info, snapshot, snapshotErr == nil)
	}
	return out, snapshot, snapshotErr
}

// Running сообщает, какие компоненты не просто установлены, а работают прямо
// сейчас: их демон поднят юнитом netOS или активен принадлежащий netOS
// kernel-интерфейс WireGuard.
//
// Установленный пакет и работающая служба — разные вещи, и по одному только
// «установлен» непонятно, кто из двух установленных серверов DHCP обслуживает
// сеть. Компоненты без собственного юнита (наборы адресов, утилиты
// диагностики) в ответе не появляются вовсе: работу измерять нечем.
func (s *Subsystem) Running(ctx context.Context) map[string]bool {
	// Один запрос на все юниты netOS, а не по одному на компонент: панель
	// спрашивает это состояние регулярно.
	active := s.Systemd.ActiveUnits(ctx, "netos-*.service")

	out := map[string]bool{}
	for _, info := range config.Catalog {
		if len(info.RunUnits) == 0 {
			continue
		}
		out[info.ID] = anyUnitActive(info.RunUnits, active)
	}
	// WireGuard and AmneziaWG run in the kernel. Count only live, enabled
	// interfaces whose ownership was recorded by netOS, never a foreign tunnel
	// or just a package.
	for kind, running := range s.kernelTunnelsRunning(ctx) {
		out[kind] = running
	}
	return out
}

// kernelTunnelsRunning answers for both kernel tunnel components with one
// link listing. The owned record carries the kind, so the links need no filter.
func (s *Subsystem) kernelTunnelsRunning(ctx context.Context) map[string]bool {
	out := map[string]bool{"wireguard": false, "amneziawg": false}
	owned := map[string]string{} // interface -> component
	for _, name := range []string{"owned-channels.json", "owned-vpn-servers.json"} {
		data, err := os.ReadFile(filepath.Join(s.StateDir, name))
		if err != nil {
			continue
		}
		var entries []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		}
		if json.Unmarshal(data, &entries) != nil {
			continue
		}
		for _, entry := range entries {
			if _, known := out[entry.Type]; known {
				owned[entry.Name] = entry.Type
			}
		}
	}
	if len(owned) == 0 {
		return out
	}
	data, err := s.Runner.Run(ctx, "ip", "-j", "link", "show")
	if err != nil {
		return out
	}
	var links []struct {
		Name  string   `json:"ifname"`
		Flags []string `json:"flags"`
	}
	if json.Unmarshal([]byte(data), &links) != nil {
		return out
	}
	for _, link := range links {
		kind, ok := owned[link.Name]
		if !ok {
			continue
		}
		for _, flag := range link.Flags {
			if flag == "UP" {
				out[kind] = true
			}
		}
	}
	return out
}

// anyUnitActive сверяет шаблоны юнитов компонента с работающими. Шаблон нужен
// для аплинков: netos-l2tp-<канал>.service именуется по идентификатору канала.
func anyUnitActive(patterns, active []string) bool {
	for _, pattern := range patterns {
		for _, unit := range active {
			if ok, err := path.Match(pattern, unit); err == nil && ok {
				return true
			}
		}
	}
	return false
}
