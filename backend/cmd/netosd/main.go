// Команда netosd — демон netOS: применяет конфигурацию и обслуживает
// веб-панель.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/netos-router/netos/internal/api"
	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/bootstrap"
	"github.com/netos-router/netos/internal/certificates"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/eventlog"
	"github.com/netos-router/netos/internal/manage"
	"github.com/netos-router/netos/internal/policydns"
	"github.com/netos-router/netos/internal/render"
	"github.com/netos-router/netos/internal/runtime"
	"github.com/netos-router/netos/internal/store"
	"github.com/netos-router/netos/internal/subsys/channels"
	"github.com/netos-router/netos/internal/subsys/components"
	"github.com/netos-router/netos/internal/subsys/ddns"
	"github.com/netos-router/netos/internal/subsys/firewall"
	"github.com/netos-router/netos/internal/subsys/hostsettings"
	"github.com/netos-router/netos/internal/subsys/monitor"
	"github.com/netos-router/netos/internal/subsys/multiwan"
	"github.com/netos-router/netos/internal/subsys/netconf"
	"github.com/netos-router/netos/internal/subsys/netiface"
	"github.com/netos-router/netos/internal/subsys/policy"
	"github.com/netos-router/netos/internal/subsys/qos"
	"github.com/netos-router/netos/internal/subsys/routing"
	"github.com/netos-router/netos/internal/subsys/samba"
	"github.com/netos-router/netos/internal/subsys/services"
	"github.com/netos-router/netos/internal/subsys/socks"
	"github.com/netos-router/netos/internal/subsys/sysctl"
	"github.com/netos-router/netos/internal/subsys/tunnels"
	"github.com/netos-router/netos/internal/subsys/vpnservers"
	"github.com/netos-router/netos/internal/subsys/wifi"
	"github.com/netos-router/netos/internal/system"
	"github.com/netos-router/netos/internal/vpnpki"
)

// version задаётся релизной сборкой через -ldflags "-X main.version=vX.Y.Z".
var (
	version = "dev"
	// Variable rather than a constant so tests can verify first-boot credential
	// creation and CLI lifecycle without ever touching production paths.
	credentialsPath = "/var/lib/netos/initial-credentials"
	stateDir        = "/var/lib/netos/generated"
	// credentialsPath — файл с учётными данными первого запуска. Установщик
	// читает его вместо разбора журнала: журнал хранит записи прошлых
	// установок, и вытащить из него именно текущий пароль надёжно нельзя.
	// Файл удаляется, как только администратор сменит пароль.
	tlsDir        = "/etc/netos/tls"
	leasePath     = "/var/lib/netos/dnsmasq.leases"
	readyPath     = "/run/netosd.ready"
	detectInitial = bootstrap.Detect
	newRunner     = func() system.Runner { return system.NewExec() }
)

func main() {
	// /usr/local/bin/netos — ссылка на тот же бинарник. По публичному имени он
	// работает как управляющая команда; netosd остаётся только демоном.
	if strings.TrimSuffix(filepath.Base(os.Args[0]), filepath.Ext(os.Args[0])) == "netos" {
		if err := manage.New(version).Execute(context.Background(), os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "Ошибка:", err)
			os.Exit(1)
		}
		return
	}

	var (
		dbPath      = flag.String("db", "/var/lib/netos/netos.db", "путь к базе данных")
		dryRun      = flag.Bool("dry-run", false, "показать действия, ничего не применяя")
		verbose     = flag.Bool("v", false, "подробный журнал выполняемых команд")
		showPlan    = flag.Bool("plan", false, "показать план применения и выйти")
		render      = flag.String("render", "", renderFlagHelp())
		initOnly    = flag.Bool("init", false, "создать стартовую конфигурацию и выйти")
		applyNow    = flag.Bool("apply", false, "применить активную конфигурацию и выйти")
		captureBase = flag.Bool("capture-system-baseline", false, "сохранить состояние системы до первой установки и выйти")
		showPort    = flag.Bool("panel-port", false, "показать фактический порт панели и выйти")
		showVersion = flag.Bool("version", false, "показать версию и выйти")
		policyDNS   = flag.String("policy-dns", "", "запустить DNS-обработчик доменных политик с этим конфигом")
	)
	flag.Parse()
	logger := &stdLogger{}
	daemonMode := !*dryRun && !*showPlan && *render == "" && !*initOnly && !*applyNow && !*captureBase && !*showPort && !*showVersion && *policyDNS == ""
	if daemonMode {
		// Type=simple становится active до окончания стартового Apply. Старый
		// маркер снимает сам новый процесс: команды обслуживания ждут готовой
		// конфигурации, а не только существующего PID.
		_ = os.Remove(readyPath)
		// Разовые команды могут работать рядом с демоном, пока он ещё пишет .tmp-*.
		for _, dir := range []string{filepath.Dir(*dbPath), stateDir} {
			if err := system.CleanupAtomicTemps(dir); err != nil {
				logger.Warnf("уборка незавершённых временных файлов в %s: %v", dir, err)
			}
		}
		if err := system.RemoveLeftoverDaemonPolicy(); err != nil {
			logger.Warnf("уборка оставленного policy-rc.d: %v", err)
		}
	}
	if *showVersion {
		fmt.Printf("netOS %s\n", version)
		return
	}
	if *policyDNS != "" {
		// Its own unit, so restarting the panel does not interrupt DNS.
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		reload := make(chan os.Signal, 1)
		signal.Notify(reload, syscall.SIGHUP)
		if err := policydns.Run(ctx, *policyDNS, policydns.Netlink{}, reload); err != nil {
			log.Fatalf("DNS-обработчик доменных политик: %v", err)
		}
		return
	}

	runner := newRunner()
	if *verbose {
		if execRunner, ok := runner.(*system.Exec); ok {
			execRunner.OnCommand = func(name string, args []string) {
				log.Printf("  $ %s %v", name, args)
			}
		}
	}
	if *captureBase {
		if err := manage.CaptureSystemBaseline(context.Background(), runner); err != nil {
			log.Fatalf("не удалось сохранить состояние системы до установки: %v", err)
		}
		fmt.Println("Состояние системы до установки сохранено.")
		return
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		log.Fatalf("не удалось открыть базу данных: %v", err)
	}
	defer st.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Конфигурация: активная ревизия либо, если её нет, свежесобранная по
	// фактическому состоянию машины.
	cfg, revID, err := loadOrBootstrap(ctx, st, runner, logger)
	if err != nil {
		log.Fatalf("не удалось получить конфигурацию: %v", err)
	}
	if *showPort {
		fmt.Println(cfg.System.Panel.Port)
		return
	}

	if *initOnly {
		fmt.Printf("Стартовая конфигурация создана, ревизия %d\n", revID)
		printSummary(cfg)
		return
	}

	engine := apply.NewEngine(logger, *dryRun)
	componentSubsystem := components.New(runner, logger)
	multiWAN := multiwan.New(runner, stateDir, logger)
	channelMonitor := channels.New(runner, stateDir, logger)
	ddnsController := ddns.New(logger)
	ddnsController.NoIPRetryPath = filepath.Join(filepath.Dir(*dbPath), "noip-retry.json")
	sambaController := samba.New(runner, stateDir)
	clientPKI := vpnpki.New(filepath.Join(filepath.Dir(stateDir), "pki"), runner)
	certificateManager := api.NewCertificateManager(tlsDir)
	certificateManager.PrepareHTTP = certificates.HTTPBootstrap(runner)
	defer certificateManager.Close()
	if err := registerSubsystems(engine, runner, logger, multiWAN, channelMonitor, ddnsController, daemonServices{Samba: sambaController, Certificates: certificateManager, PKI: clientPKI, Components: componentSubsystem}); err != nil {
		log.Fatalf("регистрация подсистем: %v", err)
	}

	// Откат должен оставлять след: ревизия помечается откаченной, событие
	// попадает в журнал аудита. Иначе история конфигураций будет врать.
	engine.OnRollback = func(info apply.RollbackInfo) {
		if err := st.RecordRollback(info.Revision, info.At, info.Reason+": "+info.Details); err != nil {
			logger.Warnf("откат ревизии %d выполнен, запись в историю не удалась: %v", info.Revision, err)
		}
	}

	if *render != "" {
		if err := renderArtifact(*render, cfg); err != nil {
			log.Fatalf("%v", err)
		}
		return
	}

	if *showPlan {
		// Применённое состояние знает работающий демон, а команда plan — это
		// отдельный процесс со своим пустым движком. Без явного old план
		// строился бы от пустоты и на любой настроенной машине печатал бы
		// установку с нуля, включая пометку «разрывает связность».
		//
		// Взятая из базы активная ревизия — это то, что демон применил.
		// Подсистемы, которые сверяются с живой системой, на таком сравнении
		// покажут реальное расхождение, а остальные промолчат.
		var applied *config.Config
		if rev, err := st.ActiveRevision(); err == nil {
			applied = rev.Config
		}
		actions, err := engine.PlanFrom(applied, cfg)
		if err != nil {
			log.Fatalf("построение плана: %v", err)
		}
		printPlan(actions)
		return
	}

	// Проверка конфигурации до любых действий.
	if res := cfg.Validate(); len(res.Problems) > 0 {
		for _, p := range res.Problems {
			log.Printf("[%s] %s: %s", p.Severity, p.Path, p.Message)
		}
		if res.HasErrors() {
			log.Fatalf("конфигурация содержит ошибки, применение отменено")
		}
	}

	// A preview must finish before revision bookkeeping, administrator setup,
	// background controllers and the HTTP listener. In particular, combining
	// -dry-run with -apply must not mark a draft as an active revision.
	if *dryRun {
		result, err := engine.Apply(ctx, cfg, revID, false)
		if err != nil {
			log.Fatalf("предварительная проверка не удалась: %v", err)
		}
		printPlan(result.Applied)
		if *applyNow {
			printSummary(cfg)
		}
		return
	}

	if err := manage.InvalidateUninstallCheckpoint(""); err != nil {
		log.Fatalf("не удалось сбросить этап прежнего удаления перед применением: %v", err)
	}

	// Ревизии, застрявшие в applying от прошлой жизни демона, закрываются до
	// первого применения: их транзакция перезапуск не пережила, и история
	// иначе показывала бы вечно длящееся применение.
	if stale, err := st.ResolveStaleApplying(revID); err != nil {
		logger.Warnf("не удалось закрыть незавершённые ревизии: %v", err)
	} else if stale > 0 {
		logger.Infof("закрыто незавершённых ревизий: %d", stale)
	}

	// Network managers load generated files before netosd starts. After a hard
	// reboot during provisional Apply those files may describe the unconfirmed
	// revision even though the database correctly points at the previous active
	// one. Restore that active management path before the component subsystem
	// attempts DNS or external downloads, otherwise startup can crash-loop
	// without ever reaching the normal network stages.
	if err := engine.RecoverStartupConnectivity(ctx, cfg); err != nil {
		// The full Apply below still gets its normal chance (for example, it may
		// first install a package required by a restored network backend).
		logger.Warnf("раннее восстановление связности не удалось: %v", err)
	}

	// Применение при старте подтверждения не требует: подтверждать некому.
	logger.Infof("применяю конфигурацию (ревизия %d)", revID)
	if err := applyStartupRevision(ctx, st, engine, cfg, revID, *applyNow, logger); err != nil {
		log.Fatal(err)
	}
	if *applyNow {
		printSummary(cfg)
		return
	}
	// Created before the monitors start: they report state changes into it,
	// and the panel shows it.
	events := eventlog.New()
	multiWAN.Notify = events.Notifier("аплинк")
	channelMonitor.Notify = events.Notifier("канал")
	go multiWAN.Run(ctx, engine.Current)
	go channelMonitor.Run(ctx, engine.Current)
	go channelMonitor.WakeTunnels(ctx, cfg)
	go ddnsController.Run(ctx, engine.Current)
	go sambaController.Run(ctx, engine.Current, logger)
	go services.NewKeaLinkMonitor(runner).Run(ctx, engine.Maintain, logger.Errorf)
	go services.NewIPTV(runner, stateDir).Run(ctx, engine.Maintain, logger.Errorf)
	go samba.NewDiscoveryMonitor(runner).Run(ctx, engine.Maintain, logger.Errorf)

	// Первый запуск: заводим администратора и печатаем учётные данные.
	// Дальше пароль знает только владелец машины.
	if err := ensureAdmin(st, cfg, logger); err != nil {
		log.Fatalf("не удалось создать учётную запись администратора: %v", err)
	}

	collector := runtime.NewCollector(runner, leasePath)
	collector.LeaseProvider = func() string {
		if current := engine.Current(); current != nil {
			return current.DHCP.Provider
		}
		return "dnsmasq"
	}
	traffic := runtime.NewTrafficHistory("/var/lib/netos/traffic-history.json", collector)
	panel := api.New(st, engine, collector, logger)
	go traffic.Run(ctx)
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			err := engine.Maintain(ctx, func(current *config.Config) error {
				return services.RotateDNSLog(ctx, current, runner, panel.DNSLogTail.CopyTruncate)
			})
			if err != nil && ctx.Err() == nil {
				logger.Errorf("ротация DNS-журнала: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	panel.UseEvents(events)
	panel.Certificates = certificateManager
	panel.PKI = clientPKI
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refreshCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				err := engine.Maintain(refreshCtx, func(current *config.Config) error {
					return maintainCertificates(refreshCtx, current, clientPKI, certificateManager, stateDir, runner)
				})
				cancel()
				if err != nil {
					logger.Errorf("обновление сертификатов: %v", err)
				}
			}
		}
	}()
	panel.Version = version
	panel.Traffic = traffic
	clientHistory, historyErr := runtime.NewClientHistory("/var/lib/netos/client-history.sqlite", runner, collector, engine.Current)
	if historyErr != nil {
		logger.Errorf("история клиентов: %v", historyErr)
	} else {
		defer clientHistory.Close()
		panel.ClientHistory = clientHistory
		clientHistory.Extra = panel.ProxyClientCounters
		go clientHistory.Run(ctx)
	}
	panel.Maintenance = api.NewMaintenance(runner)
	if err := panel.StartSecondHistory(ctx, "/var/lib/netos/second-history.sqlite"); err != nil {
		logger.Errorf("секундная история: %v", err)
	} else {
		defer panel.StopSecondHistory()
	}
	// Каталог компонентов панель показывает вместе с живым состоянием машины:
	// что установлено и чей демон работает прямо сейчас.
	panel.Components = componentSubsystem
	panel.StartComponentUpdates(ctx, componentSubsystem, filepath.Join(filepath.Dir(stateDir), "component-updates.json"))
	qosSubsystem := qos.New(runner, stateDir)
	panel.QoS = qosSubsystem
	panel.DDNS = ddnsController
	panel.WANHealth = multiWAN
	panel.ChannelHealth = channelMonitor
	panel.NetworkConflicts = netconf.New(runner, logger)
	if daemonMode {
		panel.EnableLocalControl = true
		// Маркер подтверждает полностью применённую конфигурацию: по нему
		// обновление решает, оставить ли новый бинарник.
		var readyMu sync.Mutex
		panelUp, marked := false, false
		markReady := func() error {
			readyMu.Lock()
			defer readyMu.Unlock()
			if !panelUp || marked || engine.Degraded() {
				return nil
			}
			if err := system.WriteFileAtomic(readyPath, []byte(strconv.FormatInt(revID, 10)+"\n"), 0o644); err != nil {
				return err
			}
			marked = true
			return nil
		}
		panel.Ready = func() error {
			readyMu.Lock()
			panelUp = true
			readyMu.Unlock()
			return markReady()
		}
		defer os.Remove(readyPath)
		go engine.Converge(ctx, func() {
			if err := markReady(); err != nil {
				logger.Warnf("маркер готовности панели: %v", err)
			}
		})
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		logger.Infof("получен сигнал завершения")
		cancel()
	}()

	if err := panel.Start(ctx, cfg, tlsDir); err != nil {
		log.Fatalf("панель остановлена с ошибкой: %v", err)
	}
	logger.Infof("завершение работы")
}

func maintainCertificates(ctx context.Context, cfg *config.Config, pki *vpnpki.Store, manager *certificates.Manager, generated string, runner system.Runner) error {
	pkiErr := pki.Reconcile(ctx, cfg)
	if err := ctx.Err(); err != nil {
		return errors.Join(pkiErr, err)
	}
	return errors.Join(pkiErr, manager.Refresh(ctx, cfg, generated, runner))
}

// ensureAdmin создаёт учётную запись при первом запуске. Открытый пароль
// сохраняется только в root-only initial-credentials: stdout демона попадает
// в systemd journal и для секретов непригоден.
func ensureAdmin(st *store.Store, cfg *config.Config, logger apply.Logger) error {
	count, err := st.CountUsers()
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	password, err := api.GeneratePassword(16)
	if err != nil {
		return err
	}
	hash, err := api.HashPassword(password)
	if err != nil {
		return err
	}
	addrs := panelAddresses(cfg)
	created, err := st.CreateInitialAdmin(hash, func() error {
		return writeCredentials(addrs, cfg.System.Panel.Port, password)
	})
	if err != nil || !created {
		return err
	}
	printReady(os.Stdout, addrs, cfg.System.Panel.Port)

	logger.Infof("создана учётная запись admin; начальные данные сохранены в %s с правами root", credentialsPath)
	return nil
}

// printReady пишет только несекретную часть сообщения запуска. stdout демона
// сохраняется в systemd journal, поэтому пароль допустим лишь в root-only
// initial-credentials, откуда его отдельно читает интерактивный установщик.
func printReady(w io.Writer, addrs []string, panelPort int) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, "==============================================================")
	fmt.Fprintln(w, "  netOS готов к работе")
	fmt.Fprintln(w)
	port := strconv.Itoa(panelPort)
	for i, a := range addrs {
		label := "  Адрес панели:  "
		if i > 0 {
			label = "                 "
		}
		fmt.Fprintln(w, label+"https://"+a+":"+port)
	}
	fmt.Fprintln(w, "  Начальные учётные данные: /var/lib/netos/initial-credentials (только root)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  Сертификат самоподписанный — браузер предупредит об этом.")
	fmt.Fprintln(w, "==============================================================")
	fmt.Fprintln(w)
}

// writeCredentials сохраняет данные первого входа с правами только для root.
func writeCredentials(addrs []string, port int, password string) error {
	var b strings.Builder
	for i, a := range addrs {
		label := "Адрес панели:  "
		if i > 0 {
			label = "               "
		}
		fmt.Fprintln(&b, label+"https://"+a+":"+strconv.Itoa(port))
	}
	fmt.Fprintln(&b, "Пользователь:  admin")
	fmt.Fprintln(&b, "Пароль:        "+password)
	return system.WriteFileAtomic(credentialsPath, []byte(b.String()), 0o600)
}

// panelAddresses перечисляет адреса, по которым панель реально открывается.
//
// Показывать только адрес локальной сети недостаточно: на машине с одной
// сетевой картой этот адрес висит на виртуальном интерфейсе, и добраться до
// него снаружи невозможно. Поэтому выводим и адрес аплинка тоже — пусть
// администратор выберет тот, до которого у него есть маршрут.
func panelAddresses(cfg *config.Config) []string {
	var addrs []string
	add := func(cidr string) {
		if cidr == "" {
			return
		}
		host := cidr
		if i := strings.IndexByte(cidr, '/'); i > 0 {
			host = cidr[:i]
		}
		for _, existing := range addrs {
			if existing == host {
				return
			}
		}
		addrs = append(addrs, host)
	}

	for _, n := range cfg.Networks {
		if n.Enabled {
			add(n.RouterAddress)
		}
	}
	for _, w := range cfg.WANs {
		if w.Enabled {
			add(w.Address)
		}
	}
	if len(addrs) == 0 {
		addrs = append(addrs, cfg.System.Hostname)
	}
	return addrs
}

func applyStartupRevision(ctx context.Context, st *store.Store, engine *apply.Engine, cfg *config.Config, revID int64, applyNow bool, logger apply.Logger) error {
	rev, err := st.Revision(revID)
	if err != nil {
		return fmt.Errorf("чтение стартовой ревизии %d: %w", revID, err)
	}
	if rev.State != store.StateActive {
		if err := st.SetRevisionState(revID, store.StateApplying); err != nil {
			return fmt.Errorf("не удалось пометить ревизию применяемой: %w", err)
		}
		if _, err := engine.Apply(ctx, cfg, revID, false); err != nil {
			_ = st.SetRevisionState(revID, store.StateRolledBack)
			return fmt.Errorf("применение не удалось: %v", err)
		}
		if err := st.MarkActive(revID); err != nil {
			return fmt.Errorf("не удалось пометить ревизию %d активной: %w", revID, err)
		}
		logger.Infof("конфигурация применена")
	} else {
		// Эту ревизию уже подтвердили. Недоступный провайдер, VPN-сервер или
		// вынутый адаптер не повод оставить роутер без панели.
		degraded, err := engine.ApplyStartup(ctx, cfg)
		if err == nil && applyNow {
			err = degraded
		}
		if err != nil {
			return fmt.Errorf("применение не удалось: %v", err)
		}
		if degraded != nil {
			logger.Errorf("конфигурация применена не полностью: %v", degraded)
		} else {
			logger.Infof("конфигурация применена")
		}
	}
	return nil
}

func loadOrBootstrap(ctx context.Context, st *store.Store, runner system.Runner, logger apply.Logger) (*config.Config, int64, error) {
	rev, err := st.ActiveRevision()
	if err == nil {
		return rev.Config, rev.ID, nil
	}
	if err != store.ErrNotFound {
		return nil, 0, err
	}

	// Активной ревизии нет — либо первый запуск, либо предыдущая была
	// откачена. Берём последнюю, а если нет и её — строим стартовую.
	if latest, err := st.LatestRevision(); err == nil {
		logger.Infof("активной ревизии нет, беру последнюю (%d)", latest.ID)
		return latest.Config, latest.ID, nil
	} else if err != store.ErrNotFound {
		return nil, 0, fmt.Errorf("чтение последней ревизии: %w", err)
	}

	logger.Infof("конфигурации нет, определяю параметры машины")
	detected, err := detectInitial(ctx, runner)
	if err != nil {
		return nil, 0, fmt.Errorf("определение параметров: %w", err)
	}
	logger.Infof("аплинк: %s (%s), свободные интерфейсы: %v",
		detected.WANInterface, detected.WANAddress, detected.LANCandidates)

	cfg, err := bootstrap.BuildInitial(detected)
	if err != nil {
		return nil, 0, err
	}
	if value := strings.TrimSpace(os.Getenv("NETOS_INITIAL_PORT")); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 || port == cfg.DNS.Port {
			return nil, 0, fmt.Errorf("NETOS_INITIAL_PORT имеет недопустимое значение %q", value)
		}
		cfg.System.Panel.Port = port
	}
	id, err := st.CreateRevision(cfg, "system", "стартовая конфигурация")
	if err != nil {
		return nil, 0, err
	}
	return cfg, id, nil
}

type daemonServices struct {
	Components   *components.Subsystem
	Samba        *samba.Subsystem
	Certificates *certificates.Manager
	PKI          *vpnpki.Store
}

type subsystemRegistry interface {
	Register(apply.Subsystem) error
	Current() *config.Config
}

func registerSubsystems(engine subsystemRegistry, runner system.Runner, logger apply.Logger, multiWAN *multiwan.Controller, channelMonitor *channels.Subsystem, ddnsController *ddns.Controller, options ...daemonServices) error {
	svc := services.NewManager(runner)
	svc.Logger, svc.Resolv.Logger = logger, logger
	componentSubsystem := components.New(runner, logger)
	if len(options) > 0 && options[0].Components != nil {
		componentSubsystem = options[0].Components
	}
	componentSubsystem.DeferIPSetRemoval = true
	componentSubsystem.DeferSambaRemoval = true
	componentSubsystem.DeferPPPRemoval = true
	componentSubsystem.ExternalMigrationPath = filepath.Join(filepath.Dir(stateDir), "external-ownership-v1")
	interfaces := netiface.NewInterfaces(runner)
	interfaces.CurrentConfig = engine.Current
	networkConfig := netconf.New(runner, logger)
	networkConfig.PrepareOwnership = interfaces.PrepareOwnership
	firewallSubsystem := firewall.New(runner, stateDir)
	firewallSubsystem.MultiWANClassifier = multiWAN.ClassifierRules
	wanSubsystem := netiface.NewWAN(runner)
	firewallSubsystem.LNSAddresses = wanSubsystem.LNSAddresses
	firewallSubsystem.L2TPChannelServers = channelMonitor.L2TPServerAddresses
	sambaController := samba.New(runner, stateDir)
	vpnSubsystem := vpnservers.New(runner, stateDir)
	socksSubsystem := socks.New(runner, stateDir)
	tunnelSubsystem := tunnels.New(runner, stateDir)
	iptvSubsystem := services.NewIPTV(runner, stateDir)
	if len(options) > 0 {
		if options[0].Samba != nil {
			sambaController = options[0].Samba
		}
		vpnSubsystem.Certificates = options[0].Certificates
		vpnSubsystem.PKI = options[0].PKI
	}

	subsystems := []apply.Subsystem{
		componentSubsystem,
		hostsettings.New(runner),
		sysctl.NewCore(runner),
		sysctl.NewIPv6(runner),
		firewall.NewBridgeIPv6(runner),
		interfaces,
		netiface.NewNetworks(runner),
		wanSubsystem,
		multiWAN,
		qos.New(runner, stateDir),
		networkConfig,
		tunnelSubsystem,
		tunnels.MTU{S: tunnelSubsystem},
		routing.New(runner),
		channelMonitor,
		vpnSubsystem,
		&channels.PeerRoutes{S: channelMonitor},
		&routing.TunnelRoutes{Runner: runner},
		policy.New(runner, stateDir),
		wifi.New(runner, stateDir),
		sambaController,
		&socks.Preparation{S: socksSubsystem},
		&services.IPTVPreparation{S: iptvSubsystem},
		iptvSubsystem,
		firewallSubsystem,
		sysctl.RouterDiscovery{},
		&monitor.Subsystem{Runner: runner},
		socks.AfterPreparation{Subsystem: socksSubsystem},
		policy.NewCleanup(runner, stateDir),
		services.NewDHCP(svc),
		services.NewDNS(svc),
		ddnsController,
		&components.Cleanup{Components: componentSubsystem},
	}
	for _, s := range subsystems {
		if err := engine.Register(s); err != nil {
			return err
		}
	}
	return nil
}

// renderableArtifacts — что умеет печатать netosd -render. Список общий с
// командой netos render, чтобы справка не разошлась с действительностью.
var renderableArtifacts = render.IDs()

func renderFlagHelp() string {
	return "напечатать сгенерированный артефакт (" + strings.Join(renderableArtifacts, "|") + ") и выйти"
}

func renderArtifact(kind string, cfg *config.Config) error {
	if _, ok := render.ByID(kind); !ok {
		return fmt.Errorf(
			"неизвестный артефакт %q (доступны: %s)", kind, strings.Join(renderableArtifacts, ", "))
	}
	out, err := render.Render(kind, cfg)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}

// printPlan печатает расхождение живой системы с конфигурацией.
//
// Заголовок здесь не украшение. Команда называется plan, и первый вопрос к её
// выводу — что именно показано: то, что уже сделано, или то, что будет
// сделано. Отвечаем прямо в выводе, а не отправляем в документацию.
func printPlan(actions []apply.Action) {
	if len(actions) == 0 {
		fmt.Println("Живая система соответствует конфигурации: применять нечего.")
		fmt.Println()
		fmt.Println("netos plan сравнивает состояние машины с активной конфигурацией netOS")
		fmt.Println("и печатает, что изменилось бы при её применении. Сам он ничего не меняет.")
		return
	}

	fmt.Println("Живая система расходится с конфигурацией netOS.")
	fmt.Println("Ниже — что сделал бы netOS, если применить конфигурацию сейчас.")
	fmt.Println("Сама команда ничего не меняет: применяет netosd — из панели или при запуске.")
	fmt.Println()
	fmt.Printf("Действий: %d\n\n", len(actions))

	// Порядок не трогаем: действия перечислены в порядке apply.Order, то есть
	// в том, в котором и будут выполнены, а он содержательный — часть
	// подсистем обязана идти раньше других.
	kinds := map[string]string{
		"create": "создать",
		"update": "изменить",
		"delete": "удалить",
		"start":  "запустить",
		"stop":   "остановить",
	}
	disruptive := 0
	for _, a := range actions {
		mark := " "
		if a.Disruptive {
			mark = "!"
			disruptive++
		}
		kind := kinds[a.Kind]
		if kind == "" {
			kind = a.Kind
		}
		detail := ""
		if a.Detail != "" {
			detail = " — " + a.Detail
		}
		fmt.Printf(" %s %-12s %-10s %s%s\n", mark, a.Subsystem, kind, a.Target, detail)
	}

	fmt.Println()
	if disruptive > 0 {
		fmt.Printf("! — кратковременно прерывает связность (таких действий: %d)\n", disruptive)
	}
	fmt.Println("Применяются изменения из панели; netos restart приводит систему к конфигурации целиком.")
}

func printSummary(cfg *config.Config) {
	fmt.Println()
	fmt.Println("Конфигурация:")
	fmt.Printf("  Имя хоста:  %s\n", cfg.System.Hostname)
	fmt.Printf("  IPv6:       %s\n", cfg.IPv6.Mode)
	for _, w := range cfg.WANs {
		fmt.Printf("  Аплинк:     %s через %s (%s)\n", w.Name, w.Interface, w.Proto)
	}
	for _, n := range cfg.Networks {
		pool := "выключен"
		if n.DHCPPool.Enabled {
			pool = n.DHCPPool.Start + " – " + n.DHCPPool.End
		}
		fmt.Printf("  Сеть:       %s %s, DHCP: %s\n", n.Name, n.RouterAddress, pool)
	}
	fmt.Printf("  DHCP:       %s\n", cfg.DHCP.Provider)
	fmt.Printf("  DNS:        %s, порт %d\n", cfg.DNS.Provider, cfg.DNS.Port)
	fmt.Printf("  Панель:     порт %d\n", cfg.System.Panel.Port)
}

// stdLogger — журнал в стандартный log до появления полноценного.
type stdLogger struct{}

func (l *stdLogger) Infof(format string, args ...any)  { log.Printf("[инфо] "+format, args...) }
func (l *stdLogger) Warnf(format string, args ...any)  { log.Printf("[пред] "+format, args...) }
func (l *stdLogger) Errorf(format string, args ...any) { log.Printf("[ошиб] "+format, args...) }
