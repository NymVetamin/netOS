package apply

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/config"
)

// linkSubsystem ведёт себя как подсистема аплинков: без адреса применение не
// удаётся, если движок не разрешил продолжить без него.
type linkSubsystem struct {
	flexibleSubsystem
	ready map[string]bool
	waits map[string]time.Duration
}

func newLinkSubsystem(ready map[string]bool) *linkSubsystem {
	s := &linkSubsystem{ready: ready, waits: map[string]time.Duration{}}
	s.name = "wan"
	check := func(ctx context.Context, cfg *config.Config) error {
		for _, w := range cfg.WANs {
			linkCtx := ForLink(ctx, WANKey(w.ID))
			s.waits[w.ID] = WaitTimeout(linkCtx, time.Minute)
			if err := errors.New("нет адреса"); w.Enabled && !s.ready[w.ID] && !Tolerate(linkCtx, err) {
				return err
			}
		}
		return nil
	}
	s.apply, s.health = check, check
	return s
}

func (s *linkSubsystem) Unready(_ context.Context, cfg *config.Config) map[string]bool {
	out := map[string]bool{}
	for _, w := range cfg.WANs {
		if w.Enabled && !s.ready[w.ID] {
			out[WANKey(w.ID)] = true
		}
	}
	return out
}

func twoUplinks() *config.Config {
	cfg := config.Default()
	cfg.Interfaces = []config.Interface{
		{ID: "a", Name: "eth0", Type: "physical", Enabled: true},
		{ID: "b", Name: "eth1", Type: "physical", Enabled: true},
	}
	cfg.WANs = []config.WAN{
		{ID: "main", Index: 1, Name: "Main", Interface: "a", Enabled: true, Proto: "dhcp", Metric: 100, Weight: 1},
		{ID: "spare", Index: 2, Name: "Spare", Interface: "b", Enabled: true, Proto: "dhcp", Metric: 200, Weight: 1},
	}
	return cfg
}

func startedEngine(t *testing.T, subsystems ...Subsystem) *Engine {
	t.Helper()
	e := NewEngine(testLogger{}, false)
	for _, s := range subsystems {
		if err := e.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	degraded, err := e.ApplyStartup(context.Background(), twoUplinks())
	if err != nil || degraded != nil {
		t.Fatalf("startup: degraded=%v err=%v", degraded, err)
	}
	return e
}

func TestStartupSurvivesUnreachableUplink(t *testing.T) {
	later := 0
	e := startedEngine(t, newLinkSubsystem(map[string]bool{"main": true}),
		flexibleSubsystem{name: "dns", apply: func(context.Context, *config.Config) error { later++; return nil }})
	if later != 1 || e.Current() == nil || e.Degraded() {
		t.Fatalf("dependent applies=%d current=%v degraded=%v", later, e.Current() != nil, e.Degraded())
	}
	if _, waiting := e.problems["wan:spare"]; len(e.problems) != 1 || !waiting {
		t.Fatalf("problems=%v", e.problems)
	}
}

// Первое применение ревизии остаётся строгим: её ещё никто не подтверждал.
func TestUnconfirmedRevisionStillRequiresUplink(t *testing.T) {
	e := NewEngine(testLogger{}, false)
	if err := e.Register(newLinkSubsystem(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(context.Background(), twoUplinks(), 1, false); err == nil {
		t.Fatal("unconfirmed revision accepted without an uplink")
	}
}

func TestChangeWhileUplinkIsDown(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ready  map[string]bool
		change func(*config.Config)
		ok     bool
	}{
		{"unrelated setting", map[string]bool{"main": true}, func(c *config.Config) { c.System.Hostname = "other" }, true},
		{"name and weight of the dead uplink", map[string]bool{"main": true}, func(c *config.Config) { c.WANs[1].Name = "Renamed"; c.WANs[1].Weight = 5 }, true},
		{"settings of the dead uplink", map[string]bool{"main": true}, func(c *config.Config) { c.WANs[1].Metric = 300 }, false},
		{"port of the dead uplink", map[string]bool{"main": true}, func(c *config.Config) { c.Interfaces[1].MTU = 1400 }, false},
		{"new unreachable uplink", map[string]bool{"main": true, "spare": true}, func(c *config.Config) {
			c.Interfaces = append(c.Interfaces, config.Interface{ID: "c", Name: "eth2", Type: "physical", Enabled: true})
			c.WANs = append(c.WANs, config.WAN{ID: "new", Index: 3, Name: "New", Interface: "c", Enabled: true, Proto: "dhcp", Metric: 300, Weight: 1})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			links := newLinkSubsystem(tc.ready)
			e := startedEngine(t, links)
			next := twoUplinks()
			tc.change(next)
			_, err := e.Apply(context.Background(), next, 2, false)
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v", err)
			}
			if err != nil && !errors.Is(err, ErrRestored) {
				t.Fatalf("rollback depends on the dead uplink: %v", err)
			}
			if tc.ok && links.waits["spare"] != 0 {
				t.Fatalf("waited %s for an uplink known to be down", links.waits["spare"])
			}
		})
	}
}

// Аплинк, работавший до применения, обязан работать и после него.
func TestChangeThatBreaksWorkingUplinkIsRejected(t *testing.T) {
	links := newLinkSubsystem(map[string]bool{"main": true, "spare": true})
	e := startedEngine(t, flexibleSubsystem{name: "interfaces", apply: func(_ context.Context, c *config.Config) error {
		links.ready["spare"] = c.System.Hostname != "breaks"
		return nil
	}}, links)
	next := twoUplinks()
	next.System.Hostname = "breaks"
	if _, err := e.Apply(context.Background(), next, 2, false); !errors.Is(err, ErrRestored) {
		t.Fatalf("err=%v", err)
	}
	if !links.ready["spare"] {
		t.Fatal("rollback did not restore the uplink")
	}
}

func TestStartupContinuesPastFailedSubsystemAndRetriesOnlyIt(t *testing.T) {
	wifi, dns := errors.New("нет адаптера"), 0
	e := NewEngine(testLogger{}, false)
	for _, s := range []Subsystem{
		flexibleSubsystem{name: "dns", apply: func(context.Context, *config.Config) error { dns++; return nil }},
		flexibleSubsystem{name: "wifi", apply: func(context.Context, *config.Config) error { return wifi }},
	} {
		if err := e.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	degraded, err := e.ApplyStartup(context.Background(), twoUplinks())
	if err != nil || degraded == nil || !strings.Contains(degraded.Error(), "wifi") || !e.Degraded() || e.Current() == nil {
		t.Fatalf("degraded=%v err=%v", degraded, err)
	}
	if attempted, unfinished := e.convergeOnce(context.Background(), true); !attempted || !unfinished {
		t.Fatalf("attempted=%v unfinished=%v", attempted, unfinished)
	}
	wifi = nil
	if attempted, unfinished := e.convergeOnce(context.Background(), true); !attempted || unfinished || e.Degraded() {
		t.Fatalf("attempted=%v unfinished=%v", attempted, unfinished)
	}
	if dns != 1 {
		t.Fatalf("retry reapplied unrelated subsystems: %d", dns)
	}
}

func TestRetryReloadsFirewallWithAddressesSavedByRetriedSubsystem(t *testing.T) {
	broken, saved, installed, loads := errors.New("запись адреса"), "", "", 0
	e := NewEngine(testLogger{}, false)
	for _, s := range []Subsystem{
		flexibleSubsystem{name: "channels", apply: func(context.Context, *config.Config) error {
			if broken == nil {
				saved = "192.0.2.7"
			}
			return broken
		}},
		flexibleSubsystem{name: "firewall", apply: func(context.Context, *config.Config) error { installed = saved; loads++; return nil }},
	} {
		if err := e.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	if degraded, err := e.ApplyStartup(context.Background(), twoUplinks()); err != nil || degraded == nil {
		t.Fatalf("degraded=%v err=%v", degraded, err)
	}
	broken = nil
	if attempted, unfinished := e.convergeOnce(context.Background(), true); !attempted || unfinished || installed != saved || saved == "" {
		t.Fatalf("attempted=%v unfinished=%v saved=%q installed=%q", attempted, unfinished, saved, installed)
	}
	if e.convergeOnce(context.Background(), true); loads != 2 {
		t.Fatalf("firewall загружен %d раз", loads)
	}
}

func TestRetryOfUnrelatedSubsystemLeavesFirewallAlone(t *testing.T) {
	loads := 0
	e := NewEngine(testLogger{}, false)
	for _, s := range []Subsystem{
		flexibleSubsystem{name: "samba", apply: func(context.Context, *config.Config) error { return errors.New("samba") }},
		flexibleSubsystem{name: "firewall", apply: func(context.Context, *config.Config) error { loads++; return nil }},
	} {
		if err := e.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.ApplyStartup(context.Background(), twoUplinks()); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if attempted, _ := e.convergeOnce(context.Background(), true); !attempted {
			t.Fatal("нет повтора")
		}
	}
	if loads != 1 {
		t.Fatalf("firewall загружен %d раз", loads)
	}
}

func TestStartupWithoutFirewallIsFatal(t *testing.T) {
	e := NewEngine(testLogger{}, false)
	if err := e.Register(flexibleSubsystem{name: "firewall", apply: func(context.Context, *config.Config) error { return errors.New("нет правил") }}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ApplyStartup(context.Background(), twoUplinks()); err == nil || e.Current() != nil {
		t.Fatalf("panel would start without a firewall: %v", err)
	}
}

func TestConvergeReappliesOnceWhenUplinkReturns(t *testing.T) {
	links, applies := newLinkSubsystem(map[string]bool{"main": true}), 0
	e := startedEngine(t, links, flexibleSubsystem{name: "dns", apply: func(context.Context, *config.Config) error { applies++; return nil }})
	if attempted, unfinished := e.convergeOnce(context.Background(), true); attempted || !unfinished || applies != 1 {
		t.Fatalf("reapplied while the uplink is still down: attempted=%v applies=%d", attempted, applies)
	}
	links.ready["spare"] = true
	if attempted, _ := e.convergeOnce(context.Background(), false); attempted {
		t.Fatal("pause between attempts ignored")
	}
	if attempted, unfinished := e.convergeOnce(context.Background(), true); !attempted || unfinished || applies != 2 {
		t.Fatalf("attempted=%v unfinished=%v applies=%d", attempted, unfinished, applies)
	}
	if attempted, unfinished := e.convergeOnce(context.Background(), true); attempted || unfinished || applies != 2 {
		t.Fatalf("settled engine keeps reapplying: applies=%d", applies)
	}
}

func TestRecoveryAndStartupWaitForDeadUplinkOnce(t *testing.T) {
	links := newLinkSubsystem(map[string]bool{"main": true})
	e := NewEngine(testLogger{}, false)
	if err := e.Register(links); err != nil {
		t.Fatal(err)
	}
	if err := e.RecoverStartupConnectivity(context.Background(), twoUplinks()); err != nil {
		t.Fatal(err)
	}
	if links.waits["spare"] != time.Minute {
		t.Fatalf("recovery did not wait: %s", links.waits["spare"])
	}
	if _, err := e.ApplyStartup(context.Background(), twoUplinks()); err != nil {
		t.Fatal(err)
	}
	if links.waits["spare"] != 0 {
		t.Fatalf("startup waited again: %s", links.waits["spare"])
	}
}

// Программы подключения ещё нет: раннее восстановление его не ждёт, а после
// установки полный проход ждёт полное время и не повторяет старое замечание.
func TestStartupWaitsAfterRecoveryWithoutDaemon(t *testing.T) {
	installed := false
	var waited time.Duration
	e := NewEngine(testLogger{}, false)
	if err := e.Register(flexibleSubsystem{name: "wan", apply: func(ctx context.Context, _ *config.Config) error {
		ctx = ForLink(ctx, WANKey("main"))
		if !installed {
			if err := errors.New("программа не установлена"); !Tolerate(ctx, err) {
				return err
			}
			return nil
		}
		waited = WaitTimeout(ctx, time.Minute)
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	if err := e.RecoverStartupConnectivity(context.Background(), twoUplinks()); err != nil {
		t.Fatal(err)
	}
	installed = true
	if _, err := e.ApplyStartup(context.Background(), twoUplinks()); err != nil {
		t.Fatal(err)
	}
	if waited != time.Minute || len(e.problems) != 0 {
		t.Fatalf("waited %s, problems %v", waited, e.problems)
	}
}

func TestToleranceIgnoresCancelledApply(t *testing.T) {
	ctx, cancel := context.WithCancel(withTolerance(context.Background(), &tolerance{all: true, found: map[string]string{}}))
	cancel()
	if Tolerate(ForLink(ctx, WANKey("main")), errors.New("нет адреса")) {
		t.Fatal("cancelled apply continued")
	}
	if Tolerate(ForLink(context.Background(), WANKey("main")), errors.New("нет адреса")) {
		t.Fatal("strict apply continued")
	}
}

func TestConvergeReappliesWhenPortAppears(t *testing.T) {
	ports := map[string]int{"eth0": 2, "eth1": 0}
	scan := func(*config.Config) map[string]int { return maps.Clone(ports) }
	applies := 0
	e := NewEngine(testLogger{}, false)
	e.scanLinks = scan
	if err := e.Register(flexibleSubsystem{name: "interfaces", apply: func(context.Context, *config.Config) error { applies++; return nil }}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ApplyStartup(context.Background(), twoUplinks()); err != nil || applies != 1 {
		t.Fatalf("startup: err=%v applies=%d", err, applies)
	}
	step := func(want int) {
		t.Helper()
		e.convergeOnce(context.Background(), false)
		if applies != want {
			t.Fatalf("applies=%d, want %d (ports %v)", applies, want, ports)
		}
	}
	step(1) // ничего не изменилось
	ports["eth1"] = 5
	step(2) // порт появился после запуска — без ожидания паузы повтора
	step(2)
	ports["eth1"] = 0
	step(2) // пропажа ничего не требует
	ports["eth1"] = 7
	step(3)
	ports["eth1"] = 9
	step(4) // вынут и вставлен между проверками
	ports["eth2"] = 4
	step(4) // порт, которого не было в прошлой проверке, применён вместе с конфигурацией
	e.scanLinks = func(*config.Config) map[string]int { return nil }
	step(4)
	e.scanLinks = scan
	step(4) // сбой чтения не считается появлением
}
