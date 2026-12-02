package wifi

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/apply"
)

type quietLogger struct{}

func (quietLogger) Infof(string, ...any)  {}
func (quietLogger) Warnf(string, ...any)  {}
func (quietLogger) Errorf(string, ...any) {}

// Пропавший адаптер не мешает применять изменения, которые радио не трогают,
// и не ждёт минуту проверки hostapd.
func TestAbsentAdapterDoesNotBlockUnrelatedChanges(t *testing.T) {
	root := t.TempDir()
	missing := errors.New("No such device")
	runner := &fakeRunner{errors: map[string]error{
		"iw dev wlan0 info": missing, "iw dev wlan0 set txpower fixed 1800": missing,
	}}
	s := New(runner, filepath.Join(root, "state"))
	s.UnitDir = filepath.Join(root, "units")
	s.SysClassNet = filepath.Join(root, "net")
	e := apply.NewEngine(quietLogger{}, false)
	if err := e.Register(s); err != nil {
		t.Fatal(err)
	}
	cfg := wifiConfig()
	started := time.Now()
	if degraded, err := e.ApplyStartup(context.Background(), cfg); err != nil || degraded != nil {
		t.Fatalf("startup: degraded=%v err=%v", degraded, err)
	}
	next := wifiConfig()
	next.System.Hostname = "other"
	if actions, err := e.Plan(next); err != nil || len(actions) != 0 {
		t.Fatalf("unrelated change plans Wi-Fi work: %+v %v", actions, err)
	}
	if result, err := e.Apply(context.Background(), next, 2, true); err != nil || result.NeedsConfirm {
		t.Fatalf("unrelated change: %+v %v", result, err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("waited for absent adapter: %s", elapsed)
	}
	if !runner.enabled {
		t.Fatal("hostapd unit is not left enabled for the adapter's return")
	}
	runner.enabled = false
	if actions, err := e.Plan(next); err != nil || !apply.NeedsConfirmation(actions) {
		t.Fatalf("disabled unit missing from plan: %+v %v", actions, err)
	}

	before := s.Unready(context.Background(), next)
	changed := wifiConfig()
	changed.WiFi[0].SSIDs[0].SSID = "renamed"
	after := s.Unready(context.Background(), changed)
	if len(before) != 1 || len(after) != 1 || onlyKey(before) == onlyKey(after) {
		t.Fatalf("changed radio shares the key of the unchanged one: %v %v", before, after)
	}
	if err := os.MkdirAll(filepath.Join(root, "net", "wlan0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := s.Unready(context.Background(), next); len(got) != 0 {
		t.Fatalf("present adapter reported unready: %v", got)
	}
}

func TestAbsentAdapterPreservesUnitSetupErrors(t *testing.T) {
	root := t.TempDir()
	refused := errors.New("reload refused")
	runner := &fakeRunner{enabled: true, errors: map[string]error{"systemctl daemon-reload": refused}}
	s := New(runner, filepath.Join(root, "state"))
	s.UnitDir = filepath.Join(root, "units")
	s.SysClassNet = filepath.Join(root, "net")
	e := apply.NewEngine(quietLogger{}, false)
	if err := e.Register(s); err != nil {
		t.Fatal(err)
	}
	cfg := wifiConfig()
	degraded, err := e.ApplyStartup(context.Background(), cfg)
	if err != nil || !errors.Is(degraded, refused) {
		t.Fatalf("reload failure while adapter absent: degraded=%v err=%v", degraded, err)
	}
	delete(runner.errors, "systemctl daemon-reload")
	if degraded, err := e.ApplyStartup(context.Background(), cfg); err != nil || degraded != nil {
		t.Fatalf("retry: degraded=%v err=%v", degraded, err)
	}
}

func onlyKey(m map[string]bool) string {
	for key := range m {
		return key
	}
	return ""
}

func TestAbsentRadioRejectsPowerChanges(t *testing.T) {
	for _, mode := range []string{"fixed", "percent"} {
		t.Run(mode, func(t *testing.T) {
			runner := &fakeRunner{errors: map[string]error{
				"iw dev wlan0 info": errors.New("No such device"),
				"iw dev wlan0 set txpower fixed 1500": errors.New("No such device"),
			}}
			s := New(runner, t.TempDir())
			s.UnitDir = t.TempDir()
			s.SysClassNet = t.TempDir()
			e := apply.NewEngine(quietLogger{}, false)
			if err := e.Register(s); err != nil {
				t.Fatal(err)
			}
			cfg, next := wifiConfig(), wifiConfig()
			if mode == "fixed" {
				next.WiFi[0].TxPower = 15
			} else {
				cfg.WiFi[0].TxPower, next.WiFi[0].TxPower = 0, 0
				cfg.WiFi[0].PowerPercent, next.WiFi[0].PowerPercent = 50, 75
			}
			ctx := context.Background()
			if degraded, err := e.ApplyStartup(ctx, cfg); degraded != nil || err != nil {
				t.Fatalf("startup: %v %v", degraded, err)
			}
			if _, err := e.Apply(ctx, next, 2, false); !errors.Is(err, apply.ErrRestored) {
				t.Fatalf("changed power accepted or rollback failed: %v", err)
			}
			if e.Current() != cfg {
				t.Fatal("previous radio configuration lost")
			}
			if _, err := e.Apply(ctx, cfg, 3, false); err != nil {
				t.Fatalf("unchanged retry: %v", err)
			}
		})
	}
}
