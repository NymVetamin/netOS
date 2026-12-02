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
	if _, err := e.Apply(context.Background(), next, 2, false); err != nil {
		t.Fatalf("unrelated change rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("waited for absent adapter: %s", elapsed)
	}
	if !runner.enabled {
		t.Fatal("hostapd unit is not left enabled for the adapter's return")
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
