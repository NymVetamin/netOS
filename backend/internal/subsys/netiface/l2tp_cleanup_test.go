package netiface

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

// Юнит IPsec L2TP-канала похож по имени на юнит аплинка, но принадлежит
// каналам: его удаление рвало бы канал при каждом применении.
func TestCleanupL2TPKeepsChannelIPsec(t *testing.T) {
	newFakeNet(t)
	oldUnits, oldConfs := systemdUnitDir, pppoeConfDir
	systemdUnitDir, pppoeConfDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() { systemdUnitDir, pppoeConfDir = oldUnits, oldConfs })
	for _, unit := range []string{"netos-l2tp-ipsec-ch6.service", "netos-l2tp-old.service", "netos-l2tp-main.service"} {
		if err := os.WriteFile(filepath.Join(systemdUnitDir, unit), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"ipsec-chat", "ipsec-ch7"} {
		if err := os.WriteFile(filepath.Join(systemdUnitDir, l2tpUnitName(id)), []byte(l2tpUnit(config.WAN{ID: id})), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r := &wanApplyMatrixRunner{active: map[string]bool{"netos-l2tp-ipsec-ch6.service": true}}
	if err := NewWAN(r).cleanupL2TP(context.Background(), map[string]bool{"main": true}); err != nil {
		t.Fatal(err)
	}
	for unit, want := range map[string]bool{"netos-l2tp-ipsec-ch6.service": true, "netos-l2tp-main.service": true, "netos-l2tp-old.service": false, "netos-l2tp-ipsec-chat.service": false, "netos-l2tp-ipsec-ch7.service": false} {
		if _, err := os.Stat(filepath.Join(systemdUnitDir, unit)); (err == nil) != want {
			t.Errorf("%s: остался=%v, ожидалось %v", unit, err == nil, want)
		}
	}
	if commands := strings.Join(r.commands, "\n"); strings.Contains(commands, "ipsec-ch6") {
		t.Errorf("команды тронули IPsec канала:\n%s", commands)
	}
}
