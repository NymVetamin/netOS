package netiface

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestLNSAddressesFromSavedRoutes(t *testing.T) {
	old := pppoeConfDir
	pppoeConfDir = t.TempDir()
	t.Cleanup(func() { pppoeConfDir = old })
	s := &WAN{OwnedLNSRoutePath: filepath.Join(t.TempDir(), "routes.json")}
	w := config.WAN{ID: "w", Server: "lns.example.net"}
	if err := os.WriteFile(l2tpConfPath("w"), []byte(renderL2TPConf(w)), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(what, server, iface string, want ...string) {
		t.Helper()
		if got := s.LNSAddresses()(config.WAN{ID: "w", Server: server}, iface); !slices.Equal(got, want) {
			t.Fatalf("%s: %v", what, got)
		}
	}
	check("нет файла", w.Server, "eth4")
	if err := s.writeOwnedLNSRoutes([]ownedLNSRoute{
		{Destination: "192.0.2.3/32", Gateway: "198.51.100.1", Interface: "eth4"},
		{Destination: "192.0.2.1/32", Gateway: "198.51.100.1", Interface: "eth4"},
		{Destination: "192.0.2.1/32", Gateway: "198.51.100.2", Interface: "eth4"},
		{Destination: "192.0.2.1/32", Interface: "eth5", DHCP: true},
	}); err != nil {
		t.Fatal(err)
	}
	check("сохранённые", w.Server, "eth4", "192.0.2.1/32", "192.0.2.3/32")
	// Одна сборка правил читает общий список один раз, следующая — заново.
	build := s.LNSAddresses()
	build(w, "eth5")
	saved, err := os.ReadFile(s.OwnedLNSRoutePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.OwnedLNSRoutePath); err != nil {
		t.Fatal(err)
	}
	if got := build(w, "eth4"); len(got) != 2 {
		t.Fatalf("список прочитан повторно: %v", got)
	}
	check("новая сборка", w.Server, "eth4")
	if err := os.WriteFile(s.OwnedLNSRoutePath, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	check("другой интерфейс", w.Server, "eth5", "192.0.2.1/32")
	check("другой адрес в черновике", "203.0.113.5", "eth4", "203.0.113.5/32")
	check("другое имя в черновике", "example.net", "eth4")
	if err := os.WriteFile(s.OwnedLNSRoutePath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("повреждённый файл", w.Server, "eth4")
}
