package netiface

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLNSAddressesFromSavedRoutes(t *testing.T) {
	s := &WAN{OwnedLNSRoutePath: filepath.Join(t.TempDir(), "routes.json")}
	if got := s.LNSAddresses(); len(got) != 0 {
		t.Fatalf("нет файла: %v", got)
	}
	if err := s.writeOwnedLNSRoutes([]ownedLNSRoute{
		{Destination: "192.0.2.1/32", Gateway: "198.51.100.1", Interface: "eth4"},
		{Destination: "192.0.2.1/32", Gateway: "198.51.100.2", Interface: "eth4"},
		{Destination: "192.0.2.2/32", Interface: "eth5", DHCP: true},
	}); err != nil {
		t.Fatal(err)
	}
	if got := s.LNSAddresses(); !reflect.DeepEqual(got, map[string][]string{"eth4": {"192.0.2.1/32"}, "eth5": {"192.0.2.2/32"}}) {
		t.Fatalf("%v", got)
	}
	if err := os.WriteFile(s.OwnedLNSRoutePath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := s.LNSAddresses(); len(got) != 0 {
		t.Fatalf("повреждённый файл: %v", got)
	}
}
