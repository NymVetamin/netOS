package channels

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestRememberL2TPServerKeepsLastKnownAddress(t *testing.T) {
	s := &Subsystem{StateDir: t.TempDir()}
	server := func(name string) config.Channel {
		return config.Channel{Index: 6, Type: "l2tp", Config: map[string]any{"server": name}}
	}
	ch := server("vpn.example.net")
	conf, _, _ := s.l2tpPaths(ch)
	if err := os.WriteFile(conf, []byte(renderL2TPConf(ch, config.L2TPChannelConfig{Server: "vpn.example.net"}, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := s.L2TPServerAddresses(ch); len(got) != 0 {
		t.Fatalf("без файла: %v", got)
	}
	if err := s.rememberL2TPServer(context.Background(), ch, "192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.rememberL2TPServer(cancelled, ch, "unresolvable.invalid"); err != nil {
		t.Fatal(err)
	}
	if got := s.L2TPServerAddresses(ch); !slices.Equal(got, []string{"192.0.2.7"}) {
		t.Fatalf("%v", got)
	}
	// Черновик с другим сервером не получает адрес прежнего.
	if got := s.L2TPServerAddresses(server("203.0.113.5")); !slices.Equal(got, []string{"203.0.113.5"}) {
		t.Fatalf("другой адрес: %v", got)
	}
	if got := s.L2TPServerAddresses(server("example.net")); len(got) != 0 {
		t.Fatalf("другое имя: %v", got)
	}
}

// Откат канала возвращает и адрес сервера: имя в этот момент может не
// разрешаться, а без адреса firewall не впустит пакеты туннеля.
func TestRestoredL2TPChannelKeepsServerAddress(t *testing.T) {
	s, _ := newTestSubsystem(t)
	ctx, ch := context.Background(), config.Channel{Index: 6, Type: "l2tp"}
	if err := os.MkdirAll(filepath.Join(s.SysClassNet, InterfaceName(ch)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.rememberL2TPServer(ctx, ch, "192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	removed, err := s.captureRemovedChannel(ctx, ownedChannel{Name: InterfaceName(ch), Index: 6, Type: "l2tp"})
	if err != nil {
		t.Fatal(err)
	}
	s.cleanupL2TP(ctx, ch)
	if data, err := os.ReadFile(s.l2tpServerPath(ch)); !os.IsNotExist(err) {
		t.Fatalf("адрес остался после удаления: %q %v", data, err)
	}
	if err := s.restoreRemovedChannels([]removedChannelSnapshot{removed}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(s.l2tpServerPath(ch)); string(data) != "192.0.2.7\n" {
		t.Fatalf("после восстановления: %q", data)
	}
}
