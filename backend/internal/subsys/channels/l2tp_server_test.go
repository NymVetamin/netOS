package channels

import (
	"context"
	"slices"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestRememberL2TPServerKeepsLastKnownAddress(t *testing.T) {
	s := &Subsystem{StateDir: t.TempDir()}
	ch := config.Channel{Index: 6}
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
}
