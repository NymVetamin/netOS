package channels

import (
	"context"
	"reflect"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestWakeTunnelsOnlyThoseStartedBeforeFirewall(t *testing.T) {
	s, runner := newTestSubsystem(t)
	cfg := config.Default()
	for i, kind := range []string{"wireguard", "xray", "openconnect", "l2tp", "ikev2", "ikev2"} {
		cfg.Channels = append(cfg.Channels, config.Channel{ID: kind, Index: i + 1, Type: kind, Enabled: i < 5})
	}
	s.WakeTunnels(context.Background(), cfg)
	const tail = " -t 1 -c 1 -W 1 192.0.2.1"
	want := []string{"ping -4 -I tun-ch3" + tail, "ping -4 -I ppp-ch4" + tail, "ping -4 -I xfrm-ch5" + tail}
	if !reflect.DeepEqual(runner.commands, want) {
		t.Fatalf("commands: %q", runner.commands)
	}
}
