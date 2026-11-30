package channels

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
)

type silentLogger struct{}

func (silentLogger) Infof(string, ...any)  {}
func (silentLogger) Warnf(string, ...any)  {}
func (silentLogger) Errorf(string, ...any) {}

type contextProbe struct{ run func(context.Context) error }

func (contextProbe) Name() string                                        { return "channels" }
func (contextProbe) Plan(_, _ *config.Config) ([]apply.Action, error)    { return nil, nil }
func (p contextProbe) Apply(ctx context.Context, _ *config.Config) error { return p.run(ctx) }
func (contextProbe) Health(context.Context, *config.Config) error        { return nil }
func (contextProbe) Unready(context.Context, *config.Config) map[string]bool {
	return map[string]bool{"channel:oc": true}
}

// Недоступный VPN-сервер при запуске: служба остаётся включённой, а трафик
// канала закрыт, пока туннеля нет.
func TestStartupHoldsChannelWithUnreachableServer(t *testing.T) {
	s, _ := newTestSubsystem(t)
	base := &serviceLifecycleRunner{s: s, active: map[string]bool{}, enabled: map[string]bool{}, routes: map[string]string{}}
	var blackhole, rule, viaTunnel bool
	s.Runner = channelRunnerFunc(func(ctx context.Context, name string, args ...string) (string, error) {
		command := name + " " + strings.Join(args, " ")
		if command == "ip -j -4 addr show dev tun-ch3" {
			return "", errors.New("no device")
		}
		blackhole = blackhole || strings.Contains(command, "route replace blackhole default metric 1000 table 1003")
		rule = rule || strings.Contains(command, "rule add fwmark")
		viaTunnel = viaTunnel || strings.Contains(command, "route replace default dev tun-ch3")
		return base.Run(ctx, name, args...)
	})
	ch := serviceTestChannel("openconnect")
	cfg := config.Default()
	cfg.Channels = append(cfg.Channels, ch)
	cfg.Components = append(cfg.Components, config.Component{ID: "openconnect", Installed: true})
	e := apply.NewEngine(silentLogger{}, false)
	if err := e.Register(contextProbe{func(ctx context.Context) error {
		_, err := s.applyOpenConnect(ctx, ch, true, true)
		return err
	}}); err != nil {
		t.Fatal(err)
	}
	if degraded, err := e.ApplyStartup(context.Background(), cfg); err != nil || degraded != nil {
		t.Fatalf("degraded=%v err=%v", degraded, err)
	}
	if !blackhole || !rule || viaTunnel {
		t.Fatalf("blackhole=%v rule=%v via tunnel=%v", blackhole, rule, viaTunnel)
	}
	if !base.active[openConnectUnitName(ch)] || !base.enabled[openConnectUnitName(ch)] {
		t.Fatal("channel service is not left running")
	}
}
