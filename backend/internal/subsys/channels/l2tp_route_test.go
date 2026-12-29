package channels

import (
	"context"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

type l2tpRouteRunner struct {
	policy, route string
	restarts      []string
	calls         int
}

func (r *l2tpRouteRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	r.calls++
	command := name + " " + strings.Join(args, " ")
	switch {
	case strings.HasPrefix(command, "ip xfrm policy list dir out proto udp sport 20007 dport 1701"):
		return r.policy, nil
	case command == "ip -4 -j route get 198.51.100.1":
		return r.route, nil
	case strings.HasPrefix(command, "systemctl restart"):
		r.restarts = append(r.restarts, command)
	}
	return "", nil
}

func (r *l2tpRouteRunner) RunInput(ctx context.Context, _ string, name string, args ...string) (string, error) {
	return r.Run(ctx, name, args...)
}

func TestL2TPIPsecFollowsRouteToServer(t *testing.T) {
	const (
		old   = "src 192.0.2.10/32 dst 198.51.100.1/32 proto udp sport 20007 dport 1701 \n\tdir out priority 366847 ptype main \n\ttmpl src 0.0.0.0 dst 0.0.0.0\n"
		fresh = "src 203.0.113.5/32 dst 198.51.100.1/32 proto udp sport 20007 dport 1701 \n\tdir out priority 366847 ptype main \n"
		route = `[{"dst":"198.51.100.1","dev":"ppp-wan3","prefsrc":"203.0.113.5","flags":[],"cache":[]}]`
	)
	ch := config.Channel{ID: "l2", Index: 7, Type: "l2tp", Name: "l2", Enabled: true, Config: map[string]any{"ipsec": true}}
	plain := ch
	plain.Config = map[string]any{"ipsec": false}
	for name, tc := range map[string]struct {
		ch            config.Channel
		policy, route string
		restart       bool
	}{
		"сменилась":         {ch, old, route, true},
		"та же":             {ch, fresh, route, false},
		"уже переехал":      {ch, old + fresh, route, false},
		"IPsec не поднят":   {ch, "", route, false},
		"сервер недоступен": {ch, old, "", false},
		"без IPsec":         {plain, old, route, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newTestSubsystem(t)
			r := &l2tpRouteRunner{policy: tc.policy, route: tc.route}
			s.Runner = r
			s.followL2TPRoute(context.Background(), tc.ch)
			calls := r.calls
			s.followL2TPRoute(context.Background(), tc.ch)
			if r.calls != calls {
				t.Fatal("повторная проверка без паузы")
			}
			want := 0
			if tc.restart {
				want = 1
			}
			if len(r.restarts) != want {
				t.Fatalf("перезапуски: %q", r.restarts)
			}
			if tc.restart && r.restarts[0] != "systemctl restart --no-block netos-l2tp-ipsec-ch7.service netos-vpn-l2tp-ch7.service" {
				t.Fatal(r.restarts[0])
			}
		})
	}
}

func TestTickChecksL2TPRouteOnlyWhileDisconnected(t *testing.T) {
	s, _ := newTestSubsystem(t)
	r := &l2tpRouteRunner{}
	s.Runner = r
	cfg := config.Default()
	cfg.Channels = []config.Channel{{ID: "l2", Index: 7, Type: "l2tp", Enabled: true, Config: map[string]any{"ipsec": true}}}
	s.tick(context.Background(), cfg)
	if r.calls != 1 {
		t.Fatalf("команд: %d", r.calls)
	}
	// Записи удалённых каналов не копятся.
	cfg.Channels = nil
	if err := s.Apply(context.Background(), cfg); err != nil || len(s.ipsecCheck) != 0 {
		t.Fatalf("осталось записей: %d, %v", len(s.ipsecCheck), err)
	}
}
