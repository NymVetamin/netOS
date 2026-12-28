package channels

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/netos-router/netos/internal/config"
)

type channelState struct {
	Failures  int
	Successes int
	Down      bool
	Next      time.Time
}

// ProbeDown reports the last completed health decision for a channel.
func (s *Subsystem) ProbeDown(id string) bool {
	s.probeMu.RLock()
	defer s.probeMu.RUnlock()
	return s.probeDown[id]
}

// Called with mu held after a monitor/apply operation. Readers need the last
// completed decision, not the mutex protecting network and routing operations.
func (s *Subsystem) publishProbeStatus() {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	for id := range s.probeDown {
		if state := s.states[id]; state == nil || !state.Down {
			delete(s.probeDown, id)
		}
	}
	for id, state := range s.states {
		if state.Down {
			if s.probeDown == nil {
				s.probeDown = make(map[string]bool)
			}
			s.probeDown[id] = true
		}
	}
}

// Run continuously verifies enabled channel probes. A channel transition is
// applied to its own policy-routing rule/table, so unrelated traffic and the
// router's main default route are never touched.
func (s *Subsystem) Run(ctx context.Context, current func() *config.Config) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tick(ctx, current())
		}
	}
}

// WakeTunnels sends one packet through every tunnel that comes up at boot
// before the firewall. conntrack does not know such a tunnel until the router
// sends something, so incoming packets were dropped until the first probe.
// TTL 1 keeps the packet from travelling beyond the VPN server.
func (s *Subsystem) WakeTunnels(ctx context.Context, cfg *config.Config) {
	for _, ch := range enabledChannels(cfg) {
		switch ch.Type {
		case "openconnect", "ikev2", "l2tp":
			_, _ = s.Runner.Run(ctx, "ping", "-4", "-I", InterfaceName(ch), "-t", "1", "-c", "1", "-W", "1", "192.0.2.1")
		}
	}
}

func (s *Subsystem) tick(ctx context.Context, cfg *config.Config) {
	if cfg == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishProbeStatus()
	if time.Now().Before(s.pausedUntil) {
		return
	}
	channels := enabledChannels(cfg)
	wanted := map[string]bool{}
	for _, ch := range channels {
		// Recreating a TUN device removes its routes. Repair its own table
		// even with probes disabled or while a fallback rule is selected.
		if s.linkExists(InterfaceName(ch)) {
			if err := s.ensureRoutes(ctx, ch, InterfaceName(ch)); err != nil {
				s.warnf("Канал %s: восстановление маршрута: %v", ch.Name, err)
			}
		} else {
			s.followL2TPRoute(ctx, ch)
		}
		if !ch.Probe.Enabled {
			continue
		}
		wanted[ch.ID] = true
		state := s.states[ch.ID]
		if state == nil {
			state = &channelState{}
			s.states[ch.ID] = state
		}
		if time.Now().Before(state.Next) {
			continue
		}
		interval := time.Duration(ch.Probe.Interval) * time.Second
		if interval <= 0 {
			interval = 10 * time.Second
		}
		state.Next = time.Now().Add(interval)
		ok := s.Probe(ctx, ch, InterfaceName(ch))
		s.record(ctx, cfg, ch, state, ok)
	}
	for id := range s.states {
		if !wanted[id] {
			delete(s.states, id)
		}
	}
	// A reserve can fail or recover while its parent stays down. Reconcile
	// after all probes so routing follows the complete, current fallback chain.
	var resolver *fallbackResolver
	for _, ch := range channels {
		if state := s.states[ch.ID]; state != nil && state.Down {
			if resolver == nil {
				resolver = newFallbackResolver(cfg, s.states)
			}
			if err := s.applyFallback(ctx, ch, resolver.resolve(ch)); err != nil {
				s.warnf("Канал %s: обновление резервного маршрута: %v", ch.Name, err)
			}
		}
	}
}

func (s *Subsystem) record(ctx context.Context, cfg *config.Config, ch config.Channel, state *channelState, ok bool) {
	fail := ch.Probe.FailThreshold
	if fail <= 0 {
		fail = 3
	}
	rise := ch.Probe.RiseThreshold
	if rise <= 0 {
		rise = 2
	}
	if ok {
		state.Failures = 0
		state.Successes++
		if state.Down && state.Successes >= rise {
			if err := s.restoreChannel(ctx, ch); err != nil {
				s.warnf("Канал %s снова доступен, но маршрут не восстановлен: %v", ch.Name, err)
				return
			}
			state.Down = false
			s.infof("Канал %s восстановлен", ch.Name)
			s.notify(true, ch.Name, "")
		}
		return
	}
	state.Successes = 0
	state.Failures++
	if state.Down || state.Failures < fail {
		return
	}
	if err := s.failChannel(ctx, cfg, ch); err != nil {
		s.warnf("Канал %s недоступен, аварийный режим не применён: %v", ch.Name, err)
		return
	}
	state.Down = true
	s.warnf("Канал %s недоступен, режим отказа: %s", ch.Name, ch.FailMode)
	s.notify(false, ch.Name, "режим отказа: "+ch.FailMode)
}

func (s *Subsystem) failChannel(ctx context.Context, cfg *config.Config, ch config.Channel) error {
	return s.applyFallback(ctx, ch, newFallbackResolver(cfg, s.states).resolve(ch))
}

func (s *Subsystem) applyFallback(ctx context.Context, ch config.Channel, route fallbackRoute) error {
	if route.direct {
		return s.removeChannelRule(ctx, ch)
	}
	if route.table != 0 {
		return s.ensureRuleTable(ctx, ch, route.table)
	}
	return s.ensureBlockedRule(ctx, ch)
}

func (s *Subsystem) ensureBlockedRule(ctx context.Context, ch config.Channel) error {
	priority := fmt.Sprint(Priority(ch))
	mark := fmt.Sprintf("0x%x", Mark(ch))
	out, err := s.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), priority+":") &&
			strings.Contains(line, "fwmark "+mark+" ") && strings.HasSuffix(strings.TrimSpace(line), "blackhole") {
			return s.refreshChannelUDP(ctx, ch, false)
		}
	}
	if hasRulePriority(out, priority) {
		if _, err := s.Runner.Run(ctx, "ip", "-4", "rule", "del", "priority", priority); err != nil {
			return err
		}
	}
	if _, err := s.Runner.Run(ctx, "ip", "-4", "rule", "add", "fwmark", mark, "priority", priority, "blackhole"); err != nil {
		return err
	}
	return s.refreshChannelUDP(ctx, ch, true)
}

func (s *Subsystem) removeChannelRule(ctx context.Context, ch config.Channel) error {
	priority := fmt.Sprint(Priority(ch))
	out, err := s.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return fmt.Errorf("чтение правил канала: %w", err)
	}
	if !hasRulePriority(out, priority) {
		return s.refreshChannelUDP(ctx, ch, false)
	}
	if _, err := s.Runner.Run(ctx, "ip", "-4", "rule", "del", "priority", priority); err != nil {
		return fmt.Errorf("удаление правила канала: %w", err)
	}
	return s.refreshChannelUDP(ctx, ch, true)
}

func (s *Subsystem) restoreChannel(ctx context.Context, ch config.Channel) error {
	if err := s.ensureRoutes(ctx, ch, InterfaceName(ch)); err != nil {
		return err
	}
	return s.ensureRule(ctx, ch)
}

func (s *Subsystem) probe(ctx context.Context, ch config.Channel, iface string) bool {
	// Xray's TUN answers echo locally, even when its remote server is down.
	// Guard persisted configurations too: a local reply must not restore a VPN.
	if ch.Type == "xray" && (ch.Probe.Type == "icmp" || ch.Probe.Type == "") {
		return false
	}
	if ch.Type == "xray" && ch.Probe.Type == "tcp" && ch.Probe.TCPResponse == "" {
		return false
	}
	timeout := ch.Probe.Timeout
	if timeout <= 0 {
		timeout = 3
	}
	for _, target := range ch.Probe.Targets {
		var err error
		switch ch.Probe.Type {
		case "http":
			_, err = s.Runner.Run(ctx, "curl", "--interface", iface, "--fail", "--silent", "--max-time", fmt.Sprint(timeout), target)
		case "tcp":
			host, port, splitErr := net.SplitHostPort(target)
			if splitErr != nil {
				continue
			}
			if ch.Probe.TCPResponse != "" {
				err = probeTCPExchange(ctx, iface, net.JoinHostPort(host, port), time.Duration(timeout)*time.Second, ch.Probe.TCPRequest, ch.Probe.TCPResponse)
			} else {
				err = probeTCP(ctx, iface, net.JoinHostPort(host, port), time.Duration(timeout)*time.Second)
			}
		default:
			family := "-4"
			if ip := net.ParseIP(target); ip != nil && ip.To4() == nil {
				family = "-6"
			}
			_, err = s.Runner.Run(ctx, "ping", family, "-I", iface, "-c", "1", "-W", fmt.Sprint(timeout), target)
		}
		if err == nil {
			return true
		}
	}
	return false
}

func (s *Subsystem) notify(up bool, name, detail string) {
	if s.Notify != nil {
		s.Notify(up, name, detail)
	}
}

func (s *Subsystem) infof(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Infof(format, args...)
	}
}

func (s *Subsystem) warnf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Warnf(format, args...)
	}
}
