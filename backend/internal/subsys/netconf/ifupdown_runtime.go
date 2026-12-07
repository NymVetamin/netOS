package netconf

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/netos-router/netos/internal/config"
)

var ifupdownStatePath = "/run/network/ifstate"

// Instance escaping follows systemd's non-path escaping. In particular a dash
// in an interface name is not the slash represented by an unescaped dash.
func ifupUnit(name string) string {
	var b strings.Builder
	b.WriteString("ifup@")
	for i, c := range []byte(name) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == ':' || (c == '.' && i != 0) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "\\x%02x", c)
		}
	}
	b.WriteString(".service")
	return b.String()
}

// Both sources matter: auto links may belong to networking.service, while
// hotplug links run in independent ifup@ instances even with networking off.
func (s *Subsystem) liveIfupdown(ctx context.Context) (map[string]string, map[string]bool, error) {
	registered, active := map[string]string{}, map[string]bool{}
	data, err := os.ReadFile(ifupdownStatePath)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, logical, ok := strings.Cut(line, "=")
		if ok {
			registered[name] = logical
		}
	}
	out, err := s.Runner.Run(ctx, "systemctl", "list-units", "--all", "--plain", "--no-legend", "--full", "ifup@*.service")
	if err != nil {
		return nil, nil, fmt.Errorf("проверка hotplug-служб ifupdown: %w", err)
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[2] != "inactive" && fields[2] != "failed" {
			active[fields[0]] = true
		}
	}
	return registered, active, nil
}

// A byte-identical generated profile and an unambiguous active stanza prove
// these gateway addresses should survive the handoff to the new backend.
func continuingIfupdownLANs(cfg *config.Config) (map[string]bool, error) {
	data, err := os.ReadFile(ifupdownPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p := buildPlan(cfg)
	if string(data) != renderIfupdownPlan(p) {
		return nil, nil
	}
	files, included, err := ifupdownInputs(os.ReadFile)
	if err != nil || !included {
		return nil, err
	}
	keep := map[string]bool{}
	for _, iface := range p.Order {
		if iface.Enabled && iface.Type == "physical" && len(p.Addresses[iface.Name]) != 0 && !p.Uplink[iface.Name] && p.Master[iface.Name].ID == "" {
			keep[iface.Name] = true
		}
	}
	for _, data := range files {
		for _, line := range ifupdownLines(data) {
			fields := ifupdownFields(line)
			if len(fields) >= 2 && fields[0] == "iface" {
				delete(keep, fields[1])
			}
		}
	}
	return keep, nil
}

func (s *Subsystem) releaseIfupdown(ctx context.Context, cfg *config.Config, leaving bool) error {
	registered, active, err := s.liveIfupdown(ctx)
	if err != nil {
		return err
	}
	var keep map[string]bool
	if leaving && len(registered) != 0 {
		keep, err = continuingIfupdownLANs(cfg)
		if err != nil {
			return err
		}
	}
	for _, name := range managedInterfaces(cfg) {
		unit := ifupUnit(name)
		if active[unit] {
			if _, err := s.Runner.Run(ctx, "systemctl", "stop", unit); err != nil {
				return fmt.Errorf("остановка %s: %w", unit, err)
			}
		} else if logical, ok := registered[name]; ok {
			args := []string{name}
			if keep[name] && logical == name {
				// ifdown clears its own state and lock, without running down
				// hooks or removing the address that the new backend retains.
				args = []string{"--no-scripts", "-i", "/dev/null", name}
			}
			if _, err := s.Runner.Run(ctx, "ifdown", args...); err != nil {
				return fmt.Errorf("освобождение интерфейса %s от ifupdown: %w", name, err)
			}
		}
	}
	return s.ifupdownRuntimeHealth(ctx, cfg)
}

// In the ifupdown backend, generated LAN stanzas legitimately remain active.
// Only owners of foreign stanzas being replaced need to release their leases.
func (s *Subsystem) releaseForeignIfupdown(ctx context.Context, cfg *config.Config) error {
	files, _, err := ifupdownInputs(os.ReadFile)
	if err != nil {
		return err
	}
	selected := *cfg
	selected.Interfaces = nil
	for _, iface := range cfg.Interfaces {
		for _, data := range files {
			if mentionsInterface(string(data), iface.Name) {
				selected.Interfaces = append(selected.Interfaces, iface)
				break
			}
		}
	}
	if len(selected.Interfaces) == 0 {
		return nil
	}
	return s.releaseIfupdown(ctx, &selected, false)
}

func (s *Subsystem) ifupdownRuntimeHealth(ctx context.Context, cfg *config.Config) error {
	registered, active, err := s.liveIfupdown(ctx)
	if err != nil {
		return err
	}
	for _, name := range managedInterfaces(cfg) {
		if _, ok := registered[name]; ok || active[ifupUnit(name)] {
			return fmt.Errorf("интерфейс %s остаётся под управлением ifupdown", name)
		}
	}
	return nil
}

func (s *Subsystem) ifupdownOwnershipHealth(ctx context.Context, cfg *config.Config) error {
	files, _, err := ifupdownInputs(os.ReadFile)
	if err != nil {
		return err
	}
	for path, data := range files {
		for _, name := range managedInterfaces(cfg) {
			if mentionsInterface(string(data), name) {
				return fmt.Errorf("%s продолжает настраивать интерфейс %s через ifupdown", path, name)
			}
		}
	}
	return s.ifupdownRuntimeHealth(ctx, cfg)
}
