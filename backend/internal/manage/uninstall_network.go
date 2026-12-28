package manage

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// Stop sockets before services so they cannot reactivate a manager being
// returned to its pre-install inactive state.
var networkBaselineUnits = []string{"systemd-networkd.socket", "systemd-networkd.service", "networking.service"}

func serviceWasActive(state serviceBaseline) bool {
	return state.Active == "active" || state.Active == "activating" || state.Active == "reloading"
}

func (b *systemBaseline) hadNetworkdDHCPDefault(dev string) bool {
	if dev == "" || b == nil || !serviceWasActive(b.NetworkServices["systemd-networkd.service"]) {
		return false
	}
	for _, line := range b.DefaultRoutes4 {
		if usableDefaultRoute(line, dev) {
			return true
		}
	}
	return false
}

// Generated network files have already been removed and original ifupdown
// files restored. Only now may the previous network owner read its config.
func (m *Manager) restoreOriginalNetworkServices(ctx context.Context, b *systemBaseline) (bool, error) {
	if b == nil || len(b.NetworkServices) == 0 {
		// Old baselines did not record the manager. Query the surviving original
		// ifupdown configuration, not the backend netOS happened to use last.
		out, err := m.Output(ctx, "ifquery", "--list")
		if err != nil {
			return false, nil
		}
		configured := false
		for _, name := range strings.Fields(out) {
			if name != "lo" {
				configured = true
			}
		}
		if !configured {
			return false, nil
		}
		fmt.Fprintln(m.Out, "Возвращаем сеть исходной конфигурации /etc/network/interfaces…")
		if err := m.run(ctx, "systemctl", "unmask", "networking.service"); err != nil {
			return true, err
		}
		if err := m.run(ctx, "systemctl", "enable", "networking.service"); err != nil {
			return true, err
		}
		if err := m.releaseStaticIfupdown(ctx, strings.Fields(out)); err != nil {
			return true, err
		}
		if err := m.run(ctx, "systemctl", "start", "networking.service"); err != nil {
			return true, err
		}
		return true, m.startOriginalIfupdownLinks(ctx)
	}

	fmt.Fprintln(m.Out, "Восстанавливаем исходные службы управления сетью…")
	// Starting the socket also requires its service to be loadable. Remove
	// masks from all original units before starting either dependency; systemd
	// refuses to start a unit until it has reread the removed mask.
	unmasked := false
	for _, unit := range networkBaselineUnits {
		state, exists := b.NetworkServices[unit]
		if exists && state.Enabled != "masked" && state.Enabled != "masked-runtime" && state.Enabled != "not-found" {
			if err := m.run(ctx, "systemctl", "unmask", "--no-reload", unit); err != nil {
				return true, err
			}
			unmasked = true
		}
	}
	if unmasked {
		if err := m.run(ctx, "systemctl", "daemon-reload"); err != nil {
			return true, err
		}
	}
	// Release former owners before starting the original one.
	for _, active := range []bool{false, true} {
		for _, unit := range networkBaselineUnits {
			state, exists := b.NetworkServices[unit]
			if !exists || serviceWasActive(state) != active {
				continue
			}
			if state.Enabled != "masked" && state.Enabled != "masked-runtime" {
				load, err := m.Output(ctx, "systemctl", "show", "--property=LoadState", "--value", unit)
				if err != nil {
					return true, err
				}
				if strings.TrimSpace(load) == "not-found" && !active {
					continue
				}
				if state.Enabled == "not-found" {
					if err := m.run(ctx, "systemctl", "unmask", "--no-reload", unit); err != nil {
						return true, err
					}
					state.Enabled = "disabled"
				}
			}
			if active && unit == "networking.service" {
				auto, _ := m.Output(ctx, "ifquery", "--list")
				hotplug, _ := m.Output(ctx, "ifquery", "--list", "--allow=hotplug")
				if err := m.releaseStaticIfupdown(ctx, strings.Fields(auto+"\n"+hotplug)); err != nil {
					return true, err
				}
			}
			if err := m.restoreServiceBaseline(ctx, unit, state); err != nil {
				return true, fmt.Errorf("%s: %w", unit, err)
			}
		}
	}
	// Enabling networkd also enables its socket via Also=, in the same scope.
	const socket = "systemd-networkd.socket"
	if b.NetworkServices[socket].Enabled == "disabled" {
		var err error
		switch b.NetworkServices["systemd-networkd.service"].Enabled {
		case "enabled":
			err = m.run(ctx, "systemctl", "disable", "--no-reload", socket)
		case "enabled-runtime":
			err = m.run(ctx, "systemctl", "disable", "--no-reload", "--runtime", socket)
		}
		if err != nil {
			return true, fmt.Errorf("%s: %w", socket, err)
		}
	}
	if serviceWasActive(b.NetworkServices["networking.service"]) {
		if err := m.startOriginalIfupdownLinks(ctx); err != nil {
			return true, err
		}
	}
	for _, name := range b.IfupdownInterfaces {
		if !validLinkName(name) || strings.HasPrefix(name, "-") {
			return true, fmt.Errorf("некорректный исходный интерфейс %q", name)
		}
		if err := m.releaseStaticIfupdown(ctx, []string{name}); err != nil {
			return true, err
		}
		if err := m.run(ctx, "ifup", name); err != nil {
			return true, fmt.Errorf("восстановление исходного интерфейса %s: %w", name, err)
		}
	}
	return true, nil
}

// netOS keeps the uplink address until the original owner takes over, but
// ifupdown sets static addresses with "ip address add", which fails on an
// existing one and stops the whole removal. Drop exactly the addresses that the
// original profile is about to add; networkRestoreFailure puts the uplink
// address back if that start fails. Links that ifupdown already holds are not
// configured again, so they keep theirs.
func (m *Manager) releaseStaticIfupdown(ctx context.Context, names []string) error {
	held := map[string]bool{"lo": true}
	data, err := os.ReadFile(m.sys("/run/network/ifstate"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, line := range strings.Fields(string(data)) {
		name, _, _ := strings.Cut(line, "=")
		held[name] = true
	}
	for _, name := range names {
		if held[name] || !validLinkName(name) {
			continue
		}
		held[name] = true
		profile, err := m.Output(ctx, "ifquery", name)
		if err != nil {
			continue // ifup reports a broken profile itself
		}
		static := map[string]bool{}
		for _, line := range strings.Split(profile, "\n") {
			if value, ok := strings.CutPrefix(line, "address: "); ok {
				address, _, _ := strings.Cut(strings.TrimSpace(value), "/")
				static[address] = true
			}
		}
		if len(static) == 0 {
			continue
		}
		live, err := m.Output(ctx, "ip", "-o", "addr", "show", "dev", name)
		if err != nil {
			continue // ifup creates the link
		}
		for _, line := range strings.Split(live, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || (fields[2] != "inet" && fields[2] != "inet6") {
				continue
			}
			if address, _, _ := strings.Cut(fields[3], "/"); static[address] {
				if err := m.run(ctx, "ip", "addr", "del", fields[3], "dev", name); err != nil {
					return fmt.Errorf("освобождение адреса %s: %w", name, err)
				}
			}
		}
	}
	return nil
}

func (m *Manager) startOriginalIfupdownLinks(ctx context.Context) error {
	// `systemctl start networking` alone may skip allow-hotplug interfaces on
	// a running machine: no new udev event arrives after netOS releases them.
	if err := m.run(ctx, "ifup", "-a"); err != nil {
		return fmt.Errorf("подъём исходных auto-интерфейсов: %w", err)
	}
	if err := m.run(ctx, "ifup", "-a", "--allow=hotplug"); err != nil {
		return fmt.Errorf("подъём исходных hotplug-интерфейсов: %w", err)
	}
	return nil
}
