package multiwan

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/config"
)

// A new lease must reach the uplink's own table and rule even with Multi-WAN
// off, and an unchanged one must not rebuild anything.
func TestTickFollowsDHCPLease(t *testing.T) {
	address, gateway := "198.51.100.2", "198.51.100.1"
	mask, connected := "/24", ""
	table, rules, fail := "", "", false
	r := &responseRunner{respond: func(command string) (string, error) {
		switch {
		case command == "ip -4 route show default dev wan1":
			return "default via " + gateway + " dev wan1 proto dhcp metric 200\n", nil
		case command == "ip -4 route show table 3002 dev wan1":
			return table + "\n" + connected, nil
		case command == "ip -4 route show table main dev wan1":
			routes := "default via " + gateway + " proto dhcp metric 200\n"
			if mask != "/32" {
				routes += netip.MustParsePrefix(address+mask).Masked().String() + " proto kernel scope link src " + address + "\n"
			}
			return routes, nil
		case command == "ip -4 route flush table 3002":
			table, connected = "", ""
		case command == "ip -4 route show table main scope link" && mask != "/32":
			return netip.MustParsePrefix(address+mask).Masked().String() + " dev wan1 proto kernel scope link src " + address + "\n", nil
		case strings.HasSuffix(command, "dev wan1 proto kernel scope link src "+address+" table 3002"):
			connected = strings.TrimPrefix(command, "ip -4 route replace ")
		case strings.HasPrefix(command, "ip -4 route replace default via") && strings.HasSuffix(command, "table 3002"):
			table = strings.TrimPrefix(command, "ip -4 route replace ")
		case command == "ip -4 rule show":
			if fail {
				fail = false
				return "", os.ErrDeadlineExceeded
			}
			return rules, nil
		case strings.HasPrefix(command, "ip -4 rule add from ") && strings.HasSuffix(command, "lookup 3002"):
			rules = "30002:\tfrom " + strings.Fields(command)[5] + " lookup 3002\n"
		case strings.Contains(command, "addr show dev wan1"):
			return "3: wan1 inet " + address + mask + " scope global wan1\n", nil
		}
		return "", nil
	}}
	c := New(r, t.TempDir(), testLogger{})
	c.leaseDir = t.TempDir()
	cfg := config.Default()
	cfg.Interfaces = []config.Interface{{ID: "a", Name: "wan0"}, {ID: "b", Name: "wan1"}}
	cfg.WANs = []config.WAN{
		{ID: "a", Index: 1, Interface: "a", Enabled: true, Proto: "static"},
		{ID: "b", Index: 2, Interface: "b", Enabled: true, Proto: "dhcp"},
	}
	clock := time.Now()
	lease := func() {
		path := filepath.Join(c.leaseDir, "netos-dhcp-wan1.address")
		if err := os.WriteFile(path, []byte(address+mask+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		clock = clock.Add(time.Minute)
		if err := os.Chtimes(path, clock, clock); err != nil {
			t.Fatal(err)
		}
	}
	tick := func() string {
		r.commands = nil
		c.tick(context.Background(), cfg)
		return strings.Join(r.commands, "\n")
	}
	lease()
	if err := c.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	c.pausedUntil = time.Time{}
	if got := tick(); strings.Contains(got, "route flush") {
		t.Fatalf("a table with the current lease was rebuilt:\n%s", got)
	}
	if got := tick(); got != "" {
		t.Fatalf("commands between leases:\n%s", got)
	}
	lease() // renewal of the same address
	if got := tick(); strings.Contains(got, "route flush") {
		t.Fatalf("a renewal rebuilt the table:\n%s", got)
	}
	// The client restarted with the same address: the kernel dropped the route.
	table = ""
	lease()
	if tick(); !strings.Contains(table, "via "+gateway) {
		t.Fatal("the route lost with the old lease did not return")
	}
	address, gateway, fail = "203.0.113.7", "203.0.113.1", true
	lease()
	tick() // the check fails once and is retried without a new lease
	if tick(); !strings.Contains(table, "via 203.0.113.1") || !strings.Contains(rules, "203.0.113.7") {
		t.Fatalf("the new lease did not reach the table: %q %q", table, rules)
	}
	mask = "/25" // the same address and gateway
	lease()
	if tick(); !strings.HasPrefix(connected, "203.0.113.0/25 ") {
		t.Fatalf("the new mask did not reach the table: %q", connected)
	}
	mask = "/32" // no network of its own: the old one must go
	lease()
	if tick(); connected != "" || !strings.Contains(table, "via 203.0.113.1") {
		t.Fatalf("the old network stayed in the table: %q %q", table, connected)
	}
	lease()
	if got := tick(); strings.Contains(got, "route flush") {
		t.Fatalf("a /32 renewal rebuilt the table:\n%s", got)
	}
	cfg.WANs[0].Enabled = false
	address = "203.0.113.8"
	lease()
	if got := tick(); got != "" {
		t.Fatalf("a single uplink has no table of its own:\n%s", got)
	}
}
