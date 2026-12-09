package netiface

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestPermanentAddressRejectsExpiringLease(t *testing.T) {
	const address = "198.18.0.2/24"
	for _, tc := range []struct {
		name, output string
		want         bool
	}{
		{"missing", "", false},
		{"permanent", "2: eth1 inet 198.18.0.2/24 scope global eth1 valid_lft forever preferred_lft forever", true},
		{"dynamic", "2: eth1 inet 198.18.0.2/24 scope global dynamic eth1 valid_lft 81sec preferred_lft 81sec", false},
		{"finite lifetime", "2: eth1 inet 198.18.0.2/24 scope global eth1 valid_lft 81sec preferred_lft 81sec", false},
		{"other address", "2: eth1 inet 198.18.0.22/24 scope global eth1 valid_lft forever", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := permanentAddress(tc.output, address); got != tc.want {
				t.Fatalf("permanentAddress = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestExplicitMTURestoresOriginalAcrossRestart(t *testing.T) {
	mtu := 8942
	runner := netifaceRunnerFunc(func(_ context.Context, name string, args ...string) (string, error) {
		command := name + " " + strings.Join(args, " ")
		if strings.HasPrefix(command, "ip -o link show dev eth5") {
			return "7: eth5: <BROADCAST,UP> mtu " + fmt.Sprint(mtu), nil
		}
		if strings.HasPrefix(command, "ip link set eth5 mtu ") {
			_, err := fmt.Sscan(strings.TrimPrefix(command, "ip link set eth5 mtu "), &mtu)
			return "", err
		}
		t.Fatalf("unexpected command: %s", command)
		return "", nil
	})
	path := filepath.Join(t.TempDir(), "owned")
	s := &Interfaces{Runner: runner, OwnedPath: path}
	if err := s.loadMTUBaseline(); err != nil {
		t.Fatal(err)
	}
	if err := s.applyInterfaceMTU(context.Background(), config.Interface{Name: "eth5", MTU: 1400}, false); err != nil {
		t.Fatal(err)
	}
	if mtu != 1400 || s.mtuBaseline["eth5"] != 8942 {
		t.Fatalf("after set: mtu=%d baseline=%v", mtu, s.mtuBaseline)
	}
	s = &Interfaces{Runner: runner, OwnedPath: path}
	if err := s.loadMTUBaseline(); err != nil {
		t.Fatal(err)
	}
	if err := s.applyInterfaceMTU(context.Background(), config.Interface{Name: "eth5"}, false); err != nil {
		t.Fatal(err)
	}
	if mtu != 8942 || len(s.mtuBaseline) != 0 {
		t.Fatalf("after restore: mtu=%d baseline=%v", mtu, s.mtuBaseline)
	}
}

func TestCaptureMTUBaselinesPublishesBatchAndRetries(t *testing.T) {
	newFakeNet(t, "p1", "p2", "p3")
	path := filepath.Join(t.TempDir(), "owned")
	file := path + ".mtu-baseline.json"
	cfg := &config.Config{Interfaces: []config.Interface{
		{Name: "p1", MTU: 1400}, {Name: "p2", MTU: 1400}, {Name: "p3", MTU: 1400},
	}}
	readFailure := errors.New("read failed")
	var reads []string
	fail := true
	s := &Interfaces{OwnedPath: path}
	s.Runner = netifaceRunnerFunc(func(_ context.Context, cmd string, args ...string) (string, error) {
		if cmd != "ip" || len(args) != 5 || strings.Join(args[:4], " ") != "-o link show dev" {
			t.Fatalf("unexpected mutation before capture: %s %v", cmd, args)
		}
		name := args[4]
		reads = append(reads, name)
		if fail {
			if _, err := os.Stat(file); !os.IsNotExist(err) {
				t.Fatalf("intermediate baseline published before reading %s: %v", name, err)
			}
			if name == "p3" {
				return "", readFailure
			}
		}
		return "1: port: <UP> mtu 150" + name[1:], nil
	})
	if err := s.Apply(context.Background(), cfg); !errors.Is(err, readFailure) {
		t.Fatalf("Apply error = %v", err)
	}
	checkFile := func(want string) {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil || string(data) != want {
			t.Fatalf("baseline = %q, %v; want %s", data, err, want)
		}
	}
	checkFile(`{"p1":1501,"p2":1502}`)
	fail = false
	if err := s.loadMTUBaseline(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := s.captureMTUBaselines(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		checkFile(`{"p1":1501,"p2":1502,"p3":1503}`)
	}
	if !reflect.DeepEqual(reads, []string{"p1", "p2", "p3", "p3"}) {
		t.Fatalf("unexpected MTU reads: %v", reads)
	}
}

func TestMTUBaselineWriteErrorStopsApply(t *testing.T) {
	newFakeNet(t, "eth5")
	root := t.TempDir()
	// A regular file in the directory path makes publication fail on every OS.
	parent := filepath.Join(root, "state")
	s := &Interfaces{OwnedPath: filepath.Join(parent, "owned")}
	s.Runner = netifaceRunnerFunc(func(_ context.Context, cmd string, args ...string) (string, error) {
		if cmd != "ip" || strings.Join(args, " ") != "-o link show dev eth5" {
			t.Fatalf("unexpected command: %s %v", cmd, args)
		}
		if err := os.WriteFile(parent, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return "1: eth5: <UP> mtu 1500", nil
	})
	cfg := &config.Config{Interfaces: []config.Interface{{Name: "eth5", MTU: 1400}}}
	if err := s.Apply(context.Background(), cfg); err == nil {
		t.Fatal("Apply accepted an unwritable baseline")
	}
	if s.mtuBaseline["eth5"] != 1500 {
		t.Fatal("Apply failed before capture")
	}
}

func TestForeignVirtualLinkIsRejectedBeforeMutation(t *testing.T) {
	newFakeNet(t, "qa-foreign") // A dummy has no bridge, bond, VLAN or device marker.
	var commands []string
	runner := netifaceRunnerFunc(func(_ context.Context, name string, args ...string) (string, error) {
		commands = append(commands, name+" "+strings.Join(args, " "))
		return "", nil
	})
	s := &Interfaces{Runner: runner, owned: map[string]bool{}}
	err := s.ensure(context.Background(), config.Default(), config.Interface{ID: "bridge", Name: "qa-foreign", Type: "bridge", Enabled: true})
	if err == nil || len(commands) != 0 {
		t.Fatalf("foreign link was mutated: err=%v commands=%v", err, commands)
	}
}

func TestForeignVirtualLinkFailsPlanningBeforeNetconf(t *testing.T) {
	newFakeNet(t, "qa-foreign")
	s := NewInterfaces(netifaceRunnerFunc(func(_ context.Context, _ string, _ ...string) (string, error) {
		t.Fatal("Plan executed a system command")
		return "", nil
	}))
	s.OwnedPath = ownedFile(t)
	cfg := config.Default()
	cfg.Interfaces = []config.Interface{{ID: "bridge", Name: "qa-foreign", Type: "bridge", Enabled: true}}
	if _, err := s.Plan(config.Default(), cfg); err == nil {
		t.Fatal("foreign link was accepted by Plan")
	}
}

func TestPrepareOwnershipTracksBackendCreatedLinksAndPreservesForeignLinks(t *testing.T) {
	newFakeNet(t, "foreign")
	s := &Interfaces{OwnedPath: ownedFile(t)}
	cfg := config.Default()
	cfg.Interfaces = []config.Interface{{ID: "bridge", Name: "new-bridge", Type: "bridge", Members: []string{"port"}, Enabled: true}}
	if err := s.PrepareOwnership(cfg); err != nil {
		t.Fatal(err)
	}
	newFakeNet(t, "new-bridge", "foreign")
	if _, err := s.Plan(nil, cfg); err != nil {
		t.Fatalf("backend-created link rejected: %v", err)
	}
	cfg.Interfaces[0].Name = "foreign"
	if err := s.PrepareOwnership(cfg); err == nil {
		t.Fatal("foreign link adopted")
	}
	if s.loadOwned()["foreign"] {
		t.Fatal("foreign link persisted as owned")
	}
}

func TestNetworkBroadcastReconcilesMissingAndIncorrectBroadcast(t *testing.T) {
	for _, tc := range []struct{ address, broadcast string }{
		{"192.0.2.1/24", "192.0.2.255"}, {"192.0.2.129/25", "192.0.2.255"},
		{"192.0.2.1/31", ""}, {"192.0.2.1/32", ""},
	} {
		if got := networkBroadcast(tc.address); got != tc.broadcast {
			t.Fatalf("%s: %s != %s", tc.address, got, tc.broadcast)
		}
		line := "2: eth0 inet " + tc.address
		if tc.broadcast != "" {
			if networkAddressMatches(line+" scope global", tc.address) {
				t.Fatal("missing broadcast accepted")
			}
			if networkAddressMatches(line+" brd 255.255.255.255 scope global", tc.address) {
				t.Fatal("wrong broadcast accepted")
			}
			line += " brd " + tc.broadcast
		}
		if !networkAddressMatches(line+" scope global", tc.address) {
			t.Fatal("correct address would be reapplied")
		}
	}
}

// MTU, заданный аплинком, обязан сниматься вместе с настройкой: прежде порт
// оставался с ним до перезагрузки (QA 7.4).
func TestWANMTURestoresOriginalAfterRemovalAcrossRestart(t *testing.T) {
	newFakeNet(t, "eth2")
	mtu := 8942
	var sets []int
	runner := netifaceRunnerFunc(func(_ context.Context, name string, args ...string) (string, error) {
		command := name + " " + strings.Join(args, " ")
		if strings.HasPrefix(command, "ip -o link show dev eth2") {
			return "4: eth2: <BROADCAST,UP,LOWER_UP> mtu " + fmt.Sprint(mtu), nil
		}
		if strings.HasPrefix(command, "ip link set eth2 mtu ") {
			_, err := fmt.Sscan(strings.TrimPrefix(command, "ip link set eth2 mtu "), &mtu)
			sets = append(sets, mtu)
			return "", err
		}
		return "", nil
	})
	path := filepath.Join(t.TempDir(), "owned")
	iface := config.Interface{ID: "if-up", Name: "eth2", Type: "physical", Enabled: true}
	withMTU := &config.Config{Interfaces: []config.Interface{iface}, WANs: []config.WAN{{ID: "wan2", Interface: "if-up", Enabled: true, Proto: "static", MTU: 1300}}}
	s := &Interfaces{Runner: runner, OwnedPath: path}
	if err := s.loadMTUBaseline(); err != nil {
		t.Fatal(err)
	}
	if err := s.captureMTUBaselines(context.Background(), withMTU); err != nil {
		t.Fatal(err)
	}
	if err := s.applyInterfaceMTU(context.Background(), iface, wanSetsMTU(withMTU, iface.ID)); err != nil {
		t.Fatal(err)
	}
	if len(sets) != 0 || s.mtuBaseline["eth2"] != 8942 {
		t.Fatalf("interfaces must leave WAN MTU alone: sets=%v baseline=%v", sets, s.mtuBaseline)
	}
	mtu = 1300 // подсистема wan
	without := &config.Config{Interfaces: withMTU.Interfaces, WANs: []config.WAN{{ID: "wan2", Interface: "if-up", Enabled: true, Proto: "static"}}}
	for name, cfg := range map[string]*config.Config{"removed": without, "disabled": {Interfaces: withMTU.Interfaces, WANs: []config.WAN{{ID: "wan2", Interface: "if-up", MTU: 1300}}}} {
		mtu, sets = 1300, nil
		s = &Interfaces{Runner: runner, OwnedPath: path} // перезапуск netosd
		if err := s.loadMTUBaseline(); err != nil {
			t.Fatal(err)
		}
		if name == "disabled" {
			s.mtuBaseline["eth2"] = 8942
		}
		if err := s.captureMTUBaselines(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		if err := s.applyInterfaceMTU(context.Background(), iface, wanSetsMTU(cfg, iface.ID)); err != nil {
			t.Fatal(err)
		}
		if mtu != 8942 || len(s.mtuBaseline) != 0 {
			t.Fatalf("%s: mtu=%d baseline=%v", name, mtu, s.mtuBaseline)
		}
	}
}
