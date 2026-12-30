package multiwan

import (
	"context"
	"os"
	"slices"
	"testing"
)

func TestReleaseSourcesRemovesOnlyRulesOfGivenAddress(t *testing.T) {
	r := &responseRunner{respond: func(command string) (string, error) {
		if command == "ip -4 rule show" {
			return "0:\tfrom all lookup local\n" +
				"100:\tfrom 192.0.2.2 lookup 100\n" +
				"30001:\tfrom 198.51.100.2 lookup 3001\n" +
				"30002:\tfrom all oif wan1 lookup 3002\n" +
				"30002:\tfrom all fwmark 0x3002 lookup 3002\n" +
				"30002:\tfrom 192.0.2.2 lookup 3002\n" +
				"30003:\tfrom 192.0.2.2 lookup 500\n", nil
		}
		return "", nil
	}}
	if err := ReleaseSources(context.Background(), r, map[string]bool{"192.0.2.2": true}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"ip -4 rule show", "ip -4 rule del from 192.0.2.2 priority 30002 lookup 3002"}; !slices.Equal(r.commands, want) {
		t.Fatalf("%q", r.commands)
	}
	r.respond = func(string) (string, error) { return "", os.ErrDeadlineExceeded }
	if ReleaseSources(context.Background(), r, nil) == nil {
		t.Fatal("ошибка чтения правил потеряна")
	}
}
