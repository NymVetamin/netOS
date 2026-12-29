package manage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// netos restore must not start systemd-resolved whose package is gone.
func TestPrepareRestoreResolverWithoutResolvedPackage(t *testing.T) {
	for _, installed := range []bool{false, true} {
		m, _ := testManager()
		sandbox(t, m)
		started := errors.New("systemctl enable")
		m.Run = func(context.Context, command) error { return started }
		files := map[string]string{
			"etc/resolv.conf":                 "nameserver 127.0.0.1\n",
			"var/lib/netos/resolv-conf.state": `{"kind":"file","content":"nameserver 192.0.2.53\n","resolved_enabled":true}`,
		}
		if installed {
			files["usr/lib/systemd/systemd-resolved"] = ""
		}
		for name, content := range files {
			path := filepath.Join(m.Root, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.prepareRestoreResolver(context.Background()); errors.Is(err, started) != installed {
			t.Fatalf("installed=%t: %v", installed, err)
		}
	}
}
