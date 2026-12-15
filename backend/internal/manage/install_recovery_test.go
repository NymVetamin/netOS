package manage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/system"
)

func TestInstallRecoversInterruptedCaptureBeforeBash(t *testing.T) {
	for _, action := range []string{"update", "reinstall"} {
		t.Run(action, func(t *testing.T) {
			m, _ := testManager()
			sandbox(t, m)
			dir := m.sys(system.PackageOwnershipDir)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string]string{
				"initial.txt": "base\n", "owned.txt": "old\n", "pending": "", "before.txt": "foreign\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			pending := filepath.Join(dir, "pending")
			inventories, runs := 0, 0
			m.Output = func(_ context.Context, name string, args ...string) (string, error) {
				if name == "dpkg-query" {
					inventories++
					return "foreign\tii \nbase\tii \nnew\tiU \n", nil
				}
				return "", nil
			}
			m.Run = func(_ context.Context, c command) error {
				if c.name == "bash" {
					runs++
					if _, err := os.Stat(pending); !os.IsNotExist(err) {
						t.Error("installer received unresolved package state")
					}
				}
				return nil
			}
			args := []string{action, "--force", "v1.2.4"}
			if err := m.Execute(context.Background(), args); err == nil || runs != 0 {
				t.Fatalf("active installer not protected: %v", err)
			}
			if _, err := os.Stat("/proc/stat"); err != nil {
				return // boot time for a legacy marker is only available on Linux
			}
			old := time.Unix(1, 0)
			if err := os.Chtimes(pending, old, old); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := m.Execute(context.Background(), args); err != nil {
					t.Fatal(err)
				}
			}
			data, err := os.ReadFile(filepath.Join(dir, "owned.txt"))
			if err != nil || strings.TrimSpace(string(data)) != "new\nold" || inventories != 1 || runs != 2 {
				t.Fatalf("owned=%q err=%v inventories=%d runs=%d", data, err, inventories, runs)
			}
		})
	}
}
