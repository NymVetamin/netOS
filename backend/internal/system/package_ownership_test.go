package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type ownershipRunner struct{ after, fail, inventoryFails bool }

func (r *ownershipRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	if name == "dpkg" && strings.Join(args, " ") == "--configure -a" {
		return "", nil
	}
	if name == "apt-get" {
		r.after = true
		if r.fail {
			return "", errors.New("partial apt failure")
		}
		return "", nil
	}
	if name == "dpkg-query" && strings.Contains(strings.Join(args, " "), "binary:Package") {
		if r.after && r.inventoryFails {
			return "", errors.New("dpkg-query failed")
		}
		out := "base:amd64\tii \nforeign\tii \n"
		if r.after {
			out += "unbound\tii \nlibnew:amd64\tii \noriginal-reinstalled\tii \n"
		}
		return out, nil
	}
	return "", errors.New("not installed")
}
func (r *ownershipRunner) RunInput(ctx context.Context, _ string, name string, args ...string) (string, error) {
	return r.Run(ctx, name, args...)
}

func TestEnsureRecordsDependenciesEvenAfterPartialFailure(t *testing.T) {
	withTestPolicyPath(t)
	for _, fail := range []bool{false, true} {
		dir := t.TempDir()
		if err := WritePackageNames(filepath.Join(dir, "initial.txt"), map[string]bool{"base:amd64": true, "original-reinstalled": true}); err != nil {
			t.Fatal(err)
		}
		r := &ownershipRunner{fail: fail}
		p := &Packages{R: r, OwnershipDir: dir}
		_, err := p.Ensure(context.Background(), "unbound")
		if (err != nil) != fail {
			t.Fatalf("err=%v", err)
		}
		owned, err := ReadPackageNames(filepath.Join(dir, "owned.txt"))
		if err != nil || len(owned) != 2 || !owned["unbound"] || !owned["libnew:amd64"] {
			t.Fatalf("owned=%v err=%v", owned, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "pending")); !os.IsNotExist(err) {
			t.Fatal("pending marker retained")
		}
	}
}

// fakeProc подменяет /proc: boot_id, время загрузки и живые PID.
func fakeProc(t *testing.T, boot string, booted time.Time, alive ...int) {
	t.Helper()
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "sys/kernel/random"), 0700)
	_ = os.WriteFile(filepath.Join(root, "sys/kernel/random/boot_id"), []byte(boot+"\n"), 0600)
	_ = os.WriteFile(filepath.Join(root, "stat"), []byte(fmt.Sprintf("cpu 1 2 3\nbtime %d\n", booted.Unix())), 0600)
	for _, pid := range alive {
		_ = os.Mkdir(filepath.Join(root, strconv.Itoa(pid)), 0700)
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
}

func TestPendingPackageTransactionBlocksAnotherInstall(t *testing.T) {
	withTestPolicyPath(t)
	booted := time.Now().Add(-time.Hour)
	for name, marker := range map[string]string{
		"empty marker after boot": "",
		"damaged old marker":      "boot-old invalid\n",
		"live process":            fmt.Sprintf("boot-a %d\n", 4242),
		"this process":            fmt.Sprintf("boot-a %d\n", os.Getpid()),
	} {
		t.Run(name, func(t *testing.T) {
			fakeProc(t, "boot-a", booted, 4242)
			dir := t.TempDir()
			_ = WritePackageNames(filepath.Join(dir, "initial.txt"), map[string]bool{})
			_ = os.WriteFile(filepath.Join(dir, "pending"), []byte(marker), 0600)
			r := &ownershipRunner{}
			p := &Packages{R: r, OwnershipDir: dir}
			if _, err := p.Ensure(context.Background(), "unbound"); err == nil || r.after {
				t.Fatal("unresolved transaction ignored")
			}
			if data, _ := os.ReadFile(filepath.Join(dir, "pending")); string(data) != marker {
				t.Fatalf("live marker changed: %q", data)
			}
		})
	}
}

func TestRecoverPackageCaptureRetriesWithoutStartingAPT(t *testing.T) {
	fakeProc(t, "boot-current", time.Now().Add(-time.Hour))
	dir := t.TempDir()
	for file, data := range map[string]string{
		"initial.txt": "original-reinstalled\n", "owned.txt": "previous\n",
		"pending": "boot-old 77\n", "pending-before.txt": "base:amd64\nforeign\n",
		"before.txt": "base:amd64\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := &ownershipRunner{after: true}
	p := Packages{R: r, OwnershipDir: dir}
	lock, err := os.OpenFile(filepath.Join(dir, "capture.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := TryLockFile(lock); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = p.RecoverPackageCapture(ctx)
	lock.Close()
	if err == nil {
		t.Fatal("parallel recovery was not blocked")
	}
	r.inventoryFails = true
	if err := p.RecoverPackageCapture(ctx); err == nil || !strings.Contains(err.Error(), "dpkg-query failed") {
		t.Fatalf("inventory failure ignored: %v", err)
	}
	r.inventoryFails = false
	if err := p.RecoverPackageCapture(ctx); err != nil {
		t.Fatal(err)
	}
	owned, err := os.ReadFile(filepath.Join(dir, "owned.txt"))
	if err != nil || string(owned) != "libnew:amd64\nprevious\nunbound\n" {
		t.Fatalf("wrong package ownership: %q, %v", owned, err)
	}
	for _, file := range []string{"pending", "pending-before.txt", "before.txt"} {
		if _, err := os.Stat(filepath.Join(dir, file)); !os.IsNotExist(err) {
			t.Fatalf("retained %s", file)
		}
	}
	r.inventoryFails = true
	if err := p.RecoverPackageCapture(ctx); err != nil {
		t.Fatalf("unnecessary inventory on retry: %v", err)
	}
}

// Маркер операции, оборванной потерей питания или гибелью netosd, не должен
// запрещать установку пакетов навсегда. Учёт прерванной операции дописывается
// по её списку «до»; без списка ей ничего не приписывается.
func TestStalePackageMarkerIsFinishedAndInstallProceeds(t *testing.T) {
	withTestPolicyPath(t)
	booted := time.Now().Add(-time.Minute)
	cases := []struct {
		name, marker, beforeFile string
		markerTime               time.Time
		wantOwned                []string
	}{
		{name: "previous boot", marker: "boot-old 77\n", beforeFile: "pending-before.txt", wantOwned: []string{"foreign"}},
		{name: "dead process", marker: "boot-a 77\n", beforeFile: "pending-before.txt", wantOwned: []string{"foreign"}},
		{name: "installer before reboot", marker: "", beforeFile: "before.txt", markerTime: booted.Add(-time.Hour), wantOwned: []string{"foreign"}},
		{name: "legacy marker before reboot", marker: "", markerTime: booted.Add(-time.Hour)},
		// QA 2026-12-10: маркер netosd без своего списка и с оставшимся
		// before.txt установщика приписывал netOS посторонний пакет.
		{name: "netosd marker ignores installer list", marker: "boot-old 77\n", beforeFile: "before.txt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeProc(t, "boot-a", booted)
			dir := t.TempDir()
			_ = WritePackageNames(filepath.Join(dir, "initial.txt"), map[string]bool{})
			pending := filepath.Join(dir, "pending")
			_ = os.WriteFile(pending, []byte(tc.marker), 0600)
			if !tc.markerTime.IsZero() {
				_ = os.Chtimes(pending, tc.markerTime, tc.markerTime)
			}
			if tc.beforeFile != "" {
				_ = WritePackageNames(filepath.Join(dir, tc.beforeFile), map[string]bool{"base:amd64": true})
			}
			r := &ownershipRunner{}
			p := &Packages{R: r, OwnershipDir: dir}
			if _, err := p.Ensure(context.Background(), "unbound"); err != nil || !r.after {
				t.Fatalf("install blocked: %v", err)
			}
			owned, err := ReadPackageNames(filepath.Join(dir, "owned.txt"))
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]bool{"unbound": true, "libnew:amd64": true, "original-reinstalled": true}
			for _, name := range tc.wantOwned {
				want[name] = true
			}
			if fmt.Sprint(owned) != fmt.Sprint(want) {
				t.Fatalf("owned=%v want=%v", owned, want)
			}
			for _, name := range []string{"pending", "pending-before.txt", "before.txt"} {
				if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
					t.Fatalf("%s retained", name)
				}
			}
		})
	}
}

// Пакеты встали, а учёт не записался: ошибка должна называть только учёт,
// без «<nil>;» от несуществующей ошибки установки.
func TestPackageCaptureFailureAfterSuccessfulInstall(t *testing.T) {
	withTestPolicyPath(t)
	for _, run := range []func(*Packages) error{
		func(p *Packages) error { _, err := p.Ensure(context.Background(), "unbound"); return err },
		func(p *Packages) error { return p.Upgrade(context.Background(), []string{"unbound=1"}) },
	} {
		dir := t.TempDir()
		if err := WritePackageNames(filepath.Join(dir, "initial.txt"), map[string]bool{"base:amd64": true}); err != nil {
			t.Fatal(err)
		}
		err := run(&Packages{R: &ownershipRunner{inventoryFails: true}, OwnershipDir: dir})
		if err == nil || strings.Contains(err.Error(), "<nil>") || !strings.Contains(err.Error(), "dpkg-query failed") {
			t.Fatalf("err=%v", err)
		}
	}
}
