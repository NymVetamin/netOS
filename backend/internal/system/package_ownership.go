package system

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Kept outside the database and installer rollback: apt transactions cannot be
// rolled back by restoring the netOS database or the installer files.
const PackageOwnershipDir = "/var/lib/netos-package-state"
const PackageInventoryFormat = "${binary:Package}\t${db:Status-Abbrev}\n"

var packageNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?$`)

func ReadPackageNames(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	result := map[string]bool{}
	for _, name := range strings.Fields(string(data)) {
		if !packageNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid package name %q in %s", name, path)
		}
		result[name] = true
	}
	return result, nil
}

func PackageInventory(ctx context.Context, r Runner) (map[string]bool, error) {
	out, err := r.Run(ctx, "dpkg-query", "-W", "-f="+PackageInventoryFormat)
	if err != nil {
		return nil, err
	}
	result := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] != "un" && fields[1] != "pn" {
			if !packageNamePattern.MatchString(fields[0]) {
				return nil, fmt.Errorf("invalid dpkg package %q", fields[0])
			}
			result[fields[0]] = true // include residual configs and interrupted installations
		}
	}
	return result, nil
}

func WritePackageNames(path string, names map[string]bool) error {
	list := make([]string, 0, len(names))
	for name := range names {
		list = append(list, name)
	}
	sort.Strings(list)
	return WriteFileAtomic(path, []byte(strings.Join(list, "\n")+"\n"), 0600)
}

// A missing marker identifies an old installation, for which ownership cannot
// safely be inferred from the current package catalog alone.
func (p *Packages) beginPackageCapture(ctx context.Context) (func() error, error) {
	dir := p.OwnershipDir
	if dir == "" {
		return func() error { return nil }, nil
	}
	initial, err := ReadPackageNames(filepath.Join(dir, "initial.txt"))
	if os.IsNotExist(err) {
		return func() error { return nil }, nil
	}
	if err != nil {
		return nil, err
	}
	owned, err := ReadPackageNames(filepath.Join(dir, "owned.txt"))
	if os.IsNotExist(err) {
		owned = map[string]bool{}
	} else if err != nil {
		return nil, err
	}
	before, err := PackageInventory(ctx, p.R)
	if err != nil {
		return nil, err
	}
	pending := filepath.Join(dir, "pending")
	pendingBefore := filepath.Join(dir, "pending-before.txt")
	f, err := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		// Операция, оборванная потерей питания или гибелью netosd, иначе
		// запрещала бы любую установку пакетов навсегда.
		stale, staleErr := pendingStale(pending)
		if staleErr != nil {
			return nil, staleErr
		}
		if stale {
			if err := finishStaleCapture(dir, before, initial, owned); err != nil {
				return nil, fmt.Errorf("завершение учёта прерванной установки пакетов: %w", err)
			}
			f, err = os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("учёт предыдущей установки пакетов не завершён: %w", err)
	}
	_, err = fmt.Fprintf(f, "%s %d\n", bootID(), os.Getpid())
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		// Список «до» пишется после захвата маркера: иначе вторая операция
		// перезаписала бы его у живой первой.
		err = WritePackageNames(pendingBefore, before)
	}
	if err != nil {
		_ = os.Remove(pendingBefore)
		_ = os.Remove(pending)
		return nil, err
	}
	return func() error {
		after, err := PackageInventory(context.WithoutCancel(ctx), p.R)
		if err != nil {
			return err
		}
		addOwned(owned, after, before, initial)
		if err := WritePackageNames(filepath.Join(dir, "owned.txt"), owned); err != nil {
			return err
		}
		if err := os.Remove(pendingBefore); err != nil && !os.IsNotExist(err) {
			return err
		}
		return os.Remove(pending)
	}, nil
}

func addOwned(owned, after, before, initial map[string]bool) {
	for name := range after {
		if !before[name] && !initial[name] {
			owned[name] = true
		}
	}
}

// procRoot подменяется в тестах.
var procRoot = "/proc"

func bootID() string {
	data, _ := os.ReadFile(filepath.Join(procRoot, "sys/kernel/random/boot_id"))
	return strings.TrimSpace(string(data))
}

// pendingStale сообщает, что операция, оставившая маркер, уже не идёт. Маркер
// netosd хранит boot_id и PID автора. Пустой маркер пишет установщик и прежние
// версии netOS: о нём можно судить только по времени до текущей загрузки.
func pendingStale(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if fields := strings.Fields(string(data)); len(fields) == 2 {
		boot := bootID()
		if boot == "" {
			return false, nil
		}
		if fields[0] != boot {
			return true, nil
		}
		pid, err := strconv.Atoi(fields[1])
		if err != nil || pid <= 0 {
			return false, nil
		}
		if pid == os.Getpid() {
			return false, nil // идёт в этом же процессе
		}
		_, err = os.Stat(filepath.Join(procRoot, strconv.Itoa(pid)))
		return os.IsNotExist(err), nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	booted := bootTime()
	return !booted.IsZero() && info.ModTime().Before(booted), nil
}

func bootTime() time.Time {
	data, err := os.ReadFile(filepath.Join(procRoot, "stat"))
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "btime "); ok {
			if sec, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
				return time.Unix(sec, 0)
			}
		}
	}
	return time.Time{}
}

// finishStaleCapture делает за прерванную операцию то, что сделало бы её
// завершение. Список «до» берётся у netosd или у установщика; без него новых
// пакетов операции не приписывается: лишний пакет на машине безопаснее, чем
// удаление чужого при удалении netOS.
func finishStaleCapture(dir string, current, initial, owned map[string]bool) error {
	before := current
	for _, name := range []string{"pending-before.txt", "before.txt"} {
		saved, err := ReadPackageNames(filepath.Join(dir, name))
		if err == nil {
			before = saved
			break
		}
		if !os.IsNotExist(err) {
			return err
		}
	}
	addOwned(owned, current, before, initial)
	if err := WritePackageNames(filepath.Join(dir, "owned.txt"), owned); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, "pending-before.txt")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Remove(filepath.Join(dir, "pending"))
}

func (e *Exec) PackageStateDir() string { return PackageOwnershipDir }
