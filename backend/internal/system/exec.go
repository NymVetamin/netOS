// Package system — тонкая обёртка над вызовами внешних команд и systemd.
//
// Весь доступ к системе идёт через этот пакет, чтобы подсистемы оставались
// тестируемыми, а все выполняемые команды попадали в один журнал.
package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Runner выполняет команды. Подмена реализации позволяет тестировать
// подсистемы без настоящего Linux.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
	RunInput(ctx context.Context, input string, name string, args ...string) (string, error)
}

// Exec — рабочая реализация Runner поверх os/exec.
type Exec struct {
	// Timeout по умолчанию для одной команды.
	Timeout time.Duration
	// PackageTimeout применяется к apt/dpkg: установка пакетов на слабом
	// устройстве закономерно занимает заметно больше сетевых команд.
	PackageTimeout time.Duration
	// OnCommand вызывается перед каждым запуском — используется для журнала.
	OnCommand func(name string, args []string)
}

func NewExec() *Exec {
	return &Exec{Timeout: 30 * time.Second, PackageTimeout: 15 * time.Minute}
}

func (e *Exec) Run(ctx context.Context, name string, args ...string) (string, error) {
	return e.RunInput(ctx, "", name, args...)
}

func (e *Exec) RunInput(ctx context.Context, input string, name string, args ...string) (string, error) {
	if name == "systemctl" && input == "" {
		if out, err, handled := e.planUnitRead(ctx, args); handled {
			return out, err
		}
	}
	return e.runInput(ctx, input, name, args...)
}

func (e *Exec) runInput(ctx context.Context, input string, name string, args ...string) (string, error) {
	if e.OnCommand != nil {
		e.OnCommand(name, args)
	}
	timeout := e.Timeout
	packageCommand := name == "apt-get" || name == "apt" || name == "dpkg"
	if packageCommand {
		timeout = e.PackageTimeout
	}
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	if name == "systemctl" && timeout < time.Minute && sysvSync(args, "/etc/init.d") {
		timeout = time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	if name == "apt-cache" || name == "apt-get" || name == "dpkg" || name == "dpkg-query" {
		cmd.Env = append(os.Environ(), "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l")
	}
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	var err error
	if dir := os.Getenv("NETOS_PACKAGE_CGROUP"); packageCommand && dir != "" {
		err = runPackageCommand(ctx, cmd, dir)
	} else {
		if !packageCommand {
			stopGroupOnCancel(cmd)
		}
		err = cmd.Run()
	}
	ctxErr := ctx.Err()
	// A successful child exit does not guarantee that copying its output
	// finished before cancellation: a descendant may hold the pipe until
	// WaitDelay closes it.
	if ctxErr != nil && (err == nil || errors.Is(err, exec.ErrWaitDelay)) {
		return stdout.String(), fmt.Errorf("%s: %w", name, ctxErr)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if ctxErr != nil {
			// Wait reports the kill; callers distinguish a timeout by ctx's error.
			return stdout.String(), fmt.Errorf("%s %s: %w (%w): %s", name, strings.Join(args, " "), ctxErr, err, msg)
		}
		return stdout.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
	}
	return stdout.String(), nil
}

// On Debian enable and disable of such a service run update-rc.d, which
// reloads systemd and takes over 30 seconds on a loaded machine.
func sysvSync(args []string, initDir string) bool {
	if len(args) != 2 || (args[0] != "disable" && args[0] != "enable") {
		return false
	}
	unit, ok := strings.CutSuffix(args[1], ".service")
	if !ok || unit == "" || unit == "." || unit == ".." || strings.ContainsAny(unit, "/\\@") {
		return false
	}
	info, err := os.Stat(filepath.Join(initDir, unit))
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

// RestoreSymlinkAtomic replaces path with a symlink without following either target.
func RestoreSymlinkAtomic(path, target string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".netos-resolv-link-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Remove(tmpPath); err != nil {
		return err
	}
	defer os.Remove(tmpPath)
	if err := os.Symlink(target, tmpPath); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// WriteFileAtomic пишет файл через временный файл и rename, чтобы демон,
// читающий конфиг в этот момент, никогда не увидел половину.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return publishFileAtomic(path, data, perm, os.Rename)
}

func publishFileAtomic(path string, data []byte, perm os.FileMode, publish func(string, string) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return publish(tmpName, path)
}

// WriteFileAtomicIfChanged preserves the inode and mtime when both content
// and permissions already match. A symlink or another non-regular target is
// always replaced atomically rather than followed.
func WriteFileAtomicIfChanged(path string, data []byte, perm os.FileMode) (bool, error) {
	if AtomicFileMatches(path, data, perm) {
		return false, nil
	}
	if err := WriteFileAtomic(path, data, perm); err != nil {
		return false, err
	}
	return true, nil
}

// OpenSameRegular opens a reader only for the regular file identified by expected.
func OpenSameRegular(path string, expected os.FileInfo) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|atomicCompareFlags, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || !os.SameFile(info, expected)) {
		err = fmt.Errorf("file changed: %s", path)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// AtomicFileMatches checks the content and mode without following symlinks.
func AtomicFileMatches(path string, data []byte, perm os.FileMode) bool {
	return ownedFileMatches(path, data, perm, nil)
}

func ownedFileMatches(path string, data []byte, perm os.FileMode, owner os.FileInfo) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(data)) {
		return false
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != perm.Perm() {
		return false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|atomicCompareFlags, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || (owner != nil && !os.SameFile(owner, opened)) {
		return false
	}
	// Read one extra byte to detect growth after the size check.
	buf := make([]byte, len(data)+1)
	n, err := f.ReadAt(buf, 0)
	return err == io.EOF && bytes.Equal(buf[:n], data)
}

// CleanupAtomicTemps removes incomplete files left when a process was killed
// between CreateTemp and rename. It deliberately ignores directories and
// symlinks even when their names match the private temporary-file prefix.
func CleanupAtomicTemps(dir string) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".tmp-") || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// FileChanged сообщает, отличается ли содержимое файла от данных. Позволяет
// не дёргать перезапуск демона, если конфиг не изменился.
func FileChanged(path string, data []byte) bool {
	existing, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	return !bytes.Equal(existing, data)
}
