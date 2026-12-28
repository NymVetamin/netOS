package vpnservers

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

// A client that lost power must not be locked out by its own dead session,
// while a second device with the same login must not disconnect a live one.
func TestL2TPPreUpReplacesOnlySilentSession(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executes Linux hook")
	}
	server := config.VPNServer{Index: 9, Enabled: true, Subnet: "10.99.0.1/24", Peers: []config.VPNPeer{{Enabled: true, Address: "10.99.0.2", Credentials: map[string]string{"username": "alice"}}}}
	for _, tc := range []struct {
		name             string
		traffic, foreign bool
		replaced         bool
	}{
		{name: "старый клиент молчит", replaced: true},
		{name: "от старого клиента идут пакеты, ping без ответа", traffic: true},
		{name: "pid занят другой программой", foreign: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			old := exec.Command("sleep", "30")
			if err := old.Start(); err != nil {
				t.Fatal(err)
			}
			exited := make(chan struct{})
			go func() { _ = old.Wait(); close(exited) }()
			defer func() { _ = old.Process.Kill(); <-exited }()
			exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", old.Process.Pid))
			if err != nil {
				t.Fatal(err)
			}
			if tc.foreign {
				exe = "/usr/sbin/pppd"
			}
			script := strings.NewReplacer("/run/", dir+"/", "/usr/sbin/pppd", exe, "/sys/class/net/$name/statistics/", dir+"/").Replace(string(renderL2TPPreUp(server, &config.Config{})))
			ping := "#!/bin/sh\nexit 1\n"
			if tc.traffic {
				ping = "#!/bin/sh\necho 6 > \"$DIR/rx_packets\"\nexit 1\n"
			}
			for name, body := range map[string]string{
				"hook":       script,
				"ping":       ping,
				"rx_packets": "5\n",
				// The name stays taken until the old session's process is gone.
				"ip":               "#!/bin/sh\necho \"$*\" >> \"$DIR/calls\"\n[ \"$2\" != set ] || ! kill -0 \"$OLD\" 2>/dev/null\n",
				"ppp7.pid":         "777\n",
				"pp9-0a630002.pid": fmt.Sprintf("%d\n", old.Process.Pid),
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("/bin/sh", filepath.Join(dir, "hook"), "ppp7", "tty", "0", "10.99.0.1", "10.99.0.2")
			cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin", "DIR="+dir, "PEERNAME=alice", fmt.Sprintf("OLD=%d", old.Process.Pid))
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.replaced {
				t.Fatalf("err=%v output=%s", err, out)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if strings.Contains(string(calls), "link delete dev ppp7") == tc.replaced {
				t.Fatalf("calls: %s", calls)
			}
			pid, _ := os.ReadFile(filepath.Join(dir, "pp9-0a630002.pid"))
			if (string(pid) == "777\n") != tc.replaced {
				t.Fatalf("pid сессии: %s", pid)
			}
			select {
			case <-exited:
				if !tc.replaced {
					t.Fatal("живая сессия оборвана")
				}
			default:
				if tc.replaced {
					t.Fatal("старая сессия не завершена")
				}
			}
		})
	}
}
