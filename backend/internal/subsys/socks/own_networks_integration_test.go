package socks

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/subsys/channels"
	"github.com/netos-router/netos/internal/subsys/vpnservers"
)

// Proxies open connections from the router itself, so the firewall chain that
// keeps clients' own networks out of a VPN channel never sees them.
func TestIntegrationProxyKeepsOwnNetworks(t *testing.T) {
	xray := os.Getenv("NETOS_TEST_XRAY")
	if os.Getenv("NETOS_INTEGRATION") != "1" || xray == "" {
		t.Skip("set NETOS_INTEGRATION=1 and NETOS_TEST_XRAY on a disposable Linux host")
	}
	const router, far = "netos-own-r", "netos-own-f"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	t.Cleanup(func() {
		exec.Command("ip", "netns", "del", router).Run()
		exec.Command("ip", "netns", "del", far).Run()
		os.RemoveAll("/etc/netns/" + router)
	})
	for _, name := range []string{router, far} {
		run("netns", "add", name)
		run("-n", name, "link", "set", "lo", "up")
	}
	// The far side holds every destination, whichever link the packet took; the
	// source address it sees tells which one that was.
	for link, address := range map[string]string{"lan": "10.20.0.", "guest": "10.30.0.", "vpn": "10.99.0."} {
		run("-n", router, "link", "add", link, "type", "veth", "peer", "name", link, "netns", far)
		for name, host := range map[string]string{router: "1/24", far: "2/24"} {
			run("-n", name, "addr", "add", address+host, "dev", link)
			run("-n", name, "link", "set", link, "up")
		}
	}
	// Replies from the internet arrive on a link the main table does not know.
	for _, name := range []string{"all", "vpn"} {
		run("netns", "exec", router, "sysctl", "-qw", "net.ipv4.conf."+name+".rp_filter=0")
	}
	run("-n", far, "addr", "add", "198.51.100.10/32", "dev", "lo")
	run("-n", far, "addr", "add", "10.20.0.3/24", "dev", "lan")

	cfg := config.Default()
	cfg.DNS.Enabled = false
	cfg.Firewall.Enabled = true
	cfg.Networks = []config.Network{
		{ID: "lan", Name: "LAN", Enabled: true, Zone: "lan", RouterAddress: "10.20.0.1/24"},
		{ID: "guest", Name: "Guest", Enabled: true, Zone: "lan", RouterAddress: "10.30.0.1/24", Isolated: true},
	}
	vpn := config.Channel{ID: "vpn", Index: 1, Name: "VPN", Type: "wireguard", Enabled: true}
	cfg.Channels = append(cfg.Channels, vpn)
	run("-n", router, "rule", "add", "fwmark", strconv.Itoa(channels.Mark(vpn)), "table", strconv.Itoa(channels.TableNumber(vpn)))
	run("-n", router, "route", "add", "default", "via", "10.99.0.2", "dev", "vpn", "table", strconv.Itoa(channels.TableNumber(vpn)))

	if err := os.MkdirAll("/etc/netns/"+router, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/etc/netns/"+router+"/hosts", []byte("127.0.0.1 localhost\n10.20.0.2 nas.test\n198.51.100.10 site.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	start := func(ns string, args ...string) {
		t.Helper()
		cmd := exec.Command("ip", append([]string{"netns", "exec", ns}, args...)...)
		var log strings.Builder
		cmd.Stdout, cmd.Stderr = &log, &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cmd.Process.Kill()
			cmd.Wait()
			if t.Failed() {
				t.Log(log.String())
			}
		})
	}
	const echo = `
import http.server, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        s.send_response(200); s.end_headers(); s.wfile.write(s.client_address[0].encode())
    def log_message(s, *a): pass
threading.Thread(target=http.server.ThreadingHTTPServer(("", 81), H).serve_forever).start()
http.server.ThreadingHTTPServer(("", 80), H).serve_forever()
`
	const resolver = `
import socket, struct, socketserver
names = {b"nas": "10.20.0.2", b"site": "198.51.100.10"}
class H(socketserver.StreamRequestHandler):
    def handle(s):
        while size := s.rfile.read(2):
            q = s.rfile.read(struct.unpack("!H", size)[0])
            end = q.index(b"\0", 12) + 5
            ip = names.get(q[13:13 + q[12]]) if q[end - 4:end - 2] == b"\0\1" else None
            a = q[:2] + b"\x81\x80\0\1" + (b"\0\1" if ip else b"\0\0") + b"\0\0\0\0" + q[12:end]
            if ip:
                a += b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(ip)
            s.wfile.write(struct.pack("!H", len(a)) + a)
class S(socketserver.ThreadingTCPServer): allow_reuse_address = True
S(("127.0.0.1", 5300), H).serve_forever()
`
	start(far, "python3", "-c", echo)

	cfg.Socks = config.Socks{Enabled: true, Port: 1080, Networks: []string{"lan"}, Channel: "vpn", Auth: true, Username: "test", Password: "local-test"}
	server := config.VPNServer{ID: "xr", Index: 1, Name: "Xray", Type: "xray", Enabled: true, Subnet: "10.40.0.1/24", Port: 1081,
		DefaultChannel: "vpn", Config: map[string]any{"protocol": "socks", "listen": "127.0.0.1"},
		Peers: []config.VPNPeer{{ID: "phone", Enabled: true, Address: "10.40.0.2", Credentials: map[string]string{"username": "test", "password": "local-test"}}}}
	policies := server
	policies.ID, policies.Port, policies.DefaultChannel = "pol", 1082, "direct"
	cfg.VPNServers = []config.VPNServer{server, policies}
	cfg.Policies = []config.Policy{
		{ID: "all", Priority: 10, Enabled: true, VPNServer: "pol", Channel: "vpn"},
		{ID: "deny", Priority: 20, Enabled: true, VPNServer: "pol", Protocol: "tcp", DstPort: "81", Channel: config.InternetBlockChannel},
		{ID: "named", Priority: 30, Enabled: true, VPNServer: "pol", DstIP: "10.20.0.3", Channel: "vpn"},
	}
	launch := func(name string, data []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		delete(doc, "api") // the fixed /run socket belongs to the installed service
		data, _ = json.Marshal(doc)
		path := filepath.Join(t.TempDir(), name+".json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		start(router, xray, "run", "-config", path)
	}
	data, err := Render(cfg)
	launch("socks", data, err)
	// Installed servers resolve names through the router's own DNS over TCP.
	start(router, "python3", "-c", resolver)
	cfg.DNS.Enabled, cfg.DNS.Port = true, 5300
	data, err = vpnservers.RenderXray(server, cfg)
	launch("server", data, err)
	data, err = vpnservers.RenderXray(policies, cfg)
	launch("policies", data, err)

	fetch := func(host, port, url string) string {
		// The proxy sees the address it was dialled on as the client's source.
		out, _ := exec.Command("ip", "netns", "exec", router, "curl", "-s", "--max-time", "2",
			"--proxy", "socks5h://test:local-test@"+host+":"+port, url).Output()
		return string(out)
	}
	for _, port := range []string{"1080", "1081", "1082"} {
		for i := 0; fetch("127.0.0.1", port, "http://198.51.100.10/") == ""; i++ {
			if i == 40 {
				t.Fatalf("proxy %s is not ready", port)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	const viaLAN, viaVPN, blocked = "10.20.0.1", "10.99.0.1", ""
	for _, c := range []struct{ name, port, url, want string }{
		{"socks own address", "1080", "http://10.20.0.2/", viaLAN},
		{"socks own name", "1080", "http://nas.test/", viaLAN},
		{"socks internet", "1080", "http://198.51.100.10/", viaVPN},
		{"socks internet name", "1080", "http://site.test/", viaVPN},
		{"socks isolated segment", "1080", "http://10.30.0.2/", blocked},
		{"server own address", "1081", "http://10.20.0.2/", viaLAN},
		{"server own name", "1081", "http://nas.test/", viaLAN},
		{"server internet", "1081", "http://198.51.100.10/", viaVPN},
		{"server internet name", "1081", "http://site.test/", viaVPN},
		{"server isolated segment", "1081", "http://10.30.0.2/", blocked},
		{"policy own address", "1082", "http://10.20.0.2/", viaLAN},
		{"policy own name", "1082", "http://nas.test/", viaLAN},
		{"policy internet", "1082", "http://site.test/", viaVPN},
		{"later block applies to own network", "1082", "http://10.20.0.2:81/", blocked},
		{"later block does not reach the internet", "1082", "http://198.51.100.10:81/", viaVPN},
		{"destination named by the administrator", "1082", "http://10.20.0.3/", viaVPN},
	} {
		if got := fetch("127.0.0.1", c.port, c.url); got != c.want {
			t.Errorf("%s: %s seen from %q, want %q", c.name, c.url, got, c.want)
		}
	}

	// A client of an isolated segment must not reach other segments through the proxy.
	if got := fetch("10.30.0.1", "1080", "http://10.20.0.2/"); got != blocked {
		t.Errorf("isolated client reached the LAN from %q", got)
	}
	if got := fetch("10.30.0.1", "1080", "http://198.51.100.10/"); got != viaVPN {
		t.Errorf("isolated client lost the internet: %q", got)
	}
}
