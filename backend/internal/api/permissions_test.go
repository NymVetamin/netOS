package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/store"
)

func limitedRequest(permissions map[string]string) *http.Request {
	r := httptest.NewRequest("GET", "/api/config", nil)
	r = r.WithContext(context.WithValue(r.Context(), ctxUser, "operator"))
	return withPanelAccess(r, "limited", store.PanelAccess{Enabled: true, Permissions: permissions})
}

func TestSecondHistoryUsesStatisticsPermissions(t *testing.T) {
	for _, section := range []string{"dashboard", "traffic", "clients", "system"} {
		for _, level := range []string{"none", "view", "manage"} {
			for _, method := range []string{"GET", "POST"} {
				r := limitedRequest(map[string]string{section: level})
				r.URL.Path = "/api/statistics/realtime/history"
				r.Method = method
				want := method == "GET" && (section == "dashboard" || section == "traffic") && level != "none"
				if got := limitedEndpoint(r); got != want {
					t.Errorf("%s %s/%s: allowed=%v, want %v", method, section, level, got, want)
				}
			}
		}
	}
}

func TestScopedConfigRejectsHiddenChanges(t *testing.T) {
	cfg := config.Default()
	r := limitedRequest(map[string]string{"clients": "manage", "map": "view"})
	shown, err := scopedConfig(r, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(shown.Firewall.Rules) != 0 {
		t.Fatal("firewall leaked")
	}
	merged, err := mergeScopedConfig(r, cfg, shown)
	if err != nil {
		t.Fatal(err)
	}
	if !sameConfig(merged, cfg) {
		t.Fatal("unchanged projection changes config")
	}
	shown.System.Timezone = "Etc/GMT+3"
	if _, err := mergeScopedConfig(r, cfg, shown); err == nil {
		t.Fatal("forbidden system change accepted")
	}
}

func TestLimitedRoutesAndDraftIsolation(t *testing.T) {
	s, _, _, _ := transactionServer(t)
	u := store.PanelUser{Username: "operator", Role: "limited", PanelAccess: store.PanelAccess{Enabled: true, Permissions: map[string]string{"system": "manage"}}}
	if _, err := s.Store.SavePanelUser(u, "hash", true, false, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.CreateSession("limited-token", "operator", "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	s.csrfTokens["limited-token"] = "limited-csrf"
	cookie := &http.Cookie{Name: sessionCookie, Value: "limited-token"}
	h := s.Routes()
	for _, path := range []string{"/api/panel-users", "/api/backups", "/api/render", "/api/vpn-servers/test/clients", "/api/clients"} {
		if w := serveAuthed(h, "GET", path, nil, cookie, ""); w.Code != 403 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	adminDraft := s.privateDraftLocked("admin")
	adminDraft.Config = config.Default()
	adminDraft.Config.System.Hostname = "admin-private"
	w := serveAuthed(h, "GET", "/api/config", nil, cookie, "")
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var response configResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Config.System.Hostname == "admin-private" || response.Dirty {
		t.Fatal("admin draft leaked")
	}
	response.Config.System.Hostname = "operator-private"
	body, _ := json.Marshal(response.Config)
	// Save with the same optimistic concurrency contract used by the UI.
	saved := httptest.NewRecorder()
	request := httptest.NewRequest("PUT", "/api/config", bytes.NewReader(body))
	request.AddCookie(cookie)
	request.Header.Set(csrfHeader, "limited-csrf")
	request.Header.Set("If-Match", "1")
	h.ServeHTTP(saved, request)
	if saved.Code != 200 {
		t.Fatalf("save: %d %s", saved.Code, saved.Body.String())
	}
	if adminDraft.Config.System.Hostname != "admin-private" {
		t.Fatal("private save overwrote admin draft")
	}
	w = serveAuthed(h, "POST", "/api/config/apply", []byte(`{"draft_version":2}`), cookie, "limited-csrf")
	if w.Code != 200 {
		t.Fatalf("private apply: %d %s", w.Code, w.Body.String())
	}
	if s.Engine.Current().System.Hostname != "operator-private" {
		t.Fatal("private apply did not change active config")
	}
	if pending, _ := s.Engine.Pending(); !pending {
		t.Fatal("expected confirmation")
	}
	other := u
	other.Username = "other"
	if _, err := s.Store.SavePanelUser(other, "hash", true, false, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.CreateSession("other-token", "other", "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	s.csrfTokens["other-token"] = "other-csrf"
	otherCookie := &http.Cookie{Name: sessionCookie, Value: "other-token"}
	for _, action := range []string{"confirm", "rollback"} {
		w = serveAuthed(h, "POST", "/api/config/"+action, []byte(`{}`), otherCookie, "other-csrf")
		if w.Code != 403 {
			t.Fatalf("other user %s: %d %s", action, w.Code, w.Body.String())
		}
	}
	revision, _ := s.Engine.PendingRevision()
	w = serveRevisionAction(h, "confirm", revision, cookie, "limited-csrf")
	if w.Code != 200 {
		t.Fatalf("private confirm: %d %s", w.Code, w.Body.String())
	}
	w = serveAuthed(h, "GET", "/api/config", nil, cookie, "")
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if adminDraft.Config == nil || adminDraft.Config.System.Hostname != "admin-private" {
		t.Fatal("apply cleared another user draft")
	}
	if response.Dirty || response.DraftVersion <= 2 {
		t.Fatalf("private version reused: %+v", response)
	}
	u.Enabled = false
	if _, err := s.Store.SavePanelUser(u, "", false, false, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	w = serveAuthed(h, "GET", "/api/config", nil, cookie, "")
	if w.Code != 401 {
		t.Fatalf("disabled session: %d", w.Code)
	}
}

func TestRepeatPanelUserUpdatePreservesSessionAndDraft(t *testing.T) {
	s, cookie, csrf, _ := transactionServer(t)
	u := store.PanelUser{Username: "operator", Role: "limited", PanelAccess: store.PanelAccess{
		Enabled: true, Permissions: map[string]string{"system": "manage"},
	}}
	if _, err := s.Store.SavePanelUser(u, "hash", true, false, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.CreateSession("operator-token", u.Username, "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	draft := s.privateDraftLocked(u.Username)
	draft.Config, draft.Version = config.Default(), 7
	draft.Config.System.Hostname = "my-unsaved-change"
	h := s.Routes()
	save := func() {
		t.Helper()
		body, err := json.Marshal(u)
		if err != nil {
			t.Fatal(err)
		}
		w := serveAuthed(h, "PUT", "/api/panel-users", body, cookie, csrf)
		if w.Code != 200 {
			t.Fatalf("save: %d %s", w.Code, w.Body.String())
		}
	}
	for i := 0; i < 2; i++ {
		save()
		if _, err := s.Store.SessionUser("operator-token"); err != nil {
			t.Errorf("unchanged access revoked session: %v", err)
		}
		if s.privateDrafts[u.Username] != draft || draft.Version != 7 || draft.Config.System.Hostname != "my-unsaved-change" {
			t.Error("unchanged access discarded draft")
		}
		u.Permissions["network"] = "none"
	}
	u.Permissions["system"] = "view"
	save()
	if _, err := s.Store.SessionUser("operator-token"); err == nil || s.privateDrafts[u.Username] != nil {
		t.Fatal("changed permissions kept session or draft")
	}
}

func TestAllSectionProjectionsPreserveUnchangedConfig(t *testing.T) {
	for section := range panelSections {
		t.Run(section, func(t *testing.T) {
			cfg := config.Default()
			r := limitedRequest(map[string]string{section: "manage"})
			shown, err := scopedConfig(r, cfg)
			if err != nil {
				t.Fatal(err)
			}
			merged, err := mergeScopedConfig(r, cfg, shown)
			if err != nil {
				t.Fatal(err)
			}
			if !sameConfig(merged, cfg) {
				t.Fatal("projection changed unrelated configuration")
			}
		})
	}
}

// Дополнительные директивы вставляются в конфиги dnsmasq, dhcpd и unbound
// как есть, а эти демоны запускаются от root: директивой user=root и
// dhcp-script ограниченный пользователь получал бы выполнение программ от root.
// Поэтому директивы видит и меняет только администратор.
func TestLimitedServicesCannotTouchAdvancedDirectives(t *testing.T) {
	cfg := config.Default()
	cfg.DHCP.AdvancedOptions = "dhcp-option=42,192.0.2.1"
	cfg.DNS.AdvancedOptions = "server:\n  verbosity: 1"
	r := limitedRequest(map[string]string{"services": "manage"})

	shown, err := scopedConfig(r, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if shown.DHCP.AdvancedOptions != "" || shown.DNS.AdvancedOptions != "" {
		t.Fatalf("директивы показаны ограниченному пользователю: %q %q", shown.DHCP.AdvancedOptions, shown.DNS.AdvancedOptions)
	}

	// Не показанное поле остаётся прежним, а остальные настройки служб
	// по-прежнему меняются.
	shown.DNS.LocalDomain = "home.arpa"
	merged, err := mergeScopedConfig(r, cfg, shown)
	if err != nil {
		t.Fatal(err)
	}
	if merged.DHCP.AdvancedOptions != cfg.DHCP.AdvancedOptions || merged.DNS.AdvancedOptions != cfg.DNS.AdvancedOptions {
		t.Fatalf("директивы администратора потеряны: %q %q", merged.DHCP.AdvancedOptions, merged.DNS.AdvancedOptions)
	}
	if merged.DNS.LocalDomain != "home.arpa" {
		t.Fatal("разрешённое изменение служб не применилось")
	}

	for name, edit := range map[string]func(*config.Config){
		"dhcp": func(c *config.Config) { c.DHCP.AdvancedOptions = "user=root\ndhcp-script=/usr/bin/anything" },
		"dns":  func(c *config.Config) { c.DNS.AdvancedOptions = "server:\n  username: \"\"" },
	} {
		attempt, err := scopedConfig(r, cfg)
		if err != nil {
			t.Fatal(err)
		}
		edit(attempt)
		if _, err := mergeScopedConfig(r, cfg, attempt); err == nil {
			t.Fatalf("%s: ограниченный пользователь изменил директивы", name)
		}
	}

	admin := httptest.NewRequest("GET", "/api/config", nil)
	admin = withPanelAccess(admin, "admin", store.PanelAccess{Enabled: true})
	adminView, err := scopedConfig(admin, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if adminView.DHCP.AdvancedOptions != cfg.DHCP.AdvancedOptions {
		t.Fatal("администратор не видит директивы")
	}
	adminView.DHCP.AdvancedOptions = "dhcp-option=42,192.0.2.2"
	if merged, err := mergeScopedConfig(admin, cfg, adminView); err != nil || merged.DHCP.AdvancedOptions != "dhcp-option=42,192.0.2.2" {
		t.Fatalf("администратор не может менять директивы: %v", err)
	}
}

func TestClientsCanOnlyChangeVPNExit(t *testing.T) {
	cfg := config.Default()
	cfg.VPNServers = []config.VPNServer{{ID: "srv", Name: "server", Type: "wireguard", Subnet: "10.9.0.1/24", Config: map[string]any{"private_key": "secret"}, Peers: []config.VPNPeer{{ID: "peer", Name: "phone", Credentials: map[string]string{"private_key": "client-secret"}}}}}
	r := limitedRequest(map[string]string{"clients": "manage"})
	shown, err := scopedConfig(r, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(shown.VPNServers[0].Config) != 0 || len(shown.VPNServers[0].Peers[0].Credentials) != 0 {
		t.Fatal("VPN keys leaked to clients section")
	}
	shown.VPNServers[0].Peers[0].Channel = "direct"
	merged, err := mergeScopedConfig(r, cfg, shown)
	if err != nil {
		t.Fatal(err)
	}
	if merged.VPNServers[0].Config["private_key"] != "secret" || merged.VPNServers[0].Peers[0].Credentials["private_key"] != "client-secret" {
		t.Fatal("secret lost")
	}
	if merged.VPNServers[0].Peers[0].Channel != "direct" {
		t.Fatal("channel not changed")
	}
	shown.VPNServers[0].Peers[0].Name = "forged"
	if _, err := mergeScopedConfig(r, cfg, shown); err == nil {
		t.Fatal("peer mutation accepted without VPN permission")
	}
}

func TestNetworkPermissionOnlyChangesUplinkNAT(t *testing.T) {
	cfg := config.Default()
	cfg.Interfaces = []config.Interface{{ID: "wan", Name: "eth0", Type: "physical", Enabled: true}}
	cfg.WANs = []config.WAN{{ID: "wan", Name: "Uplink", Interface: "wan", Enabled: true, Proto: "dhcp"}}
	cfg.Firewall.NAT = []config.NATRule{{ID: "auto", Name: "NAT", System: true, Enabled: true, Interface: "eth0", Direction: "source"}, {ID: "other", System: true, Enabled: true, Interface: "tun-ch1", Direction: "source"}}
	r := limitedRequest(map[string]string{"network": "manage", "firewall": "view"})
	shown, err := scopedConfig(r, cfg)
	if err != nil {
		t.Fatal(err)
	}
	shown.Firewall.NAT[0].Enabled = false
	merged, err := mergeScopedConfig(r, cfg, shown)
	if err != nil {
		t.Fatal(err)
	}
	if merged.Firewall.NAT[0].Enabled || !merged.Firewall.NAT[1].Enabled {
		t.Fatal("wrong NAT changed")
	}
	shown.Firewall.NAT[1].Enabled = false
	if _, err := mergeScopedConfig(r, cfg, shown); err == nil {
		t.Fatal("network manager changed tunnel NAT")
	}
	channelRequest := limitedRequest(map[string]string{"channels": "manage"})
	shown, err = scopedConfig(channelRequest, cfg)
	if err != nil {
		t.Fatal(err)
	}
	shown.WANs[0].Enabled = false
	if _, err := mergeScopedConfig(channelRequest, cfg, shown); err == nil {
		t.Fatal("channel permission allowed WAN mutation")
	}
}

func TestFirewallPreviewPermissions(t *testing.T) {
	for _, level := range []string{"", "view", "manage"} {
		r := limitedRequest(map[string]string{"firewall": level})
		r.Method = "POST"
		r.URL.Path = "/api/firewall/preview"
		if limitedEndpoint(r) != (level != "") {
			t.Fatalf("preview permission %q", level)
		}
	}
}

func TestDiagnosticsDNSLoggingFlag(t *testing.T) {
	cfg := config.Default()
	cfg.DNS.QueryLog = true
	r := limitedRequest(map[string]string{"diagnostics": "view"})
	shown, err := scopedConfig(r, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !shown.DNS.QueryLog {
		t.Fatal("missing DNS logging flag")
	}
	shown.DNS.QueryLog = false
	raw, _ := json.Marshal(shown.DNS)
	empty, _ := json.Marshal(config.DNS{})
	if !bytes.Equal(raw, empty) {
		t.Fatalf("DNS settings leaked: %s", raw)
	}
	if _, err := mergeScopedConfig(r, cfg, shown); err == nil {
		t.Fatal("read-only DNS flag changed")
	}
}

// The merge walks the keys the browser sent, so a list that disappears from
// JSON when empty can never be cleared by a limited account.
func TestScopedNetworkClearsTunnelsAndSeesZones(t *testing.T) {
	root := reflect.TypeOf(config.Config{})
	for i := range root.NumField() {
		if tag := root.Field(i).Tag.Get("json"); strings.Contains(tag, "omitempty") {
			t.Errorf("section %s must not be omitted when empty", tag)
		}
	}
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "a", Index: 1, Name: "A", Type: "gre", Zone: "wan"}}
	r := limitedRequest(map[string]string{"network": "manage"})
	shown, err := scopedConfig(r, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(shown.Firewall.Zones) != len(cfg.Firewall.Zones) || shown.Firewall.Zones[0].Name != cfg.Firewall.Zones[0].Name || shown.Firewall.Zones[0].Policy != "" {
		t.Fatalf("zones for the selector: %+v", shown.Firewall.Zones)
	}
	shown.Tunnels = nil
	merged, err := mergeScopedConfig(r, cfg, shown)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Tunnels) != 0 || !reflect.DeepEqual(merged.Firewall, cfg.Firewall) {
		t.Fatalf("tunnels %+v, firewall changed: %v", merged.Tunnels, !reflect.DeepEqual(merged.Firewall, cfg.Firewall))
	}
	shown.Firewall.Zones[0].Policy = "accept"
	if _, err := mergeScopedConfig(r, cfg, shown); err == nil {
		t.Fatal("network account changed a firewall zone")
	}
}
