package vpnservers

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/geodata"
	"github.com/netos-router/netos/internal/subsys/channels"
	"github.com/netos-router/netos/internal/system"
	"github.com/netos-router/netos/internal/tlsutil"
)

func xrayUnitName(server config.VPNServer) string {
	return fmt.Sprintf("netos-xray-srv%d.service", server.Index)
}

// XrayStatsSocket is private to this server; no unauthenticated TCP API is exposed.
func XrayStatsSocket(server config.VPNServer) string {
	return fmt.Sprintf("/run/netos-xray-srv%d/stats.sock", server.Index)
}

// XrayInternalAddress is where Xray's WireGuard inbound listens; "" means the
// server listens on every address itself. Xray does not remember which address
// a UDP client came to and answers from the main uplink's one, which clients of
// another uplink drop. The firewall translates the port to this address, so the
// reply is translated back and leaves through the uplink it came from. The
// server's unit adds and removes the address. 198.18/16 belongs to channels,
// 198.19.255/24 to the DHCP handover.
func XrayInternalAddress(server config.VPNServer, cfg *config.Config) string {
	if server.Type != "xray" {
		return ""
	}
	if xr, err := server.XrayConfig(); err != nil || xr.Protocol != "wireguard" || !cfg.TranslatesXrayWireGuard(server) {
		return ""
	}
	return fmt.Sprintf("198.19.%d.%d", server.Index/256, server.Index%256)
}

func (s *Subsystem) xrayPaths(server config.VPNServer) (string, string) {
	return filepath.Join(s.StateDir, fmt.Sprintf("xray-srv%d.json", server.Index)),
		filepath.Join(s.UnitDir, xrayUnitName(server))
}

func RenderXray(server config.VPNServer, cfg *config.Config) ([]byte, error) {
	certDir := filepath.Join("/var/lib/netos/generated", fmt.Sprintf("xray-srv%d-tls", server.Index))
	return renderXrayWithTLS(server, cfg, filepath.Join(certDir, "panel.crt"), filepath.Join(certDir, "panel.key"))
}

func renderXrayWithTLS(server config.VPNServer, cfg *config.Config, certPath, keyPath string) ([]byte, error) {
	xr, err := server.XrayConfig()
	if err != nil {
		return nil, err
	}
	if xr.UsesTLS() && xr.TLS.Managed() {
		certPath = filepath.Join(filepath.Dir(certPath), "server.pem")
		keyPath = certPath
	}
	protocol := xr.Protocol
	if protocol == "" {
		protocol = "reality"
	}
	clients := make([]any, 0, len(server.Peers))
	// Xray applies an implicit private/reserved-address block to freedom
	// outbounds used by VLESS servers. Reality here is an authenticated VPN
	// entry point, so netOS firewall policy is the authority for reachable
	// destinations, just as it is for WireGuard and the other VPN servers.
	finalRules := []any{}
	if destinations := cfg.IsolationDestinations(server); len(destinations) > 0 {
		finalRules = append(finalRules, map[string]any{"action": "block", "ip": destinations, "blockDelay": "0"})
	}
	finalRules = append(finalRules, map[string]any{"action": "allow"})
	freedomSettings := map[string]any{"finalRules": finalRules}
	outbounds := []any{map[string]any{"tag": "direct", "protocol": "freedom", "settings": freedomSettings}}
	rules := []any{}
	channelByID := map[string]config.Channel{}
	for _, channel := range cfg.Channels {
		if channel.Enabled {
			channelByID[channel.ID] = channel
		}
	}
	tags := map[string]bool{"direct": true}
	usesChannel := false
	outboundTag := func(channelID string) string {
		if channelID == config.InternetBlockChannel {
			if !tags[channelID] {
				restricted := append([]any(nil), finalRules[:len(finalRules)-1]...)
				var local []string
				for _, segment := range cfg.InternalSegments() {
					local = append(local, segment.Subnet)
				}
				if len(local) > 0 {
					restricted = append(restricted, map[string]any{"action": "allow", "ip": local})
				}
				restricted = append(restricted, map[string]any{"action": "block", "blockDelay": "0"})
				outbounds = append(outbounds, map[string]any{"tag": channelID, "protocol": "freedom", "settings": map[string]any{"finalRules": restricted}})
				tags[channelID] = true
			}
			return channelID
		}
		if channel, ok := channelByID[channelID]; ok && channel.Type != "direct" {
			tag := "channel-" + channel.ID
			usesChannel = true
			if !tags[tag] {
				outbounds = append(outbounds, map[string]any{
					"tag": tag, "protocol": "freedom", "settings": freedomSettings,
					"streamSettings": map[string]any{"sockopt": map[string]any{"mark": channels.Mark(channel)}},
				})
				tags[tag] = true
			}
			return tag
		}
		return "direct"
	}
	emails := map[string]string{}
	defaultRules := []any{}
	blockedRules := []any{}
	for _, peer := range server.Peers {
		if !peer.Enabled {
			continue
		}
		email := server.ID + "/" + peer.ID
		client := map[string]any{"email": email}
		switch protocol {
		case "reality", "vless", "vmess":
			client["id"] = peer.Credentials["uuid"]
			if protocol == "reality" && xr.Flow != "" {
				client["flow"] = xr.Flow
			}
		case "trojan", "shadowsocks":
			client["password"] = peer.Credentials["password"]
		case "hysteria":
			client["auth"] = peer.Credentials["password"]
		case "wireguard":
			client["publicKey"] = peer.Credentials["public_key"]
			client["allowedIPs"] = []string{peer.Address + "/32"}
			if psk := peer.Credentials["preshared_key"]; psk != "" {
				client["preSharedKey"] = psk
			}
		case "socks", "http":
			client = map[string]any{"user": peer.Credentials["username"], "pass": peer.Credentials["password"]}
		}
		clients = append(clients, client)
		emails[peer.ID] = email
		channelID := peer.Channel
		if channelID == "" {
			channelID = server.DefaultChannel
		}
		start := len(defaultRules)
		if protocol == "socks" || protocol == "http" {
			defaultRules = append(defaultRules, map[string]any{"type": "field", "inboundTag": []string{"xray-in"}, "outboundTag": outboundTag(channelID)})
		} else {
			defaultRules = append(defaultRules, map[string]any{"type": "field", "user": []string{email}, "outboundTag": outboundTag(channelID)})
		}
		if channelID == config.InternetBlockChannel {
			blockedRules = append(blockedRules, defaultRules[start:]...)
			defaultRules = defaultRules[:start]
		}
	}
	rules = append(rules, blockedRules...)
	// Sort only this server's policies, without copying or reordering the config.
	policies := make([]*config.Policy, 0, len(cfg.Policies))
	for i := range cfg.Policies {
		policy := &cfg.Policies[i]
		if policy.Enabled && policy.VPNServer == server.ID {
			policies = append(policies, policy)
		}
	}
	sort.SliceStable(policies, func(i, j int) bool {
		if policies[i].Priority != policies[j].Priority {
			return policies[i].Priority < policies[j].Priority
		}
		return policies[i].ID < policies[j].ID
	})
	policyRules := []map[string]any{}
	// Policies up to this index may still apply to our own networks after an
	// earlier one has sent every destination to a channel.
	lastNamed := -1
	for _, policy := range policies {
		users := []string{}
		if policy.VPNPeer != "" {
			if email := emails[policy.VPNPeer]; email != "" {
				users = append(users, email)
			}
		} else {
			for _, peer := range server.Peers {
				if email := emails[peer.ID]; email != "" {
					users = append(users, email)
				}
			}
		}
		if len(users) == 0 {
			continue
		}
		tag := "policy-block"
		if policy.Channel == config.InternetBlockChannel {
			if !tags[tag] {
				outbounds = append(outbounds, map[string]any{"tag": tag, "protocol": "blackhole", "settings": map[string]any{}})
				tags[tag] = true
			}
		} else {
			tag = outboundTag(policy.Channel)
		}
		rule := map[string]any{"type": "field", "outboundTag": tag}
		if protocol == "socks" || protocol == "http" {
			// These inbounds identify users by login, not the server/peer email
			// used above. Validation permits only one enabled peer.
			rule["inboundTag"] = []string{"xray-in"}
		} else {
			rule["user"] = users
		}
		if policy.Protocol != "" && policy.Protocol != "any" {
			rule["network"] = policy.Protocol
		}
		if policy.DstPort != "" {
			rule["port"] = policy.DstPort
		}
		if policy.DstIP != "" {
			rule["ip"] = []string{policy.DstIP}
		}
		if len(policy.Domains) == 0 {
			if policy.DstIP != "" || !strings.HasPrefix(tag, "channel-") {
				lastNamed = len(policyRules)
			}
			policyRules = append(policyRules, rule)
			continue
		}
		// Xray ANDs the domain and ip fields of one rule; a destination named
		// by either list must match, so geoip gets its own rule.
		dest := policy.Destinations()
		if dest.ByName() {
			domains := make([]string, 0, len(dest.Domains)+len(dest.Sites))
			for _, domain := range dest.Domains {
				domains = append(domains, "domain:"+domain)
			}
			for _, site := range dest.Sites {
				domains = append(domains, config.GeoSitePrefix+site)
			}
			named := maps.Clone(rule)
			named["domain"] = domains
			lastNamed = len(policyRules)
			policyRules = append(policyRules, named)
		}
		if len(dest.IPs) > 0 {
			ips := make([]string, 0, len(dest.IPs))
			for _, code := range dest.IPs {
				ips = append(ips, config.GeoIPPrefix+code)
			}
			rule["ip"] = ips // validation keeps DstIP out of policies with geoip
			lastNamed = len(policyRules)
			policyRules = append(policyRules, rule)
		}
	}
	inboundTag := "xray-in"
	if protocol == "reality" {
		inboundTag = "reality-in"
	}
	domainStrategy := "IPIfNonMatch"
	ownSubnets := cfg.OwnNetworks()
	if usesChannel && len(ownSubnets) > 0 {
		// A channel table holds only the exit, so a marked connection to our own
		// network would leave through the VPN. These connections originate in the
		// router, where the firewall chain for clients does not see them.
		notOwn := []string{"!::/0"} // channels are IPv4; a local name may also have an AAAA
		for _, subnet := range ownSubnets {
			notOwn = append(notOwn, "!"+subnet)
		}
		ordered := []map[string]any{}
		unresolved := []map[string]any{}
		for _, rule := range mergeChannelPorts(policyRules[:lastNamed+1]) {
			if sendsAnyToChannel(rule) {
				// A name that did not resolve matches no address condition and must
				// still go to the channel, not to the client's default exit.
				unresolved = append(unresolved, rule)
				rule = maps.Clone(rule)
				rule["ip"] = notOwn
			}
			ordered = append(ordered, rule)
		}
		ordered = append(ordered, map[string]any{"type": "field", "inboundTag": []string{inboundTag}, "ip": ownSubnets, "outboundTag": "direct"})
		ordered = append(ordered, unresolved...)
		policyRules = append(ordered, policyRules[lastNamed+1:]...)
		// Otherwise a local name matches the client's channel before it is resolved.
		domainStrategy = "IPOnDemand"
	}
	for _, rule := range policyRules {
		rules = append(rules, rule)
	}
	rules = append(rules, defaultRules...)
	inbound := map[string]any{"tag": inboundTag, "listen": "0.0.0.0", "port": server.Port}
	if xr.Sniffing {
		inbound["sniffing"] = map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": false}
	}
	switch protocol {
	case "reality":
		inbound["protocol"] = "vless"
		inbound["settings"] = map[string]any{"clients": clients, "decryption": "none"}
		inbound["streamSettings"] = map[string]any{
			"network": "tcp", "security": "reality",
			"realitySettings": map[string]any{
				"show": xr.Show, "dest": xr.Destination, "xver": 0,
				"serverNames": xr.ServerNames, "privateKey": xr.PrivateKey, "shortIds": xr.ShortIDs,
			},
		}
	case "vmess":
		inbound["protocol"] = "vmess"
		inbound["settings"] = map[string]any{"clients": clients}
		inbound["streamSettings"] = map[string]any{"network": "tcp"}
	case "vless", "trojan":
		inbound["protocol"] = protocol
		settings := map[string]any{"clients": clients}
		if protocol == "vless" {
			settings["decryption"] = "none"
		}
		inbound["settings"] = settings
		inbound["streamSettings"] = map[string]any{
			"network": "tcp", "security": "tls", "tlsSettings": map[string]any{
				"certificates": []any{map[string]any{"certificateFile": certPath, "keyFile": keyPath}},
			},
		}
	case "shadowsocks":
		inbound["protocol"] = "shadowsocks"
		settings := map[string]any{"method": xr.Method, "network": "tcp"}
		if len(clients) > 0 {
			settings["password"] = clients[0].(map[string]any)["password"]
			settings["email"] = clients[0].(map[string]any)["email"]
		}
		inbound["settings"] = settings
	case "socks":
		inbound["protocol"] = "socks"
		inbound["listen"] = xr.Listen
		inbound["settings"] = map[string]any{"auth": "password", "users": clients, "udp": false}
	case "http":
		inbound["protocol"] = "http"
		inbound["listen"] = xr.Listen
		inbound["settings"] = map[string]any{"users": clients, "allowTransparent": false}
	case "wireguard":
		inbound["protocol"] = "wireguard"
		if internal := XrayInternalAddress(server, cfg); internal != "" {
			inbound["listen"] = internal
		}
		settings := map[string]any{"secretKey": xr.WGPrivateKey, "peers": clients}
		if xr.MTU != 0 {
			settings["mtu"] = xr.MTU
		}
		inbound["settings"] = settings
	case "hysteria":
		inbound["protocol"] = "hysteria"
		inbound["settings"] = map[string]any{"version": 2, "users": clients}
		inbound["streamSettings"] = map[string]any{
			"method": "hysteria", "security": "tls",
			"hysteriaSettings": map[string]any{"version": 2},
			"tlsSettings": map[string]any{
				"certificates": []any{map[string]any{"certificateFile": certPath, "keyFile": keyPath}},
			},
		}
	default:
		return nil, fmt.Errorf("неподдерживаемый серверный протокол Xray %q", protocol)
	}
	logConfig := map[string]any{"loglevel": "warning", "access": "none"}
	if cfg.TrafficMonitor.Enabled {
		// Console access and DNS events are consumed through the bounded system journal.
		logConfig["access"] = ""
		logConfig["dnsLog"] = true
	}
	doc := map[string]any{
		"api":       map[string]any{"tag": "netos-stats", "listen": XrayStatsSocket(server), "services": []string{"StatsService"}},
		"stats":     map[string]any{},
		"policy":    map[string]any{"levels": map[string]any{"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true, "statsUserOnline": true}}},
		"log":       logConfig,
		"inbounds":  []any{inbound},
		"outbounds": outbounds,
		"routing":   map[string]any{"domainStrategy": domainStrategy, "rules": rules},
	}
	if cfg.DNS.Enabled {
		// Local mode keeps resolver requests out of client channel routing.
		doc["dns"] = map[string]any{
			"servers":       []string{fmt.Sprintf("tcp+local://127.0.0.1:%d", cfg.DNS.Port)},
			"queryStrategy": "UseIP",
		}
		for _, raw := range outbounds {
			outbound := raw.(map[string]any)
			stream, _ := outbound["streamSettings"].(map[string]any)
			if stream == nil {
				stream = map[string]any{}
				outbound["streamSettings"] = stream
			}
			sockopt, _ := stream["sockopt"].(map[string]any)
			if sockopt == nil {
				sockopt = map[string]any{}
				stream["sockopt"] = sockopt
			}
			// Fail on DNS errors instead of silently using the OS resolver.
			sockopt["domainStrategy"] = "ForceIP"
		}
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	return append(data, '\n'), err
}

// sendsAnyToChannel tells a rule for every destination from one that names it.
func sendsAnyToChannel(rule map[string]any) bool {
	_, byIP := rule["ip"]
	_, byName := rule["domain"]
	return !byIP && !byName && strings.HasPrefix(rule["outboundTag"].(string), "channel-")
}

// mergeChannelPorts joins neighbouring rules that send different ports of the
// same clients to the same channel. Each such rule carries the whole list of
// our own networks, and Xray builds a separate matcher for every copy.
//
// shortcut: rules alternating with named destinations or other channels are not
// joined; 100 of those with 100 networks take 0.3 MB and about 1 s of Xray start.
// Beyond that, move the list to an external "ext:" file.
func mergeChannelPorts(rules []map[string]any) []map[string]any {
	var merged []map[string]any
	for start := 0; start < len(rules); {
		rule, end := rules[start], start+1
		if sendsAnyToChannel(rule) {
			var ports []string
			every := false
			for end = start; end < len(rules) && sendsAnyToChannel(rules[end]) && sameExceptPort(rule, rules[end]); end++ {
				port, limited := rules[end]["port"].(string)
				ports, every = append(ports, port), every || !limited
			}
			if end-start > 1 {
				rule = maps.Clone(rule)
				if rule["port"] = strings.Join(ports, ","); every {
					delete(rule, "port")
				}
			}
		}
		merged = append(merged, rule)
		start = end
	}
	return merged
}

func sameExceptPort(a, b map[string]any) bool {
	for _, key := range []string{"outboundTag", "network", "user", "inboundTag"} {
		if !reflect.DeepEqual(a[key], b[key]) {
			return false
		}
	}
	return true
}

// xrayGeoKinds lists the geo files this server's policies name. Xray reads
// them itself from XRAY_LOCATION_ASSET.
func xrayGeoKinds(cfg *config.Config, server config.VPNServer) []geodata.Kind {
	sites, ips := false, false
	for _, policy := range cfg.Policies {
		if !policy.Enabled || policy.VPNServer != server.ID {
			continue
		}
		dest := policy.Destinations()
		sites = sites || len(dest.Sites) > 0
		ips = ips || len(dest.IPs) > 0
	}
	var kinds []geodata.Kind
	if sites {
		kinds = append(kinds, geodata.Site)
	}
	if ips {
		kinds = append(kinds, geodata.IP)
	}
	return kinds
}

// xrayGeoVersion identifies the .dat files a server reads. Xray loads them
// once at start: written into the unit, a refreshed file changes the unit
// and so restarts the server with the new lists.
func xrayGeoVersion(kinds []geodata.Kind) string {
	var parts []string
	for _, kind := range kinds {
		version := string(kind) + ":-"
		if info, err := os.Stat(geodata.Path(kind)); err == nil {
			version = fmt.Sprintf("%s:%d:%d", kind, info.Size(), info.ModTime().UnixNano())
		}
		parts = append(parts, version)
	}
	return strings.Join(parts, ",")
}

// xrayAddressCleanup starts the unit's line that removes the internal address.
const xrayAddressCleanup = "ExecStopPost=-/usr/sbin/ip address del "

func renderXrayUnit(server config.VPNServer, conf, internal string, geo []geodata.Kind) string {
	environment := ""
	if len(geo) > 0 {
		environment = "Environment=XRAY_LOCATION_ASSET=" + geodata.Dir + "\n" +
			"Environment=NETOS_GEODATA=" + xrayGeoVersion(geo) + "\n"
	}
	address := ""
	if internal != "" {
		// Host scope keeps the kernel from choosing it as a source elsewhere.
		address = "ExecStartPre=/usr/sbin/ip address replace " + internal + "/32 dev lo scope host\n" +
			xrayAddressCleanup + internal + "/32 dev lo\n"
	}
	return `[Unit]
Description=netOS: Xray server ` + server.Name + `
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=netos-xray-srv` + fmt.Sprint(server.Index) + `
RuntimeDirectoryMode=0700
UMask=0077
` + environment + address + `ExecStartPre=/usr/local/bin/xray run -test -config ` + conf + `
ExecStart=/usr/local/bin/xray run -config ` + conf + `
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
`
}

func (s *Subsystem) applyXray(ctx context.Context, cfg *config.Config, server config.VPNServer, wasOwned bool) (created bool, retErr error) {
	confPath, unitPath := s.xrayPaths(server)
	certDir := filepath.Join(s.StateDir, fmt.Sprintf("xray-srv%d-tls", server.Index))
	_, statErr := os.Stat(unitPath)
	existed := statErr == nil
	if existed && !wasOwned {
		return false, fmt.Errorf("служба %s уже существует и не принадлежит netOS", xrayUnitName(server))
	}
	snapshots, err := capturePaths(confPath, unitPath, certDir)
	if err != nil {
		return false, err
	}
	mutated := false
	defer func() {
		if retErr == nil || !mutated {
			return
		}
		if !existed {
			s.cleanupXray(context.Background(), server)
			return
		}
		if err := restorePaths(snapshots); err != nil {
			retErr = fmt.Errorf("%v; восстановление Xray: %w", retErr, err)
			return
		}
		_, _ = s.Runner.Run(context.Background(), "systemctl", "daemon-reload")
		_, _ = s.Runner.Run(context.Background(), "systemctl", "restart", xrayUnitName(server))
	}()
	xr, err := server.XrayConfig()
	if err != nil {
		return false, err
	}
	certBefore, _ := os.ReadFile(filepath.Join(certDir, "panel.crt"))
	if xr.UsesTLS() {
		mutated = true
		if xr.TLS.Managed() {
			if s.Certificates == nil {
				return false, fmt.Errorf("менеджер сертификатов недоступен")
			}
			if _, err := s.Certificates.VPN(ctx, cfg, server, certDir); err != nil {
				return false, fmt.Errorf("сертификат Xray: %w", err)
			}
		} else {
			names := []string{}
			if xr.PublicEndpoint != "" {
				if host, _, splitErr := net.SplitHostPort(xr.PublicEndpoint); splitErr == nil {
					names = append(names, host)
				}
			}
			if _, _, _, err := tlsutil.EnsureSelfSignedForNames(certDir, cfg.System.Hostname, names...); err != nil {
				return false, fmt.Errorf("сертификат Xray: %w", err)
			}
		}
	}
	certAfter, _ := os.ReadFile(filepath.Join(certDir, "panel.crt"))
	conf, err := renderXrayWithTLS(server, cfg, filepath.Join(certDir, "panel.crt"), filepath.Join(certDir, "panel.key"))
	if err != nil {
		return false, err
	}
	candidate := strings.TrimSuffix(confPath, filepath.Ext(confPath)) + ".candidate.json"
	if err := writeFile(candidate, conf, 0o600); err != nil {
		return false, err
	}
	defer os.Remove(candidate)
	test := []string{"/usr/local/bin/xray", "run", "-test", "-config", candidate}
	geo := xrayGeoKinds(cfg, server)
	if len(geo) > 0 {
		if err := geodata.Ensure(ctx, geo...); err != nil {
			return false, err
		}
		test = append([]string{"env", "XRAY_LOCATION_ASSET=" + geodata.Dir}, test...)
	}
	if _, err := s.Runner.Run(ctx, test[0], test[1:]...); err != nil {
		return false, fmt.Errorf("проверка конфигурации Xray: %w", err)
	}
	internal := XrayInternalAddress(server, cfg)
	unit := []byte(renderXrayUnit(server, confPath, internal, geo))
	changed := system.FileChanged(confPath, conf) || system.FileChanged(unitPath, unit)
	restart := string(certBefore) != string(certAfter) || system.FileChanged(confPath, conf) || system.UnitRuntimeChanged(unitPath, unit)
	if err := os.Rename(candidate, confPath); err != nil {
		return false, err
	}
	mutated = true
	if err := os.Chmod(confPath, 0o600); err != nil {
		return false, err
	}
	unitName := xrayUnitName(server)
	// Only the old unit removes its internal address: stop it while systemd
	// still has that version, or the address stays on lo.
	if old, _ := os.ReadFile(unitPath); internal == "" && strings.Contains(string(old), "\n"+xrayAddressCleanup) {
		if _, err := s.Runner.Run(ctx, "systemctl", "stop", unitName); err != nil {
			return false, fmt.Errorf("остановка сервера Xray: %w", err)
		}
	}
	if err := writeFile(unitPath, unit, 0o644); err != nil {
		return false, err
	}
	if changed {
		if _, err := s.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return false, err
		}
	}
	if err := s.ensureUnitEnabled(ctx, unitName); err != nil {
		return false, err
	}
	active, _ := s.Runner.Run(ctx, "systemctl", "is-active", unitName)
	if restart || strings.TrimSpace(active) != "active" {
		if _, err := s.Runner.Run(ctx, "systemctl", "restart", unitName); err != nil {
			return false, fmt.Errorf("запуск сервера Xray: %w", err)
		}
	}
	return !existed, nil
}

func (s *Subsystem) cleanupXray(ctx context.Context, server config.VPNServer) {
	unitName := xrayUnitName(server)
	_, _ = s.Runner.Run(ctx, "systemctl", "disable", unitName)
	_, _ = s.Runner.Run(ctx, "systemctl", "stop", unitName)
	conf, unit := s.xrayPaths(server)
	candidate := strings.TrimSuffix(conf, filepath.Ext(conf)) + ".candidate.json"
	for _, path := range []string{conf, candidate, unit} {
		_ = os.Remove(path)
	}
	_ = os.RemoveAll(filepath.Join(s.StateDir, fmt.Sprintf("xray-srv%d-tls", server.Index)))
	_, _ = s.Runner.Run(ctx, "systemctl", "daemon-reload")
}
