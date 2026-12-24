package channels

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func testXrayChannel() config.Channel {
	return config.Channel{
		ID: "xray", Index: 3, Name: "Xray test", Enabled: true,
		Type: "xray", Mode: "tun", FailMode: "block",
		Config: map[string]any{
			"mtu": 1380,
			"outbound": map[string]any{
				"protocol":       "vless",
				"settings":       map[string]any{"vnext": []any{map[string]any{"address": "vpn.example.com", "port": 443}}},
				"streamSettings": map[string]any{"network": "tcp", "security": "reality"},
			},
		},
	}
}

func TestRenderXrayOwnsTunAndPreservesOutbound(t *testing.T) {
	ch := testXrayChannel()
	before, _ := json.Marshal(ch)
	data, err := RenderXray(ch)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{`"protocol": "tun"`, `"name": "tun-ch3"`, `"mtu": 1380`, `"gateway": [`, `"198.18.0.13/30"`, `"security": "reality"`, `"outboundTag": "proxy"`} {
		if !strings.Contains(text, want) {
			t.Errorf("нет %s:\n%s", want, text)
		}
	}
	proxy := document["outbounds"].([]any)[0].(map[string]any)
	stream := proxy["streamSettings"].(map[string]any)
	if stream["sockopt"].(map[string]any)["mark"] != float64(0x40000000) {
		t.Fatal("proxy transport may re-enter DNS policy")
	}
	after, _ := json.Marshal(ch)
	if string(before) != string(after) {
		t.Fatal("renderer mutated the revision config")
	}
}

func TestXrayUnitIsHardenedAndValidatesConfig(t *testing.T) {
	unit := renderXrayUnit(testXrayChannel(), "/var/lib/netos/generated/xray-ch3.json")
	for _, want := range []string{
		"ExecStartPre=/usr/local/bin/xray run -test -config", "ExecStart=/usr/local/bin/xray run -config",
		"NoNewPrivileges=true", "ProtectSystem=strict", "CapabilityBoundingSet=CAP_NET_ADMIN",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("нет %q:\n%s", want, unit)
		}
	}
}

func TestRenderWireGuardDoesNotAllowGlobalNetworkMutation(t *testing.T) {
	for _, mode := range []string{"omitted", "false", "true"} {
		t.Run(mode, func(t *testing.T) {
			ch := testXrayChannel()
			settings := map[string]any{"secretKey": "fixture", "address": []any{"192.0.2.2/32"}}
			if mode != "omitted" {
				settings["noKernelTun"] = mode == "true"
			}
			ch.Config["outbound"] = map[string]any{"protocol": "wireguard", "settings": settings}
			before, _ := json.Marshal(ch)
			data, err := RenderXray(ch)
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				Outbounds []struct {
					Settings map[string]any `json:"settings"`
				} `json:"outbounds"`
			}
			if err := json.Unmarshal(data, &document); err != nil {
				t.Fatal(err)
			}
			if len(document.Outbounds) != 1 || document.Outbounds[0].Settings["noKernelTun"] != true {
				t.Fatal("WireGuard outbound can change router-wide sysctls")
			}
			if document.Outbounds[0].Settings["secretKey"] != "fixture" {
				t.Fatal("lost WireGuard settings")
			}
			after, _ := json.Marshal(ch)
			if string(before) != string(after) {
				t.Fatal("renderer mutated saved outbound")
			}
		})
	}
}

func TestRenderXrayPreservesNestedSocketOptionsOnRetry(t *testing.T) {
	ch := testXrayChannel()
	stream := ch.Config["outbound"].(map[string]any)["streamSettings"].(map[string]any)
	options := map[string]any{"mark": 42, "domainStrategy": "UseIP"}
	stream["sockopt"] = options
	for _, strategy := range []string{"UseIP", "UseIP", "AsIs"} {
		options["domainStrategy"] = strategy
		out, err := RenderXray(ch)
		if err != nil || !strings.Contains(string(out), `"domainStrategy": "`+strategy+`"`) || options["mark"] != 42 {
			t.Fatalf("socket options after render: %v, error: %v", options, err)
		}
	}
	ch.Config["outbound"] = "invalid"
	if _, err := RenderXray(ch); err == nil {
		t.Fatal("invalid outbound accepted")
	}
}

// Xray 26.12.22 rejects the nested form that share-link imports and saved
// channels contain; every supported version accepts the flat one.
func TestRenderXrayFlattensLegacyServer(t *testing.T) {
	const flatUser = `{"address":"a","port":1,"user":"u","pass":"p","level":2}`
	for _, tc := range []struct{ name, protocol, settings, want string }{
		{"vless", "vless", `{"vnext":[{"address":"a","port":1,"users":[{"id":"i","encryption":"none","flow":"f"}]}]}`, `{"address":"a","port":1,"id":"i","encryption":"none","flow":"f"}`},
		{"vmess", "vmess", `{"vnext":[{"address":"a","port":1,"users":[{"id":"i","security":"auto"}]}]}`, `{"address":"a","port":1,"id":"i","security":"auto"}`},
		{"trojan", "trojan", `{"servers":[{"address":"a","port":1,"password":"p"}]}`, `{"address":"a","port":1,"password":"p"}`},
		{"shadowsocks", "shadowsocks", `{"servers":[{"address":"a","port":1,"method":"m","password":"p"}]}`, `{"address":"a","port":1,"method":"m","password":"p"}`},
		{"socks", "socks", `{"servers":[{"address":"a","port":1,"users":[{"user":"u","pass":"p","level":2}]}]}`, flatUser},
		{"http keeps headers", "http", `{"servers":[{"address":"a","port":1}],"headers":{"X":"y"}}`, `{"address":"a","port":1,"headers":{"X":"y"}}`},
		{"already flat", "socks", flatUser, flatUser},
		{"flat wins", "vless", `{"address":"a","port":1,"id":"i","vnext":[{"address":"b","port":2}]}`, `{"address":"a","port":1,"id":"i"}`},
		{"several servers stay for Xray to reject", "trojan", `{"servers":[{"address":"a"},{"address":"b"}]}`, `{"servers":[{"address":"a"},{"address":"b"}]}`},
		{"several users stay for Xray to reject", "vless", `{"vnext":[{"address":"a","users":[{"id":"i"},{"id":"j"}]}]}`, `{"vnext":[{"address":"a","users":[{"id":"i"},{"id":"j"}]}]}`},
		{"other protocol", "freedom", `{"servers":[{"address":"a"}]}`, `{"servers":[{"address":"a"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var settings, want map[string]any
			if err := errors.Join(json.Unmarshal([]byte(tc.settings), &settings), json.Unmarshal([]byte(tc.want), &want)); err != nil {
				t.Fatal(err)
			}
			ch := testXrayChannel()
			ch.Config["outbound"] = map[string]any{"protocol": tc.protocol, "settings": settings}
			before, _ := json.Marshal(ch)
			data, err := RenderXray(ch)
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				Outbounds []struct{ Settings map[string]any }
			}
			if err := json.Unmarshal(data, &document); err != nil {
				t.Fatal(err)
			}
			if got := document.Outbounds[0].Settings; !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			if after, _ := json.Marshal(ch); string(before) != string(after) {
				t.Fatal("renderer mutated the revision config")
			}
		})
	}
}
