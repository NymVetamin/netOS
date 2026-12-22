package config

import (
	"reflect"
	"testing"
)

func TestOwnNetworksFollowRouteOwner(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		c := &Config{
			Tunnels:    []Tunnel{{Index: 1, Enabled: enabled, Address: "10.255.0.1/30"}},
			Channels:   []Channel{{Index: 2, Type: "wireguard", Enabled: enabled}},
			VPNServers: []VPNServer{{Index: 3, Type: "wireguard", Enabled: enabled, Subnet: "10.9.0.1/24"}},
			Routing: Routing{Static: []StaticRoute{
				{Enabled: true, Destination: "10.51.0.0/16", Interface: "tnl1"},
				{Enabled: true, Destination: "10.52.0.0/16", Interface: "wg-ch2"},
				{Enabled: true, Destination: "10.53.0.0/16", Interface: "wg-srv3"},
				{Enabled: true, Destination: "10.54.0.0/16", Interface: "eth7"},
				{Enabled: true, Destination: "10.55.0.0/16", Gateway: "192.168.1.2"},
			}},
		}
		want := []string{"10.54.0.0/16", "10.55.0.0/16"}
		if enabled {
			want = []string{"10.255.0.0/30", "10.51.0.0/16", "10.52.0.0/16", "10.53.0.0/16", "10.54.0.0/16", "10.55.0.0/16", "10.9.0.0/24"}
		}
		if got := c.OwnNetworks(); !reflect.DeepEqual(got, want) {
			t.Errorf("enabled=%v: got %v, want %v", enabled, got, want)
		}
	}
}
