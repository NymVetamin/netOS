// Package geodatatest writes small geosite.dat/geoip.dat files for tests.
package geodatatest

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/netos-router/netos/internal/geodata"
)

// Install points geodata at a temporary directory holding the given lists.
// Site entries may carry v2fly prefixes: "full:", "keyword:", "regexp:";
// plain entries are domain suffixes. IP entries are prefixes, v4 or v6.
func Install(t testing.TB, sites, ips map[string][]string) {
	t.Helper()
	previous := geodata.Dir
	geodata.Dir = t.TempDir()
	t.Cleanup(func() { geodata.Dir = previous })
	if sites != nil {
		Write(t, geodata.Path(geodata.Site), EncodeSites(sites))
	}
	if ips != nil {
		Write(t, geodata.Path(geodata.IP), EncodeIPs(t, ips))
	}
}

func Write(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// EncodeSites builds a GeoSiteList. Codes are stored uppercase, as in the
// published files.
func EncodeSites(sites map[string][]string) []byte {
	var out []byte
	for code, entries := range sites {
		entry := protowire.AppendTag(nil, 1, protowire.BytesType)
		entry = protowire.AppendString(entry, strings.ToUpper(code))
		for _, raw := range entries {
			kind, value := uint64(2), raw
			for prefix, k := range map[string]uint64{"keyword:": 0, "regexp:": 1, "full:": 3} {
				if rest, ok := strings.CutPrefix(raw, prefix); ok {
					kind, value = k, rest
				}
			}
			domain := protowire.AppendTag(nil, 1, protowire.VarintType)
			domain = protowire.AppendVarint(domain, kind)
			domain = protowire.AppendTag(domain, 2, protowire.BytesType)
			domain = protowire.AppendString(domain, value)
			entry = protowire.AppendTag(entry, 2, protowire.BytesType)
			entry = protowire.AppendBytes(entry, domain)
		}
		out = protowire.AppendTag(out, 1, protowire.BytesType)
		out = protowire.AppendBytes(out, entry)
	}
	return out
}

// EncodeIPs builds a GeoIPList.
func EncodeIPs(t testing.TB, ips map[string][]string) []byte {
	t.Helper()
	var out []byte
	for code, prefixes := range ips {
		entry := protowire.AppendTag(nil, 1, protowire.BytesType)
		entry = protowire.AppendString(entry, strings.ToUpper(code))
		for _, raw := range prefixes {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				t.Fatal(err)
			}
			cidr := protowire.AppendTag(nil, 1, protowire.BytesType)
			cidr = protowire.AppendBytes(cidr, prefix.Addr().AsSlice())
			cidr = protowire.AppendTag(cidr, 2, protowire.VarintType)
			cidr = protowire.AppendVarint(cidr, uint64(prefix.Bits()))
			entry = protowire.AppendTag(entry, 2, protowire.BytesType)
			entry = protowire.AppendBytes(entry, cidr)
		}
		out = protowire.AppendTag(out, 1, protowire.BytesType)
		out = protowire.AppendBytes(out, entry)
	}
	return out
}
