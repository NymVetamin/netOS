// Package geodata keeps geosite.dat and geoip.dat (v2fly format) for policies
// that name geosite: categories and geoip: codes.
//
// The files are downloaded on apply, like DNS blocklists. Xray servers read
// both themselves; netOS expands geoip codes into prefixes that its iptables
// policies route, so every channel can use them.
package geodata

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// Kind is one of the two data files.
type Kind string

const (
	Site Kind = "geosite"
	IP   Kind = "geoip"
)

// Loyalsoldier's build is what Xray ships in its own release archive, so
// category names match what Xray users already know.
const sourceBase = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/"

const (
	maxFileBytes = 64 << 20
	maxAge       = 24 * time.Hour
)

var (
	// Dir is where the downloaded files live; Xray servers read it through
	// XRAY_LOCATION_ASSET. Tests point it elsewhere.
	Dir = "/var/lib/netos/geodata"
	// fetch is replaced in tests so they never touch the network.
	fetch = httpFetch
	now   = time.Now
)

// Path returns the file Xray and netOS read for kind.
func Path(kind Kind) string { return filepath.Join(Dir, string(kind)+".dat") }

// Ensure makes each requested file present and refreshes one older than a
// day. A failed refresh keeps the previous file; only a missing file fails.
func Ensure(ctx context.Context, kinds ...Kind) error {
	for _, kind := range kinds {
		info, err := os.Stat(Path(kind))
		if err == nil && now().Sub(info.ModTime()) < maxAge {
			continue
		}
		if fetchErr := download(ctx, kind); fetchErr != nil {
			if err == nil {
				continue // shortcut: a stale file keeps working until the next successful apply.
			}
			return fmt.Errorf("не удалось загрузить %s.dat: %w", kind, fetchErr)
		}
	}
	return nil
}

func download(ctx context.Context, kind Kind) error {
	name := string(kind) + ".dat"
	sum, err := fetch(ctx, sourceBase+name+".sha256sum", 4096)
	if err != nil {
		return fmt.Errorf("контрольная сумма: %w", err)
	}
	want, _, _ := strings.Cut(strings.TrimSpace(string(sum)), " ")
	if len(want) != sha256.Size*2 {
		return fmt.Errorf("контрольная сумма в неожиданном формате")
	}
	data, err := fetch(ctx, sourceBase+name, maxFileBytes)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(got[:]), want) {
		return fmt.Errorf("SHA-256 не совпал с опубликованным")
	}
	if err := os.MkdirAll(Dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(Dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// A truncated or foreign file must not replace a working one.
	if _, err := scan(tmp.Name(), nil, func([]byte, []byte) error { return nil }); err != nil {
		return fmt.Errorf("файл не разбирается: %w", err)
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), Path(kind))
}

func httpFetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "netOS-geodata/1")
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("больше %d МиБ", limit>>20)
	}
	return data, nil
}

// cache keeps the last expansion. It is keyed by the file's identity and the
// requested codes, so a downloaded file or a config naming other codes
// rescans; it never holds more than one config's lists.
var cache struct {
	sync.Mutex
	stat     os.FileInfo
	names    string
	prefixes map[string][]string
}

// IPv4 expands geoip codes (lowercase) into IPv4 prefixes. Policies route
// IPv4 only; IPv6 prefixes in the list are left out. The result is shared
// with the cache: callers must not modify it.
func IPv4(names []string) (map[string][]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	wanted := append([]string(nil), names...)
	sort.Strings(wanted)
	wanted = slices.Compact(wanted)
	key := strings.Join(wanted, "\n")
	path := Path(IP)
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("нет данных geoip: %w", err)
	}
	cache.Lock()
	defer cache.Unlock()
	if cache.names != key || !sameFile(cache.stat, info) {
		prefixes := map[string][]string{}
		set := map[string]bool{}
		for _, name := range wanted {
			set[name] = true
		}
		stat, err := scan(path, info, func(code, body []byte) error {
			name := strings.ToLower(string(code))
			if !set[name] {
				return nil
			}
			list, err := parseIP(body)
			if err != nil {
				return fmt.Errorf("geoip:%s: %w", name, err)
			}
			prefixes[name] = list
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("geoip.dat: %w", err)
		}
		cache.stat, cache.names, cache.prefixes = stat, key, prefixes
	}
	var missing []string
	for _, name := range wanted {
		if _, ok := cache.prefixes[name]; !ok {
			missing = append(missing, "geoip:"+name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("в geoip.dat нет списков: %s", strings.Join(missing, ", "))
	}
	return cache.prefixes, nil
}

// siteCodes caches the category names in geosite.dat by file identity, so
// validating a config does not keep the categories themselves in memory.
var siteCodes struct {
	sync.Mutex
	stat  os.FileInfo
	codes map[string]bool
}

// CheckSites reports geosite categories (lowercase) missing from geosite.dat.
func CheckSites(names []string) error {
	if len(names) == 0 {
		return nil
	}
	path := Path(Site)
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("нет данных geosite: %w", err)
	}
	siteCodes.Lock()
	defer siteCodes.Unlock()
	if !sameFile(siteCodes.stat, info) {
		codes := map[string]bool{}
		stat, err := scan(path, info, func(code, _ []byte) error {
			codes[strings.ToLower(string(code))] = true
			return nil
		})
		if err != nil {
			return fmt.Errorf("geosite.dat: %w", err)
		}
		siteCodes.stat, siteCodes.codes = stat, codes
	}
	var missing []string
	for _, name := range names {
		if !siteCodes.codes[name] && !slices.Contains(missing, Site.prefix()+name) {
			missing = append(missing, Site.prefix()+name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("в geosite.dat нет списков: %s", strings.Join(missing, ", "))
	}
	return nil
}

func (k Kind) prefix() string { return string(k) + ":" }

// SiteMatch is how a geosite entry matches a name (v2fly Domain.Type).
type SiteMatch int

const (
	Keyword SiteMatch = 0 // name contains the value
	Regexp  SiteMatch = 1 // name matches the RE2 expression
	Suffix  SiteMatch = 2 // the name itself or any subdomain
	Full    SiteMatch = 3 // exactly the name
)

type SiteRule struct {
	Match SiteMatch
	Value string // lowercase except Regexp; without edge dots for Suffix and Full
}

// Sites reads geosite categories (lowercase names). It is not cached: the
// policy DNS handler builds its index from it once at start.
func Sites(names []string) (map[string][]SiteRule, error) {
	if len(names) == 0 {
		return nil, nil
	}
	set := map[string]bool{}
	for _, name := range names {
		set[name] = true
	}
	out := map[string][]SiteRule{}
	_, err := scan(Path(Site), nil, func(code, body []byte) error {
		name := strings.ToLower(string(code))
		if !set[name] {
			return nil
		}
		rules, err := parseSite(body)
		if err != nil {
			return fmt.Errorf("geosite:%s: %w", name, err)
		}
		out[name] = rules
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("geosite.dat: %w", err)
	}
	var missing []string
	for name := range set {
		if _, ok := out[name]; !ok {
			missing = append(missing, Site.prefix()+name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("в geosite.dat нет списков: %s", strings.Join(missing, ", "))
	}
	return out, nil
}

func parseSite(body []byte) ([]SiteRule, error) {
	var rules []SiteRule
	err := fields(body, func(num protowire.Number, typ protowire.Type, value []byte, _ uint64) error {
		if num != 2 || typ != protowire.BytesType {
			return nil
		}
		rule := SiteRule{Match: Keyword}
		err := fields(value, func(num protowire.Number, typ protowire.Type, value []byte, scalar uint64) error {
			switch {
			case num == 1 && typ == protowire.VarintType:
				rule.Match = SiteMatch(scalar)
			case num == 2 && typ == protowire.BytesType:
				rule.Value = string(value)
			}
			return nil
		})
		if err != nil {
			return err
		}
		// Names are matched lowercase; an expression keeps its spelling,
		// since case changes the meaning of escapes such as \D.
		switch rule.Match {
		case Suffix, Full:
			rule.Value = strings.Trim(strings.ToLower(rule.Value), ".")
		case Keyword:
			rule.Value = strings.ToLower(rule.Value)
		case Regexp:
		default:
			return fmt.Errorf("неизвестный тип записи %d", rule.Match)
		}
		if rule.Value != "" {
			rules = append(rules, rule)
		}
		return nil
	})
	return rules, err
}

func sameFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// scan walks the top-level `repeated entry = 1` of GeoSiteList/GeoIPList and
// hands each entry's country_code and raw body to visit. It streams the file
// with one reusable buffer, so memory is bounded by the largest entry rather
// than the file. expected, when set, must still be the file opened.
func scan(path string, expected os.FileInfo, visit func(code, body []byte) error) (os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if expected != nil && !os.SameFile(info, expected) {
		return nil, fmt.Errorf("файл заменён во время чтения")
	}
	r := bufio.NewReaderSize(f, 64<<10)
	var buf []byte
	entries := 0
	for {
		tag, err := readVarint(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		num, typ := protowire.DecodeTag(tag)
		if num != 1 || typ != protowire.BytesType {
			return nil, fmt.Errorf("неожиданное поле %d/%d", num, typ)
		}
		size, err := readVarint(r)
		if err != nil {
			return nil, err
		}
		if size > maxFileBytes {
			return nil, fmt.Errorf("запись больше файла")
		}
		if uint64(cap(buf)) < size {
			buf = make([]byte, size)
		}
		buf = buf[:size]
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		code, err := field1(buf)
		if err != nil {
			return nil, err
		}
		if err := visit(code, buf); err != nil {
			return nil, err
		}
		entries++
	}
	if entries == 0 {
		return nil, fmt.Errorf("в файле нет списков")
	}
	return info, nil
}

func readVarint(r *bufio.Reader) (uint64, error) {
	var v uint64
	for shift := uint(0); shift < 64; shift += 7 {
		b, err := r.ReadByte()
		if err != nil {
			if shift > 0 && errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		v |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return v, nil
		}
	}
	return 0, fmt.Errorf("слишком длинный varint")
}

// fields calls visit for each top-level field of a message.
func fields(msg []byte, visit func(num protowire.Number, typ protowire.Type, value []byte, scalar uint64) error) error {
	for len(msg) > 0 {
		num, typ, n := protowire.ConsumeTag(msg)
		if n < 0 {
			return protowire.ParseError(n)
		}
		msg = msg[n:]
		var value []byte
		var scalar uint64
		switch typ {
		case protowire.BytesType:
			value, n = protowire.ConsumeBytes(msg)
		case protowire.VarintType:
			scalar, n = protowire.ConsumeVarint(msg)
		default:
			n = protowire.ConsumeFieldValue(num, typ, msg)
		}
		if n < 0 {
			return protowire.ParseError(n)
		}
		msg = msg[n:]
		if err := visit(num, typ, value, scalar); err != nil {
			return err
		}
	}
	return nil
}

func field1(msg []byte) ([]byte, error) {
	var code []byte
	err := fields(msg, func(num protowire.Number, typ protowire.Type, value []byte, _ uint64) error {
		if num == 1 && typ == protowire.BytesType && code == nil {
			code = value
		}
		return nil
	})
	if err == nil && len(code) == 0 {
		err = fmt.Errorf("запись без названия")
	}
	return code, err
}

func parseIP(body []byte) ([]string, error) {
	var out []string
	reverse := false
	err := fields(body, func(num protowire.Number, typ protowire.Type, value []byte, scalar uint64) error {
		if num == 3 && typ == protowire.VarintType {
			reverse = scalar != 0
			return nil
		}
		if num != 2 || typ != protowire.BytesType {
			return nil
		}
		var ip []byte
		var bits uint64
		err := fields(value, func(num protowire.Number, typ protowire.Type, value []byte, scalar uint64) error {
			switch {
			case num == 1 && typ == protowire.BytesType:
				ip = value
			case num == 2 && typ == protowire.VarintType:
				bits = scalar
			}
			return nil
		})
		if err != nil {
			return err
		}
		if len(ip) != 4 {
			return nil // IPv6 or malformed: policies are IPv4-only.
		}
		addr := netip.AddrFrom4([4]byte(ip))
		prefix, err := addr.Prefix(int(min(bits, 32)))
		if err != nil {
			return err
		}
		out = append(out, prefix.String())
		return nil
	})
	if reverse {
		return nil, fmt.Errorf("инвертированные списки не поддерживаются")
	}
	sort.Strings(out)
	return out, err
}
