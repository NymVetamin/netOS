package config

import "strings"

// Prefixes of community lists in Policy.Domains (v2fly geosite.dat/geoip.dat).
const (
	GeoSitePrefix = "geosite:"
	GeoIPPrefix   = "geoip:"
)

// PolicyDestinations is Policy.Domains split by kind, lowercased, without
// edge dots and prefixes, in config order.
type PolicyDestinations struct {
	Domains []string // literal names, matched with subdomains
	Sites   []string // geosite categories
	IPs     []string // geoip codes
}

// ByName reports whether the policy needs DNS answers: names and geosite are
// learned from DNS, geoip prefixes are known in advance.
func (d PolicyDestinations) ByName() bool { return len(d.Domains)+len(d.Sites) > 0 }

func (p Policy) Destinations() PolicyDestinations {
	var d PolicyDestinations
	for _, raw := range p.Domains {
		value := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case strings.HasPrefix(value, GeoSitePrefix):
			d.Sites = append(d.Sites, strings.TrimPrefix(value, GeoSitePrefix))
		case strings.HasPrefix(value, GeoIPPrefix):
			d.IPs = append(d.IPs, strings.TrimPrefix(value, GeoIPPrefix))
		default:
			d.Domains = append(d.Domains, strings.Trim(value, "."))
		}
	}
	return d
}

// validGeoName matches category names in v2fly lists, such as
// "geolocation-!cn" or "category-ads-all". Attributes (@cn) are not supported.
func validGeoName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '!') {
			return false
		}
	}
	return true
}
