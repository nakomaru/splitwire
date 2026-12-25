package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// Direct is the Always direct list: destinations whose traffic leaves
// through the physical link, outside every tunnel. Entries are address
// ranges, addresses or host names.
type Direct struct {
	Prefixes []netip.Prefix
	Hosts    []string
}

// ParseDirect parses Always direct entries.
func ParseDirect(entries []string) (Direct, error) {
	var d Direct
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if p, err := netip.ParsePrefix(e); err == nil {
			d.Prefixes = append(d.Prefixes, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			d.Prefixes = append(d.Prefixes, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		if !validHost(e) {
			return Direct{}, fmt.Errorf("%q is not an address range, address or host name", e)
		}
		d.Hosts = append(d.Hosts, strings.ToLower(e))
	}
	return d, nil
}

// validHost reports whether h is a host name with a domain. Its last label
// is never all digits, which tells it apart from a mistyped address.
func validHost(h string) bool {
	if len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || !strings.Contains(h, ".") {
		return false
	}
	labels := strings.Split(h, ".")
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
