package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.zx2c4.com/wireguard/windows/conf"

	"splitwire/internal/vless"
	"splitwire/internal/wg"
)

// isDisguise reports whether key is one of AmneziaWG's own settings.
func isDisguise(key string) bool {
	return slices.ContainsFunc(wg.DisguiseKeys, func(k string) bool { return strings.EqualFold(k, strings.TrimSpace(key)) })
}

// vlessLines are the settings of a [VLESS] section that a WireGuard tunnel
// has too.
type vlessLines struct {
	dns     []netip.Addr
	domains []string
	ranges  []netip.Prefix
}

func (v *vlessLines) set(s *vless.Settings, key, val string) error {
	parts := strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' })
	switch strings.ToLower(key) {
	case "dns":
		for _, p := range parts {
			if a, err := netip.ParseAddr(p); err == nil {
				v.dns = append(v.dns, a.Unmap())
			} else if validHost(p) {
				v.domains = append(v.domains, strings.ToLower(p))
			} else {
				return fmt.Errorf("DNS takes addresses and domains, not %q", p)
			}
		}
	case "allowedips":
		for _, p := range parts {
			r, err := netip.ParsePrefix(p)
			if err != nil {
				a, err := netip.ParseAddr(p)
				if err != nil {
					return fmt.Errorf("AllowedIPs takes ranges, not %q", p)
				}
				r = netip.PrefixFrom(a, a.BitLen())
			}
			v.ranges = append(v.ranges, r.Masked())
		}
	default:
		return s.Set(key, val)
	}
	return nil
}

// Without DNS servers of its own, names would be looked up outside the
// tunnel, where the network sees them.
var defaultDNS = []netip.Addr{netip.AddrFrom4([4]byte{1, 1, 1, 1}), netip.AddrFrom4([4]byte{1, 0, 0, 1})}

var defaultRanges = []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}

// common fills in what the rest of SplitWire reads from a WireGuard
// configuration.
func (v *vlessLines) common(s *vless.Settings, name string) *conf.Config {
	if len(v.dns) == 0 {
		v.dns = defaultDNS
	}
	if len(v.ranges) == 0 {
		v.ranges = defaultRanges
	}
	return &conf.Config{
		Name:      name,
		Interface: conf.Interface{DNS: v.dns, DNSSearch: v.domains},
		Peers:     []conf.Peer{{AllowedIPs: v.ranges, Endpoint: conf.Endpoint{Host: s.Host, Port: s.Port}}},
	}
}
