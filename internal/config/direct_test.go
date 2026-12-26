package config

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParseDirect(t *testing.T) {
	d, err := ParseDirect([]string{"203.0.113.0/24", " 198.51.100.7 ", "2001:db8::/32", "VPN.Office.example", ""})
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("198.51.100.7/32"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if !slices.Equal(d.Prefixes, want) || !slices.Equal(d.Hosts, []string{"vpn.office.example"}) {
		t.Fatalf("parsed %+v", d)
	}
	for _, bad := range []string{"office", "-a.example", "a..example", "a_b.example", "300.1.1.1"} {
		if _, err := ParseDirect([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
