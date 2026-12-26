package route

import (
	"math/rand/v2"
	"net/netip"
	"testing"
)

// Lookup agrees with a search of every range.
func TestPrefixes(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, size := range []int{4, 16} {
		var table Prefixes[netip.Prefix]
		var all []netip.Prefix
		addr := func() netip.Addr {
			b := make([]byte, size)
			for i := range b {
				b[i] = byte(r.IntN(3)) << 6
			}
			a, _ := netip.AddrFromSlice(b)
			return a
		}
		for range 300 {
			p := netip.PrefixFrom(addr(), r.IntN(size*8+1)).Masked()
			all = append(all, p)
			table.Insert(p, p)
		}
		for range 5000 {
			a := addr()
			want := netip.Prefix{}
			for _, p := range all {
				if p.Contains(a) && (!want.IsValid() || p.Bits() > want.Bits()) {
					want = p
				}
			}
			got, bits, ok := table.Lookup(a)
			if ok != want.IsValid() || got != want || (ok && bits != want.Bits()) {
				t.Fatalf("%s: %s, want %s", a, got, want)
			}
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	var table Prefixes[int]
	table.Insert(netip.MustParsePrefix("0.0.0.0/0"), 1)
	table.Insert(netip.MustParsePrefix("10.0.0.0/8"), 2)
	table.Insert(netip.MustParsePrefix("203.0.113.0/24"), 3)
	a := netip.MustParseAddr("203.0.113.7")
	for b.Loop() {
		table.Lookup(a)
	}
}
