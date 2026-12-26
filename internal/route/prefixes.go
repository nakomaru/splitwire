// Package route decides which outbound a flow takes.
package route

import (
	"encoding/binary"
	"net/netip"
)

// Prefixes maps address ranges to values, and finds the most specific range
// that holds an address. The zero value is empty.
type Prefixes[T any] struct {
	v4, v6 *node[T]
	n      int
}

type node[T any] struct {
	next [2]*node[T]
	val  T
	set  bool
}

// Insert maps p to val, replacing an earlier value of the same range.
func (t *Prefixes[T]) Insert(p netip.Prefix, val T) {
	p = p.Masked()
	at := &t.v6
	if p.Addr().Is4() {
		at = &t.v4
	}
	b := p.Addr().AsSlice()
	for i := 0; ; i++ {
		if *at == nil {
			*at = new(node[T])
		}
		if i == p.Bits() {
			break
		}
		at = &(*at).next[b[i/8]>>(7-i%8)&1]
	}
	if !(*at).set {
		t.n++
	}
	(*at).val, (*at).set = val, true
}

// Len counts the ranges.
func (t *Prefixes[T]) Len() int { return t.n }

// Lookup finds the value of the most specific range that holds a, and the
// range's length.
func (t *Prefixes[T]) Lookup(a netip.Addr) (val T, bits int, ok bool) {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return t.v4.lookup(uint64(binary.BigEndian.Uint32(b[:]))<<32, 0, 32)
	}
	b := a.As16()
	return t.v6.lookup(binary.BigEndian.Uint64(b[:]), binary.BigEndian.Uint64(b[8:]), 128)
}

func (n *node[T]) lookup(hi, lo uint64, bits int) (val T, length int, ok bool) {
	for i := 0; n != nil; i++ {
		if n.set {
			val, length, ok = n.val, i, true
		}
		if i == bits {
			break
		}
		n = n.next[hi>>63]
		hi = hi<<1 | lo>>63
		lo <<= 1
	}
	return val, length, ok
}
