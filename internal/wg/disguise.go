package wg

import (
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand/v2"
)

// Range is a span of values, ends included.
type Range struct{ From, To uint32 }

func (r Range) contains(v uint32) bool { return r.From <= v && v <= r.To }

func (r Range) pick() uint32 {
	if r.To <= r.From {
		return r.From
	}
	return r.From + uint32(mrand.Uint64N(uint64(r.To-r.From)+1))
}

// Disguise changes how messages look on the wire, as AmneziaWG does. Both
// ends must agree on Padding and Types. The zero value is plain WireGuard.
type Disguise struct {
	// Junk is how many packets of JunkMin to JunkMax random bytes precede
	// each handshake.
	Junk, JunkMin, JunkMax int
	// Padding is how many random bytes precede each message, by message
	// type: initiation, response, cookie reply and transport.
	Padding [4]int
	// Types replaces the type at the start of each message with a value
	// from a range, in the same order. The ranges must not overlap.
	Types [4]Range
	// Decoys precede each handshake and imitate another protocol.
	Decoys []Decoy
}

// Decoy writes one decoy packet.
type Decoy func() []byte

var plainTypes = [4]Range{{1, 1}, {2, 2}, {3, 3}, {4, 4}}

func (d *Disguise) fill() {
	for i := range d.Types {
		if d.Types[i] == (Range{}) {
			d.Types[i] = plainTypes[i]
		}
	}
}

func (d *Disguise) plain() bool {
	return d.Types == plainTypes && d.Padding == [4]int{}
}

// wrap disguises the message b of type t. Its MACs cover the real type.
func (d *Disguise) wrap(b []byte, t int) []byte {
	if d.plain() {
		return b
	}
	pad := d.Padding[t-1]
	out := make([]byte, pad+len(b))
	rand.Read(out[:pad])
	copy(out[pad:], b)
	binary.LittleEndian.PutUint32(out[pad:], d.Types[t-1].pick())
	return out
}

// unwrap finds the message in a datagram, and its type, or returns zero.
// It restores the real type of handshake messages, which their MACs cover.
func (d *Disguise) unwrap(b []byte) ([]byte, int) {
	for t, size := range [...]int{initiationSize, responseSize, cookieSize} {
		pad := d.Padding[t]
		if len(b) == pad+size && d.Types[t].contains(binary.LittleEndian.Uint32(b[pad:])) {
			b = b[pad:]
			binary.LittleEndian.PutUint32(b, uint32(t+1))
			return b, t + 1
		}
	}
	pad := d.Padding[typeTransport-1]
	if len(b) >= pad+transportHeader+tagSize && d.Types[typeTransport-1].contains(binary.LittleEndian.Uint32(b[pad:])) {
		return b[pad:], typeTransport
	}
	return nil, 0
}

// prelude returns the packets that precede a handshake.
func (d *Disguise) prelude() [][]byte {
	var out [][]byte
	for _, f := range d.Decoys {
		out = append(out, f())
	}
	for range d.Junk {
		b := make([]byte, d.JunkMin+mrand.IntN(max(1, d.JunkMax-d.JunkMin+1)))
		rand.Read(b)
		out = append(out, b)
	}
	return out
}
