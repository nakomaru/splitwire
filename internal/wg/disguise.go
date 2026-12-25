package wg

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"strconv"
	"strings"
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

// mark writes the type of the message b of type t. The MACs of a handshake
// message cover it, so it comes before them.
func (d *Disguise) mark(b []byte, t int) {
	binary.LittleEndian.PutUint32(b, d.Types[t-1].pick())
}

// wrap puts the padding in front of the message b of type t.
func (d *Disguise) wrap(b []byte, t int) []byte {
	pad := d.Padding[t-1]
	if pad == 0 {
		return b
	}
	out := make([]byte, pad+len(b))
	rand.Read(out[:pad])
	copy(out[pad:], b)
	return out
}

// unwrap finds the message in a datagram, and its type, or returns zero.
func (d *Disguise) unwrap(b []byte) ([]byte, int) {
	for t, size := range [...]int{initiationSize, responseSize, cookieSize} {
		pad := d.Padding[t]
		if len(b) == pad+size && d.Types[t].contains(binary.LittleEndian.Uint32(b[pad:])) {
			return b[pad:], t + 1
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

// DisguiseKeys lists the settings that Disguise.Set takes, by the names
// AmneziaWG gives them.
var DisguiseKeys = []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4"}

// Set reads one setting of AmneziaWG's configuration files.
func (d *Disguise) Set(key, val string) error {
	number := func(s string, most uint64) (uint64, error) {
		n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
		if err != nil || n > most {
			return 0, fmt.Errorf("%s must be a number up to %d, not %q", key, most, val)
		}
		return n, nil
	}
	k := strings.ToLower(key)
	switch {
	case k == "jc" || k == "jmin" || k == "jmax":
		most := uint64(1280)
		if k == "jc" {
			most = 128
		}
		n, err := number(val, most)
		if err != nil {
			return err
		}
		*map[string]*int{"jc": &d.Junk, "jmin": &d.JunkMin, "jmax": &d.JunkMax}[k] = int(n)
	case len(k) == 2 && k[0] == 's' && k[1] >= '1' && k[1] <= '4':
		n, err := number(val, 1280)
		if err != nil {
			return err
		}
		d.Padding[k[1]-'1'] = int(n)
	case len(k) == 2 && k[0] == 'h' && k[1] >= '1' && k[1] <= '4':
		from, to, isRange := strings.Cut(val, "-")
		if !isRange {
			to = from
		}
		a, err := number(from, 1<<32-1)
		if err != nil {
			return err
		}
		b, err := number(to, 1<<32-1)
		if err != nil {
			return err
		}
		if b < a {
			return fmt.Errorf("%s ends before it starts: %s", key, val)
		}
		d.Types[k[1]-'1'] = Range{uint32(a), uint32(b)}
	default:
		return fmt.Errorf("unknown disguise setting %q", key)
	}
	return nil
}

// Check reports settings that do not fit together.
func (d Disguise) Check() error {
	d.fill()
	for i, a := range d.Types {
		for j, b := range d.Types[:i] {
			if a.From <= b.To && b.From <= a.To {
				return fmt.Errorf("H%d and H%d overlap", j+1, i+1)
			}
		}
	}
	if d.JunkMax < d.JunkMin {
		return errors.New("Jmax is less than Jmin")
	}
	return nil
}
