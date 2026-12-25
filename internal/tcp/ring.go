package tcp

import (
	"math/bits"
	"sync"
)

const (
	minRing = 16 << 10
	// ringClasses are the pooled sizes: 16 KiB doubled up to 16 MiB.
	ringClasses = 11
)

var ringPools [ringClasses]sync.Pool

func ringClass(n int) int {
	if n <= minRing {
		return 0
	}
	return bits.Len(uint((n - 1) / minRing))
}

func getRing(n int) []byte {
	c := ringClass(n)
	if v := ringPools[c].Get(); v != nil {
		return *v.(*[]byte)
	}
	return make([]byte, minRing<<c)
}

func putRing(b []byte) {
	if b != nil {
		ringPools[ringClass(len(b))].Put(&b)
	}
}

// ring is a byte queue that grows as it fills and gives its memory back
// when it empties. Bytes can be placed beyond its end, for data that
// arrives out of order.
type ring struct {
	buf []byte
	// at is where the first byte sits; n counts the queued bytes.
	at, n int
	// ahead reports that bytes beyond n are in use.
	ahead bool
}

func (r *ring) reserve(n int) {
	if n <= len(r.buf) {
		return
	}
	next := getRing(n)
	if r.buf != nil {
		c := copy(next, r.buf[r.at:])
		copy(next[c:], r.buf[:r.at])
		putRing(r.buf)
	}
	r.buf, r.at = next, 0
}

// put copies b to offset off from the first byte, without queueing it.
func (r *ring) put(off int, b []byte) {
	r.reserve(off + len(b))
	i := (r.at + off) & (len(r.buf) - 1)
	c := copy(r.buf[i:], b)
	copy(r.buf, b[c:])
}

func (r *ring) append(b []byte) {
	r.put(r.n, b)
	r.n += len(b)
}

// slices returns the n bytes at offset off, in at most two pieces.
func (r *ring) slices(off, n int) ([]byte, []byte) {
	if n == 0 {
		return nil, nil
	}
	i := (r.at + off) & (len(r.buf) - 1)
	if i+n <= len(r.buf) {
		return r.buf[i : i+n], nil
	}
	return r.buf[i:], r.buf[:n-(len(r.buf)-i)]
}

func (r *ring) read(b []byte) int {
	n := min(len(b), r.n)
	x, y := r.slices(0, n)
	copy(b[copy(b, x):], y)
	r.drop(n)
	return n
}

// drop removes the first n bytes.
func (r *ring) drop(n int) {
	if n == 0 {
		return
	}
	r.at = (r.at + n) & (len(r.buf) - 1)
	r.n -= n
	if r.n == 0 && !r.ahead {
		r.free()
	}
}

func (r *ring) free() {
	putRing(r.buf)
	*r = ring{}
}
