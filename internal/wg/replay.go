package wg

// replayWindow is how far behind the newest counter a packet may be.
const (
	replayWords  = 128
	replayWindow = (replayWords - 1) * 64
)

// replay remembers which counters have arrived (RFC 6479).
type replay struct {
	last uint64
	bits [replayWords]uint64
}

// accept reports whether n is new, and records it.
func (r *replay) accept(n uint64) bool {
	if n+replayWindow < r.last {
		return false
	}
	word := n / 64
	if n > r.last {
		for i := r.last/64 + 1; i <= word; i++ {
			if i > r.last/64+replayWords {
				break
			}
			r.bits[i%replayWords] = 0
		}
		r.last = n
	}
	w, bit := &r.bits[word%replayWords], uint64(1)<<(n%64)
	if *w&bit != 0 {
		return false
	}
	*w |= bit
	return true
}
