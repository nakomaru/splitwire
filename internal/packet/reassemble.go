package packet

import (
	"encoding/binary"
	"slices"
	"time"
)

const (
	// fragmentWait is how long the rest of a packet may take.
	fragmentWait = 15 * time.Second
	// maxPending bounds the packets being put together.
	maxPending = 64
	maxPacket  = 65535
)

type fragmentKey struct {
	src, dst [16]byte
	id       uint32
	proto    uint8
}

type fragment struct {
	offset int
	data   []byte
}

type partial struct {
	head  []byte // the IP header of the first fragment
	parts []fragment
	total int // the transport's size, once the last fragment is in
	since time.Time
}

// Reassembler puts fragmented packets back together. It drops packets whose
// fragments overlap, which no honest sender produces.
type Reassembler struct {
	pending map[fragmentKey]*partial
}

// Add takes the fragment p and returns the whole packet once p completes
// it, and nil until then.
func (r *Reassembler) Add(p *Packet, now time.Time) []byte {
	if r.pending == nil {
		r.pending = make(map[fragmentKey]*partial)
	}
	k := fragmentKey{p.Src, p.Dst, p.ID, p.Proto}
	q := r.pending[k]
	if q != nil && now.Sub(q.since) > fragmentWait {
		delete(r.pending, k)
		q = nil
	}
	if q == nil {
		if len(r.pending) >= maxPending {
			r.expire(now)
		}
		q = &partial{since: now, total: -1}
		r.pending[k] = q
	}
	data := p.Transport()
	end := p.Offset + len(data)
	if end > maxPacket || (p.More && len(data)%8 != 0) || len(data) == 0 {
		delete(r.pending, k)
		return nil
	}
	i, _ := slices.BinarySearchFunc(q.parts, p.Offset, func(f fragment, at int) int { return f.offset - at })
	if (i > 0 && q.parts[i-1].offset+len(q.parts[i-1].data) > p.Offset) ||
		(i < len(q.parts) && q.parts[i].offset < end) {
		delete(r.pending, k)
		return nil
	}
	q.parts = slices.Insert(q.parts, i, fragment{p.Offset, slices.Clone(data)})
	if !p.More {
		q.total = end
	}
	if p.Offset == 0 {
		if p.V6 {
			q.head = slices.Clone(p.Data[:IPv6Len])
		} else {
			q.head = slices.Clone(p.Data[:IPv4Len])
		}
	}
	if q.total < 0 || q.head == nil {
		return nil
	}
	at := 0
	for _, f := range q.parts {
		if f.offset != at {
			return nil
		}
		at += len(f.data)
	}
	delete(r.pending, k)
	if at != q.total || len(q.head)+at > maxPacket {
		return nil
	}
	out := make([]byte, 0, len(q.head)+at)
	out = append(out, q.head...)
	for _, f := range q.parts {
		out = append(out, f.data...)
	}
	if p.V6 {
		out[6] = p.Proto
		binary.BigEndian.PutUint16(out[4:], uint16(at))
		return out
	}
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	out[6], out[7], out[10], out[11] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(out[10:], ^Fold(Sum(out[:IPv4Len], 0)))
	return out
}

// expire drops the packets that waited too long, or the oldest one when
// none did.
func (r *Reassembler) expire(now time.Time) {
	var oldest fragmentKey
	first := true
	for k, q := range r.pending {
		if now.Sub(q.since) > fragmentWait {
			delete(r.pending, k)
			continue
		}
		if first || q.since.Before(r.pending[oldest].since) {
			oldest, first = k, false
		}
	}
	if len(r.pending) >= maxPending {
		delete(r.pending, oldest)
	}
}
