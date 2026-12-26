package packet

import (
	"encoding/binary"
	"sync/atomic"
)

// Reason is why a packet could not go on.
type Reason int

const (
	Unreachable Reason = iota
	PortUnreachable
	Prohibited
	TooBig
)

// AppendError appends the ICMP message that tells p's sender why p did not
// go on. mtu is the size that fits, for TooBig. It appends nothing for a
// packet that must not be answered: an ICMP error or a later fragment.
func AppendError(b []byte, p *Packet, why Reason, mtu int) []byte {
	if p.Offset != 0 {
		return b
	}
	if (p.Proto == ICMP && !isEcho(ICMP, p.Data[p.L4])) || (p.Proto == ICMPv6 && p.Data[p.L4] < 128) {
		return b
	}
	k := p.Key.Reverse()
	var head [8]byte
	quote := 548 // IPv4 errors stay within 576 bytes
	if p.V6 {
		k.Proto, quote = ICMPv6, 1232 // and IPv6 errors within 1280
		switch why {
		case TooBig:
			head[0] = 2
			binary.BigEndian.PutUint32(head[4:], uint32(mtu))
		case PortUnreachable:
			head[0], head[1] = 1, 4
		case Prohibited:
			head[0], head[1] = 1, 1
		default:
			head[0], head[1] = 1, 0
		}
	} else {
		k.Proto, head[0] = ICMP, 3
		switch why {
		case TooBig:
			head[1] = 4
			binary.BigEndian.PutUint16(head[6:], uint16(mtu))
		case PortUnreachable:
			head[1] = 3
		case Prohibited:
			head[1] = 13
		default:
			head[1] = 1
		}
	}
	quoted := p.Data
	if len(quoted) > quote {
		quoted = quoted[:quote]
	}
	ip, at := IPLen(p.V6), len(b)
	b = append(b, make([]byte, ip)...)
	b = append(b, head[:]...)
	b = append(b, quoted...)
	pkt := b[at:]
	PutIP(pkt, &k, 8+len(quoted))
	PutChecksum(pkt[ip:], &k)
	return b
}

// AppendEcho appends the answer to the echo request p, if it is one.
func AppendEcho(b []byte, p *Packet) []byte {
	l4 := p.Transport()
	if p.Fragment || len(l4) == 0 || !isEchoRequest(p.Proto, l4[0]) {
		return b
	}
	k := p.Key.Reverse()
	ip, at := IPLen(p.V6), len(b)
	b = append(b, make([]byte, ip)...)
	b = append(b, l4...)
	pkt := b[at:]
	PutIP(pkt, &k, len(l4))
	if p.V6 {
		pkt[ip] = 129
	} else {
		pkt[ip] = 0
	}
	PutChecksum(pkt[ip:], &k)
	return b
}

// IsEchoRequest reports whether p is a ping.
func (p *Packet) IsEchoRequest() bool {
	return !p.Fragment && (p.Proto == ICMP || p.Proto == ICMPv6) && isEchoRequest(p.Proto, p.Data[p.L4])
}

// Quoted returns the packet that the ICMP error p is about, as far as the
// error quotes it. Its addresses can be rewritten in place, which leaves
// p's own checksum to be fixed with FixICMP.
func (p *Packet) Quoted() (*Packet, bool) {
	l4 := p.Transport()
	if p.Fragment || len(l4) < 8+IPv4Len {
		return nil, false
	}
	switch {
	case p.Proto == ICMP && (l4[0] == 3 || l4[0] == 11 || l4[0] == 12):
	case p.Proto == ICMPv6 && l4[0] >= 1 && l4[0] <= 4 && len(l4) >= 8+IPv6Len:
	default:
		return nil, false
	}
	b := l4[8:]
	q := &Packet{Data: b}
	switch {
	case b[0]>>4 == 4 && !p.V6:
		q.L4, q.Proto = int(b[0]&15)*4, b[9]
		copy(q.Src[:4], b[12:16])
		copy(q.Dst[:4], b[16:20])
	case b[0]>>4 == 6 && p.V6:
		q.V6, q.L4, q.Proto = true, IPv6Len, b[6]
		copy(q.Src[:], b[8:24])
		copy(q.Dst[:], b[24:40])
	default:
		return nil, false
	}
	// Errors quote at least eight bytes, which hold the ports.
	if q.L4 < IPv4Len || len(b) < q.L4+8 {
		return nil, false
	}
	switch q.Proto {
	case TCP, UDP:
		q.ports(b[q.L4:])
	case ICMP, ICMPv6:
		q.SrcPort = binary.BigEndian.Uint16(b[q.L4+4:])
	}
	// The transport checksum may lie beyond the quote, and nobody checks
	// it, so only the addresses count.
	q.Offset = -1
	return q, true
}

// FixICMP writes the checksum of an ICMP message whose content changed.
func (p *Packet) FixICMP() { PutChecksum(p.Transport(), &p.Key) }

// Split cuts p into fragments of at most mtu bytes and calls f with each.
// It reports false, and calls nothing, when the sender forbids that: IPv6
// always does, but for a packet that arrived in fragments.
func (p *Packet) Split(mtu int, joined bool, f func([]byte)) bool {
	extra := 0
	if p.V6 {
		if !joined {
			return false
		}
		extra = 8
	} else if p.Data[6]&0x40 != 0 && !joined {
		return false
	}
	head := IPLen(p.V6)
	body := p.Data[p.L4:]
	step := (mtu - head - extra) &^ 7
	buf := make([]byte, head+extra, mtu)
	copy(buf, p.Data[:head])
	id := fragmentID.Add(1)
	if p.V6 {
		buf[6], buf[40], buf[41] = 44, p.Proto, 0
		binary.BigEndian.PutUint32(buf[44:], id)
	} else {
		buf[0] = 0x45
		binary.BigEndian.PutUint16(buf[4:], uint16(id))
	}
	for at := 0; at < len(body); at += step {
		end := min(at+step, len(body))
		more := end < len(body) || p.More
		buf = append(buf[:head+extra], body[at:end]...)
		if p.V6 {
			binary.BigEndian.PutUint16(buf[4:], uint16(len(buf)-head))
			o := uint16(p.Offset + at)
			if more {
				o |= 1
			}
			binary.BigEndian.PutUint16(buf[42:], o)
		} else {
			binary.BigEndian.PutUint16(buf[2:], uint16(len(buf)))
			o := uint16((p.Offset + at) / 8)
			if more {
				o |= 0x2000
			}
			binary.BigEndian.PutUint16(buf[6:], o)
			buf[10], buf[11] = 0, 0
			binary.BigEndian.PutUint16(buf[10:], ^Fold(Sum(buf[:IPv4Len], 0)))
		}
		f(buf)
	}
	return true
}

var fragmentID atomic.Uint32
