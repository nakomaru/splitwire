package packet

import "encoding/binary"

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
	if p.Fragment || (p.Proto != ICMP && p.Proto != ICMPv6) || (l4[0] != 8 && l4[0] != 128) {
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
