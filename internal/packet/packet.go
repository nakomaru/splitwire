// Package packet reads and writes IP packets in place: addresses, ports and
// checksums of IPv4 and IPv6 with TCP, UDP and ICMP inside.
package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// IP protocol numbers.
const (
	ICMP   = 1
	TCP    = 6
	UDP    = 17
	ICMPv6 = 58
)

// Header sizes.
const (
	IPv4Len = 20
	IPv6Len = 40
	TCPLen  = 20
	UDPLen  = 8
)

// TCP flags.
const (
	FIN = 1 << iota
	SYN
	RST
	PSH
	ACK
)

// Key identifies a flow from its sender's side. IPv4 addresses occupy the
// first four bytes of their arrays.
type Key struct {
	Src, Dst         [16]byte
	SrcPort, DstPort uint16
	Proto            uint8
	V6               bool
}

// Reverse is the key of the packets that answer k's.
func (k Key) Reverse() Key {
	k.Src, k.Dst = k.Dst, k.Src
	k.SrcPort, k.DstPort = k.DstPort, k.SrcPort
	return k
}

func addr(b *[16]byte, v6 bool) netip.Addr {
	if v6 {
		return netip.AddrFrom16(*b)
	}
	return netip.AddrFrom4([4]byte(b[:4]))
}

// SrcAddr is the source address and port.
func (k *Key) SrcAddr() netip.AddrPort { return netip.AddrPortFrom(addr(&k.Src, k.V6), k.SrcPort) }

// DstAddr is the destination address and port.
func (k *Key) DstAddr() netip.AddrPort { return netip.AddrPortFrom(addr(&k.Dst, k.V6), k.DstPort) }

// NewKey builds the key of a flow from src to dst, which share a family.
func NewKey(proto uint8, src, dst netip.AddrPort) Key {
	k := Key{Proto: proto, SrcPort: src.Port(), DstPort: dst.Port()}
	s, d := src.Addr().Unmap(), dst.Addr().Unmap()
	k.V6 = d.Is6()
	copy(k.Src[:], s.AsSlice())
	copy(k.Dst[:], d.AsSlice())
	return k
}

// Packet is a parsed view of an IP packet. Its slices alias the packet.
type Packet struct {
	Key
	// Data is the packet, cut to the length its header gives.
	Data []byte
	// L4 is where the transport header starts.
	L4 int
	// Fragment reports a piece of a larger packet. Offset is its place in
	// bytes; only the piece at zero has ports.
	Fragment bool
	Offset   int
	More     bool
	ID       uint32
}

// Errors of Parse.
var (
	ErrShort   = errors.New("packet: truncated")
	ErrVersion = errors.New("packet: not IPv4 or IPv6")
)

// Parse reads the headers of b into p. ICMP echo requests have their
// identifier as the source port, and the replies as the destination port,
// so that a ping is a flow.
func (p *Packet) Parse(b []byte) error {
	*p = Packet{}
	if len(b) < 1 {
		return ErrShort
	}
	switch b[0] >> 4 {
	case 4:
		if len(b) < IPv4Len {
			return ErrShort
		}
		hl := int(b[0]&15) * 4
		total := int(binary.BigEndian.Uint16(b[2:]))
		if hl < IPv4Len || total < hl || total > len(b) {
			return ErrShort
		}
		b = b[:total]
		copy(p.Src[:4], b[12:16])
		copy(p.Dst[:4], b[16:20])
		p.Proto, p.L4 = b[9], hl
		frag := binary.BigEndian.Uint16(b[6:])
		p.Offset, p.More = int(frag&0x1fff)*8, frag&0x2000 != 0
		p.Fragment = p.Offset != 0 || p.More
		p.ID = uint32(binary.BigEndian.Uint16(b[4:]))
	case 6:
		if len(b) < IPv6Len {
			return ErrShort
		}
		total := IPv6Len + int(binary.BigEndian.Uint16(b[4:]))
		if total > len(b) {
			return ErrShort
		}
		b = b[:total]
		p.V6 = true
		copy(p.Src[:], b[8:24])
		copy(p.Dst[:], b[24:40])
		if err := p.extensions(b); err != nil {
			return err
		}
	default:
		return ErrVersion
	}
	p.Data = b
	if p.Offset != 0 {
		return nil
	}
	l4 := b[p.L4:]
	switch p.Proto {
	case TCP:
		if len(l4) < TCPLen {
			return ErrShort
		}
		if hl := int(l4[12]>>4) * 4; hl < TCPLen || (hl > len(l4) && !p.Fragment) {
			return ErrShort
		}
		p.ports(l4)
	case UDP:
		if len(l4) < UDPLen {
			return ErrShort
		}
		if n := int(binary.BigEndian.Uint16(l4[4:])); n < UDPLen || (n > len(l4) && !p.Fragment) {
			return ErrShort
		}
		p.ports(l4)
	case ICMP, ICMPv6:
		if len(l4) < 8 {
			return ErrShort
		}
		switch id := binary.BigEndian.Uint16(l4[4:]); {
		case isEchoRequest(p.Proto, l4[0]):
			p.SrcPort = id
		case isEcho(p.Proto, l4[0]):
			p.DstPort = id
		}
	}
	return nil
}

func isEcho(proto, typ uint8) bool {
	return (proto == ICMP && (typ == 0 || typ == 8)) || (proto == ICMPv6 && (typ == 128 || typ == 129))
}

func isEchoRequest(proto, typ uint8) bool {
	return (proto == ICMP && typ == 8) || (proto == ICMPv6 && typ == 128)
}

func (p *Packet) ports(l4 []byte) {
	p.SrcPort = binary.BigEndian.Uint16(l4)
	p.DstPort = binary.BigEndian.Uint16(l4[2:])
}

// extensions skips the IPv6 extension headers in front of the transport.
func (p *Packet) extensions(b []byte) error {
	next, at := b[6], IPv6Len
	for {
		switch next {
		case 0, 43, 60: // hop by hop, routing, destination options
			if at+8 > len(b) {
				return ErrShort
			}
			next, at = b[at], at+8+int(b[at+1])*8
		case 44:
			if at+8 > len(b) {
				return ErrShort
			}
			f := binary.BigEndian.Uint16(b[at+2:])
			p.Fragment, p.Offset, p.More = true, int(f&^7), f&1 != 0
			p.ID = binary.BigEndian.Uint32(b[at+4:])
			next, at = b[at], at+8
			if p.Offset != 0 {
				p.Proto, p.L4 = next, at
				return nil
			}
		default:
			if at > len(b) {
				return ErrShort
			}
			p.Proto, p.L4 = next, at
			return nil
		}
	}
}

// Transport is the packet from its transport header on.
func (p *Packet) Transport() []byte { return p.Data[p.L4:] }

// Payload is what the TCP or UDP header precedes. A fragment's is all of
// its transport bytes.
func (p *Packet) Payload() []byte {
	l4 := p.Data[p.L4:]
	if p.Fragment {
		return l4
	}
	switch p.Proto {
	case TCP:
		return l4[int(l4[12]>>4)*4:]
	case UDP:
		return l4[UDPLen:binary.BigEndian.Uint16(l4[4:])]
	}
	return l4
}

func (p *Packet) addrs() []byte {
	if p.V6 {
		return p.Data[8:40]
	}
	return p.Data[12:20]
}

// checksumAt is where the transport checksum sits, or -1 when the packet
// carries none this package keeps.
func (p *Packet) checksumAt() int {
	if p.Offset != 0 {
		return -1
	}
	switch p.Proto {
	case TCP:
		return p.L4 + 16
	case UDP:
		return p.L4 + 6
	case ICMPv6:
		return p.L4 + 2
	}
	return -1
}

// ChecksumOK verifies the transport checksum. A fragment passes, because
// only the whole packet can be checked.
func (p *Packet) ChecksumOK() bool {
	if p.Fragment {
		return true
	}
	l4 := p.Transport()
	switch p.Proto {
	case UDP:
		if !p.V6 && l4[6] == 0 && l4[7] == 0 {
			return true
		}
		l4 = l4[:binary.BigEndian.Uint16(l4[4:])]
	case ICMP:
		return Fold(Sum(l4, 0)) == 0xffff
	case TCP, ICMPv6:
	default:
		return true
	}
	return Fold(Sum(l4, pseudoSum(p.addrs(), p.Proto, len(l4)))) == 0xffff
}

// SetSrc rewrites the source address and fixes the checksums.
func (p *Packet) SetSrc(a netip.Addr) { p.setAddr(a, true) }

// SetDst rewrites the destination address and fixes the checksums.
func (p *Packet) SetDst(a netip.Addr) { p.setAddr(a, false) }

// SetSrcPort rewrites the source port, or the identifier of a ping, and
// fixes the checksum.
func (p *Packet) SetSrcPort(port uint16) {
	p.setPort(port, 0)
	p.SrcPort = port
}

// SetDstPort rewrites the destination port, or the identifier of a ping's
// answer, and fixes the checksum.
func (p *Packet) SetDstPort(port uint16) {
	p.setPort(port, 2)
	p.DstPort = port
}

func (p *Packet) setPort(port uint16, at int) {
	if p.Offset > 0 {
		return
	}
	l4 := p.Data[p.L4:]
	sum := p.checksumAt()
	switch p.Proto {
	case TCP, UDP:
	case ICMP, ICMPv6:
		if !isEcho(p.Proto, l4[0]) {
			return
		}
		at = 4
		if p.Offset == 0 {
			sum = p.L4 + 2
		}
	default:
		return
	}
	old := binary.BigEndian.Uint16(l4[at:])
	binary.BigEndian.PutUint16(l4[at:], port)
	if sum < 0 {
		return
	}
	c := p.Data[sum : sum+2]
	if p.Proto == UDP && c[0] == 0 && c[1] == 0 {
		return
	}
	adjust(c, uint64(^old)+uint64(port), p.Proto == UDP)
}

func (p *Packet) setAddr(a netip.Addr, src bool) {
	var field []byte
	key := &p.Dst
	if src {
		key = &p.Src
	}
	var next [16]byte
	if p.V6 {
		next = a.As16()
		field = p.Data[24:40]
		if src {
			field = p.Data[8:24]
		}
	} else {
		v4 := a.As4()
		copy(next[:], v4[:])
		field = p.Data[16:20]
		if src {
			field = p.Data[12:16]
		}
	}
	// The new sum is the old one without the old words and with the new
	// ones (RFC 1624).
	var delta uint64
	for i := 0; i < len(field); i += 2 {
		delta += uint64(^binary.BigEndian.Uint16(field[i:])) + uint64(binary.BigEndian.Uint16(next[i:]))
	}
	copy(field, next[:])
	*key = next
	if !p.V6 {
		adjust(p.Data[10:12], delta, false)
	}
	if at := p.checksumAt(); at >= 0 {
		c := p.Data[at : at+2]
		if p.Proto == UDP && c[0] == 0 && c[1] == 0 {
			return
		}
		adjust(c, delta, p.Proto == UDP)
	}
}

// adjust applies delta to a stored checksum. UDP writes zero as its
// complement, because zero means that there is none.
func adjust(c []byte, delta uint64, udp bool) {
	v := ^Fold(uint64(^binary.BigEndian.Uint16(c)) + delta)
	if udp && v == 0 {
		v = 0xffff
	}
	binary.BigEndian.PutUint16(c, v)
}

// ClampMSS lowers the maximum segment size a TCP SYN announces to mss, so
// that neither end sends segments a tunnel cannot carry whole.
func (p *Packet) ClampMSS(mss uint16) {
	if p.Proto != TCP || p.Fragment || p.Data[p.L4+13]&SYN == 0 {
		return
	}
	l4 := p.Transport()
	opts := l4[TCPLen : int(l4[12]>>4)*4]
	for i := 0; i < len(opts); {
		switch opts[i] {
		case 0:
			return
		case 1:
			i++
			continue
		}
		if i+1 >= len(opts) || opts[i+1] < 2 || i+int(opts[i+1]) > len(opts) {
			return
		}
		if opts[i] == 2 && opts[i+1] == 4 {
			old := binary.BigEndian.Uint16(opts[i+2:])
			if old <= mss {
				return
			}
			binary.BigEndian.PutUint16(opts[i+2:], mss)
			delta := uint64(^old) + uint64(mss)
			if i%2 != 0 {
				// The value straddles two words, so it counts swapped.
				delta = uint64(^old>>8|^old<<8) + uint64(mss>>8|mss<<8)
			}
			adjust(l4[16:18], delta, false)
			return
		}
		i += int(opts[i+1])
	}
}

// PutIP writes an IP header without options in front of a transport message
// of length bytes, from k.Src to k.Dst, and returns the header's size.
func PutIP(b []byte, k *Key, length int) int {
	if k.V6 {
		b[0], b[1], b[2], b[3] = 0x60, 0, 0, 0
		binary.BigEndian.PutUint16(b[4:], uint16(length))
		b[6], b[7] = k.Proto, 64
		copy(b[8:24], k.Src[:])
		copy(b[24:40], k.Dst[:])
		return IPv6Len
	}
	b[0], b[1] = 0x45, 0
	binary.BigEndian.PutUint16(b[2:], uint16(IPv4Len+length))
	b[4], b[5] = 0, 0
	b[6], b[7] = 0x40, 0 // whole packets only
	b[8], b[9] = 64, k.Proto
	b[10], b[11] = 0, 0
	copy(b[12:16], k.Src[:4])
	copy(b[16:20], k.Dst[:4])
	binary.BigEndian.PutUint16(b[10:], ^Fold(Sum(b[:IPv4Len], 0)))
	return IPv4Len
}

// IPLen is the size of the header PutIP writes for k.
func IPLen(v6 bool) int {
	if v6 {
		return IPv6Len
	}
	return IPv4Len
}

// PutChecksum writes the checksum of the transport message l4, which goes
// from k.Src to k.Dst.
func PutChecksum(l4 []byte, k *Key) {
	at := 16
	switch k.Proto {
	case UDP:
		at = 6
	case ICMP, ICMPv6:
		at = 2
	}
	l4[at], l4[at+1] = 0, 0
	var sum uint64
	if k.Proto != ICMP {
		n := 4
		if k.V6 {
			n = 16
		}
		sum = Sum(k.Src[:n], uint64(k.Proto)+uint64(len(l4)))
		sum = Sum(k.Dst[:n], uint64(Fold(sum)))
		sum = uint64(Fold(sum))
	}
	v := ^Fold(Sum(l4, sum))
	if k.Proto == UDP && v == 0 {
		v = 0xffff
	}
	binary.BigEndian.PutUint16(l4[at:], v)
}

// AppendUDP appends a UDP datagram from k.Src to k.Dst.
func AppendUDP(b []byte, k *Key, payload []byte) []byte {
	ip := IPLen(k.V6)
	at := len(b)
	b = append(b, make([]byte, ip+UDPLen)...)
	b = append(b, payload...)
	pkt := b[at:]
	PutIP(pkt, k, UDPLen+len(payload))
	l4 := pkt[ip:]
	binary.BigEndian.PutUint16(l4, k.SrcPort)
	binary.BigEndian.PutUint16(l4[2:], k.DstPort)
	binary.BigEndian.PutUint16(l4[4:], uint16(len(l4)))
	PutChecksum(l4, k)
	return b
}
