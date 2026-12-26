package tcp

import (
	"encoding/binary"

	"splitwire/internal/packet"
)

// Sequence numbers wrap, so they compare by their distance.
func before(a, b uint32) bool { return int32(a-b) < 0 }
func upTo(a, b uint32) bool   { return int32(a-b) <= 0 }

func maxSeq(a, b uint32) uint32 {
	if before(a, b) {
		return b
	}
	return a
}

type header struct {
	seq, ack uint32
	wnd      uint16
	flags    uint8
	opts     []byte
}

func parseHeader(l4 []byte) header {
	return header{
		seq:   binary.BigEndian.Uint32(l4[4:]),
		ack:   binary.BigEndian.Uint32(l4[8:]),
		flags: l4[13],
		wnd:   binary.BigEndian.Uint16(l4[14:]),
		opts:  l4[packet.TCPLen : int(l4[12]>>4)*4],
	}
}

// eachOption calls f with each option's kind and data.
func eachOption(opts []byte, f func(kind byte, data []byte)) {
	for len(opts) > 0 {
		switch opts[0] {
		case 0:
			return
		case 1:
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 || opts[1] < 2 || int(opts[1]) > len(opts) {
			return
		}
		f(opts[0], opts[2:opts[1]])
		opts = opts[opts[1]:]
	}
}

// Option kinds.
const (
	optMSS      = 2
	optScale    = 3
	optSACKOK   = 4
	optSACK     = 5
	maxSACKs    = 3
	windowScale = 8
)

// putHeader writes the IP and TCP headers of a segment that carries opts
// and n bytes of payload, all but the checksum, and returns their size.
func putHeader(b []byte, k *packet.Key, seq, ack uint32, flags uint8, wnd uint16, opts []byte, n int) int {
	hl := packet.TCPLen + len(opts)
	ip := packet.PutIP(b, k, hl+n)
	l4 := b[ip:]
	binary.BigEndian.PutUint16(l4, k.SrcPort)
	binary.BigEndian.PutUint16(l4[2:], k.DstPort)
	binary.BigEndian.PutUint32(l4[4:], seq)
	binary.BigEndian.PutUint32(l4[8:], ack)
	l4[12], l4[13] = byte(hl/4)<<4, flags
	binary.BigEndian.PutUint16(l4[14:], wnd)
	l4[18], l4[19] = 0, 0
	copy(l4[packet.TCPLen:], opts)
	return ip + hl
}

func appendSegment(b []byte, k *packet.Key, seq, ack uint32, flags uint8, wnd uint16, opts []byte) []byte {
	at := len(b)
	ip := packet.IPLen(k.V6)
	b = append(b, make([]byte, ip+packet.TCPLen+len(opts))...)
	putHeader(b[at:], k, seq, ack, flags, wnd, opts, 0)
	packet.PutChecksum(b[at+ip:], k)
	return b
}
