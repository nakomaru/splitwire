package packet

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

// plainSum is RFC 1071 as written, the reference for Sum.
func plainSum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

func TestSum(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for n := range 300 {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
			if n%3 == 0 {
				b[i] = 0xff
			}
		}
		if got, want := Fold(Sum(b, 0)), plainSum(b); got != want {
			t.Fatalf("%d bytes: %#x, want %#x", n, got, want)
		}
		if n%2 == 0 {
			cut := r.IntN(n/2+1) * 2
			if got, want := Fold(Sum(b[cut:], Sum(b[:cut], 0))), plainSum(b); got != want {
				t.Fatalf("%d bytes in two at %d: %#x, want %#x", n, cut, got, want)
			}
		}
	}
}

var pairs = []struct{ src, dst, other string }{
	{"10.8.0.2:4000", "203.0.113.7:443", "192.0.2.200"},
	{"[fd00::2]:4000", "[2001:db8::7]:443", "2001:db8:ffff::1234"},
}

func udp(src, dst string, payload []byte) []byte {
	k := NewKey(UDP, netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst))
	return AppendUDP(nil, &k, payload)
}

// syn builds a SYN whose MSS option starts at offset pad of the options.
func syn(src, dst string, mss uint16, pad int) []byte {
	k := NewKey(TCP, netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst))
	opts := make([]byte, 0, 8)
	for range pad {
		opts = append(opts, 1)
	}
	opts = append(opts, 2, 4, byte(mss>>8), byte(mss))
	for len(opts)%4 != 0 {
		opts = append(opts, 0)
	}
	ip := IPLen(k.V6)
	b := make([]byte, ip+TCPLen+len(opts))
	PutIP(b, &k, TCPLen+len(opts))
	l4 := b[ip:]
	binary.BigEndian.PutUint16(l4, k.SrcPort)
	binary.BigEndian.PutUint16(l4[2:], k.DstPort)
	l4[12], l4[13] = byte((TCPLen+len(opts))/4)<<4, SYN
	copy(l4[TCPLen:], opts)
	PutChecksum(l4, &k)
	return b
}

func parse(t *testing.T, b []byte) *Packet {
	t.Helper()
	var p Packet
	if err := p.Parse(b); err != nil {
		t.Fatal(err)
	}
	return &p
}

func checked(t *testing.T, p *Packet) {
	t.Helper()
	if !p.ChecksumOK() {
		t.Fatal("bad transport checksum")
	}
	if !p.V6 && Fold(Sum(p.Data[:p.L4], 0)) != 0xffff {
		t.Fatal("bad IPv4 header checksum")
	}
}

func TestRewrite(t *testing.T) {
	for _, c := range pairs {
		for _, b := range [][]byte{udp(c.src, c.dst, []byte("hello")), udp(c.src, c.dst, nil), syn(c.src, c.dst, 1460, 0)} {
			p := parse(t, b)
			checked(t, p)
			if p.SrcAddr().String() != c.src || p.DstAddr().String() != c.dst {
				t.Fatalf("parsed %s to %s", p.SrcAddr(), p.DstAddr())
			}
			other := netip.MustParseAddr(c.other)
			p.SetSrc(other)
			checked(t, p)
			p.SetDst(other)
			checked(t, p)
			q := parse(t, p.Data)
			if q.Key != p.Key || q.SrcAddr().Addr() != other || q.DstAddr().Addr() != other {
				t.Fatalf("rewrote to %s and %s", q.SrcAddr(), q.DstAddr())
			}
			p.SetSrcPort(1)
			checked(t, p)
			p.SetDstPort(65535)
			checked(t, p)
			if q := parse(t, p.Data); q.Key != p.Key || q.SrcPort != 1 || q.DstPort != 65535 {
				t.Fatalf("rewrote ports to %d and %d", q.SrcPort, q.DstPort)
			}
		}
	}
}

func TestClampMSS(t *testing.T) {
	for _, c := range pairs {
		for pad := range 4 {
			p := parse(t, syn(c.src, c.dst, 1460, pad))
			p.ClampMSS(1380)
			checked(t, p)
			if got := binary.BigEndian.Uint16(p.Transport()[TCPLen+pad+2:]); got != 1380 {
				t.Fatalf("pad %d: MSS %d", pad, got)
			}
			p.ClampMSS(1400)
			if got := binary.BigEndian.Uint16(p.Transport()[TCPLen+pad+2:]); got != 1380 {
				t.Fatalf("pad %d: raised the MSS to %d", pad, got)
			}
		}
	}
}

// pieces cuts a UDP packet into fragments of size bytes of transport.
func pieces(p *Packet, size int) [][]byte {
	var out [][]byte
	l4 := p.Transport()
	for at := 0; at < len(l4); at += size {
		end := min(at+size, len(l4))
		more := end < len(l4)
		k := p.Key
		if p.V6 {
			k.Proto = 44
			b := make([]byte, IPv6Len+8, IPv6Len+8+size)
			PutIP(b, &k, 8+end-at)
			b[IPv6Len] = UDP
			f := uint16(at)
			if more {
				f |= 1
			}
			binary.BigEndian.PutUint16(b[IPv6Len+2:], f)
			b[IPv6Len+7] = 9
			out = append(out, append(b, l4[at:end]...))
			continue
		}
		b := make([]byte, IPv4Len, IPv4Len+size)
		PutIP(b, &k, end-at)
		f := uint16(at / 8)
		if more {
			f |= 0x2000
		}
		b[5] = 9
		binary.BigEndian.PutUint16(b[6:], f)
		out = append(out, append(b, l4[at:end]...))
	}
	return out
}

func TestReassemble(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 300)
	for _, c := range pairs {
		whole := parse(t, udp(c.src, c.dst, payload))
		for _, order := range [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 0, 3, 1}} {
			var r Reassembler
			parts := pieces(whole, 1280)
			if len(parts) != 4 {
				t.Fatalf("%d fragments", len(parts))
			}
			var out []byte
			for n, i := range order {
				got := r.Add(parse(t, parts[i]), time.Unix(0, 0))
				if (got != nil) != (n == 3) {
					t.Fatalf("order %v: whole after %d fragments", order, n+1)
				}
				out = got
			}
			p := parse(t, out)
			checked(t, p)
			if p.Key != whole.Key || !bytes.Equal(p.Payload(), payload) {
				t.Fatal("the packet changed")
			}
		}
		var r Reassembler
		parts := pieces(whole, 1280)
		r.Add(parse(t, parts[0]), time.Unix(0, 0))
		r.Add(parse(t, parts[0]), time.Unix(0, 0))
		if len(r.pending) != 0 {
			t.Fatal("kept a packet with overlapping fragments")
		}
	}
}

func TestErrors(t *testing.T) {
	for _, c := range pairs {
		p := parse(t, udp(c.src, c.dst, make([]byte, 2000)))
		for why := Unreachable; why <= TooBig; why++ {
			e := parse(t, AppendError(nil, p, why, 1400))
			checked(t, e)
			if e.DstAddr().Addr() != p.SrcAddr().Addr() {
				t.Fatalf("the error goes to %s", e.DstAddr().Addr())
			}
			if again := AppendError(nil, e, why, 0); again != nil {
				t.Fatal("answered an error with an error")
			}
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, c := range pairs {
		f.Add(udp(c.src, c.dst, []byte("hello")))
		f.Add(syn(c.src, c.dst, 1460, 1))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var p Packet
		if p.Parse(b) != nil {
			return
		}
		p.ChecksumOK()
		p.Payload()
		p.ClampMSS(1000)
		a := netip.IPv4Unspecified()
		if p.V6 {
			a = netip.IPv6Unspecified()
		}
		p.SetSrc(a)
		p.SetDst(a)
		AppendError(nil, &p, TooBig, 1280)
		AppendEcho(nil, &p)
		var r Reassembler
		if p.Fragment {
			r.Add(&p, time.Unix(0, 0))
		}
	})
}

func BenchmarkSum(b *testing.B) {
	buf := make([]byte, 1400)
	b.SetBytes(int64(len(buf)))
	for b.Loop() {
		Sum(buf, 0)
	}
}

func BenchmarkRewrite(b *testing.B) {
	pkt := udp(pairs[0].src, pairs[0].dst, make([]byte, 1300))
	a := netip.MustParseAddr(pairs[0].other)
	b.SetBytes(int64(len(pkt)))
	for b.Loop() {
		var p Packet
		if p.Parse(pkt) != nil {
			b.Fatal()
		}
		p.SetSrc(a)
	}
}
