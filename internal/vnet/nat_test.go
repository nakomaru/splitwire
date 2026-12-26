package vnet

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"splitwire/internal/link"
	"splitwire/internal/packet"
	"splitwire/internal/route"
)

// devices finds a network's computers by their addresses.
type devices struct{}

func (devices) Find(_ uint8, src, _ netip.AddrPort) (route.App, bool) {
	return route.App{Paths: []string{src.Addr().String()}}, true
}

// lan collects what the engine sends to the computers of a network.
type lan struct {
	link.Device
	mu sync.Mutex
	in chan []byte
}

func (l *lan) next(t *testing.T, want uint8) *packet.Packet {
	t.Helper()
	for {
		select {
		case b := <-l.in:
			p := new(packet.Packet)
			if err := p.Parse(b); err != nil {
				t.Fatal(err)
			}
			if !p.ChecksumOK() {
				t.Errorf("a packet for %s has a wrong checksum", p.DstAddr())
			}
			if p.Proto == want {
				return p
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no answer")
		}
	}
}

func newLAN(t *testing.T, policy route.Policy) (*Engine, *lan) {
	inside, outside := link.Pipe(1500)
	l := &lan{Device: outside, in: make(chan []byte, 1024)}
	go func() {
		for outside.Read(func(pkts [][]byte) {
			for _, b := range pkts {
				l.in <- bytes.Clone(b)
			}
		}) == nil {
		}
	}()
	e := New(Config{Device: inside, Addr4: home4, Direct: newStreams("direct"), Apps: devices{}, Logf: t.Logf, Forward: true})
	t.Cleanup(e.Close)
	e.SetPolicy(policy)
	return e, l
}

func from(name, addr string) route.Tunnel { return include(name, addr) }

// TestForwardUDP has computers of a network use the same port.
func TestForwardUDP(t *testing.T) {
	e, l := newLAN(t, route.Policy{Tunnels: []route.Tunnel{from("wg", "192.168.1.*"), from("vless", "192.168.2.2")}})
	near, _ := newWireGuard(t, "wg", netip.MustParseAddr("10.5.0.2"))
	e.AddPackets("wg", near)
	e.AddStreams("vless", newStreams("vless"))
	ask := func(src, dst, what string) (name, port string) {
		t.Helper()
		k := packet.NewKey(packet.UDP, netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst))
		l.Write(packet.AppendUDP(nil, &k, []byte(what)))
		p := l.next(t, packet.UDP)
		if p.Key != k.Reverse() {
			t.Fatalf("the answer to %s from %s is for %s", src, p.SrcAddr(), p.DstAddr())
		}
		f := strings.Fields(string(p.Payload()))
		if len(f) != 3 || f[2] != what {
			t.Fatalf("%s got %q", src, p.Payload())
		}
		return f[0], f[1]
	}
	name, a := ask("192.168.1.10:5000", "1.1.1.1:7", "a")
	_, b := ask("192.168.1.11:5000", "1.1.1.1:7", "b")
	if name != "wg" || a != "10.5.0.2:5000" || a == b {
		t.Errorf("two computers have %s and %s in %s", a, b, name)
	}
	// Another destination sees the same port.
	if _, c := ask("192.168.1.11:5000", "9.9.9.9:7", "c"); c != b {
		t.Errorf("one socket has %s and %s", b, c)
	}
	if name, _ := ask("192.168.2.2:5000", "1.1.1.1:7", "d"); name != "vless" {
		t.Errorf("a computer of vless went through %s", name)
	}
	if name, _ := ask("192.168.2.3:5000", "1.1.1.1:7", "e"); name != "direct" {
		t.Errorf("a computer of no tunnel went through %s", name)
	}
	if e.Remove("wg"); len(e.nat.inner) != 0 || len(e.nat.outer) != 0 {
		t.Errorf("%d ports outlive their tunnel", len(e.nat.outer))
	}
}

// TestForwardTCP opens many connections from computers with the same ports.
func TestForwardTCP(t *testing.T) {
	e, l := newLAN(t, route.Policy{Tunnels: []route.Tunnel{{Name: "wg", Ranges: everything}}})
	near, _ := newWireGuard(t, "wg", netip.MustParseAddr("10.5.0.2"))
	e.AddPackets("wg", near)
	c := NewClient(&adapter{Device: l.Device})
	go func() {
		var p packet.Packet
		for b := range l.in {
			if p.Parse(b) == nil {
				c.tcp.Input(&p)
				c.tcp.Flush()
			}
		}
	}()
	sent := bytes.Repeat([]byte("splitwire"), 30000)
	var wait sync.WaitGroup
	for i := range 20 {
		wait.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			src := netip.MustParseAddrPort(fmt.Sprintf("192.168.1.%d:40000", i+10))
			conn, err := c.tcp.Dial(ctx, src, netip.MustParseAddrPort("1.1.1.1:443"))
			if err != nil {
				t.Errorf("%s: %v", src, err)
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			go conn.Write(sent)
			got := make([]byte, 3+len(sent))
			if _, err := io.ReadFull(conn, got); err != nil || string(got[:3]) != "wg\n" || !bytes.Equal(got[3:], sent) {
				t.Errorf("%s: %v", src, err)
			}
		})
	}
	wait.Wait()
}

// TestForwardICMP pings, and has errors and fragments find their way back.
func TestForwardICMP(t *testing.T) {
	e, l := newLAN(t, route.Policy{Tunnels: []route.Tunnel{{Name: "wg", Ranges: everything}}})
	near, w := newWireGuard(t, "wg", netip.MustParseAddr("10.5.0.2"))
	e.AddPackets("wg", near)
	ping := func(src string, id uint16) []byte {
		k := packet.NewKey(packet.ICMP, netip.AddrPortFrom(netip.MustParseAddr(src), 0), netip.MustParseAddrPort("1.1.1.1:0"))
		b := make([]byte, 20+8+16)
		packet.PutIP(b, &k, 24)
		b[20] = 8
		binary.BigEndian.PutUint16(b[24:], id)
		packet.PutChecksum(b[20:], &k)
		return b
	}
	for _, src := range []string{"192.168.1.10", "192.168.1.11"} {
		l.Write(ping(src, 77))
		if p := l.next(t, packet.ICMP); p.DstAddr().Addr().String() != src || p.DstPort != 77 || p.Transport()[0] != 0 {
			t.Errorf("%s: the answer is for %s", src, p.DstAddr())
		}
	}

	// The far end sends what it gets back as an error about it, and then
	// an answer in fragments.
	big := bytes.Repeat([]byte("x"), 4000)
	far := w.t
	far.Receive(func(pkts [][]byte) {
		var p packet.Packet
		for _, b := range pkts {
			if p.Parse(b) != nil || p.Proto != packet.UDP {
				continue
			}
			far.Send([][]byte{packet.AppendError(nil, &p, packet.PortUnreachable, 0)})
			k := p.Key.Reverse()
			var q packet.Packet
			whole := packet.AppendUDP(nil, &k, big)
			q.Parse(whole)
			q.Split(1000, true, func(b []byte) { far.Send([][]byte{bytes.Clone(b)}) })
		}
	})
	for _, src := range []string{"192.168.1.10:6000", "192.168.1.11:6000"} {
		k := packet.NewKey(packet.UDP, netip.MustParseAddrPort(src), netip.MustParseAddrPort("1.1.1.1:7"))
		l.Write(packet.AppendUDP(nil, &k, []byte("hello")))
		p := l.next(t, packet.ICMP)
		q, ok := p.Quoted()
		if !ok || p.DstAddr().Addr() != k.SrcAddr().Addr() || q.Key != k {
			t.Errorf("%s: an error for %s about %+v", src, p.DstAddr(), q)
		}
		var r packet.Reassembler
		var whole packet.Packet
		for whole.Data == nil {
			if b := r.Add(l.next(t, packet.UDP), time.Now()); b != nil {
				whole.Parse(b)
			}
		}
		if whole.Key != k.Reverse() || !bytes.Equal(whole.Payload(), big) || !whole.ChecksumOK() {
			t.Errorf("%s: %d bytes for %s", src, len(whole.Payload()), whole.DstAddr())
		}
	}
}
