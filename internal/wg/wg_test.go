package wg

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"splitwire/internal/packet"
	"splitwire/internal/udpio"
)

var (
	addrA = netip.MustParseAddr("10.0.0.1")
	addrB = netip.MustParseAddr("10.0.0.2")
)

func onLoopback(v6 bool, port uint16) (*udpio.Conn, error) {
	if v6 {
		return udpio.ListenOn("udp6", netip.AddrPortFrom(netip.IPv6Loopback(), port), nil)
	}
	return udpio.ListenOn("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port), nil)
}

// datagram is an IP packet that carries n and size-dependent bytes.
func datagram(from, to netip.Addr, n uint64, size int) []byte {
	b := make([]byte, 8+size)
	binary.BigEndian.PutUint64(b, n)
	for i := range size {
		b[8+i] = byte(n) + byte(i)
	}
	k := packet.NewKey(packet.UDP, netip.AddrPortFrom(from, 1), netip.AddrPortFrom(to, 2))
	return packet.AppendUDP(nil, &k, b)
}

// sink collects the packets a device delivers.
type sink struct {
	t    testing.TB
	pkts chan []byte
}

func newSink(t testing.TB) *sink { return &sink{t, make(chan []byte, 1<<14)} }

func (s *sink) deliver(pkts [][]byte) {
	for _, p := range pkts {
		s.pkts <- bytes.Clone(p)
	}
}

func (s *sink) want(want []byte) {
	s.t.Helper()
	select {
	case got := <-s.pkts:
		if !bytes.Equal(got, want) {
			s.t.Fatalf("got a packet of %d bytes, want one of %d", len(got), len(want))
		}
	case <-time.After(15 * time.Second):
		s.t.Fatal("no packet")
	}
}

func start(t testing.TB, private Key, to *sink, d Disguise, peer PeerConfig) *Device {
	t.Helper()
	cfg := Config{PrivateKey: private, Peers: []PeerConfig{peer}, Listen: onLoopback, Disguise: d, Logf: t.Logf}
	if to != nil {
		cfg.Deliver = to.deliver
	} else {
		cfg.Deliver = func([][]byte) {}
	}
	dev, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	return dev
}

func only(a netip.Addr) []netip.Prefix { return []netip.Prefix{netip.PrefixFrom(a, a.BitLen())} }

func loopback(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
}

// twoOurs joins two devices of this package. Only a knows where b is.
func twoOurs(t testing.TB, disguise Disguise) (a, b *Device, fromA, fromB *sink) {
	ka, kb, psk := NewPrivateKey(), NewPrivateKey(), NewPrivateKey()
	fromA, fromB = newSink(t), newSink(t)
	b = start(t, kb, fromA, disguise, PeerConfig{PublicKey: ka.Public(), PresharedKey: psk, AllowedIPs: only(addrA)})
	a = start(t, ka, fromB, disguise, PeerConfig{PublicKey: kb.Public(), PresharedKey: psk, AllowedIPs: only(addrB), Endpoint: loopback(b.Port())})
	return a, b, fromA, fromB
}

func exchange(t *testing.T, a, b *Device, fromA, fromB *sink) {
	t.Helper()
	for i := range uint64(200) {
		p := datagram(addrA, addrB, i, rand.IntN(1390-36+1))
		a.Send([][]byte{p})
		fromA.want(p)
		q := datagram(addrB, addrA, i, rand.IntN(1390-36+1))
		b.Send([][]byte{q})
		fromB.want(q)
	}
	// Runs of mixed sizes keep their order.
	var run [][]byte
	for i := range uint64(500) {
		run = append(run, datagram(addrA, addrB, i, 1300-int(i%7)*(int(i)%3)))
	}
	a.Send(run)
	for _, p := range run {
		fromA.want(p)
	}
}

func TestOurs(t *testing.T) {
	a, b, fromA, fromB := twoOurs(t, Disguise{})
	exchange(t, a, b, fromA, fromB)
	s := a.Peers()[0].Status()
	if s.LastHandshake.IsZero() || s.Rx == 0 || s.Tx == 0 {
		t.Fatalf("status %+v", s)
	}
}

func TestDisguised(t *testing.T) {
	var seen atomic.Int32
	a, b, fromA, fromB := twoOurs(t, Disguise{
		Junk: 5, JunkMin: 40, JunkMax: 90,
		Padding: [4]int{15, 40, 7, 12},
		Types:   [4]Range{{100, 200}, {300, 400}, {500, 600}, {1 << 30, 1<<31 + 5}},
		Decoys:  []Decoy{func() []byte { seen.Add(1); return []byte("decoy") }},
	})
	exchange(t, a, b, fromA, fromB)
	if seen.Load() == 0 {
		t.Fatal("no decoys")
	}
}

// A packet from an address the peer does not own is dropped, and so is one
// that no peer takes.
func TestAllowedIPs(t *testing.T) {
	a, _, fromA, _ := twoOurs(t, Disguise{})
	stranger := netip.MustParseAddr("10.9.9.9")
	good := datagram(addrA, addrB, 1, 10)
	a.Send([][]byte{datagram(stranger, addrB, 1, 10), datagram(addrA, stranger, 1, 10), good})
	fromA.want(good)
}

// Sessions are replaced under load without losing a packet.
func TestRekey(t *testing.T) {
	a, b, fromA, fromB := twoOurs(t, Disguise{})
	exchange(t, a, b, fromA, fromB)
	p := a.Peers()[0]
	for range 3 {
		time.Sleep(3 * minInitiationGap)
		p.mu.Lock()
		old := p.current
		old.created = old.created.Add(-rekeyAfter - time.Second)
		p.lastShake = time.Time{}
		p.mu.Unlock()
		for i := range uint64(300) {
			pkt := datagram(addrA, addrB, i, 100)
			a.Send([][]byte{pkt})
			fromA.want(pkt)
		}
		p.mu.Lock()
		renewed := p.current != old
		p.mu.Unlock()
		if !renewed {
			t.Fatal("the session was not replaced")
		}
	}
	exchange(t, a, b, fromA, fromB)
}

// A session past its time takes nothing in, even while the other end goes
// on with it.
func TestOldSession(t *testing.T) {
	a, b, fromA, fromB := twoOurs(t, Disguise{})
	exchange(t, a, b, fromA, fromB)
	p := b.Peers()[0]
	p.mu.Lock()
	for _, k := range []*keypair{p.current, p.previous, p.next} {
		if k != nil {
			k.created = k.created.Add(-rejectAfter)
		}
	}
	p.mu.Unlock()
	late := datagram(addrA, addrB, 1, 10)
	a.Send([][]byte{late})
	select {
	case got := <-fromA.pkts:
		t.Errorf("an expired session delivered %d bytes", len(got))
	case <-time.After(300 * time.Millisecond):
	}
}

func TestReplay(t *testing.T) {
	var r replay
	seen := make(map[uint64]bool)
	rng := rand.New(rand.NewPCG(1, 2))
	at := uint64(0)
	for range 100000 {
		at += uint64(rng.IntN(3))
		if rng.IntN(5000) == 0 {
			at += 20000
		}
		n := at - min(at, uint64(rng.IntN(9000)))
		want := !seen[n] && n+replayWindow >= r.last
		if got := r.accept(n); got != want {
			t.Fatalf("counter %d after %d: %t, want %t", n, r.last, got, want)
		}
		seen[n] = true
	}
}

// loopbackBind is wireguard-go's way to the network, on the loopback
// address alone. Its own bind listens on every interface, and Windows
// Firewall asks about each test binary that does.
type loopbackBind struct {
	mu sync.Mutex
	c  *udpio.Conn
}

func (b *loopbackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	c, err := onLoopback(false, port)
	if err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	b.c = c
	b.mu.Unlock()
	// One read may bring a run of datagrams, which go out one at a time.
	var run []byte
	var size int
	var src netip.AddrPort
	buf := make([]byte, udpio.BufferSize)
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if len(run) == 0 {
			n, s, from, err := c.Receive(buf)
			if err != nil {
				return 0, err
			}
			run, size, src = buf[:n], s, from
		}
		n := copy(packets[0], run[:min(size, len(run))])
		run = run[n:]
		sizes[0], eps[0] = n, &conn.StdNetEndpoint{AddrPort: src}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, c.LocalAddr().Port(), nil
}

func (b *loopbackBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return nil
	}
	c := b.c
	b.c = nil
	return c.Close()
}

func (b *loopbackBind) Send(packets [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.c
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	for _, p := range packets {
		if err := c.Send(p, len(p), ep.(*conn.StdNetEndpoint).AddrPort); err != nil {
			return err
		}
	}
	return nil
}

func (b *loopbackBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: a}, err
}

func (b *loopbackBind) SetMark(uint32) error { return nil }
func (b *loopbackBind) BatchSize() int       { return 1 }

// reference runs wireguard-go with one peer.
func reference(t testing.TB, private, psk Key, peer Key, allowed netip.Addr, endpoint string) (*tuntest.ChannelTUN, uint16) {
	t.Helper()
	tun := tuntest.NewChannelTUN()
	dev := device.NewDevice(tun.TUN(), new(loopbackBind), device.NewLogger(device.LogLevelError, "wireguard-go "))
	t.Cleanup(dev.Close)
	free, err := onLoopback(false, 0)
	if err != nil {
		t.Fatal(err)
	}
	port := free.LocalAddr().Port()
	free.Close()
	conf := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\npreshared_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(private[:]), port, hex.EncodeToString(peer[:]), hex.EncodeToString(psk[:]), allowed)
	if endpoint != "" {
		conf += "endpoint=" + endpoint + "\n"
	}
	if err := dev.IpcSet(conf); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return tun, port
}

// This package and wireguard-go understand each other, whichever of them
// starts the handshake.
func TestAgainstWireGuardGo(t *testing.T) {
	for _, weStart := range []bool{true, false} {
		t.Run(fmt.Sprintf("we start %t", weStart), func(t *testing.T) {
			ours, theirs, psk := NewPrivateKey(), NewPrivateKey(), NewPrivateKey()
			got := newSink(t)
			peer := PeerConfig{PublicKey: theirs.Public(), PresharedKey: psk, AllowedIPs: only(addrB)}
			var us *Device
			var them *tuntest.ChannelTUN
			if weStart {
				var port uint16
				them, port = reference(t, theirs, psk, ours.Public(), addrA, "")
				peer.Endpoint = loopback(port)
				us = start(t, ours, got, Disguise{}, peer)
			} else {
				us = start(t, ours, got, Disguise{}, peer)
				them, _ = reference(t, theirs, psk, ours.Public(), addrA, loopback(us.Port()).String())
			}
			toUs := func(i uint64) {
				p := datagram(addrB, addrA, i, int(i*7%1300))
				them.Outbound <- p
				got.want(p)
			}
			toThem := func(i uint64) {
				p := datagram(addrA, addrB, i, int(i*11%1300))
				us.Send([][]byte{p})
				select {
				case q := <-them.Inbound:
					if !bytes.Equal(p, q) {
						t.Fatal("the packet changed")
					}
				case <-time.After(15 * time.Second):
					t.Fatal("no packet")
				}
			}
			for i := range uint64(500) {
				if weStart {
					toThem(i)
					toUs(i)
				} else {
					toUs(i)
					toThem(i)
				}
			}
		})
	}
}

// flood sends packets of 1400 bytes as fast as the far end takes them.
func flood(b *testing.B, send func([][]byte), arrived *atomic.Int64) {
	var run [][]byte
	for i := range uint64(64) {
		run = append(run, datagram(addrA, addrB, i, 1400-36))
	}
	size := int64(len(run[0]) * len(run))
	b.SetBytes(size)
	sent := int64(0)
	for b.Loop() {
		for sent-arrived.Load() > 1200 {
			time.Sleep(5 * time.Microsecond)
			if b.Elapsed() > 20*time.Second {
				b.Fatal("packets went missing")
			}
		}
		send(run)
		sent += int64(len(run))
	}
	b.ReportMetric(float64(sent*int64(len(run[0])))*8/b.Elapsed().Seconds()/1e9, "Gbit/s")
}

func BenchmarkOurs(b *testing.B) {
	ka, kb := NewPrivateKey(), NewPrivateKey()
	var arrived atomic.Int64
	far, err := New(Config{PrivateKey: kb, Listen: onLoopback, Deliver: func(p [][]byte) { arrived.Add(int64(len(p))) },
		Peers: []PeerConfig{{PublicKey: ka.Public(), AllowedIPs: only(addrA)}}})
	if err != nil {
		b.Fatal(err)
	}
	defer far.Close()
	near := start(b, ka, nil, Disguise{}, PeerConfig{PublicKey: kb.Public(), AllowedIPs: only(addrB), Endpoint: loopback(far.Port())})
	near.Send([][]byte{datagram(addrA, addrB, 0, 10)})
	for arrived.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	arrived.Store(0)
	flood(b, near.Send, &arrived)
}

// BenchmarkWireGuardGo is the same path through wireguard-go, whose test
// adapter passes one packet at a time.
func BenchmarkWireGuardGo(b *testing.B) {
	ka, kb := NewPrivateKey(), NewPrivateKey()
	far, port := reference(b, kb, Key{}, ka.Public(), addrA, "")
	near, _ := reference(b, ka, Key{}, kb.Public(), addrB, loopback(port).String())
	var arrived atomic.Int64
	go func() {
		for range far.Inbound {
			arrived.Add(1)
		}
	}()
	near.Outbound <- datagram(addrA, addrB, 0, 10)
	for arrived.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	arrived.Store(0)
	flood(b, func(run [][]byte) {
		for _, p := range run {
			near.Outbound <- p
		}
	}, &arrived)
}

func TestDisguiseSettings(t *testing.T) {
	var d Disguise
	for k, v := range map[string]string{"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "15", "S4": "12", "H1": "100-2000", "H4": "4294967295"} {
		if err := d.Set(k, v); err != nil {
			t.Error(err)
		}
	}
	if d.Junk != 4 || d.Padding != [4]int{15, 0, 0, 12} || d.Types[0] != (Range{100, 2000}) || d.Check() != nil {
		t.Errorf("%+v, %v", d, d.Check())
	}
	for k, v := range map[string]string{"Jc": "-1", "S5": "1", "H1": "5-2", "H2": "x", "S1": "70000"} {
		if d.Set(k, v) == nil {
			t.Errorf("%s = %s was taken", k, v)
		}
	}
	d.Types[1] = Range{1500, 1600}
	if d.Check() == nil {
		t.Error("overlapping types were taken")
	}
}
