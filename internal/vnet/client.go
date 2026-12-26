package vnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"splitwire/internal/packet"
	"splitwire/internal/tcp"
	"splitwire/internal/tunnel"
)

// The local ports a Client uses. They lie below the ones systems give to
// apps, which keep their ports inside a tunnel.
const (
	firstOwnPort = 20000
	lastOwnPort  = 32000
)

// Client opens SplitWire's own connections through a tunnel that carries
// packets, so that it serves as a tunnel.Streams.
type Client struct {
	t    tunnel.Packets
	tcp  *tcp.Stack
	next atomic.Uint32

	mu  sync.RWMutex
	udp map[netip.AddrPort]*clientUDP
}

// NewClient returns a client whose packets leave through t. It receives
// only what Input gets.
func NewClient(t tunnel.Packets) *Client {
	c := &Client{t: t, udp: make(map[netip.AddrPort]*clientUDP)}
	c.next.Store(uint32(time.Now().UnixNano()))
	c.tcp = tcp.New(tcp.Config{MTU: t.MTU(), Send: func(b []byte) { t.Send([][]byte{b}) }})
	return c
}

// Attach makes c the only receiver of its tunnel.
func (c *Client) Attach() {
	c.t.Receive(func(pkts [][]byte) {
		var p packet.Packet
		for _, b := range pkts {
			if p.Parse(b) == nil {
				c.Input(&p)
			}
		}
		c.tcp.Flush()
	})
}

// Input takes a packet that came out of the tunnel, and reports whether it
// belongs to one of the client's connections.
func (c *Client) Input(p *packet.Packet) bool {
	if p.DstPort < firstOwnPort || p.DstPort >= lastOwnPort || p.Fragment {
		return false
	}
	switch p.Proto {
	case packet.TCP:
		return c.tcp.Input(p)
	case packet.UDP:
		c.mu.RLock()
		u := c.udp[p.DstAddr()]
		c.mu.RUnlock()
		if u == nil {
			return false
		}
		if p.ChecksumOK() {
			select {
			case u.in <- datagram{p.SrcAddr(), append([]byte(nil), p.Payload()...)}:
			default:
			}
		}
		return true
	}
	return false
}

func (c *Client) port() uint16 {
	return uint16(firstOwnPort + c.next.Add(1)%(lastOwnPort-firstOwnPort))
}

var errNoFamily = errors.New("the tunnel does not carry this address family")

// DialTCP implements tunnel.Streams.
func (c *Client) DialTCP(ctx context.Context, t tunnel.Target) (net.Conn, error) {
	local := c.t.Addr(t.Addr.Addr().Is6())
	if !local.IsValid() {
		return nil, errNoFamily
	}
	return c.tcp.Dial(ctx, netip.AddrPortFrom(local, c.port()), t.Addr)
}

// OpenUDP implements tunnel.Streams.
func (c *Client) OpenUDP(_ context.Context, first tunnel.Target) (tunnel.UDP, error) {
	local := c.t.Addr(first.Addr.Addr().Is6())
	if !local.IsValid() {
		return nil, errNoFamily
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for range 100 {
		a := netip.AddrPortFrom(local, c.port())
		if c.udp[a] != nil {
			continue
		}
		u := &clientUDP{c: c, local: a, in: make(chan datagram, 256), done: make(chan struct{})}
		u.deadline.Store(new(time.Time))
		c.udp[a] = u
		return u, nil
	}
	return nil, errors.New("no free port in the tunnel")
}

// Close ends the client's connections, not its tunnel.
func (c *Client) Close() error {
	c.tcp.Close()
	c.mu.Lock()
	all := c.udp
	c.udp = make(map[netip.AddrPort]*clientUDP)
	c.mu.Unlock()
	for _, u := range all {
		u.Close()
	}
	return nil
}

type datagram struct {
	from netip.AddrPort
	b    []byte
}

type clientUDP struct {
	c        *Client
	local    netip.AddrPort
	in       chan datagram
	done     chan struct{}
	once     sync.Once
	deadline atomic.Pointer[time.Time]
}

func (u *clientUDP) WriteTo(b []byte, to tunnel.Target) error {
	k := packet.NewKey(packet.UDP, u.local, to.Addr)
	if packet.IPLen(k.V6)+packet.UDPLen+len(b) > u.c.t.MTU() {
		return errors.New("the datagram is larger than the tunnel carries")
	}
	u.c.t.Send([][]byte{packet.AppendUDP(nil, &k, b)})
	return nil
}

func (u *clientUDP) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	var expired <-chan time.Time
	if d := *u.deadline.Load(); !d.IsZero() {
		tm := time.NewTimer(time.Until(d))
		defer tm.Stop()
		expired = tm.C
	}
	select {
	case d := <-u.in:
		return copy(b, d.b), d.from, nil
	case <-expired:
		return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
	case <-u.done:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

// SetReadDeadline applies to the next ReadFrom.
func (u *clientUDP) SetReadDeadline(t time.Time) error { u.deadline.Store(&t); return nil }

func (u *clientUDP) Close() error {
	u.once.Do(func() {
		close(u.done)
		u.c.mu.Lock()
		defer u.c.mu.Unlock()
		if u.c.udp[u.local] == u {
			delete(u.c.udp, u.local)
		}
	})
	return nil
}
