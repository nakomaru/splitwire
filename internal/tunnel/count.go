package tunnel

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// Counter counts what passes through a tunnel of connections.
type Counter struct {
	Streams
	rx, tx atomic.Uint64
	last   atomic.Int64
}

// Count wraps s.
func Count(s Streams) *Counter { return &Counter{Streams: s} }

// Totals are the bytes received and sent, and when a connection last
// opened, zero for never.
func (c *Counter) Totals() (rx, tx uint64, opened time.Time) {
	if n := c.last.Load(); n != 0 {
		opened = time.Unix(0, n)
	}
	return c.rx.Load(), c.tx.Load(), opened
}

// DialTCP implements Streams.
func (c *Counter) DialTCP(ctx context.Context, t Target) (net.Conn, error) {
	n, err := c.Streams.DialTCP(ctx, t)
	if err != nil {
		return nil, err
	}
	c.last.Store(time.Now().UnixNano())
	return &countedConn{n, c}, nil
}

// OpenUDP implements Streams.
func (c *Counter) OpenUDP(ctx context.Context, first Target) (UDP, error) {
	u, err := c.Streams.OpenUDP(ctx, first)
	if err != nil {
		return nil, err
	}
	c.last.Store(time.Now().UnixNano())
	return &countedUDP{u, c}, nil
}

type countedConn struct {
	net.Conn
	c *Counter
}

func (n *countedConn) Read(b []byte) (int, error) {
	m, err := n.Conn.Read(b)
	n.c.rx.Add(uint64(m))
	return m, err
}

func (n *countedConn) Write(b []byte) (int, error) {
	m, err := n.Conn.Write(b)
	n.c.tx.Add(uint64(m))
	return m, err
}

func (n *countedConn) CloseWrite() error {
	if cw, ok := n.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return n.Conn.Close()
}

type countedUDP struct {
	UDP
	c *Counter
}

func (u *countedUDP) WriteTo(b []byte, to Target) error {
	u.c.tx.Add(uint64(len(b)))
	return u.UDP.WriteTo(b, to)
}

func (u *countedUDP) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	n, from, err := u.UDP.ReadFrom(b)
	u.c.rx.Add(uint64(n))
	return n, from, err
}

// Resolver looks names up through s, at the DNS servers the tunnel names.
// It asks over TCP, which every tunnel carries.
func Resolver(s Streams, servers []netip.Addr) *net.Resolver {
	var turn atomic.Uint32
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		if len(servers) == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		to := servers[int(turn.Add(1)-1)%len(servers)]
		return s.DialTCP(ctx, Target{Addr: netip.AddrPortFrom(to, 53)})
	}}
}
