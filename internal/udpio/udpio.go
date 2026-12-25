// Package udpio sends and receives UDP datagrams in runs. A run of
// datagrams of one size crosses into the kernel in a single call, where the
// system supports it: segmentation offload on sending and coalescing on
// receiving.
package udpio

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
)

const (
	// MaxRun is the most bytes, and maxSegments the most datagrams, of one
	// run.
	MaxRun      = 65000
	maxSegments = 64
	// BufferSize holds any run Receive returns.
	BufferSize = 65535

	socketBuffer = 7 << 20
)

// Control adjusts a socket before it is bound, for example to pin it to an
// interface.
type Control = func(network, address string, c syscall.RawConn) error

// Conn is a UDP socket of one address family.
type Conn struct {
	c *net.UDPConn
	// segments reports that the kernel cuts runs into datagrams.
	segments atomic.Bool
}

// Listen opens a socket on port, or on a free one when port is zero.
func Listen(v6 bool, port uint16, control Control) (*Conn, error) {
	network, any := "udp4", netip.IPv4Unspecified()
	if v6 {
		network, any = "udp6", netip.IPv6Unspecified()
	}
	return ListenOn(network, netip.AddrPortFrom(any, port), control)
}

// ListenOn opens a socket on a local address.
func ListenOn(network string, local netip.AddrPort, control Control) (*Conn, error) {
	lc := net.ListenConfig{Control: control}
	pc, err := lc.ListenPacket(context.Background(), network, local.String())
	if err != nil {
		return nil, err
	}
	c := &Conn{c: pc.(*net.UDPConn)}
	// The system may grant less; bursts then drop packets sooner.
	c.c.SetReadBuffer(socketBuffer)
	c.c.SetWriteBuffer(socketBuffer)
	if rc, err := c.c.SyscallConn(); err == nil {
		c.segments.Store(enableOffload(rc))
	}
	return c, nil
}

// LocalAddr is the socket's address.
func (c *Conn) LocalAddr() netip.AddrPort { return c.c.LocalAddr().(*net.UDPAddr).AddrPort() }

// Close closes the socket.
func (c *Conn) Close() error { return c.c.Close() }

// Send sends b to dst as datagrams of size bytes, of which the last may be
// shorter.
func (c *Conn) Send(b []byte, size int, dst netip.AddrPort) error {
	if len(b) <= size {
		_, err := c.c.WriteToUDPAddrPort(b, dst)
		return err
	}
	for c.segments.Load() && len(b) > size {
		n := min(len(b), min(maxSegments, MaxRun/size)*size)
		var oob [controlSize]byte
		if _, _, err := c.c.WriteMsgUDPAddrPort(b[:n], putSegmentSize(oob[:], size), dst); err != nil {
			if !offloadRefused(err) {
				return err
			}
			// A network card or driver without checksum offload refuses
			// runs, so datagrams go one by one from here on.
			c.segments.Store(false)
			break
		}
		b = b[n:]
	}
	for len(b) > 0 {
		n := min(len(b), size)
		if _, err := c.c.WriteToUDPAddrPort(b[:n], dst); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// Receive reads a run into b, which holds BufferSize bytes. The run's
// datagrams are size bytes each, of which the last may be shorter.
func (c *Conn) Receive(b []byte) (n, size int, src netip.AddrPort, err error) {
	var oob [controlSize]byte
	n, on, _, src, err := c.c.ReadMsgUDPAddrPort(b, oob[:])
	if err != nil {
		return 0, 0, src, err
	}
	if size = segmentSize(oob[:on]); size == 0 {
		size = n
	}
	return n, size, netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), nil
}
