package tunnel

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Direct opens connections without a tunnel.
type Direct struct {
	// Control pins the sockets to the physical network. It gets the
	// destination's network and address, as net.Dialer.Control does.
	Control func(network, address string, c syscall.RawConn) error
}

// DialTCP implements Streams.
func (d *Direct) DialTCP(ctx context.Context, t Target) (net.Conn, error) {
	// The engine's side of the connection answers keepalives of its own.
	nd := net.Dialer{Control: d.Control, KeepAlive: time.Minute}
	return nd.DialContext(ctx, "tcp", t.Addr.String())
}

// OpenUDP implements Streams.
func (d *Direct) OpenUDP(ctx context.Context, first Target) (UDP, error) {
	network, any := "udp4", "0.0.0.0:0"
	if first.Addr.Addr().Is6() {
		network, any = "udp6", "[::]:0"
	}
	lc := net.ListenConfig{Control: d.Control}
	c, err := lc.ListenPacket(ctx, network, any)
	if err != nil {
		return nil, err
	}
	return directUDP{c.(*net.UDPConn)}, nil
}

// Close implements Streams.
func (d *Direct) Close() error { return nil }

type directUDP struct{ *net.UDPConn }

func (c directUDP) WriteTo(b []byte, to Target) error {
	_, err := c.WriteToUDPAddrPort(b, to.Addr)
	return err
}

func (c directUDP) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	for {
		n, from, err := c.ReadFromUDPAddrPort(b)
		// Windows reports a destination that refused an earlier datagram
		// here. The socket still works.
		if err != nil && isRefusal(err) {
			continue
		}
		return n, netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), err
	}
}
