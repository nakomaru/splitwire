package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"splitwire/internal/tunnel"
)

// network carries the proxy's connections to their targets.
type network interface {
	dialTCP(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	listenUDP(local netip.AddrPort) (net.PacketConn, error)
	lookupHost(ctx context.Context, host string) ([]string, error)
}

// stack is the proxy tunnel's own user space TCP/IP stack. Host names
// resolve through the tunnel's DNS servers, or through the system's when
// [Interface] sets none.
type stack struct {
	tnet *netstack.Net
	dns  bool
}

func (s stack) dialTCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return s.tnet.DialContextTCPAddrPort(ctx, to)
}

func (s stack) listenUDP(local netip.AddrPort) (net.PacketConn, error) {
	u, err := s.tnet.ListenUDPAddrPort(local)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s stack) lookupHost(ctx context.Context, host string) ([]string, error) {
	if s.dns {
		return s.tnet.LookupContextHost(ctx, host)
	}
	return net.DefaultResolver.LookupHost(ctx, host)
}

// Socket options that pin a socket's traffic to one interface.
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// adapter sends connections out through a running tunnel's network adapter,
// so they share its WireGuard session. Sockets bind to the tunnel's address
// and are pinned to the adapter, which keeps them in the tunnel whichever
// route Windows would otherwise pick, include mode's low priority default
// route among them. Host names resolve through the system, which asks the
// tunnel's DNS servers while its adapter runs.
type adapter struct {
	index  uint32
	v4, v6 netip.Addr
}

func (a adapter) control(network, _ string, rc syscall.RawConn) error {
	var err error
	cerr := rc.Control(func(fd uintptr) {
		if strings.HasSuffix(network, "6") {
			err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIf, int(a.index))
			return
		}
		// IP_UNICAST_IF takes the index in network byte order.
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], a.index)
		err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(binary.NativeEndian.Uint32(b[:])))
	})
	return errors.Join(cerr, err)
}

// through sends connections through one of SplitWire's own tunnels.
type through struct {
	s     tunnel.Streams
	names *net.Resolver
}

func (t through) dialTCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return t.s.DialTCP(ctx, tunnel.Target{Addr: to})
}

func (t through) listenUDP(local netip.AddrPort) (net.PacketConn, error) {
	return &packetConn{s: t.s, local: local, ready: make(chan struct{}), done: make(chan struct{})}, nil
}

func (t through) lookupHost(ctx context.Context, host string) ([]string, error) {
	return t.names.LookupHost(ctx, host)
}

// packetConn is a tunnel's UDP socket in the form net has. The socket opens
// with the first datagram.
type packetConn struct {
	s     tunnel.Streams
	local netip.AddrPort

	mu     sync.Mutex
	u      tunnel.UDP
	ready  chan struct{} // closes once u is set
	done   chan struct{}
	closed bool
}

func (p *packetConn) WriteTo(b []byte, to net.Addr) (int, error) {
	a, ok := to.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("not a UDP address")
	}
	ap := a.AddrPort()
	t := tunnel.Target{Addr: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, net.ErrClosed
	}
	if p.u == nil {
		u, err := p.s.OpenUDP(context.Background(), t)
		if err != nil {
			return 0, err
		}
		p.u = u
		close(p.ready)
	}
	return len(b), p.u.WriteTo(b, t)
}

func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-p.ready:
	case <-p.done:
		return 0, nil, net.ErrClosed
	}
	n, from, err := p.u.ReadFrom(b)
	return n, net.UDPAddrFromAddrPort(from), err
}

func (p *packetConn) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	close(p.done)
	if p.u != nil {
		return p.u.Close()
	}
	return nil
}

func (p *packetConn) LocalAddr() net.Addr                { return net.UDPAddrFromAddrPort(p.local) }
func (p *packetConn) SetDeadline(t time.Time) error      { return p.SetReadDeadline(t) }
func (p *packetConn) SetWriteDeadline(t time.Time) error { return nil }

// SetReadDeadline applies once the socket is open.
func (p *packetConn) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.u == nil {
		return nil
	}
	return p.u.SetReadDeadline(t)
}

func family(a netip.Addr, proto string) string {
	if a.Is4() {
		return proto + "4"
	}
	return proto + "6"
}

func (a adapter) dialTCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	local := a.v4
	if to.Addr().Is6() {
		local = a.v6
	}
	d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0)), Control: a.control}
	return d.DialContext(ctx, family(to.Addr(), "tcp"), to.String())
}

func (a adapter) listenUDP(local netip.AddrPort) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: a.control}
	return lc.ListenPacket(context.Background(), family(local.Addr(), "udp"), local.String())
}

func (a adapter) lookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}
