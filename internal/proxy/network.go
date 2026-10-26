package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun/netstack"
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
