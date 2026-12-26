package hub

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"

	"splitwire/internal/udpio"
)

// Physical keeps sockets on the physical network. Its methods are the hooks
// that tunnels open their sockets with.
type Physical struct {
	// pin keeps one socket out of the adapter; nil where the system does
	// that for the whole process.
	pin     func(fd uintptr, v6 bool) error
	servers atomic.Pointer[[]netip.Addr]
	hasV6   atomic.Bool
}

var errOffline = errors.New("there is no network connection")

// NewPhysical returns a physical network without DNS servers, whose sockets
// go through pin.
func NewPhysical(pin func(fd uintptr, v6 bool) error) *Physical {
	p := &Physical{pin: pin}
	p.servers.Store(new([]netip.Addr))
	return p
}

// Set takes in the network's DNS servers, and whether it has IPv6.
func (p *Physical) Set(servers []netip.Addr, v6 bool) {
	p.servers.Store(&servers)
	p.hasV6.Store(v6)
}

// Servers are the network's DNS servers.
func (p *Physical) Servers() []netip.Addr { return *p.servers.Load() }

// Control pins a socket, for net.Dialer and net.ListenConfig.
func (p *Physical) Control(network, address string, c syscall.RawConn) error {
	if p.pin == nil {
		return nil
	}
	if a, err := netip.ParseAddrPort(address); err == nil && a.Addr().IsLoopback() {
		return nil
	}
	var err error
	cerr := c.Control(func(fd uintptr) { err = p.pin(fd, strings.HasSuffix(network, "6")) })
	return errors.Join(cerr, err)
}

// Listen opens a socket for a tunnel's datagrams, as wg.Config wants it.
func (p *Physical) Listen(v6 bool, port uint16) (*udpio.Conn, error) {
	return udpio.Listen(v6, port, p.Control)
}

// Dial connects to a tunnel's server.
func (p *Physical) Dial(ctx context.Context, address string) (net.Conn, error) {
	d := net.Dialer{Control: p.Control, Resolver: p.Resolver()}
	return d.DialContext(ctx, "tcp", address)
}

// Resolver asks the physical network's DNS servers, whatever tunnels run,
// so that a tunnel's server is found without the tunnel.
func (p *Physical) Resolver() *net.Resolver {
	var turn atomic.Uint32
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		s := p.Servers()
		if len(s) == 0 {
			return nil, errOffline
		}
		to := s[int(turn.Add(1)-1)%len(s)]
		d := net.Dialer{Control: p.Control}
		return d.DialContext(ctx, network, netip.AddrPortFrom(to, 53).String())
	}}
}

// lookup finds the address of a tunnel's server on the physical network.
func (p *Physical) lookup(host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	found, err := p.Resolver().LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	// IPv4 leaves more room in each packet.
	for _, v6 := range []bool{false, true} {
		for _, a := range found {
			if a = a.Unmap(); a.Is6() == v6 && (!v6 || p.hasV6.Load()) {
				return a, nil
			}
		}
	}
	return netip.Addr{}, errors.New("it has no address this network reaches")
}
