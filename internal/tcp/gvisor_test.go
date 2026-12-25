package tcp

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gheader "gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	gtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"splitwire/internal/packet"
)

// foreign is a gVisor stack at addr, whose packets go to send.
func foreign(t testing.TB, addr netip.Addr, mtu uint32, send func([]byte)) (*stack.Stack, func([]byte)) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{gtcp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(gtcp.ProtocolNumber, &sack)
	ep := channel.New(4096, mtu, "")
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatal(err)
	}
	proto, all := ipv4.ProtocolNumber, gheader.IPv4EmptySubnet
	if addr.Is6() {
		proto, all = ipv6.ProtocolNumber, gheader.IPv6EmptySubnet
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          proto,
		AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: all, NIC: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Close() })
	go func() {
		for {
			p := ep.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			send(v.AsSlice())
			v.Release()
			p.DecRef()
		}
	}()
	return s, func(b []byte) {
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		ep.InjectInbound(proto, p)
		p.DecRef()
	}
}

// Both ends of a connection interoperate with gVisor's, whichever side
// opens it.
func TestAgainstGVisor(t *testing.T) {
	for _, c := range []struct {
		name string
		f    faults
		n    int
	}{
		{"clean", faults{}, 16 << 20},
		{"loss", faults{delay: 3 * time.Millisecond, loss: 0.02}, 2 << 20},
		{"reordering", faults{delay: 3 * time.Millisecond, jitter: time.Millisecond}, 2 << 20},
	} {
		for _, v6 := range []bool{false, true} {
			name := c.name + " IPv4"
			ours, theirs := netip.MustParseAddr("10.8.0.2"), netip.MustParseAddr("10.8.0.3")
			if v6 {
				name = c.name + " IPv6"
				ours, theirs = netip.MustParseAddr("fd00::2"), netip.MustParseAddr("fd00::3")
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				up, down := newPath(c.f, 3), newPath(c.f, 4)
				s := New(Config{MTU: 1420, Send: up.send})
				g, in := foreign(t, theirs, 1420, down.send)
				go up.deliver(in, func() {})
				go down.deliver(func(b []byte) {
					var p packet.Packet
					if p.Parse(b) != nil || s.Input(&p) {
						return
					}
					if IsSYN(&p) {
						if a, err := s.Accept(&p); err == nil {
							a.Complete()
							go echo(a)
						}
						return
					}
					if r := AppendReset(nil, &p); r != nil {
						up.send(r)
					}
				}, s.Flush)
				t.Cleanup(func() { s.Close(); close(up.done); close(down.done) })

				proto := ipv4.ProtocolNumber
				if v6 {
					proto = ipv6.ProtocolNumber
				}
				full := func(a netip.Addr, port uint16) tcpip.FullAddress {
					return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.AsSlice()), Port: port}
				}
				l, err := gonet.ListenTCP(g, full(theirs, 80), proto)
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					c, err := l.Accept()
					if err != nil {
						return
					}
					io.Copy(c, struct{ io.Reader }{c})
					c.(*gonet.TCPConn).CloseWrite()
				}()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				mine, err := s.Dial(ctx, netip.AddrPortFrom(ours, 4000), netip.AddrPortFrom(theirs, 80))
				if err != nil {
					t.Fatal(err)
				}
				transfer(t, mine, c.n, 1)

				var other net.Conn
				other, err = gonet.DialContextTCP(ctx, g, full(ours, 81), proto)
				if err != nil {
					t.Fatal(err)
				}
				transfer(t, other, c.n, 2)
			})
		}
	}
}
