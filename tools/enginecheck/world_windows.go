package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"

	"splitwire/internal/packet"
	"splitwire/internal/tcp"
	"splitwire/internal/tunnel"
	"splitwire/internal/udpio"
	"splitwire/internal/wg"
)

// world is the far end of a WireGuard tunnel. Whatever address an app
// connects to there, it hears the world's name.
type world struct {
	name  string
	t     *wg.Tunnel
	stack *tcp.Stack
}

var everywhere = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// newWorld starts one, and the near end of the tunnel to it.
func newWorld(name string, addr4, addr6 netip.Addr) (*wg.Tunnel, *world, error) {
	near, far := wg.NewPrivateKey(), wg.NewPrivateKey()
	listen := func(v6 bool, port uint16) (*udpio.Conn, error) {
		if v6 {
			return udpio.ListenOn("udp6", netip.AddrPortFrom(netip.IPv6Loopback(), port), nil)
		}
		return udpio.ListenOn("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port), nil)
	}
	ft, err := wg.NewTunnel(wg.Config{PrivateKey: far, Listen: listen, Peers: []wg.PeerConfig{{PublicKey: near.Public(), AllowedIPs: everywhere}}}, addr4, addr6)
	if err != nil {
		return nil, nil, err
	}
	nt, err := wg.NewTunnel(wg.Config{PrivateKey: near, Listen: listen, Peers: []wg.PeerConfig{{PublicKey: far.Public(), AllowedIPs: everywhere,
		Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ft.Port())}}}, addr4, addr6)
	if err != nil {
		ft.Close()
		return nil, nil, err
	}
	w := &world{name: name, t: ft}
	w.stack = tcp.New(tcp.Config{MTU: ft.MTU(), Send: func(b []byte) { ft.Send([][]byte{b}) }})
	ft.Receive(func(pkts [][]byte) {
		var p packet.Packet
		for _, b := range pkts {
			if p.Parse(b) == nil {
				w.input(&p)
			}
		}
		w.stack.Flush()
	})
	return nt, w, nil
}

func (w *world) input(p *packet.Packet) {
	switch p.Proto {
	case packet.TCP:
		if w.stack.Input(p) || !tcp.IsSYN(p) {
			return
		}
		if c, err := w.stack.Accept(p); err == nil {
			c.Complete()
			go serve(c, w.name, p.DstPort)
		}
	case packet.UDP:
		k := p.Key.Reverse()
		w.t.Send([][]byte{packet.AppendUDP(nil, &k, fmt.Appendf(nil, "%s\n%s", w.name, p.Payload()))})
	default:
		if a := packet.AppendEcho(nil, p); a != nil {
			w.t.Send([][]byte{a})
		}
	}
}

func (w *world) close() { w.stack.Close(); w.t.Close() }

// What a world does with a connection, by its port.
const (
	portEcho = 7
	portSink = 9
	portName = 443
	portFlow = 19
)

func serve(c net.Conn, name string, port uint16) {
	defer c.Close()
	switch port {
	case portEcho:
		io.Copy(c, c)
	case portSink:
		n, _ := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{c}, make([]byte, 256<<10))
		fmt.Fprintln(c, n)
	case portFlow:
		b := make([]byte, 256<<10)
		for {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	default:
		fmt.Fprintln(c, name)
	}
}

// local is a tunnel of connections that ends at this process, over loopback
// connections as far as speed is concerned.
type local struct {
	name string
	l    net.Listener
}

func newLocal(name string) (*local, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	t := &local{name, l}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				var port [2]byte
				if _, err := io.ReadFull(c, port[:]); err != nil {
					c.Close()
					return
				}
				serve(c, name, uint16(port[0])<<8|uint16(port[1]))
			}()
		}
	}()
	return t, nil
}

func (t *local) DialTCP(ctx context.Context, to tunnel.Target) (net.Conn, error) {
	c, err := new(net.Dialer).DialContext(ctx, "tcp4", t.l.Addr().String())
	if err != nil {
		return nil, err
	}
	p := to.Addr.Port()
	_, err = c.Write([]byte{byte(p >> 8), byte(p)})
	return c, err
}

func (t *local) OpenUDP(context.Context, tunnel.Target) (tunnel.UDP, error) {
	return nil, tunnel.ErrRefused
}

func (t *local) Close() error { return t.l.Close() }
