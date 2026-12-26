// Package tunnel defines what the engine asks of a tunnel, and implements
// the outbound that uses none.
package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// Target is where a connection goes.
type Target struct {
	Addr netip.AddrPort
	// Host is the name the address was looked up by, when the engine knows
	// it. A tunnel may send it in place of the address, so that the far end
	// picks a nearby one.
	Host string
}

func (t Target) String() string {
	if t.Host != "" {
		return net.JoinHostPort(t.Host, strconv.Itoa(int(t.Addr.Port())))
	}
	return t.Addr.String()
}

// ErrRefused is wrapped by errors that mean the tunnel does not take such
// traffic, so that the app hears at once.
var ErrRefused = errors.New("not carried")

// Streams is a tunnel that opens connections.
type Streams interface {
	// DialTCP connects to t. Connections that can end one direction have a
	// CloseWrite method.
	DialTCP(ctx context.Context, t Target) (net.Conn, error)
	// OpenUDP opens a socket for one app socket. first is where its first
	// datagram goes.
	OpenUDP(ctx context.Context, first Target) (UDP, error)
	Close() error
}

// UDP is a socket that exchanges datagrams with any address.
type UDP interface {
	WriteTo(b []byte, to Target) error
	ReadFrom(b []byte) (n int, from netip.AddrPort, err error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// Packets is a tunnel that carries IP packets.
type Packets interface {
	// Send takes IP packets, whose source is Addr. It copies them, does not
	// wait for the network, and may be called from any goroutine.
	Send(pkts [][]byte)
	// Receive sets who gets the packets that arrive. Calls to f never
	// overlap, and the packets are only valid during one; f may change
	// them.
	Receive(f func(pkts [][]byte))
	// Addr is this end's address in the tunnel, invalid for a family the
	// tunnel does not carry.
	Addr(v6 bool) netip.Addr
	MTU() int
	Close() error
}
