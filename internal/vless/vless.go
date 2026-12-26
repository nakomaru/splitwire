// Package vless is a client of the VLESS protocol. It opens each connection
// of an app as a TLS connection to the server, whose first bytes say where
// it goes.
package vless

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"splitwire/internal/reality"
	"splitwire/internal/tls13"
	"splitwire/internal/tunnel"
)

// ID is a user's UUID, which is the only credential.
type ID [16]byte

// String is the usual form of a UUID.
func (id ID) String() string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

// ParseID reads the usual form of a UUID.
func ParseID(s string) (id ID, err error) {
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		return id, errors.New("the ID is not a UUID")
	}
	return ID(b), nil
}

// Vision is the flow that hides the TLS handshake inside the tunnel by
// padding, and then stops encrypting a second time what is encrypted
// already.
const Vision = "xtls-rprx-vision"

// Config describes a server.
type Config struct {
	// Server is the server's address and port.
	Server string
	ID     ID
	// Flow is Vision or empty.
	Flow string
	// Reality is nil for a server with a TLS certificate of its own.
	Reality *reality.Config
	// TLS applies when Reality is nil.
	TLS tls13.Config
	// QUIC lets apps use UDP port 443. Without it browsers use TCP, which
	// is faster here: the tunnel is a TCP connection itself, and two layers
	// that both repeat lost packets slow each other down.
	QUIC bool
	// Dial opens a TCP connection to the server; nil uses the system.
	Dial func(ctx context.Context, address string) (net.Conn, error)
}

// Client is a tunnel to a VLESS server. It implements tunnel.Streams.
type Client struct{ cfg Config }

// New returns a client. It connects when an app does.
func New(cfg Config) (*Client, error) {
	if cfg.Flow != "" && cfg.Flow != Vision {
		return nil, fmt.Errorf("VLESS: there is no flow named %q", cfg.Flow)
	}
	if cfg.Dial == nil {
		cfg.Dial = func(ctx context.Context, address string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", address)
		}
	}
	return &Client{cfg}, nil
}

// Close implements tunnel.Streams. Connections last as long as the apps'.
func (c *Client) Close() error { return nil }

const (
	commandTCP byte = 1
	commandMux byte = 3

	addressIPv4   byte = 1
	addressDomain byte = 2
	addressIPv6   byte = 3
)

// appendTarget appends a port and address.
func appendTarget(b []byte, t tunnel.Target) []byte {
	b = binary.BigEndian.AppendUint16(b, t.Addr.Port())
	a := t.Addr.Addr()
	switch {
	case t.Host != "" && len(t.Host) < 256:
		return append(append(b, addressDomain, byte(len(t.Host))), t.Host...)
	case a.Is4():
		return append(append(b, addressIPv4), a.AsSlice()...)
	}
	return append(append(b, addressIPv6), a.AsSlice()...)
}

// connect opens a TLS connection to the server.
func (c *Client) connect(ctx context.Context) (*tls13.Conn, error) {
	nc, err := c.cfg.Dial(ctx, c.cfg.Server)
	if err != nil {
		return nil, notRefused(err)
	}
	var tc *tls13.Conn
	if c.cfg.Reality != nil {
		tc, err = reality.Client(ctx, nc, c.cfg.Reality)
	} else {
		tc, err = tls13.Client(ctx, nc, c.cfg.TLS)
	}
	if err != nil {
		nc.Close()
		return nil, err
	}
	return tc, nil
}

// notRefused wraps an error so that a tunnel server that refuses does not
// look like the app's server refusing.
func notRefused(err error) error { return fmt.Errorf("VLESS server: %v", err) }

// open connects and prepares the request, which leaves with the first data.
func (c *Client) open(ctx context.Context, command byte, to tunnel.Target) (*conn, error) {
	tc, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	v := &conn{Conn: tc}
	v.head = append([]byte{0}, c.cfg.ID[:]...)
	if c.cfg.Flow == Vision {
		// A protocol buffer whose first field is the flow.
		v.head = append(append(v.head, byte(2+len(Vision)), 10, byte(len(Vision))), Vision...)
		v.vision = newVision(c.cfg.ID)
	} else {
		v.head = append(v.head, 0)
	}
	v.head = append(v.head, command)
	if command != commandMux {
		v.head = appendTarget(v.head, to)
	}
	v.wmu.Lock()
	defer v.wmu.Unlock()
	v.timer = time.AfterFunc(firstWait, func() { v.Write(nil) })
	return v, nil
}

// DialTCP implements tunnel.Streams. The server does not say whether it
// reached t, so a connection that fails there opens and then breaks.
func (c *Client) DialTCP(ctx context.Context, t tunnel.Target) (net.Conn, error) {
	return c.open(ctx, commandTCP, t)
}

// firstWait is how long the request waits for the app's first data. Leaving
// together, the two look like one message of ordinary length.
const firstWait = 20 * time.Millisecond

// conn is a VLESS connection.
type conn struct {
	*tls13.Conn
	timer *time.Timer

	wmu  sync.Mutex
	head []byte // the request, until it is sent

	rmu      sync.Mutex
	answered bool
	vision   *vision
}

// Write implements net.Conn. The first call sends the request too.
func (c *conn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.head == nil && len(b) == 0 {
		return 0, nil
	}
	c.timer.Stop()
	head := c.head
	c.head = nil
	if c.vision != nil {
		return len(b), c.vision.write(c.Conn, head, b)
	}
	if head != nil {
		n, err := c.Conn.Write(append(head, b...))
		return max(0, n-len(head)), err
	}
	return c.Conn.Write(b)
}

// CloseWrite sends the request if nothing else did, and ends the direction.
func (c *conn) CloseWrite() error {
	if _, err := c.Write(nil); err != nil {
		return err
	}
	return c.Conn.CloseWrite()
}

// Close implements net.Conn.
func (c *conn) Close() error { c.timer.Stop(); return c.Conn.Close() }

// Read implements net.Conn.
func (c *conn) Read(b []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if !c.answered {
		if err := c.answer(); err != nil {
			return 0, err
		}
		c.answered = true
	}
	if c.vision != nil {
		return c.vision.read(c.Conn, b)
	}
	return c.Conn.Read(b)
}

// answer reads the start of the server's answer.
func (c *conn) answer() error {
	var b [255]byte
	if _, err := io.ReadFull(c.Conn, b[:2]); err != nil {
		if err == io.EOF {
			// The server could not reach the target, or does not know the
			// ID.
			err = &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
		}
		return err
	}
	if b[0] != 0 {
		return fmt.Errorf("VLESS: the server answers with version %d", b[0])
	}
	_, err := io.ReadFull(c.Conn, b[:b[1]])
	return err
}

// errQUIC reports that UDP port 443 is closed, see Config.QUIC.
var errQUIC = fmt.Errorf("VLESS: QUIC is off, so that apps use TCP: %w", tunnel.ErrRefused)

// OpenUDP implements tunnel.Streams.
func (c *Client) OpenUDP(ctx context.Context, first tunnel.Target) (tunnel.UDP, error) {
	if first.Addr.Port() == 443 && !c.cfg.QUIC {
		return nil, errQUIC
	}
	v, err := c.open(ctx, commandMux, tunnel.Target{})
	if err != nil {
		return nil, err
	}
	return &udp{c: v, client: c}, nil
}

// udp carries the datagrams of one app socket. Each is a frame that names
// the other end.
type udp struct {
	c      *conn
	client *Client
	wmu    sync.Mutex
	open   bool
	wbuf   []byte
	rbuf   []byte
	at     int
}

const (
	frameNew       byte = 1
	frameKeep      byte = 2
	frameEnd       byte = 3
	frameKeepAlive byte = 4

	hasData    byte = 1
	networkUDP byte = 2

	// maxDatagram is the longest that Xray takes.
	maxDatagram = 8192 - 666
)

func (u *udp) WriteTo(b []byte, to tunnel.Target) error {
	if len(b) == 0 || len(b) > maxDatagram {
		return errors.New("VLESS: the datagram does not fit")
	}
	if to.Addr.Port() == 443 && !u.client.cfg.QUIC {
		return errQUIC
	}
	u.wmu.Lock()
	defer u.wmu.Unlock()
	kind := frameKeep
	if !u.open {
		kind = frameNew
	}
	// The address and not the name goes here, because answers come with an
	// address, and the app expects the one it asked.
	to.Host = ""
	f := append(u.wbuf[:0], 0, 0, 0, 0, kind, hasData, networkUDP)
	f = appendTarget(f, to)
	if kind == frameNew {
		f = append(f, make([]byte, 8)...) // an ID to resume the socket by; none
	}
	binary.BigEndian.PutUint16(f, uint16(len(f)-2))
	f = binary.BigEndian.AppendUint16(f, uint16(len(b)))
	f = append(f, b...)
	u.wbuf = f
	u.open = true
	_, err := u.c.Write(f)
	return err
}

// need makes n bytes available at u.rbuf[u.at:].
func (u *udp) need(n int) ([]byte, error) {
	if u.at > 0 && len(u.rbuf)-u.at < n {
		u.rbuf = u.rbuf[:copy(u.rbuf, u.rbuf[u.at:])]
		u.at = 0
	}
	for len(u.rbuf)-u.at < n {
		if cap(u.rbuf)-len(u.rbuf) < 16<<10 {
			u.rbuf = append(make([]byte, 0, 2*cap(u.rbuf)+64<<10), u.rbuf...)
		}
		m, err := u.c.Read(u.rbuf[len(u.rbuf):cap(u.rbuf)])
		u.rbuf = u.rbuf[:len(u.rbuf)+m]
		if err != nil && len(u.rbuf)-u.at < n {
			return nil, err
		}
	}
	return u.rbuf[u.at:], nil
}

func (u *udp) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	var none netip.AddrPort
	for {
		// A frame is only consumed whole, so that a deadline loses nothing.
		f, err := u.need(2)
		if err != nil {
			return 0, none, err
		}
		meta := 2 + int(binary.BigEndian.Uint16(f))
		if meta < 6 || meta > 512 {
			return 0, none, errors.New("VLESS: a broken frame")
		}
		if f, err = u.need(meta); err != nil {
			return 0, none, err
		}
		kind, size := f[4], 0
		if f[5]&hasData != 0 {
			if f, err = u.need(meta + 2); err != nil {
				return 0, none, err
			}
			size = 2 + int(binary.BigEndian.Uint16(f[meta:]))
			if f, err = u.need(meta + size); err != nil {
				return 0, none, err
			}
		}
		u.at += meta + size
		switch kind {
		case frameKeepAlive:
			continue
		case frameKeep:
		default:
			return 0, none, io.EOF
		}
		if size == 0 {
			continue
		}
		from, ok := parseSource(f[6:meta])
		if !ok {
			continue
		}
		return copy(b, f[meta+2:meta+size]), from, nil
	}
}

func parseSource(b []byte) (a netip.AddrPort, ok bool) {
	if len(b) < 4 || b[0] != networkUDP {
		return a, false
	}
	port := binary.BigEndian.Uint16(b[1:])
	ip, ok := netip.AddrFromSlice(b[4:])
	if !ok || (b[3] != addressIPv4 && b[3] != addressIPv6) {
		return a, false
	}
	return netip.AddrPortFrom(ip.Unmap(), port), true
}

func (u *udp) SetReadDeadline(t time.Time) error { return u.c.SetReadDeadline(t) }
func (u *udp) Close() error                      { return u.c.Close() }
