// Package tcp ends TCP connections in user space, over IP packets that the
// caller carries. It accepts connections apps open through the network
// adapter, and opens connections through tunnels that carry packets.
package tcp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"splitwire/internal/packet"
)

// Config describes the path under a Stack.
type Config struct {
	// MTU is the largest IP packet the path carries.
	MTU int
	// Send passes on one IP packet. It must not keep the slice, and may be
	// called from any goroutine.
	Send func(pkt []byte)
	// Local marks a path inside this computer: the peer is an app behind
	// the adapter, which neither loses nor reorders packets. Connections
	// on it use no congestion control and acknowledge at once.
	Local bool
	// Buffer bounds the bytes a connection holds in each direction. Zero
	// means 1 MiB on a local path and 8 MiB otherwise.
	Buffer int
}

// Stack holds the connections of one path.
type Stack struct {
	cfg  Config
	base time.Time

	mu     sync.RWMutex
	conns  map[packet.Key]*Conn // keyed by the packets that arrive
	closed bool

	// dirty are the connections that owe an acknowledgment since the last
	// Flush. Only the goroutine that calls Input and Flush touches it.
	dirty []*Conn
}

// New returns an empty stack.
func New(cfg Config) *Stack {
	if cfg.Buffer == 0 {
		cfg.Buffer = 8 << 20
		if cfg.Local {
			cfg.Buffer = 1 << 20
		}
	}
	return &Stack{cfg: cfg, base: time.Now(), conns: make(map[packet.Key]*Conn)}
}

// now is the time since the stack started, never zero.
func (s *Stack) now() int64 { return int64(time.Since(s.base)) + 1 }

func (s *Stack) mss(v6 bool) int { return s.cfg.MTU - packet.IPLen(v6) - packet.TCPLen }

// Input hands an arrived packet to its connection, and reports false when
// there is none. One goroutine at a time may call Input and Flush.
func (s *Stack) Input(p *packet.Packet) bool {
	s.mu.RLock()
	c := s.conns[p.Key]
	s.mu.RUnlock()
	if c == nil {
		return false
	}
	return c.input(p)
}

// Flush sends the acknowledgments that the packets since the last Flush
// call for. Callers run it after each batch, so a batch costs a connection
// one acknowledgment.
func (s *Stack) Flush() {
	for i, c := range s.dirty {
		c.mu.Lock()
		c.dirty = false
		if c.ackDue != 0 {
			if s.cfg.Local || c.ackDue >= 2*c.rcvMSS {
				c.sendAck()
			} else if c.tAck == 0 {
				c.tAck = s.now() + int64(delayedAck)
				c.arm()
			}
		}
		c.mu.Unlock()
		s.dirty[i] = nil
	}
	s.dirty = s.dirty[:0]
}

// IsSYN reports whether p opens a connection.
func IsSYN(p *packet.Packet) bool {
	return p.Proto == packet.TCP && !p.Fragment && p.Transport()[13]&(packet.SYN|packet.ACK|packet.RST|packet.FIN) == packet.SYN
}

// Accept creates the connection that the SYN p asks for. The peer hears
// nothing until Complete or Refuse is called.
func (s *Stack) Accept(p *packet.Packet) (*Conn, error) {
	h := parseHeader(p.Transport())
	c := newConn(s, p.Key.Reverse())
	c.state = synReceived
	c.held = true
	c.rcvNxt = h.seq + 1
	c.rcvAdv = c.rcvNxt
	c.synOptions(h.opts)
	c.sndWnd = uint32(h.wnd)
	c.sndWl1 = h.seq
	if err := s.add(c); err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Stack) add(c *Conn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	if s.conns[c.in] != nil {
		return syscall.EADDRINUSE
	}
	s.conns[c.in] = c
	return nil
}

func (s *Stack) remove(c *Conn) {
	s.mu.Lock()
	if s.conns[c.in] == c {
		delete(s.conns, c.in)
	}
	s.mu.Unlock()
}

// Has reports whether there is a connection that receives packets with key
// k.
func (s *Stack) Has(k packet.Key) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.conns[k] != nil
}

// Reset ends the connection that receives packets with key k.
func (s *Stack) Reset(k packet.Key) {
	s.mu.RLock()
	c := s.conns[k]
	s.mu.RUnlock()
	if c != nil {
		c.Reset()
	}
}

// Len counts the connections.
func (s *Stack) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.conns)
}

// Dial opens a connection from local to remote.
func (s *Stack) Dial(ctx context.Context, local, remote netip.AddrPort) (*Conn, error) {
	c := newConn(s, packet.NewKey(packet.TCP, local, remote))
	c.mu.Lock()
	if err := s.add(c); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	c.state = synSent
	c.sendSYN()
	c.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { c.abort(ctx.Err(), false) })
	defer stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.state == synSent || c.state == synReceived {
		c.rCond.Wait()
	}
	if c.err != nil {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: net.TCPAddrFromAddrPort(remote), Err: c.err}
	}
	return c, nil
}

// Close resets every connection.
func (s *Stack) Close() {
	s.mu.Lock()
	s.closed = true
	all := make([]*Conn, 0, len(s.conns))
	for _, c := range s.conns {
		all = append(all, c)
	}
	s.mu.Unlock()
	for _, c := range all {
		c.abort(net.ErrClosed, true)
	}
}

// AppendReset appends the reset that answers p, a packet for a connection
// that does not exist. It appends nothing when p is itself a reset.
func AppendReset(b []byte, p *packet.Packet) []byte {
	if p.Proto != packet.TCP || p.Fragment {
		return b
	}
	h := parseHeader(p.Transport())
	if h.flags&packet.RST != 0 {
		return b
	}
	k := p.Key.Reverse()
	if h.flags&packet.ACK != 0 {
		return appendSegment(b, &k, h.ack, 0, packet.RST, 0, nil)
	}
	n := uint32(len(p.Payload()))
	if h.flags&packet.SYN != 0 {
		n++
	}
	if h.flags&packet.FIN != 0 {
		n++
	}
	return appendSegment(b, &k, 0, h.seq+n, packet.RST|packet.ACK, 0, nil)
}

// errIdle ends a connection whose peer stopped answering.
var errIdle = errors.New("tcp: the peer stopped answering")
