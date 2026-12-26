package vnet

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"splitwire/internal/packet"
	"splitwire/internal/tcp"
	"splitwire/internal/tunnel"
)

const dialTimeout = 30 * time.Second

// dial connects the flow f, whose SYN is p, through o. The app's connection
// stands once the far one does, and fails the way that one failed.
func (e *Engine) dial(f *flow, o *outbound, p *packet.Packet) {
	c, err := e.tcp.Accept(p)
	if err != nil {
		return // a repeated SYN
	}
	go func() {
		ctx, cancel := context.WithTimeout(e.ctx, dialTimeout)
		far, err := o.streams.DialTCP(ctx, tunnel.Target{Addr: f.key.DstAddr(), Host: f.to.Host})
		cancel()
		if err != nil {
			e.cfg.Logf("%s through %s: %v", f.key.DstAddr(), o.name, err)
			if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, syscall.ECONNRESET) {
				e.toApp(packet.AppendError(nil, synOf(c), packet.Unreachable, 0))
			}
			c.Refuse()
			return
		}
		c.Complete()
		Relay(c, far)
	}()
}

// synOf rebuilds enough of c's SYN for an ICMP error to quote.
func synOf(c *tcp.Conn) *packet.Packet {
	k := c.Key()
	b := make([]byte, packet.IPLen(k.V6)+packet.TCPLen)
	packet.PutIP(b, &k, packet.TCPLen)
	l4 := b[packet.IPLen(k.V6):]
	l4[0], l4[1], l4[2], l4[3] = byte(k.SrcPort>>8), byte(k.SrcPort), byte(k.DstPort>>8), byte(k.DstPort)
	seq := c.PeerSeq() - 1
	l4[4], l4[5], l4[6], l4[7] = byte(seq>>24), byte(seq>>16), byte(seq>>8), byte(seq)
	l4[12], l4[13] = 5<<4, packet.SYN
	q := new(packet.Packet)
	q.Parse(b)
	return q
}

var buffers = sync.Pool{New: func() any { b := make([]byte, 128<<10); return &b }}

// halfOpen is how long a connection may be silent once one direction has
// ended. An app that ended its side and one that left look alike.
var halfOpen = time.Minute

// Relay copies between a and b until both directions end, then closes both.
// The end of one stream passes on as a half close, and an error ends both.
func Relay(a, b net.Conn) {
	var half atomic.Bool
	var wg sync.WaitGroup
	one := func(dst, src net.Conn) {
		if err := copyStream(dst, src, &half); err != nil {
			reset(a)
			reset(b)
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
		half.Store(true)
		limit := time.Now().Add(halfOpen)
		dst.SetReadDeadline(limit)
		src.SetWriteDeadline(limit)
	}
	wg.Go(func() { one(b, a) })
	one(a, b)
	wg.Wait()
	a.Close()
	b.Close()
}

func reset(c net.Conn) {
	switch c := c.(type) {
	case *tcp.Conn:
		c.Reset()
	case *net.TCPConn:
		c.SetLinger(0)
		c.Close()
	default:
		c.Close()
	}
}

func copyStream(dst, src net.Conn, half *atomic.Bool) error {
	bp := buffers.Get().(*[]byte)
	defer buffers.Put(bp)
	for {
		if half.Load() {
			src.SetReadDeadline(time.Now().Add(halfOpen))
		}
		n, err := src.Read(*bp)
		if n > 0 {
			if half.Load() {
				dst.SetWriteDeadline(time.Now().Add(halfOpen))
			}
			if _, err := dst.Write((*bp)[:n]); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
