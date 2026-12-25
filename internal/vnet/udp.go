package vnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"splitwire/internal/packet"
	"splitwire/internal/tunnel"
)

// udpKey names an app's socket as one outbound sees it. All its flows
// through that outbound share one far socket, so servers see one address,
// as games and calls between peers need.
type udpKey struct {
	src netip.AddrPort
	out *outbound
}

type udpTable struct {
	mu sync.Mutex
	m  map[udpKey]*association
}

// association is an app's socket and the far one that stands for it.
type association struct {
	e    *Engine
	key  udpKey
	used atomic.Int64
	// ready closes once far is open or failed.
	ready chan struct{}
	far   tunnel.UDP
}

// sendUDP passes on the datagram p.
func (e *Engine) sendUDP(f *flow, o *outbound, p *packet.Packet) {
	k := udpKey{f.key.SrcAddr(), o}
	to := tunnel.Target{Addr: f.key.DstAddr(), Host: f.host}
	e.udp.mu.Lock()
	a := e.udp.m[k]
	if a == nil {
		if o.gone.Load() {
			e.udp.mu.Unlock()
			return
		}
		a = &association{e: e, key: k, ready: make(chan struct{})}
		e.udp.m[k] = a
		go a.run(to)
	}
	e.udp.mu.Unlock()
	a.used.Store(time.Now().Unix())
	select {
	case <-a.ready:
		if a.far != nil {
			a.far.WriteTo(p.Payload(), to)
		}
	default:
		// The socket is still opening, which for most tunnels takes no
		// round trip. The datagram follows it.
		b := append([]byte(nil), p.Payload()...)
		go func() {
			<-a.ready
			if a.far != nil {
				a.far.WriteTo(b, to)
			}
		}()
	}
}

// run opens the far socket and passes what it receives to the app.
func (a *association) run(first tunnel.Target) {
	ctx, cancel := context.WithTimeout(a.e.ctx, dialTimeout)
	far, err := a.key.out.streams.OpenUDP(ctx, first)
	cancel()
	defer a.drop()
	if err != nil {
		a.e.cfg.Logf("UDP to %s through %s: %v", first, a.key.out.name, err)
		close(a.ready)
		return
	}
	a.far = far
	close(a.ready)
	defer far.Close()
	bp := buffers.Get().(*[]byte)
	defer buffers.Put(bp)
	var pkt []byte
	for {
		far.SetReadDeadline(time.Now().Add(idleUDP / 2))
		n, from, err := far.ReadFrom(*bp)
		if err != nil {
			var ne net.Error
			idle := time.Since(time.Unix(a.used.Load(), 0))
			if (errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())) && idle < idleUDP && a.e.ctx.Err() == nil {
				continue
			}
			return
		}
		if from.Addr().Is4() != a.key.src.Addr().Is4() {
			continue
		}
		a.used.Store(time.Now().Unix())
		k := packet.NewKey(packet.UDP, from, a.key.src)
		if packet.IPLen(k.V6)+packet.UDPLen+n > a.e.cfg.Device.MTU() {
			a.e.toAppInPieces(&k, (*bp)[:n])
			continue
		}
		pkt = packet.AppendUDP(pkt[:0], &k, (*bp)[:n])
		a.e.toApp(pkt)
	}
}

// toAppInPieces delivers a datagram that is larger than the adapter's MTU.
func (e *Engine) toAppInPieces(k *packet.Key, payload []byte) {
	if packet.IPLen(k.V6)+packet.UDPLen+len(payload) > 65535 {
		return
	}
	var p packet.Packet
	if p.Parse(packet.AppendUDP(nil, k, payload)) == nil {
		p.Split(e.cfg.Device.MTU(), true, e.toApp)
	}
}

func (a *association) drop() {
	a.e.udp.mu.Lock()
	defer a.e.udp.mu.Unlock()
	if a.e.udp.m[a.key] == a {
		delete(a.e.udp.m, a.key)
	}
}

// closeAll closes the sockets of o, or all of them when o is nil.
func (t *udpTable) closeAll(o *outbound) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, a := range t.m {
		if o != nil && k.out != o {
			continue
		}
		delete(t.m, k)
		go func() {
			<-a.ready
			if a.far != nil {
				a.far.Close()
			}
		}()
	}
}
