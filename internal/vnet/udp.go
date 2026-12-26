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
	// out holds datagrams on their way to the far socket. A tunnel that is
	// slow to take them fills it, and what does not fit is lost, as on any
	// network.
	out chan outgoing
	// done closes when the association ends.
	done chan struct{}
	once sync.Once
}

type outgoing struct {
	b  *[]byte
	to tunnel.Target
}

const maxOutgoing = 256

var datagrams = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// sendUDP passes on the datagram p.
func (e *Engine) sendUDP(f *flow, o *outbound, p *packet.Packet) {
	k := udpKey{f.key.SrcAddr(), o}
	to := tunnel.Target{Addr: f.key.DstAddr(), Host: f.to.Host}
	e.udp.mu.Lock()
	a := e.udp.m[k]
	if a == nil {
		if o.gone.Load() {
			e.udp.mu.Unlock()
			return
		}
		a = &association{e: e, key: k, out: make(chan outgoing, maxOutgoing), done: make(chan struct{})}
		e.udp.m[k] = a
		go a.run(to)
	}
	e.udp.mu.Unlock()
	a.used.Store(time.Now().Unix())
	b := datagrams.Get().(*[]byte)
	*b = append((*b)[:0], p.Payload()...)
	select {
	case a.out <- outgoing{b, to}:
	default:
		datagrams.Put(b)
	}
}

// write sends what the app sends until the association ends.
func (a *association) write(far tunnel.UDP) {
	for {
		select {
		case d := <-a.out:
			if err := far.WriteTo(*d.b, d.to); errors.Is(err, tunnel.ErrRefused) {
				a.refuse(d.to.Addr)
			}
			datagrams.Put(d.b)
		case <-a.done:
			return
		}
	}
}

// refuse closes the flow to an address the tunnel does not take, and tells
// the app.
func (a *association) refuse(to netip.AddrPort) {
	k := packet.NewKey(packet.UDP, a.key.src, to)
	if f := a.e.flows.get(k); f != nil {
		f.kind.CompareAndSwap(kindUDP, kindBlocked)
	}
	var p packet.Packet
	if p.Parse(packet.AppendUDP(nil, &k, nil)) == nil {
		a.e.refuse(&p)
	}
}

// close ends the association.
func (a *association) close() { a.once.Do(func() { close(a.done) }) }

// run opens the far socket and passes what it receives to the app.
func (a *association) run(first tunnel.Target) {
	ctx, cancel := context.WithTimeout(a.e.ctx, dialTimeout)
	far, err := a.key.out.streams.OpenUDP(ctx, first)
	cancel()
	defer a.drop()
	defer a.close()
	if err != nil {
		if errors.Is(err, tunnel.ErrRefused) {
			a.refuse(first.Addr)
			return
		}
		a.e.cfg.Logf("UDP to %s through %s: %v", first, a.key.out.name, err)
		return
	}
	defer far.Close()
	defer context.AfterFunc(a.e.ctx, func() { far.Close() })()
	go func() {
		a.write(far)
		far.Close()
	}()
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
		select {
		case <-a.done:
			return
		default:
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
		a.close()
	}
}
