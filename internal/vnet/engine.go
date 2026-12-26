// Package vnet is the engine: it reads apps' packets from the network
// adapter, decides where each flow goes, and carries it there.
package vnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"splitwire/internal/link"
	"splitwire/internal/packet"
	"splitwire/internal/route"
	"splitwire/internal/tcp"
	"splitwire/internal/tunnel"
)

// AppFinder names the program that owns a flow of this computer. It reports
// false when the system failed to tell. An App without paths beside true
// means that no program here owns the flow, as with a virtual machine's.
type AppFinder interface {
	Find(proto uint8, src, dst netip.AddrPort) (route.App, bool)
}

// Config describes an engine.
type Config struct {
	Device link.Device
	// Addr4 and Addr6 are the adapter's addresses, which apps' packets
	// come from.
	Addr4, Addr6 netip.Addr
	// Direct carries what goes through no tunnel.
	Direct tunnel.Streams
	// Apps may be nil, which leaves every app unknown.
	Apps AppFinder
	// DNS answers the queries sent to its Server address; nil leaves DNS
	// alone.
	DNS *Resolver
	// Logf reports events; nil discards them.
	Logf func(format string, args ...any)
	// Forward carries the packets of other computers too, whose addresses
	// are theirs, as a router does. Tunnels see them all as one.
	Forward bool
}

// Engine carries the traffic of one adapter.
type Engine struct {
	cfg   Config
	tcp   *tcp.Stack
	flows table
	rules atomic.Pointer[route.Table]

	mu        sync.RWMutex
	outbounds map[string]*outbound
	closed    bool

	udp udpTable
	nat nat
	// told is when unnamed last reported, in Unix seconds.
	told atomic.Int64

	// What follows belongs to the goroutine that reads the device.
	frags   packet.Reassembler
	batch   *outbound
	pending [][]byte
	joined  bool // the packet at hand arrived in fragments

	ctx  context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup
}

// outbound is a tunnel, or the way around them.
type outbound struct {
	name    string
	packets tunnel.Packets
	streams tunnel.Streams
	// own opens the engine's own connections through packets.
	own  *Client
	gone atomic.Bool

	// frags puts what a tunnel brings in pieces back together, for the
	// computers behind the engine.
	fragsMu sync.Mutex
	frags   packet.Reassembler
}

// dialer opens connections of the engine's own through o.
func (o *outbound) dialer() tunnel.Streams {
	if o.own != nil {
		return o.own
	}
	return o.streams
}

// New starts an engine without tunnels: everything goes out directly.
func New(cfg Config) *Engine {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	e := &Engine{cfg: cfg, outbounds: make(map[string]*outbound)}
	e.ctx, e.stop = context.WithCancel(context.Background())
	e.flows.init()
	e.udp.m = make(map[udpKey]*association)
	e.outbounds[route.Direct] = &outbound{name: route.Direct, streams: cfg.Direct}
	e.rules.Store(route.Compile(route.Policy{}))
	t := tcp.Config{MTU: cfg.Device.MTU(), Send: e.toApp, Local: true}
	if cfg.Forward {
		// The far ends are across a network, and a router's memory is
		// small.
		t.Local, t.Buffer = false, 1<<20
		e.nat.init()
		e.flows.gone = e.nat.leave
	}
	e.tcp = tcp.New(t)
	e.wg.Go(e.read)
	e.wg.Go(e.sweep)
	return e
}

func (e *Engine) toApp(pkt []byte) { e.cfg.Device.Write(pkt) }

// SetPolicy applies rules to every flow. One that they send another way
// ends, and what its app sends next starts it anew.
func (e *Engine) SetPolicy(p route.Policy) {
	e.rules.Store(route.Compile(p))
	e.review()
}

// review ends the flows that belong elsewhere by now.
func (e *Engine) review() {
	rules := e.rules.Load()
	e.flows.each(func(f *flow) bool {
		k := f.kind.Load()
		if k == kindPending {
			return true // decide looks again when it is through
		}
		o := e.outbound(rules.Decide(&f.to))
		if f.out.Load() == o {
			return true
		}
		f.end()
		return false
	})
}

// AddPackets adds a tunnel that carries packets.
func (e *Engine) AddPackets(name string, t tunnel.Packets) error {
	o := &outbound{name: name, packets: t, own: NewClient(t)}
	if err := e.add(o); err != nil {
		return err
	}
	t.Receive(func(pkts [][]byte) { e.fromTunnel(o, pkts) })
	return nil
}

// AddStreams adds a tunnel that opens connections.
func (e *Engine) AddStreams(name string, t tunnel.Streams) error {
	return e.add(&outbound{name: name, streams: t})
}

func (e *Engine) add(o *outbound) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	if e.outbounds[o.name] != nil || o.name == route.Block {
		return errors.New("vnet: there is a tunnel named " + o.name + " already")
	}
	e.outbounds[o.name] = o
	return nil
}

// Remove takes a tunnel out and ends its flows. It does not close the
// tunnel.
func (e *Engine) Remove(name string) {
	e.mu.Lock()
	o := e.outbounds[name]
	if name != route.Direct {
		delete(e.outbounds, name)
	}
	e.mu.Unlock()
	if o == nil || name == route.Direct {
		return
	}
	o.gone.Store(true)
	if o.packets != nil {
		o.packets.Receive(func([][]byte) {})
		o.own.Close()
	}
	e.flows.each(func(f *flow) bool {
		if f.out.Load() != o {
			return true
		}
		f.end()
		return false
	})
	e.udp.closeAll(o)
	if e.cfg.DNS != nil {
		e.cfg.DNS.forgetOutbound(o)
	}
}

// Streams opens connections through a tunnel for the engine's owner, or
// returns nil when there is no such tunnel.
func (e *Engine) Streams(name string) tunnel.Streams {
	if o := e.outbound(name); o != nil {
		return o.dialer()
	}
	return nil
}

func (e *Engine) outbound(name string) *outbound {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.outbounds[name]
}

// Close ends every flow and the device.
func (e *Engine) Close() {
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	e.stop()
	e.tcp.Close()
	e.udp.closeAll(nil)
	if e.cfg.DNS != nil {
		e.cfg.DNS.forgetOutbound(nil)
	}
	e.cfg.Device.Close()
	e.wg.Wait()
}

func (e *Engine) read() {
	for {
		if err := e.cfg.Device.Read(e.fromApps); err != nil {
			if e.ctx.Err() == nil {
				e.cfg.Logf("adapter: %v", err)
			}
			return
		}
	}
}

// fromApps handles a batch of packets apps sent.
func (e *Engine) fromApps(pkts [][]byte) {
	var p packet.Packet
	now := time.Now()
	for _, b := range pkts {
		if p.Parse(b) != nil {
			continue
		}
		joined := false
		if p.Fragment {
			whole := e.frags.Add(&p, now)
			if whole == nil || p.Parse(whole) != nil {
				continue
			}
			joined = true
		}
		e.joined = joined
		e.fromApp(&p)
	}
	e.flush()
	e.tcp.Flush()
}

func (e *Engine) fromApp(p *packet.Packet) {
	src := p.SrcAddr().Addr()
	switch {
	case src == e.cfg.Addr4 || src == e.cfg.Addr6:
	case !e.cfg.Forward:
		return // Windows probes with other addresses while it sets up
	case src.IsUnspecified() || src.IsMulticast() || src.IsLoopback() || src.IsLinkLocalUnicast():
		return
	}
	dst := p.DstAddr().Addr()
	if dst.IsMulticast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return
	}
	if d := e.cfg.DNS; d != nil && d.serves(p) {
		e.answerDNS(p)
		return
	}
	f := e.flows.get(p.Key)
	if f == nil {
		f = e.open(p)
		if f == nil {
			return
		}
	}
	f.used.Store(e.flows.clock.Load())
	switch f.kind.Load() {
	case kindPending:
		if !f.hold(p) {
			return
		}
		fallthrough // it was decided in the meantime
	default:
		e.forward(f, p, true)
	}
}

// open starts the flow of p, and returns nil when p cannot start one.
func (e *Engine) open(p *packet.Packet) *flow {
	if p.Proto == packet.TCP && !tcp.IsSYN(p) {
		// The connection predates the engine or has ended. A reset makes
		// the app open a new one.
		if r := tcp.AppendReset(nil, p); r != nil {
			e.toApp(r)
		}
		return nil
	}
	f := &flow{key: p.Key, e: e}
	f.hold(p)
	if !e.flows.add(f) {
		return nil
	}
	go e.decide(f)
	return nil
}

// decide finds the outbound of f and lets its packets go.
func (e *Engine) decide(f *flow) {
	k := f.key
	f.to.Dst = k.DstAddr()
	if e.cfg.Apps != nil {
		app, ok := e.cfg.Apps.Find(k.Proto, k.SrcAddr(), k.DstAddr())
		// Pings have no owner on any system.
		f.to.App, f.to.Unnamed = app, !ok && (k.Proto == packet.TCP || k.Proto == packet.UDP)
	}
	if e.cfg.DNS != nil {
		f.to.Host = e.cfg.DNS.HostOf(f.to.Dst.Addr())
	}
	rules := e.rules.Load()
	name := rules.Decide(&f.to)
	o := e.outbound(name)
	if name == route.Block && f.to.Unnamed {
		e.unnamed(f.to.Dst)
	}
	e.settle(f, o)
	if e.rules.Load() != rules || e.outbound(name) != o {
		// They changed after it was decided, so review may have passed the
		// flow by.
		e.flows.drop(f)
	}
}

// unnamed reports a blocked flow whose app the system did not tell, once in
// a while.
func (e *Engine) unnamed(to netip.AddrPort) {
	now := time.Now().Unix()
	if last := e.told.Load(); now-last >= 10 && e.told.CompareAndSwap(last, now) {
		e.cfg.Logf("Blocked a connection to %s: the system failed to say which app opened it, and it may be one that belongs in a tunnel", to)
	}
}

// settle has f go through o, which is nil to block it.
func (e *Engine) settle(f *flow, o *outbound) {
	k := f.key
	switch {
	case o == nil:
		// Blocked, or for a tunnel that is not up.
		f.settle(kindBlocked, nil)
	case o.packets != nil:
		if !o.packets.Addr(k.V6).IsValid() {
			f.settle(kindBlocked, nil)
			return
		}
		if e.cfg.Forward && !e.nat.enter(f, o) {
			f.settle(kindBlocked, nil)
			return
		}
		f.settle(kindNAT, o)
	case k.Proto == packet.TCP:
		f.settle(kindStream, o)
	case k.Proto == packet.UDP:
		f.settle(kindUDP, o)
	default:
		f.settle(kindEcho, o)
	}
}

// forward carries p, a packet of the decided flow f. batching reports that
// the caller ends with flush.
func (e *Engine) forward(f *flow, p *packet.Packet, batching bool) {
	o := f.out.Load()
	switch f.kind.Load() {
	case kindBlocked:
		e.refuse(p)
	case kindNAT:
		e.toTunnel(f, o, p, batching)
	case kindStream:
		if e.tcp.Input(p) {
			return
		}
		if !tcp.IsSYN(p) {
			if r := tcp.AppendReset(nil, p); r != nil {
				e.toApp(r)
			}
			return
		}
		e.dial(f, o, p)
	case kindUDP:
		e.sendUDP(f, o, p)
	case kindEcho:
		// A tunnel of connections has no pings to give; the answer shows
		// that the engine got this far.
		if r := packet.AppendEcho(nil, p); r != nil {
			e.toApp(r)
		}
	}
}

// refuse tells the app at once that p goes nowhere.
func (e *Engine) refuse(p *packet.Packet) {
	var r []byte
	if p.Proto == packet.TCP {
		r = tcp.AppendReset(nil, p)
	} else {
		r = packet.AppendError(nil, p, packet.Prohibited, 0)
	}
	if r != nil {
		e.toApp(r)
	}
}

// toTunnel gives p to a tunnel that carries packets.
func (e *Engine) toTunnel(f *flow, o *outbound, p *packet.Packet, batching bool) {
	if o.gone.Load() {
		return
	}
	mtu := o.packets.MTU()
	if p.Proto == packet.TCP {
		p.ClampMSS(uint16(mtu - packet.IPLen(p.V6) - packet.TCPLen))
		f.watch(p, true)
	}
	if e.cfg.Forward {
		e.nat.mu.RLock()
		m := f.nat
		e.nat.mu.RUnlock()
		if m == nil {
			return // the flow has just ended
		}
		p.SetSrcPort(m.outer.port)
	}
	if len(p.Data) > mtu {
		p.SetSrc(o.packets.Addr(p.V6))
		if !p.Split(mtu, batching && e.joined, func(b []byte) { o.packets.Send([][]byte{b}) }) {
			p.SetSrc(f.key.SrcAddr().Addr())
			p.SetSrcPort(f.key.SrcPort)
			if r := packet.AppendError(nil, p, packet.TooBig, mtu); r != nil {
				e.toApp(r)
			}
		}
		return
	}
	p.SetSrc(o.packets.Addr(p.V6))
	if !batching {
		o.packets.Send([][]byte{p.Data})
		return
	}
	if e.batch != o {
		e.flush()
		e.batch = o
	}
	e.pending = append(e.pending, p.Data)
}

// flush sends the packets toTunnel gathered.
func (e *Engine) flush() {
	if len(e.pending) > 0 {
		e.batch.packets.Send(e.pending)
		clear(e.pending)
		e.pending = e.pending[:0]
	}
	e.batch = nil
}

// forwardBack handles a packet that arrived through o for a computer behind
// the engine.
func (e *Engine) forwardBack(o *outbound, p *packet.Packet) {
	joined := false
	if p.Fragment {
		o.fragsMu.Lock()
		whole := o.frags.Add(p, time.Now())
		o.fragsMu.Unlock()
		if whole == nil || p.Parse(whole) != nil {
			return
		}
		joined = true
	}
	if q, ok := p.Quoted(); ok {
		// An error about a packet that was sent.
		k := q.Key.Reverse()
		if !e.nat.back(&k, o) {
			return
		}
		k = k.Reverse()
		if f := e.flows.get(k); f == nil || f.out.Load() != o {
			return
		}
		to := k.SrcAddr()
		q.SetSrc(to.Addr())
		q.SetSrcPort(to.Port())
		p.FixICMP()
		p.SetDst(to.Addr())
		e.toApp(p.Data)
		return
	}
	k := p.Key
	if !e.nat.back(&k, o) {
		return
	}
	f := e.flows.get(k.Reverse())
	if f == nil || f.kind.Load() != kindNAT || f.out.Load() != o {
		return
	}
	f.used.Store(e.flows.clock.Load())
	if p.Proto == packet.TCP {
		p.ClampMSS(uint16(o.packets.MTU() - packet.IPLen(p.V6) - packet.TCPLen))
		f.watch(p, false)
	}
	to := k.DstAddr()
	p.SetDst(to.Addr())
	p.SetDstPort(to.Port())
	if len(p.Data) > e.cfg.Device.MTU() {
		p.Split(e.cfg.Device.MTU(), joined, e.toApp)
		return
	}
	e.toApp(p.Data)
}

// fromTunnel handles packets that arrived through o.
func (e *Engine) fromTunnel(o *outbound, pkts [][]byte) {
	var p packet.Packet
	for _, b := range pkts {
		if p.Parse(b) != nil {
			continue
		}
		inside := e.cfg.Addr4
		if p.V6 {
			inside = e.cfg.Addr6
		}
		if !inside.IsValid() && !e.cfg.Forward || p.DstAddr().Addr() != o.packets.Addr(p.V6) {
			continue
		}
		if o.own.Input(&p) {
			continue
		}
		if e.cfg.Forward {
			e.forwardBack(o, &p)
			continue
		}
		if p.Offset != 0 {
			// Only the first fragment names its flow; the system drops
			// the rest when that one did not pass.
			p.SetDst(inside)
			e.toApp(p.Data)
			continue
		}
		if q, ok := p.Quoted(); ok {
			// An error about a packet of an app's.
			q.SetSrc(inside)
			if f := e.flows.get(q.Key); f == nil || f.out.Load() != o {
				continue
			}
			p.FixICMP()
			p.SetDst(inside)
			e.toApp(p.Data)
			continue
		}
		k := p.Key.Reverse()
		copy(k.Src[:], make([]byte, 16))
		copy(k.Src[:], inside.AsSlice())
		f := e.flows.get(k)
		if f == nil {
			// Someone in the tunnel opens a connection to this computer,
			// whose own firewall judges it.
			if p.Proto != packet.UDP && !tcp.IsSYN(&p) && !p.IsEchoRequest() {
				continue
			}
			f = &flow{key: k, e: e}
			f.settle(kindNAT, o)
			if !e.flows.add(f) {
				continue
			}
		} else if f.kind.Load() != kindNAT || f.out.Load() != o {
			continue
		}
		f.used.Store(e.flows.clock.Load())
		if p.Proto == packet.TCP {
			p.ClampMSS(uint16(o.packets.MTU() - packet.IPLen(p.V6) - packet.TCPLen))
			f.watch(&p, false)
		}
		p.SetDst(inside)
		e.toApp(p.Data)
	}
	o.own.tcp.Flush()
}
