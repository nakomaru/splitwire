package vnet

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"splitwire/internal/packet"
	"splitwire/internal/route"
)

// What becomes of a flow's packets.
const (
	kindPending uint32 = iota
	kindBlocked
	kindNAT    // rewritten into a tunnel that carries packets
	kindStream // a TCP connection the engine ends
	kindUDP
	kindEcho
)

// maxHeld bounds the packets that wait while a flow's outbound is found.
const maxHeld = 32

// flow is a connection or exchange of an app.
type flow struct {
	key  packet.Key // of the app's packets
	e    *Engine
	kind atomic.Uint32
	out  atomic.Pointer[outbound]
	// to is what the rules decided on.
	to route.Flow
	// used is the table's clock when a packet last passed.
	used atomic.Int64
	// over is set once a TCP connection has ended.
	over  atomic.Bool
	ended [2]atomic.Bool // each direction's end, the app's first

	mu   sync.Mutex
	held [][]byte

	// nat is the flow's port in its tunnel when the engine forwards for
	// other computers, and dropped is set once the flow is out of the
	// table. Both belong to the engine's nat.
	nat     *mapping
	dropped bool
}

// hold keeps p until the flow is decided, and reports true when it is
// already.
func (f *flow) hold(p *packet.Packet) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.kind.Load() != kindPending {
		return true
	}
	// A TCP flow has only its SYN to say so far.
	if len(f.held) < maxHeld && (p.Proto != packet.TCP || len(f.held) == 0) {
		f.held = append(f.held, slices.Clone(p.Data))
	}
	return false
}

// settle decides the flow and forwards the packets that waited.
func (f *flow) settle(kind uint32, o *outbound) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.out.Store(o)
	f.kind.Store(kind)
	var p packet.Packet
	for _, b := range f.held {
		switch {
		case p.Parse(b) != nil:
		case kind == kindStream:
			// The reading goroutine alone feeds connections.
			f.e.dial(f, o, &p)
		default:
			f.e.forward(f, &p, false)
		}
	}
	f.held = nil
}

// watch notes the end of a TCP connection that passes through.
func (f *flow) watch(p *packet.Packet, fromApp bool) {
	flags := p.Transport()[13]
	if flags&(packet.RST|packet.FIN) == 0 {
		return
	}
	i := 1
	if fromApp {
		i = 0
	}
	f.ended[i].Store(true)
	if flags&packet.RST != 0 || f.ended[1-i].Load() {
		f.over.Store(true)
	}
}

// end cuts the flow off, after its outbound is gone.
func (f *flow) end() {
	k := f.key
	if k.Proto != packet.TCP {
		return
	}
	if f.kind.Load() == kindStream {
		f.e.tcp.Reset(k)
	}
	// A connection that passed through is reset when the app next sends,
	// because its flow is unknown then.
}

// How long a flow may be silent.
const (
	sweepEvery = 5 * time.Second
	idleUDP    = 3 * time.Minute
	idleDNS    = 15 * time.Second
	idleTCP    = 2 * time.Hour
	idleOver   = 15 * time.Second
	idleOther  = 30 * time.Second
)

func (f *flow) limit() time.Duration {
	switch {
	case f.kind.Load() == kindBlocked:
		return idleOther
	case f.key.Proto == packet.TCP:
		if f.over.Load() {
			return idleOver
		}
		return idleTCP
	case f.key.Proto == packet.UDP:
		if f.key.DstPort == 53 {
			return idleDNS
		}
		return idleUDP
	}
	return idleOther
}

const shards = 64

// table finds flows by key.
type table struct {
	clock atomic.Int64 // seconds, moved on by sweep
	count atomic.Int32
	// gone is called with each flow that leaves; nil does nothing.
	gone   func(*flow)
	shards [shards]struct {
		mu sync.RWMutex
		m  map[packet.Key]*flow
		_  [32]byte
	}
}

// maxFlows bounds the table. A port scan ends here rather than in memory.
const maxFlows = 1 << 17

func (t *table) init() {
	for i := range t.shards {
		t.shards[i].m = make(map[packet.Key]*flow)
	}
}

func (t *table) shard(k *packet.Key) int {
	// Ports tell a computer's flows apart well enough.
	return int(k.SrcPort*31+k.DstPort) % shards
}

func (t *table) get(k packet.Key) *flow {
	s := &t.shards[t.shard(&k)]
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.m[k]
}

func (t *table) add(f *flow) bool {
	if t.count.Load() >= maxFlows {
		return false
	}
	s := &t.shards[t.shard(&f.key)]
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[f.key] != nil {
		return false
	}
	f.used.Store(t.clock.Load())
	s.m[f.key] = f
	t.count.Add(1)
	return true
}

// drop takes f out and ends it.
func (t *table) drop(f *flow) {
	s := &t.shards[t.shard(&f.key)]
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[f.key] == f {
		t.outLocked(f)
		f.end()
	}
}

func (t *table) outLocked(f *flow) {
	delete(t.shards[t.shard(&f.key)].m, f.key)
	t.count.Add(-1)
	if t.gone != nil {
		t.gone(f)
	}
}

// each calls keep with every flow and drops those it returns false for.
func (t *table) each(keep func(*flow) bool) {
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		for _, f := range s.m {
			if !keep(f) {
				t.outLocked(f)
			}
		}
		s.mu.Unlock()
	}
}

// Len counts the flows.
func (t *table) Len() int { return int(t.count.Load()) }

// sweep drops silent flows.
func (e *Engine) sweep() {
	tk := time.NewTicker(sweepEvery)
	defer tk.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-tk.C:
			now := e.flows.clock.Add(int64(sweepEvery / time.Second))
			e.flows.each(func(f *flow) bool {
				silent := time.Duration(now-f.used.Load()) * time.Second
				switch f.kind.Load() {
				case kindStream:
					// Its connection says when it is over.
					return e.tcp.Has(f.key) || silent < idleOver
				case kindBlocked:
					if f.to.Unnamed {
						return false // the system may name the app next time
					}
				}
				return silent < f.limit()
			})
		}
	}
}
