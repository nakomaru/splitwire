package hub

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"sync"

	"splitwire/internal/config"
	"splitwire/internal/tunnel"
	"splitwire/internal/vnet"
)

// The adapter's own network. Its ranges are set aside for tests of network
// equipment, so nothing else uses them.
var (
	Adapter4 = netip.MustParsePrefix("198.18.53.2/30")
	Adapter6 = netip.MustParsePrefix("fd53:7769:7265::2/126")
	// Resolver is where the adapter's DNS server answers.
	Resolver = netip.MustParseAddr("198.18.53.1")
)

// DefaultMTU is the adapter's largest packet, that of an ordinary network.
const DefaultMTU = 1500

// Core is what every system's hub shares: an engine, its tunnels and the
// plan that follows from them.
type Core struct {
	Physical *Physical

	engine *vnet.Engine
	dns    *vnet.Resolver
	// apply brings the system in line with a plan. It runs under mu.
	apply func(*Plan) error

	mu      sync.Mutex
	opts    Options
	tunnels []member
	closed  bool
}

type member struct {
	Tunnel
	moved func()
	// close is nil while the tunnel is only reserved.
	close func() error
}

func (m *member) end() error {
	if m.close == nil {
		return nil
	}
	return m.close()
}

// NewCore returns a core around an engine and the resolver it answers DNS
// with.
func NewCore(p *Physical, e *vnet.Engine, dns *vnet.Resolver, o Options, apply func(*Plan) error) *Core {
	return &Core{Physical: p, engine: e, dns: dns, opts: o, apply: apply}
}

// AddPackets brings in a tunnel that carries packets. moved, when not nil,
// is called after the physical network changes. The hub closes c with the
// tunnel.
func (h *Core) AddPackets(t Tunnel, c tunnel.Packets, moved func()) error {
	return h.add(member{t, moved, c.Close}, func() error { return h.engine.AddPackets(t.Name, c) })
}

// AddStreams brings in a tunnel that opens connections.
func (h *Core) AddStreams(t Tunnel, c tunnel.Streams) error {
	return h.add(member{t, nil, c.Close}, func() error { return h.engine.AddStreams(t.Name, c) })
}

// Reserve has the rules count a tunnel that is not connected yet, so that
// what it is for waits instead of going another way. The rules keep it even
// when the system does not follow them, which the error says.
func (h *Core) Reserve(t Tunnel) error {
	return h.add(member{Tunnel: t}, func() error { return nil })
}

func (h *Core) add(m member, enter func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New("the engine has stopped")
	}
	i := slices.IndexFunc(h.tunnels, func(o member) bool { return o.Name == m.Name })
	if i >= 0 && h.tunnels[i].close != nil {
		return fmt.Errorf("%s is running already", m.Name)
	}
	if err := enter(); err != nil {
		return err
	}
	var reserved Tunnel
	if i >= 0 {
		reserved = h.tunnels[i].Tunnel
		h.tunnels[i] = m
	} else {
		h.tunnels = append(h.tunnels, m)
	}
	err := h.applyLocked()
	switch {
	case err == nil || m.close == nil:
		return err
	case i < 0:
		h.removeLocked(m.Name)
		return err
	}
	// What the tunnel is for waits again, and does not leave another way.
	h.tunnels[i] = member{Tunnel: reserved}
	h.engine.Remove(m.Name)
	m.end()
	if again := h.applyLocked(); again != nil {
		log.Printf("Engine: %v", again)
	}
	return err
}

// Up brings the tunnel c describes into the hub, for the apps its mode
// picks when split is set, and for every app otherwise.
func (h *Core) Up(c *config.Config, split bool) (*Connection, error) {
	t, err := describe(c, split)
	if err != nil {
		return nil, err
	}
	conn, err := h.Physical.Connect(c)
	if err != nil {
		return nil, err
	}
	if conn.streams != nil {
		err = h.AddStreams(t, conn.streams)
	} else {
		err = h.AddPackets(t, conn.packets, conn.moved)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// Streams opens connections through a running tunnel, beside the apps'.
func (h *Core) Streams(name string) (tunnel.Streams, error) {
	if s := h.engine.Streams(name); s != nil {
		return s, nil
	}
	return nil, fmt.Errorf("%s is not running", name)
}

// Len counts the tunnels.
func (h *Core) Len() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.tunnels)
}

// Remove takes a tunnel out and closes it.
func (h *Core) Remove(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.removeLocked(name)
}

func (h *Core) removeLocked(name string) error {
	i := slices.IndexFunc(h.tunnels, func(m member) bool { return m.Name == name })
	if i < 0 {
		return nil
	}
	m := h.tunnels[i]
	h.tunnels = slices.Delete(h.tunnels, i, i+1)
	// New flows go elsewhere before the old ones end.
	err := h.applyLocked()
	h.engine.Remove(name)
	return errors.Join(err, m.end())
}

// With calls f while nothing applies a plan.
func (h *Core) With(f func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f()
}

// SetOptions applies the machine-wide choices.
func (h *Core) SetOptions(o Options) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.opts = o
	return h.applyLocked()
}

// Moved has the tunnels follow the physical network after a change.
func (h *Core) Moved() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, m := range h.tunnels {
		if m.moved != nil {
			m.moved()
		}
	}
	if err := h.applyLocked(); err != nil {
		log.Printf("Engine: %v", err)
	}
}

// applyLocked brings rules, routes and DNS in line with the tunnels.
func (h *Core) applyLocked() error {
	tunnels := make([]Tunnel, len(h.tunnels))
	for i, m := range h.tunnels {
		tunnels[i] = m.Tunnel
	}
	p := makePlan(tunnels, h.opts, h.Physical.Servers())
	h.engine.SetPolicy(p.policy)
	h.dns.SetRules(p.dns)
	return h.apply(&p)
}

// Close ends every tunnel and the engine with its device.
func (h *Core) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	h.engine.Close()
	for _, m := range h.tunnels {
		m.end()
	}
	h.tunnels = nil
}
