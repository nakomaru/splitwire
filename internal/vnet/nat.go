package vnet

import (
	"math/rand/v2"
	"sync"

	"splitwire/internal/packet"
)

// natSide is a port of one tunnel, on either side of the translation: a
// computer's own address and port, or the port that stands for them in the
// tunnel, where the address says nothing.
type natSide struct {
	out   *outbound
	proto uint8
	v6    bool
	addr  [16]byte
	port  uint16
}

// mapping ties a port of a computer behind the engine to one in a tunnel.
// All its flows share it, whatever their destinations, as games and calls
// between peers need.
type mapping struct {
	inner, outer natSide
	flows        int
}

// nat gives the computers behind the engine ports in the tunnels, which
// have one address each.
type nat struct {
	mu           sync.RWMutex
	inner, outer map[natSide]*mapping
}

func (n *nat) init() {
	n.inner, n.outer = make(map[natSide]*mapping), make(map[natSide]*mapping)
}

// enter finds the port of f in the tunnel o, and reports false when there
// is none.
func (n *nat) enter(f *flow, o *outbound) bool {
	k := &f.key
	in := natSide{o, k.Proto, k.V6, k.Src, k.SrcPort}
	n.mu.Lock()
	defer n.mu.Unlock()
	if f.dropped {
		return false
	}
	m := n.inner[in]
	if m == nil {
		out := natSide{out: o, proto: k.Proto, v6: k.V6, port: k.SrcPort}
		ports := k.Proto == packet.TCP || k.Proto == packet.UDP || k.Proto == packet.ICMP || k.Proto == packet.ICMPv6
		for try := 0; n.outer[out] != nil || ports && own(out.port); try++ {
			if !ports || try == 1000 {
				return false
			}
			out.port = uint16(1024 + rand.IntN(1<<16-1024))
		}
		m = &mapping{inner: in, outer: out}
		n.inner[in], n.outer[out] = m, m
	}
	m.flows++
	f.nat = m
	return true
}

// own reports whether the engine keeps a port for its own connections.
func own(port uint16) bool { return port >= firstOwnPort && port < lastOwnPort }

// leave ends the part of f, which is out of the table.
func (n *nat) leave(f *flow) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f.dropped = true
	m := f.nat
	if m == nil {
		return
	}
	f.nat = nil
	if m.flows--; m.flows == 0 {
		delete(n.inner, m.inner)
		delete(n.outer, m.outer)
	}
}

// back finds whose port in the tunnel o a packet with the key k arrived
// for, and makes that its destination.
func (n *nat) back(k *packet.Key, o *outbound) bool {
	n.mu.RLock()
	m := n.outer[natSide{out: o, proto: k.Proto, v6: k.V6, port: k.DstPort}]
	n.mu.RUnlock()
	if m == nil {
		return false
	}
	k.Dst, k.DstPort = m.inner.addr, m.inner.port
	return true
}
