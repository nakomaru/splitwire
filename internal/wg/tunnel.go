package wg

import (
	"net/netip"
	"sync/atomic"
)

// Tunnel is a Device with its addresses, as the engine uses it: it
// implements tunnel.Packets.
type Tunnel struct {
	*Device
	addr [2]netip.Addr
	mtu  int
	to   *atomic.Pointer[func([][]byte)]
}

// NewTunnel starts a device whose own addresses are addr4 and addr6; either
// may be invalid. It ignores cfg.Deliver.
func NewTunnel(cfg Config, addr4, addr6 netip.Addr) (*Tunnel, error) {
	to := new(atomic.Pointer[func([][]byte)])
	cfg.Deliver = func(pkts [][]byte) {
		if f := to.Load(); f != nil {
			(*f)(pkts)
		}
	}
	d, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return &Tunnel{Device: d, addr: [2]netip.Addr{addr4, addr6}, mtu: d.cfg.MTU, to: to}, nil
}

// Receive sets who gets the packets that arrive.
func (t *Tunnel) Receive(f func([][]byte)) { t.to.Store(&f) }

// Addr is the tunnel's own address in a family.
func (t *Tunnel) Addr(v6 bool) netip.Addr {
	if v6 {
		return t.addr[1]
	}
	return t.addr[0]
}

// MTU is the largest packet the tunnel carries.
func (t *Tunnel) MTU() int { return t.mtu }

// Close ends the device.
func (t *Tunnel) Close() error { t.Device.Close(); return nil }
