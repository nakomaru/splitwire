//go:build linux

package router

import (
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"splitwire/internal/route"
)

// devices names the computers of the network by address, hardware address
// and the name they gave when they asked for an address.
type devices struct {
	// neighbors lists hardware addresses.
	neighbors func() (map[netip.Addr]string, error)
	leases    string // the DHCP server's file

	mu    sync.Mutex
	read  time.Time
	macs  map[netip.Addr]string
	names map[string]string // by hardware address
}

// How old the lists may be: for an address they hold, and for one they do
// not.
const (
	knownFor   = 10 * time.Second
	unknownFor = 200 * time.Millisecond
)

// Find implements vnet.AppFinder. The device comes first by address, then
// by hardware address, then by name.
func (d *devices) Find(_ uint8, src, _ netip.AddrPort) (route.App, bool) {
	a := src.Addr()
	if a == adapter4 || a == adapter6 {
		return route.App{Paths: []string{Self}}, true
	}
	ids := []string{a.String()}
	d.mu.Lock()
	defer d.mu.Unlock()
	mac, ok := d.macs[a]
	if age := time.Since(d.read); age > knownFor || !ok && age > unknownFor {
		d.refresh()
		mac, ok = d.macs[a]
	}
	if ok {
		ids = append(ids, mac)
		if n := d.names[mac]; n != "" {
			ids = append(ids, n)
		}
	}
	return route.App{Paths: ids}, true
}

func (d *devices) refresh() {
	if m, err := d.neighbors(); err == nil {
		d.macs = m
	}
	d.names = make(map[string]string)
	b, _ := os.ReadFile(d.leases)
	for line := range strings.Lines(string(b)) {
		// When it ends, hardware address, address, name, client.
		if f := strings.Fields(line); len(f) >= 4 && f[3] != "*" {
			d.names[strings.ToLower(f[1])] = f[3]
		}
	}
	d.read = time.Now()
}
