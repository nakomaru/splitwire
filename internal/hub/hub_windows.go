package hub

import (
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"splitwire/internal/firewall"
	"splitwire/internal/link"
	"splitwire/internal/netcfg"
	"splitwire/internal/procs"
	"splitwire/internal/tunnel"
	"splitwire/internal/vnet"
)

var adapterGUID = windows.GUID{Data1: 0x53706c69, Data2: 0x7457, Data3: 0x5972, Data4: [8]byte{0x80, 0x65, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65}}

const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// links are the physical network, by the interfaces that lead there.
type links struct {
	*Physical
	index [2]atomic.Uint32
}

func newLinks() *links {
	l := new(links)
	l.Physical = NewPhysical(func(fd uintptr, v6 bool) error { return l.pin(windows.Handle(fd), v6) })
	return l
}

func (p *links) pin(s windows.Handle, v6 bool) error {
	if v6 {
		i := p.index[1].Load()
		if i == 0 {
			return errOffline
		}
		return windows.SetsockoptInt(s, windows.IPPROTO_IPV6, ipv6UnicastIf, int(i))
	}
	i := p.index[0].Load()
	if i == 0 {
		return errOffline
	}
	// The IPv4 option takes the index in network byte order.
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], i)
	return windows.SetsockoptInt(s, windows.IPPROTO_IP, ipUnicastIf, int(binary.NativeEndian.Uint32(b[:])))
}

// Hub is the running engine with its adapter.
type Hub struct {
	*Core

	links   *links
	dev     *link.Wintun
	luid    winipcfg.LUID
	finder  *procs.Finder
	watcher *netcfg.PhysicalWatcher
	permits *firewall.Permits
	hasIPv6 bool

	// What the system has applied; Core calls apply under its lock.
	applied []netip.Prefix
	dnsOn   bool
}

// Open creates the adapter through the wintun.dll at path. Until tunnels
// come up it carries nothing.
func Open(path string, mtu int, o Options) (*Hub, error) {
	h := &Hub{links: newLinks()}
	var err error
	if h.dev, err = link.NewWintun(path, "SplitWire", "SplitWire", &adapterGUID, mtu); err != nil {
		return nil, err
	}
	h.luid = winipcfg.LUID(h.dev.LUID())
	if err := h.start(mtu, o); err != nil {
		h.Close()
		return nil, err
	}
	log.Printf("Engine: adapter up with Wintun %s", h.dev.DriverVersion())
	return h, nil
}

func (h *Hub) start(mtu int, o Options) error {
	for _, f := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if err := h.configure(f, mtu); err != nil {
			if f == windows.AF_INET6 {
				log.Printf("Engine: without IPv6: %v", err)
				continue
			}
			return err
		}
		h.hasIPv6 = f == windows.AF_INET6
	}
	if err := firewall.EnsureSublayers(); err != nil {
		return fmt.Errorf("register firewall sublayers: %w", err)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if h.permits, err = firewall.PermitEngine(uint64(h.luid), []netip.Addr{Resolver}, exe); err != nil {
		return fmt.Errorf("permit the engine in the firewall: %w", err)
	}
	h.finder = procs.NewFinder()
	dns := vnet.NewResolver(Resolver, netip.Addr{})
	engine := vnet.New(vnet.Config{Device: h.dev, Addr4: Adapter4.Addr(), Addr6: Adapter6.Addr(),
		Direct: &tunnel.Direct{Control: h.links.Control}, Apps: h.finder, DNS: dns, Logf: log.Printf})
	h.Core = NewCore(h.links.Physical, engine, dns, o, h.apply)
	if h.watcher, err = netcfg.WatchPhysical(h.luid, h.moved); err != nil {
		return fmt.Errorf("watch the physical network: %w", err)
	}
	return nil
}

// configure sets up one address family of the adapter.
func (h *Hub) configure(f winipcfg.AddressFamily, mtu int) error {
	var row *winipcfg.MibIPInterfaceRow
	var err error
	for range 100 {
		if row, err = h.luid.IPInterface(f); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("the adapter has no interface: %w", err)
	}
	row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	row.DadTransmits = 0
	row.ManagedAddressConfigurationSupported = false
	row.OtherStatefulConfigurationSupported = false
	row.NLMTU = uint32(mtu)
	row.UseAutomaticMetric = false
	row.Metric = 0
	if err := row.Set(); err != nil {
		return fmt.Errorf("set metric and MTU: %w", err)
	}
	a := Adapter4
	if f == windows.AF_INET6 {
		a = Adapter6
	}
	if err := h.luid.SetIPAddressesForFamily(f, []netip.Prefix{a}); err != nil {
		return fmt.Errorf("set the address: %w", err)
	}
	return nil
}

// moved follows the physical network.
func (h *Hub) moved(p netcfg.Physical) {
	h.links.follow(p)
	log.Printf("Engine: physical interfaces %d and %d, DNS servers %v", p.V4.Index, p.V6.Index, h.Physical.Servers())
	h.Core.Moved()
}

// apply brings routes and DNS in line with the plan.
func (h *Hub) apply(p *Plan) error {
	if !slices.Equal(p.Routes, h.applied) {
		var r4, r6 []*winipcfg.RouteData
		for _, r := range p.Routes {
			if r.Addr().Is4() {
				r4 = append(r4, &winipcfg.RouteData{Destination: r, NextHop: netip.IPv4Unspecified()})
			} else {
				r6 = append(r6, &winipcfg.RouteData{Destination: r, NextHop: netip.IPv6Unspecified()})
			}
		}
		if err := h.luid.SetRoutesForFamily(windows.AF_INET, r4); err != nil {
			return fmt.Errorf("set routes: %w", err)
		}
		if h.hasIPv6 {
			if err := h.luid.SetRoutesForFamily(windows.AF_INET6, r6); err != nil {
				return fmt.Errorf("set IPv6 routes: %w", err)
			}
		}
		h.applied = p.Routes
	}
	if on := p.DNS(); on != h.dnsOn {
		var s []netip.Addr
		if on {
			s = []netip.Addr{Resolver}
		}
		if err := h.luid.SetDNS(windows.AF_INET, s, nil); err != nil {
			return fmt.Errorf("set DNS: %w", err)
		}
		h.dnsOn = on
	}
	return nil
}

// Adapter identifies the adapter to Windows.
func (h *Hub) Adapter() winipcfg.LUID { return h.luid }

// Close ends every tunnel and removes the adapter.
func (h *Hub) Close() {
	if h.watcher != nil {
		h.watcher.Close()
	}
	if h.Core != nil {
		h.Core.Close()
	} else {
		h.dev.Close()
	}
	if h.finder != nil {
		h.finder.Close()
	}
	h.permits.Close()
}
