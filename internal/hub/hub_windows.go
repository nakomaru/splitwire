package hub

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"splitwire/internal/firewall"
	"splitwire/internal/link"
	"splitwire/internal/netcfg"
	"splitwire/internal/procs"
	"splitwire/internal/tunnel"
	"splitwire/internal/udpio"
	"splitwire/internal/vnet"
)

// The adapter's own network. Its ranges are set aside for tests of network
// equipment, so nothing else uses them.
var (
	adapter4 = netip.MustParsePrefix("198.18.53.2/30")
	resolver = netip.MustParseAddr("198.18.53.1")
	adapter6 = netip.MustParsePrefix("fd53:7769:7265::2/126")
)

var adapterGUID = windows.GUID{Data1: 0x53706c69, Data2: 0x7457, Data3: 0x5972, Data4: [8]byte{0x80, 0x65, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65}}

// Physical keeps sockets on the physical network. Its methods are the hooks
// that tunnels open their sockets with.
type Physical struct {
	index   [2]atomic.Uint32
	servers atomic.Pointer[[]netip.Addr]
}

var errOffline = errors.New("there is no network connection")

const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// Control pins a socket, for net.Dialer and net.ListenConfig.
func (p *Physical) Control(network, address string, c syscall.RawConn) error {
	if a, err := netip.ParseAddrPort(address); err == nil && a.Addr().IsLoopback() {
		return nil
	}
	v6 := strings.HasSuffix(network, "6")
	var err error
	cerr := c.Control(func(fd uintptr) { err = p.pin(windows.Handle(fd), v6) })
	return errors.Join(cerr, err)
}

func (p *Physical) pin(s windows.Handle, v6 bool) error {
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

// Listen opens a socket for a tunnel's datagrams, as wg.Config wants it.
func (p *Physical) Listen(v6 bool, port uint16) (*udpio.Conn, error) {
	return udpio.Listen(v6, port, p.Control)
}

// Dial connects to a tunnel's server.
func (p *Physical) Dial(ctx context.Context, address string) (net.Conn, error) {
	d := net.Dialer{Control: p.Control, Resolver: p.Resolver()}
	return d.DialContext(ctx, "tcp", address)
}

// Resolver asks the physical network's DNS servers, whatever tunnels run,
// so that a tunnel's server is found without the tunnel.
func (p *Physical) Resolver() *net.Resolver {
	var turn atomic.Uint32
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		s := *p.servers.Load()
		if len(s) == 0 {
			return nil, errOffline
		}
		to := s[int(turn.Add(1)-1)%len(s)]
		d := net.Dialer{Control: p.Control}
		return d.DialContext(ctx, network, netip.AddrPortFrom(to, 53).String())
	}}
}

// Hub is the running engine with its adapter.
type Hub struct {
	Physical *Physical

	dev     *link.Wintun
	luid    winipcfg.LUID
	engine  *vnet.Engine
	finder  *procs.Finder
	dns     *vnet.Resolver
	watcher *netcfg.PhysicalWatcher
	permits *firewall.Permits
	hasIPv6 bool

	mu      sync.Mutex
	opts    Options
	tunnels []member
	applied []netip.Prefix
	dnsOn   bool
}

type member struct {
	Tunnel
	moved func()
	close func() error
}

// Open creates the adapter through the wintun.dll at path. Until tunnels
// come up it carries nothing.
func Open(path string, mtu int, o Options) (*Hub, error) {
	h := &Hub{Physical: new(Physical), opts: o}
	h.Physical.servers.Store(new([]netip.Addr))
	var err error
	if h.dev, err = link.NewWintun(path, "SplitWire", "SplitWire", &adapterGUID, mtu); err != nil {
		return nil, err
	}
	h.luid = winipcfg.LUID(h.dev.LUID())
	if err := h.start(mtu); err != nil {
		h.Close()
		return nil, err
	}
	log.Printf("Engine: adapter up with Wintun %s", h.dev.DriverVersion())
	return h, nil
}

func (h *Hub) start(mtu int) error {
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
	if h.permits, err = firewall.PermitEngine(uint64(h.luid), []netip.Addr{resolver}, exe); err != nil {
		return fmt.Errorf("permit the engine in the firewall: %w", err)
	}
	h.finder = procs.NewFinder()
	h.dns = vnet.NewResolver(resolver, netip.Addr{})
	h.engine = vnet.New(vnet.Config{Device: h.dev, Addr4: adapter4.Addr(), Addr6: adapter6.Addr(),
		Direct: &tunnel.Direct{Control: h.Physical.Control}, Apps: h.finder, DNS: h.dns, Logf: log.Printf})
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
	a := adapter4
	if f == windows.AF_INET6 {
		a = adapter6
	}
	if err := h.luid.SetIPAddressesForFamily(f, []netip.Prefix{a}); err != nil {
		return fmt.Errorf("set the address: %w", err)
	}
	return nil
}

// moved follows the physical network.
func (h *Hub) moved(p netcfg.Physical) {
	h.Physical.index[0].Store(p.V4.Index)
	h.Physical.index[1].Store(p.V6.Index)
	var servers []netip.Addr
	for _, l := range []netcfg.Link{p.V4, p.V6} {
		if l.LUID == 0 {
			continue
		}
		s, err := l.LUID.DNS()
		if err != nil {
			continue
		}
		for _, a := range s {
			// Windows lists these when an adapter has no IPv6 servers.
			if a = a.Unmap(); !slices.Contains(servers, a) && !strings.HasPrefix(a.String(), "fec0:0:0:ffff::") {
				servers = append(servers, a.WithZone(""))
			}
		}
	}
	h.Physical.servers.Store(&servers)
	log.Printf("Engine: physical interfaces %d and %d, DNS servers %v", p.V4.Index, p.V6.Index, servers)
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

// AddPackets brings in a tunnel that carries packets. moved, when not nil,
// is called after the physical network changes. The hub closes c with the
// tunnel.
func (h *Hub) AddPackets(t Tunnel, c tunnel.Packets, moved func()) error {
	return h.add(member{t, moved, c.Close}, func() error { return h.engine.AddPackets(t.Name, c) })
}

// AddStreams brings in a tunnel that opens connections.
func (h *Hub) AddStreams(t Tunnel, c tunnel.Streams) error {
	return h.add(member{t, nil, c.Close}, func() error { return h.engine.AddStreams(t.Name, c) })
}

func (h *Hub) add(m member, enter func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := enter(); err != nil {
		return err
	}
	h.tunnels = append(h.tunnels, m)
	if err := h.applyLocked(); err != nil {
		h.removeLocked(m.Name)
		return err
	}
	return nil
}

// Remove takes a tunnel out and closes it.
func (h *Hub) Remove(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.removeLocked(name)
}

func (h *Hub) removeLocked(name string) error {
	i := slices.IndexFunc(h.tunnels, func(m member) bool { return m.Name == name })
	if i < 0 {
		return nil
	}
	m := h.tunnels[i]
	h.tunnels = slices.Delete(h.tunnels, i, i+1)
	// New flows go elsewhere before the old ones end.
	err := h.applyLocked()
	h.engine.Remove(name)
	return errors.Join(err, m.close())
}

// SetOptions applies the machine-wide choices.
func (h *Hub) SetOptions(o Options) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.opts = o
	return h.applyLocked()
}

// applyLocked brings rules, routes and DNS in line with the tunnels.
func (h *Hub) applyLocked() error {
	tunnels := make([]Tunnel, len(h.tunnels))
	for i, m := range h.tunnels {
		tunnels[i] = m.Tunnel
	}
	p := makePlan(tunnels, h.opts, *h.Physical.servers.Load())
	h.engine.SetPolicy(p.policy)
	h.dns.SetRules(p.dns)
	if !slices.Equal(p.routes, h.applied) {
		var r4, r6 []*winipcfg.RouteData
		for _, r := range p.routes {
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
		h.applied = p.routes
	}
	if on := len(p.dns) > 0; on != h.dnsOn {
		var s []netip.Addr
		if on {
			s = []netip.Addr{resolver}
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
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.engine != nil {
		h.engine.Close()
	} else {
		h.dev.Close()
	}
	for _, m := range h.tunnels {
		m.close()
	}
	h.tunnels = nil
	if h.finder != nil {
		h.finder.Close()
	}
	h.permits.Close()
}
