package hub

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"splitwire/internal/config"
	"splitwire/internal/firewall"
	"splitwire/internal/netcfg"
	"splitwire/internal/route"
	"splitwire/internal/stats"
	"splitwire/internal/tunnel"
	"splitwire/internal/vless"
	"splitwire/internal/vnet"
	"splitwire/internal/wg"
)

// Connection is a tunnel's own end, made from its configuration.
type Connection struct {
	// One of the two is set.
	packets tunnel.Packets
	streams *tunnel.Counter

	device *wg.Tunnel
	server string
}

// lookupTimeout bounds finding a tunnel's server.
const lookupTimeout = 15 * time.Second

// Connect opens the tunnel c describes.
func (p *Physical) Connect(c *config.Config) (*Connection, error) {
	if c.VLESS != nil {
		v := c.VLESS.Config()
		v.Dial = p.Dial
		client, err := vless.New(v)
		if err != nil {
			return nil, err
		}
		return &Connection{streams: tunnel.Count(client), server: v.Server}, nil
	}
	i := c.WG.Interface
	w := wg.Config{PrivateKey: wg.Key(i.PrivateKey), ListenPort: i.ListenPort, MTU: int(i.MTU), Listen: p.Listen,
		Logf: func(format string, args ...any) { log.Printf(c.WG.Name+": "+format, args...) }}
	if c.Disguise != nil {
		w.Disguise = *c.Disguise
	}
	for _, q := range c.WG.Peers {
		peer := wg.PeerConfig{PublicKey: wg.Key(q.PublicKey), PresharedKey: wg.Key(q.PresharedKey), AllowedIPs: q.AllowedIPs,
			Keepalive: time.Duration(q.PersistentKeepalive) * time.Second}
		if !q.Endpoint.IsEmpty() {
			a, err := p.lookup(q.Endpoint.Host)
			if err != nil {
				return nil, fmt.Errorf("endpoint %s: %w", q.Endpoint.Host, err)
			}
			peer.Endpoint = netip.AddrPortFrom(a, q.Endpoint.Port)
		}
		w.Peers = append(w.Peers, peer)
	}
	d, err := wg.NewTunnel(w, c.TunnelAddress(true), c.TunnelAddress(false))
	if err != nil {
		return nil, err
	}
	for _, q := range d.Peers() {
		q.Handshake()
	}
	return &Connection{packets: d, device: d}, nil
}

// lookup finds the address of a tunnel's server on the physical network.
func (p *Physical) lookup(host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	found, err := p.Resolver().LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	// IPv4 leaves more room in each packet.
	for _, v6 := range []bool{false, true} {
		for _, a := range found {
			if a = a.Unmap(); a.Is6() == v6 && (!v6 || p.index[1].Load() != 0) {
				return a, nil
			}
		}
	}
	return netip.Addr{}, errors.New("it has no address this network reaches")
}

// Peers describes the far end.
func (c *Connection) Peers() []stats.Peer {
	if c.streams != nil {
		rx, tx, opened := c.streams.Totals()
		return []stats.Peer{{Endpoint: c.server, LastHandshake: opened, RxBytes: rx, TxBytes: tx}}
	}
	var out []stats.Peer
	for _, p := range c.device.Peers() {
		s := p.Status()
		q := stats.Peer{PublicKey: p.PublicKey().String(), LastHandshake: s.LastHandshake, RxBytes: s.Rx, TxBytes: s.Tx}
		if s.Endpoint.IsValid() {
			q.Endpoint = s.Endpoint.String()
		}
		out = append(out, q)
	}
	return out
}

// Streams opens connections through a tunnel that nothing else uses.
func (c *Connection) Streams() tunnel.Streams {
	if c.streams != nil {
		return c.streams
	}
	client := vnet.NewClient(c.packets)
	client.Attach()
	return client
}

func (c *Connection) moved() {
	if c.device != nil {
		if err := c.device.Rebind(); err != nil {
			log.Printf("Engine: %v", err)
		}
	}
}

// Close ends the tunnel.
func (c *Connection) Close() error {
	if c.streams != nil {
		return c.streams.Close()
	}
	return c.packets.Close()
}

// Up brings the tunnel c describes into the hub, for the apps its mode
// picks when split is set, and for every app otherwise.
func (h *Hub) Up(c *config.Config, split bool) (*Connection, error) {
	t := Tunnel{Name: c.WG.Name, DNS: c.WG.Interface.DNS, Domains: c.WG.Interface.DNSSearch}
	if !c.WG.Interface.TableOff {
		for _, p := range c.WG.Peers {
			t.Ranges = append(t.Ranges, p.AllowedIPs...)
		}
	}
	if split && c.Mode != config.ModeFull {
		t.Split = route.Include
		if c.Mode == config.ModeExclude {
			t.Split = route.Exclude
		}
		apps, warnings, err := c.ExpandApps()
		if err != nil {
			return nil, err
		}
		for _, w := range warnings {
			log.Printf("Warning: %s", w)
		}
		if len(apps) == 0 {
			return nil, errors.New("no App entry resolved to a file")
		}
		for _, a := range apps {
			t.Apps = append(t.Apps, a)
			// Processes run under the file's final path, whatever links
			// lead to it.
			if f := finalPath(a); f != "" && !strings.EqualFold(f, a) {
				t.Apps = append(t.Apps, f)
			}
		}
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
func (h *Hub) Streams(name string) (tunnel.Streams, error) {
	if s := h.engine.Streams(name); s != nil {
		return s, nil
	}
	return nil, fmt.Errorf("%s is not running", name)
}

func finalPath(path string) string {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	f, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(f)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(f, &buf[0], uint32(len(buf)), 0)
	if err != nil || int(n) >= len(buf) {
		return ""
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
}

// Alone is the physical network for a tunnel that runs without the hub, as
// a proxy does.
type Alone struct {
	*Physical
	watcher *netcfg.PhysicalWatcher
	permits *firewall.Permits
	conn    *Connection
}

// ConnectAlone opens the tunnel c describes without an adapter.
func ConnectAlone(c *config.Config) (*Alone, *Connection, error) {
	a := &Alone{Physical: new(Physical)}
	a.servers.Store(new([]netip.Addr))
	// The kill switch blocks what is outside the tunnels. Installing a
	// permit takes administrator rights, as the kill switch does.
	if windows.GetCurrentProcessToken().IsElevated() {
		exe, err := os.Executable()
		if err != nil {
			return nil, nil, err
		}
		if err := firewall.EnsureSublayers(); err != nil {
			return nil, nil, fmt.Errorf("register firewall sublayers: %w", err)
		}
		if a.permits, err = firewall.PermitEngine(0, nil, exe); err != nil {
			return nil, nil, fmt.Errorf("permit the proxy in the firewall: %w", err)
		}
	}
	ready := make(chan struct{})
	var err error
	a.watcher, err = netcfg.WatchPhysical(0, func(p netcfg.Physical) {
		a.follow(p)
		select {
		case <-ready:
			a.conn.moved()
		default:
		}
	})
	if err == nil {
		a.conn, err = a.Connect(c)
	}
	if err != nil {
		a.Close()
		return nil, nil, err
	}
	close(ready)
	return a, a.conn, nil
}

// Close ends the tunnel.
func (a *Alone) Close() {
	if a.watcher != nil {
		a.watcher.Close()
	}
	if a.conn != nil {
		a.conn.Close()
	}
	a.permits.Close()
}

// follow takes in where the physical network is now.
func (p *Physical) follow(n netcfg.Physical) {
	p.index[0].Store(n.V4.Index)
	p.index[1].Store(n.V6.Index)
	var servers []netip.Addr
	for _, l := range []netcfg.Link{n.V4, n.V6} {
		if l.LUID == 0 {
			continue
		}
		s, err := l.LUID.DNS()
		if err != nil {
			continue
		}
		for _, a := range s {
			// Windows lists the fec0 ones when an adapter has no IPv6
			// servers.
			if a = a.Unmap(); !slices.Contains(servers, a) && !strings.HasPrefix(a.String(), "fec0:0:0:ffff::") {
				servers = append(servers, a)
			}
		}
	}
	p.servers.Store(&servers)
}
