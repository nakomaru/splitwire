// Package proxy serves a tunnel as a local SOCKS5 and HTTP proxy. A proxy
// tunnel runs in user space with its own TCP/IP stack and no network
// adapter, so any number run beside each other and beside VPN tunnels, and
// its packets go straight to its endpoint over the physical link. A tunnel
// that runs as the Split VPN or a VPN can serve its proxy through its
// adapter instead, sharing the one WireGuard session its server allows.
package proxy

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"splitwire/internal/config"
	"splitwire/internal/firewall"
	"splitwire/internal/hub"
	"splitwire/internal/netcfg"
	"splitwire/internal/stats"
	"splitwire/internal/tunnel"
)

// DefaultMTU is the tunnel MTU when [Interface] sets none.
const DefaultMTU = 1420

// Proxy is a running proxy.
type Proxy struct {
	cfg *config.Config
	via network
	ln  net.Listener
	// dev and bind are the user space tunnel of a proxy that has its own.
	dev  *device.Device
	bind conn.Bind
	// releaseEndpoints gives back the peer endpoints' routes.
	releaseEndpoints func()
	permits          *firewall.Permits
	// alone and conn are the tunnel of a proxy on SplitWire's own engine.
	alone *hub.Alone
	conn  *hub.Connection

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// newBind makes the UDP bind a proxy's own tunnel sends through: sockets on
// every interface. Tests swap in an in-memory bind, so a test binary opens no
// such socket and Windows Firewall never asks about it.
var newBind = conn.NewDefaultBind

// Start brings the tunnel up and listens on c.Proxy, on SplitWire's own
// engine when own is set or nothing else runs the tunnel. On failure it
// undoes what it did.
func Start(c *config.Config, own bool) (*Proxy, error) {
	if !c.Proxy.IsValid() {
		return nil, errors.New("the configuration has no Proxy address")
	}
	p := &Proxy{cfg: c, conns: make(map[net.Conn]struct{})}
	start := p.start
	if own || c.NeedsEngine() {
		start = p.startOwn
	}
	if err := start(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// StartOn serves c's proxy on c.Proxy through the running network adapter
// with the interface index, so the proxy shares the adapter's WireGuard
// session instead of opening a second one with the same key.
func StartOn(c *config.Config, index uint32) (*Proxy, error) {
	if !c.Proxy.IsValid() {
		return nil, errors.New("the configuration has no Proxy address")
	}
	p := &Proxy{
		cfg:   c,
		via:   adapter{index: index, v4: c.TunnelAddress(true), v6: c.TunnelAddress(false)},
		conns: make(map[net.Conn]struct{}),
	}
	var err error
	if p.ln, err = net.Listen("tcp", c.Proxy.String()); err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

// StartThrough serves c's proxy on c.Proxy through a running tunnel of
// SplitWire's own engine.
func StartThrough(c *config.Config, s tunnel.Streams) (*Proxy, error) {
	if !c.Proxy.IsValid() {
		return nil, errors.New("the configuration has no Proxy address")
	}
	p := &Proxy{cfg: c, conns: make(map[net.Conn]struct{})}
	if err := p.serveThrough(s); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Proxy) serveThrough(s tunnel.Streams) error {
	names := net.DefaultResolver
	if d := p.cfg.WG.Interface.DNS; len(d) > 0 {
		names = tunnel.Resolver(s, d)
	}
	p.via = through{s: s, names: names}
	var err error
	if p.ln, err = net.Listen("tcp", p.cfg.Proxy.String()); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	p.wg.Add(1)
	go p.serve()
	return nil
}

func (p *Proxy) startOwn() error {
	var err error
	if p.alone, p.conn, err = hub.ConnectAlone(p.cfg); err != nil {
		return err
	}
	return p.serveThrough(p.conn.Streams())
}

func (p *Proxy) start() error {
	c := p.cfg
	var addrs []netip.Addr
	for _, a := range c.WG.Interface.Addresses {
		addrs = append(addrs, a.Addr())
	}
	if len(addrs) == 0 {
		return errors.New("a proxy tunnel needs an [Interface] Address")
	}
	mtu := int(c.WG.Interface.MTU)
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if err := netcfg.ResolveEndpoints(c.WG); err != nil {
		return err
	}
	var endpoints []netip.AddrPort
	var endpointAddrs []netip.Addr
	for _, peer := range c.WG.Peers {
		if a, err := netip.ParseAddr(peer.Endpoint.Host); err == nil {
			endpoints = append(endpoints, netip.AddrPortFrom(a, peer.Endpoint.Port))
			endpointAddrs = append(endpointAddrs, a)
		}
	}

	// The tunnel's packets go straight to its endpoints, so no VPN tunnel
	// carries them.
	var err error
	if p.releaseEndpoints, err = netcfg.HoldEndpointRoutes(endpointAddrs); err != nil {
		return fmt.Errorf("route endpoints: %w", err)
	}
	// A VPN's kill switch blocks traffic outside the tunnels; the permits
	// let the proxy's packets to its endpoints through. Installing them
	// takes administrator rights, as a kill switch does.
	if windows.GetCurrentProcessToken().IsElevated() {
		if err := firewall.EnsureSublayers(); err != nil {
			return fmt.Errorf("register firewall sublayers: %w", err)
		}
		if p.permits, err = firewall.Permit(0, endpoints, nil, nil); err != nil {
			return fmt.Errorf("permit the proxy in the firewall: %w", err)
		}
	}
	if p.ln, err = net.Listen("tcp", c.Proxy.String()); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	tdev, tnet, err := netstack.CreateNetTUN(addrs, c.WG.Interface.DNS, mtu)
	if err != nil {
		return err
	}
	p.via = stack{tnet: tnet, dns: len(c.WG.Interface.DNS) > 0}
	p.bind = newBind()
	prefix := "Proxy " + c.WG.Name + ": "
	p.dev = device.NewDevice(tdev, p.bind, &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(format string, args ...any) { log.Printf(prefix+format, args...) },
	})
	if err := p.dev.IpcSet(uapi(c)); err != nil {
		return fmt.Errorf("configure: %w", err)
	}
	if err := p.dev.Up(); err != nil {
		return err
	}
	p.wg.Add(1)
	go p.serve()
	return nil
}

// Listen is the proxy's address.
func (p *Proxy) Listen() netip.AddrPort { return p.cfg.Proxy }

// Close stops the proxy, ends its connections and takes the tunnel down.
func (p *Proxy) Close() {
	p.mu.Lock()
	p.closed = true
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
	if p.ln != nil {
		p.ln.Close()
	}
	p.wg.Wait()
	if p.dev != nil {
		p.dev.Close()
	}
	if p.alone != nil {
		p.alone.Close()
	}
	if p.releaseEndpoints != nil {
		p.releaseEndpoints()
	}
	p.permits.Close()
}

// track registers a connection for Close to end. It closes c and reports
// false once the proxy is closing.
func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		c.Close()
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	c.Close()
}

func (p *Proxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if !p.track(c) {
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer p.untrack(c)
			p.handle(c)
		}()
	}
}

// handshakeTimeout bounds how long a client may take to name its target.
const handshakeTimeout = 30 * time.Second

func (p *Proxy) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == socksVersion {
		p.socks(c, br)
	} else {
		p.serveHTTP(c, br)
	}
}

// Peers reports the live peer statistics of a proxy with its own tunnel,
// and nil for one that shares an adapter's.
func (p *Proxy) Peers() ([]stats.Peer, error) {
	if p.conn != nil {
		return p.conn.Peers(), nil
	}
	if p.dev == nil {
		return nil, nil
	}
	text, err := p.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	return parsePeers(text), nil
}

func uapi(c *config.Config) string {
	var b strings.Builder
	line := func(k, v string) { b.WriteString(k + "=" + v + "\n") }
	line("private_key", hex.EncodeToString(c.WG.Interface.PrivateKey[:]))
	if c.WG.Interface.ListenPort != 0 {
		line("listen_port", strconv.Itoa(int(c.WG.Interface.ListenPort)))
	}
	line("replace_peers", "true")
	for _, peer := range c.WG.Peers {
		line("public_key", hex.EncodeToString(peer.PublicKey[:]))
		if !peer.PresharedKey.IsZero() {
			line("preshared_key", hex.EncodeToString(peer.PresharedKey[:]))
		}
		if !peer.Endpoint.IsEmpty() {
			line("endpoint", net.JoinHostPort(peer.Endpoint.Host, strconv.Itoa(int(peer.Endpoint.Port))))
		}
		line("persistent_keepalive_interval", strconv.Itoa(int(peer.PersistentKeepalive)))
		line("replace_allowed_ips", "true")
		for _, ip := range peer.AllowedIPs {
			line("allowed_ip", ip.String())
		}
	}
	return b.String()
}

func parsePeers(text string) []stats.Peer {
	var peers []stats.Peer
	var cur *stats.Peer
	var sec, nsec int64
	finish := func() {
		if cur != nil && (sec != 0 || nsec != 0) {
			cur.LastHandshake = time.Unix(sec, nsec)
		}
	}
	for _, l := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			finish()
			key, err := hex.DecodeString(v)
			if err != nil {
				cur = nil
				continue
			}
			peers = append(peers, stats.Peer{PublicKey: base64.StdEncoding.EncodeToString(key)})
			cur, sec, nsec = &peers[len(peers)-1], 0, 0
		}
		if cur == nil {
			continue
		}
		switch k {
		case "endpoint":
			cur.Endpoint = v
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			cur.RxBytes, _ = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			cur.TxBytes, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	finish()
	return peers
}
