package hub

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"time"

	"splitwire/internal/config"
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

// describe is what the hub needs to know of c, which is for the apps its
// mode picks when split is set.
func describe(c *config.Config, split bool) (Tunnel, error) {
	t := Tunnel{Name: c.WG.Name, DNS: c.WG.Interface.DNS, Domains: c.WG.Interface.DNSSearch}
	if !c.WG.Interface.TableOff {
		for _, p := range c.WG.Peers {
			t.Ranges = append(t.Ranges, p.AllowedIPs...)
		}
	}
	if !split || c.Mode == config.ModeFull {
		return t, nil
	}
	t.Split = route.Include
	if c.Mode == config.ModeExclude {
		t.Split = route.Exclude
	}
	apps, warnings, err := c.ExpandApps()
	if err != nil {
		return t, err
	}
	for _, w := range warnings {
		log.Printf("Warning: %s", w)
	}
	if len(apps) == 0 {
		return t, errors.New("no App entry resolved to a file")
	}
	for _, a := range apps {
		t.Apps = append(append(t.Apps, a), aliases(a)...)
	}
	return t, nil
}
