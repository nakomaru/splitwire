package manager

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"sort"
	"strings"

	"splitwire/internal/bootstrap"
	"splitwire/internal/config"
	"splitwire/internal/engine"
	"splitwire/internal/hub"
	"splitwire/internal/ipc"
	"splitwire/internal/proxy"
	"splitwire/internal/settings"
	"splitwire/internal/stats"
)

// adapter is a tunnel that apps reach through a network adapter: one of its
// own from the WireGuardNT driver, or the one all tunnels of SplitWire's
// engine share.
type adapter interface {
	Peers() ([]stats.Peer, error)
	// SetDirect applies the resolved Always direct list.
	SetDirect(direct []netip.Prefix) error
	// Proxy serves c's proxy through the tunnel.
	Proxy(c *config.Config) (*proxy.Proxy, error)
	Down()
}

// driven is a tunnel on the WireGuardNT driver.
type driven struct{ *engine.Tunnel }

func (d driven) Proxy(c *config.Config) (*proxy.Proxy, error) {
	index, err := d.InterfaceIndex()
	if err != nil {
		return nil, err
	}
	return proxy.StartOn(c, index)
}

// owned is a tunnel on SplitWire's engine.
type owned struct {
	m       *manager
	name    string
	conn    *hub.Connection
	release func()
}

func (o *owned) Peers() ([]stats.Peer, error) { return o.conn.Peers(), nil }

// SetDirect has nothing to do for one tunnel: the hub applies the list to
// all of them.
func (o *owned) SetDirect([]netip.Prefix) error { return nil }

func (o *owned) Proxy(c *config.Config) (*proxy.Proxy, error) {
	s, err := o.m.hub.Streams(o.name)
	if err != nil {
		return nil, err
	}
	return proxy.StartThrough(c, s)
}

func (o *owned) Down() {
	if err := o.m.hub.Remove(o.name); err != nil {
		log.Printf("Warning: %v", err)
	}
	o.release()
	o.m.closeHubLocked()
}

// options are what the hub needs of the settings.
func (m *manager) options(s settings.Settings) hub.Options {
	return hub.Options{KillSwitch: s.KillSwitch, AllowLAN: s.AllowLAN, Direct: m.direct}
}

func (m *manager) currentSettings() settings.Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status.Settings
}

// ownLocked reports whether c runs on SplitWire's engine. Once the engine
// runs, every tunnel joins it: two adapters that both carry everything
// would compete for the default route.
func (m *manager) ownLocked(c *config.Config) bool {
	return c.NeedsEngine() || m.hub != nil || m.currentSettings().OwnEngine
}

// drivenLocked names the running tunnels on the WireGuardNT driver, other
// than name.
func (m *manager) drivenLocked(name string) []string {
	m.tunMu.RLock()
	defer m.tunMu.RUnlock()
	var out []string
	for n, r := range m.tunnels {
		if _, ok := r.adapter.(driven); ok && n != name {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// upOwnLocked brings c up on SplitWire's engine.
func (m *manager) upOwnLocked(c *config.Config, as string) (adapter, error) {
	if others := m.drivenLocked(c.WG.Name); len(others) > 0 {
		return nil, fmt.Errorf("%s needs SplitWire's own engine, and %s on the WireGuard driver. Disconnect first, and it joins the engine when it connects again",
			c.WG.Name, runs(others))
	}
	if m.hub == nil {
		if err := bootstrap.EnsureDirs(); err != nil {
			return nil, err
		}
		dll, err := bootstrap.EnsureWintun(context.Background())
		if err != nil {
			return nil, err
		}
		if m.hub, err = hub.Open(dll, hub.DefaultMTU, m.options(m.currentSettings())); err != nil {
			m.hub = nil
			return nil, err
		}
	}
	release, err := engine.Hold(c)
	if err != nil {
		m.closeHubLocked()
		return nil, err
	}
	conn, err := m.hub.Up(c, as == ipc.AsSplit)
	if err != nil {
		release()
		m.closeHubLocked()
		return nil, err
	}
	return &owned{m: m, name: c.WG.Name, conn: conn, release: release}, nil
}

func runs(names []string) string {
	if len(names) == 1 {
		return names[0] + " runs"
	}
	return strings.Join(names, ", ") + " run"
}

// closeHubLocked removes the engine's adapter once no tunnel uses it.
func (m *manager) closeHubLocked() {
	if m.hub != nil && m.hub.Len() == 0 {
		m.hub.Close()
		m.hub = nil
	}
}
