package netcfg

import (
	winconf "golang.zx2c4.com/wireguard/windows/conf"

	"splitwire/internal/wgconf"
)

// ResolveEndpoints replaces the peers' host names with addresses, waiting
// for the network when Windows has just started.
func ResolveEndpoints(c *wgconf.Config) error {
	hosts := winconf.Config{Peers: make([]winconf.Peer, len(c.Peers))}
	for i, p := range c.Peers {
		hosts.Peers[i].Endpoint = winconf.Endpoint(p.Endpoint)
	}
	if err := hosts.ResolveEndpoints(); err != nil {
		return err
	}
	for i := range c.Peers {
		c.Peers[i].Endpoint = wgconf.Endpoint(hosts.Peers[i].Endpoint)
	}
	return nil
}
