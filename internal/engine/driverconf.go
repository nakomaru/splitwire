package engine

import (
	"golang.zx2c4.com/wireguard/windows/conf"

	"splitwire/internal/wgconf"
)

// driverConfig is c as the WireGuardNT driver's library has it.
func driverConfig(c *wgconf.Config) *conf.Config {
	out := &conf.Config{Name: c.Name}
	out.Interface.PrivateKey = conf.Key(c.Interface.PrivateKey)
	out.Interface.ListenPort = c.Interface.ListenPort
	for _, p := range c.Peers {
		out.Peers = append(out.Peers, conf.Peer{PublicKey: conf.Key(p.PublicKey), PresharedKey: conf.Key(p.PresharedKey),
			AllowedIPs: p.AllowedIPs, Endpoint: conf.Endpoint(p.Endpoint), PersistentKeepalive: p.PersistentKeepalive})
	}
	return out
}
