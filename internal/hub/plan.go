// Package hub runs the engine for a whole system: it gives the network
// adapter its addresses, routes and DNS server, keeps the engine's own
// sockets on the physical network, and brings tunnels in and out while it
// runs.
package hub

import (
	"net/netip"
	"slices"

	"splitwire/internal/route"
	"splitwire/internal/vnet"
)

// Tunnel is what the hub knows of a tunnel besides its protocol.
type Tunnel struct {
	Name  string
	Split route.Split
	// Apps are the split's program files.
	Apps []string
	// Ranges are the destinations the tunnel carries.
	Ranges []netip.Prefix
	// Hosts are domains that go through the tunnel by name.
	Hosts []string
	// DNS are the tunnel's DNS servers. With Domains they answer only
	// those.
	DNS     []netip.Addr
	Domains []string
	// Unread is set when nothing but the name is known, because the
	// configuration has a problem.
	Unread bool
}

func (t *Tunnel) hasDefault() bool {
	return slices.ContainsFunc(t.Ranges, func(p netip.Prefix) bool { return p.Bits() <= 1 })
}

// Options are the machine-wide choices.
type Options struct {
	// KillSwitch blocks what no tunnel carries while a tunnel for everyone
	// carries every address.
	KillSwitch bool
	// AllowLAN lets private addresses past it.
	AllowLAN bool
	// Direct destinations stay outside every tunnel but include ones.
	Direct []netip.Prefix
	// Within, when not empty, keeps the adapter to these destinations, so
	// that a check leaves the rest of the computer's traffic alone.
	Within []netip.Prefix
}

// Plan is what a set of tunnels asks of the system.
type Plan struct {
	policy route.Policy
	// Routes send destinations into the adapter. What needs no decision
	// stays out of it and on the system's own path, which is faster.
	Routes []netip.Prefix
	dns    []vnet.DNSRule
	// Direct destinations stay on the system's own path.
	Direct []netip.Prefix
	// Blocks reports that what the adapter carries must not leave another
	// way when the engine ends without cleaning up.
	Blocks bool
}

// DNS reports whether the system's DNS queries go to Resolver.
func (p *Plan) DNS() bool { return len(p.dns) > 0 }

var (
	all4 = netip.MustParsePrefix("0.0.0.0/0")
	all6 = netip.MustParsePrefix("::/0")
)

// makePlan works out the plan. tunnels are in the order they connected, and
// servers are the physical network's DNS servers.
func makePlan(tunnels []Tunnel, o Options, servers []netip.Addr) Plan {
	var p Plan
	p.policy = route.Policy{Direct: o.Direct, LocalDirect: true, Strict: o.KillSwitch}
	everything, include, full, unread := false, false, false, false
	var ranges []netip.Prefix
	// Between tunnels with the same range, one that leaves apps out comes
	// first: the apps it leaves out then go to the other.
	tunnels = slices.Clone(tunnels)
	slices.SortStableFunc(tunnels, func(a, b Tunnel) int {
		rank := func(t Tunnel) int {
			if t.Split == route.Exclude {
				return 0
			}
			return 1
		}
		return rank(a) - rank(b)
	})
	for i := range tunnels {
		t := &tunnels[i]
		if t.Unread {
			unread = true
			continue
		}
		p.policy.Tunnels = append(p.policy.Tunnels, route.Tunnel{Name: t.Name, Split: t.Split, Apps: route.NewApps(t.Apps), Ranges: t.Ranges, Hosts: t.Hosts})
		if t.Split == route.Include {
			// Only the default route is for the listed apps alone. Ranges
			// such as a home network's are for everyone.
			if own := slices.DeleteFunc(slices.Clone(t.Ranges), func(p netip.Prefix) bool { return p.Bits() <= 1 }); len(own) > 0 {
				p.policy.Tunnels = append(p.policy.Tunnels, route.Tunnel{Name: t.Name, Ranges: own})
			}
		}
		switch {
		case t.Split == route.Include:
			include, everything = true, true
		case t.Split == route.Exclude, len(t.Hosts) > 0:
			everything = true
		}
		if t.Split != route.Include && t.hasDefault() {
			full, everything = true, true
		}
		ranges = append(ranges, t.Ranges...)
	}
	if unread && o.KillSwitch {
		// The tunnel may be for anything, so what no other one takes is
		// blocked until its configuration is put right.
		p.policy.Tunnels = append(p.policy.Tunnels, route.Tunnel{Name: route.Block, Ranges: []netip.Prefix{all4, all6}})
		full, everything = true, true
	}
	// The kill switch covers the local network too, unless it is allowed.
	if full && o.KillSwitch && !o.AllowLAN {
		p.policy.LocalDirect = false
	}
	if everything {
		ranges = []netip.Prefix{all4, all6}
	}
	if len(o.Within) > 0 && len(ranges) > 0 {
		ranges = o.Within
	}
	seen := make(map[netip.Prefix]bool)
	for _, r := range ranges {
		pieces := []netip.Prefix{r.Masked()}
		if !include {
			pieces = route.SubtractAll(r, o.Direct)
		}
		for _, q := range pieces {
			if !seen[q] {
				seen[q] = true
				p.Routes = append(p.Routes, q)
			}
		}
	}
	slices.SortFunc(p.Routes, netip.Prefix.Compare)
	p.Direct, p.Blocks = o.Direct, everything && o.KillSwitch
	p.dns = dnsRules(tunnels, servers)
	return p
}

func servers53(a []netip.Addr) (out []netip.AddrPort) {
	for _, s := range a {
		out = append(out, netip.AddrPortFrom(s, 53))
	}
	return out
}

// dnsRules picks who answers which names, or returns nil when the system's
// own way does. The Windows DNS service asks on behalf of every app, so
// names cannot follow the app: the tunnel that carries most answers all.
func dnsRules(tunnels []Tunnel, servers []netip.Addr) []vnet.DNSRule {
	var rules []vnet.DNSRule
	var main *Tunnel
	rank := func(t *Tunnel) int {
		switch {
		case t.Split == route.Everyone && t.hasDefault():
			return 4
		case t.Split == route.Exclude:
			return 3
		case t.Split == route.Everyone:
			return 2
		}
		return 1
	}
	hosts := false
	for i := range tunnels {
		t := &tunnels[i]
		hosts = hosts || len(t.Hosts) > 0
		if len(t.DNS) == 0 {
			continue
		}
		for _, d := range append(slices.Clone(t.Domains), t.Hosts...) {
			rules = append(rules, vnet.DNSRule{Suffix: d, Outbound: t.Name, Servers: servers53(t.DNS)})
		}
		scoped := len(t.Domains) > 0 && t.Split == route.Everyone && !t.hasDefault()
		if !scoped && (main == nil || rank(t) > rank(main)) {
			main = t
		}
	}
	if len(rules) == 0 && main == nil && !hosts {
		return nil
	}
	last := vnet.DNSRule{Outbound: route.Direct, Servers: servers53(servers)}
	if main != nil {
		last = vnet.DNSRule{Outbound: main.Name, Servers: servers53(main.DNS)}
	}
	return append(rules, last)
}
