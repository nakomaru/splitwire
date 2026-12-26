package route

import (
	"net/netip"
	"path"
	"slices"
	"strings"
)

// Outbounds that are not tunnels.
const (
	Direct = "direct"
	Block  = "block"
)

// App is the program that owns a flow.
type App struct {
	PID uint32
	// Paths are the program's file and those of its ancestors, the nearest
	// first. It is empty when the program is not known.
	Paths []string
}

// Name is the program's file.
func (a App) Name() string {
	if len(a.Paths) == 0 {
		return ""
	}
	return a.Paths[0]
}

// Flow is what rules decide on.
type Flow struct {
	Dst  netip.AddrPort
	Host string
	App  App
	// Unnamed is set when the system failed to tell the program.
	Unnamed bool
}

// Apps is a set of programs.
type Apps struct {
	files map[string]bool
	globs []string
}

// NewApps builds a set from file paths. A * stands for any part of a file
// or folder name, and case does not count.
func NewApps(paths []string) *Apps {
	a := &Apps{files: make(map[string]bool)}
	for _, p := range paths {
		p = fold(p)
		if strings.ContainsAny(p, "*?[") {
			a.globs = append(a.globs, p)
		} else {
			a.files[p] = true
		}
	}
	return a
}

func fold(p string) string { return strings.ToLower(strings.ReplaceAll(p, `\`, "/")) }

// Has reports whether app or one of its ancestors is in the set.
func (a *Apps) Has(app App) bool {
	return slices.ContainsFunc(app.Paths, func(p string) bool {
		p = fold(p)
		return a.files[p] || slices.ContainsFunc(a.globs, func(g string) bool {
			ok, _ := path.Match(g, p)
			return ok
		})
	})
}

// Split says which apps a tunnel is for.
type Split int

const (
	// Everyone gives the tunnel to every app.
	Everyone Split = iota
	// Include gives it to the listed apps only.
	Include
	// Exclude gives it to every app but the listed ones.
	Exclude
)

// Tunnel is what the rules know of a tunnel.
type Tunnel struct {
	Name  string
	Split Split
	Apps  *Apps
	// Ranges are the destinations the tunnel carries.
	Ranges []netip.Prefix
	// Hosts are domains whose names, and the names below them, go through
	// the tunnel whatever their addresses are.
	Hosts []string
}

func (t *Tunnel) wants(a App) bool {
	switch t.Split {
	case Include:
		return t.Apps.Has(a)
	case Exclude:
		return !t.Apps.Has(a)
	}
	return true
}

// Policy is the choices the rules follow.
type Policy struct {
	Tunnels []Tunnel
	// Direct destinations never go through a tunnel, but for an include
	// tunnel's apps.
	Direct []netip.Prefix
	// LocalDirect lets an include tunnel's apps reach private addresses
	// that the tunnel does not name itself.
	LocalDirect bool
	// Strict blocks what no tunnel takes while a tunnel carries every
	// address, except private addresses with LocalDirect and what an
	// exclude tunnel's list leaves out.
	Strict bool
}

// Table is a compiled Policy. It does not change, so any number of
// goroutines may use it.
type Table struct {
	policy  Policy
	include []*compiled
	direct  Prefixes[bool]
	// rest finds the tunnels, other than include ones, for a destination.
	rest  Prefixes[[]*Tunnel]
	hosts []hostRule
	full  bool
}

type compiled struct {
	*Tunnel
	ranges Prefixes[bool]
}

type hostRule struct {
	suffix string
	tunnel *Tunnel
}

var local = func() (t Prefixes[bool]) {
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4",
		"255.255.255.255/32", "fe80::/10", "fc00::/7", "ff00::/8"} {
		t.Insert(netip.MustParsePrefix(p), true)
	}
	return t
}()

// IsLocal reports whether a is a private, link-local or multicast address.
func IsLocal(a netip.Addr) bool {
	_, _, ok := local.Lookup(a)
	return ok
}

// Compile prepares p for lookups.
func Compile(p Policy) *Table {
	t := &Table{policy: p}
	for _, d := range p.Direct {
		t.direct.Insert(d, true)
	}
	shared := make(map[netip.Prefix][]*Tunnel)
	for i := range t.policy.Tunnels {
		n := &t.policy.Tunnels[i]
		if n.Split == Include {
			c := &compiled{Tunnel: n}
			for _, r := range n.Ranges {
				c.ranges.Insert(r, true)
			}
			t.include = append(t.include, c)
			continue
		}
		for _, r := range n.Ranges {
			r = r.Masked()
			shared[r] = append(shared[r], n)
			t.full = t.full || r.Bits() <= 1
		}
		for _, h := range n.Hosts {
			t.hosts = append(t.hosts, hostRule{strings.ToLower(strings.Trim(h, ".")), n})
		}
	}
	// The longest domain is the most specific.
	slices.SortStableFunc(t.hosts, func(a, b hostRule) int { return len(b.suffix) - len(a.suffix) })
	for r, tunnels := range shared {
		// A wider range steps in when a narrower one's tunnel leaves the
		// app out, so each range lists the wider ones' tunnels after its
		// own.
		for bits := r.Bits() - 1; bits >= 0; bits-- {
			tunnels = append(slices.Clip(tunnels), shared[netip.PrefixFrom(r.Addr(), bits).Masked()]...)
		}
		t.rest.Insert(r, tunnels)
	}
	return t
}

// Under reports whether host is the domain suffix or a name below it.
func Under(host, suffix string) bool {
	return host == suffix || (len(host) > len(suffix) && strings.HasSuffix(host, suffix) && host[len(host)-len(suffix)-1] == '.')
}

// Decide names the outbound f takes: a tunnel, Direct or Block. An unnamed
// flow is blocked where it would go directly and an include tunnel's apps
// would not, as it may be one of theirs.
func (t *Table) Decide(f *Flow) string {
	name := t.decide(f)
	if name == Direct && f.Unnamed &&
		slices.ContainsFunc(t.include, func(c *compiled) bool { return t.listed(c, f.Dst.Addr()) != Direct }) {
		return Block
	}
	return name
}

// listed is where the apps of the include tunnel c reach a.
func (t *Table) listed(c *compiled, a netip.Addr) string {
	_, bits, ok := c.ranges.Lookup(a)
	if t.policy.LocalDirect && (!ok || bits <= 1) && IsLocal(a) {
		return Direct
	}
	if !ok {
		return Block
	}
	return c.Name
}

func (t *Table) decide(f *Flow) string {
	a := f.Dst.Addr()
	for _, c := range t.include {
		if c.Apps.Has(f.App) {
			return t.listed(c, a)
		}
	}
	if f.Host != "" {
		host := strings.ToLower(strings.TrimSuffix(f.Host, "."))
		for _, h := range t.hosts {
			if Under(host, h.suffix) && h.tunnel.wants(f.App) {
				return h.tunnel.Name
			}
		}
	}
	if _, _, ok := t.direct.Lookup(a); ok {
		return Direct
	}
	tunnels, bits, _ := t.rest.Lookup(a)
	if t.policy.LocalDirect && bits <= 1 && IsLocal(a) {
		return Direct
	}
	left := false
	for _, n := range tunnels {
		if n.wants(f.App) {
			return n.Name
		}
		left = true
	}
	if t.policy.Strict && t.full && !left {
		return Block
	}
	return Direct
}
