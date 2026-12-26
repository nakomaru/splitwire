package router

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"splitwire/internal/hub"
	"splitwire/internal/link"
	"splitwire/internal/tunnel"
	"splitwire/internal/vnet"
)

var (
	adapter4 = hub.Adapter4.Addr()
	adapter6 = hub.Adapter6.Addr()
	resolver = hub.Resolver
	// resolver6 answers the lookups that go to IPv6 servers.
	resolver6 = netip.MustParseAddr("fd53:7769:7265::1")
)

// What the engine calls its own among the kernel's numbers.
const (
	// mark is on the packets the engine sends, and on connections from
	// outside, which leave the way they came.
	mark     = 0x5357
	table    = 5357
	priority = 5356 // and the one after it
)

// Paths are where the system keeps its files.
type Paths struct {
	Resolv string // the DNS servers of the internet connection
	Leases string // the DHCP server's leases
}

// OpenWrt has the paths of OpenWrt.
var OpenWrt = Paths{Resolv: "/tmp/resolv.conf.d/resolv.conf.auto", Leases: "/tmp/dhcp.leases"}

// Router is a running engine for everyone behind this computer.
type Router struct {
	*hub.Runner
	core   *hub.Core
	nl     *netlink
	tun    *link.TUN
	index  int
	hasV6  bool
	paths  Paths
	closed chan struct{}

	unwatch func()
	events  chan struct{}

	mu         sync.Mutex
	settings   Settings
	network    string
	interfaces []string

	// What the kernel has; the core calls apply under its lock.
	applied map[entry]bool
	rules   bool
	dnsOn   bool
}

// Open creates the adapter. Until tunnels come up it carries nothing.
func Open(name string, p Paths) (*Router, error) {
	r := &Router{paths: p, applied: make(map[entry]bool), closed: make(chan struct{}), events: make(chan struct{}, 1)}
	var err error
	if r.nl, err = newNetlink(); err != nil {
		return nil, err
	}
	if r.tun, err = link.NewTUN(name, hub.Adapter4, hub.DefaultMTU); err != nil {
		r.nl.close()
		return nil, err
	}
	fail := func(err error) (*Router, error) { r.tun.Close(); r.nl.close(); return nil, err }
	i, err := net.InterfaceByName(r.tun.Name)
	if err != nil {
		return fail(err)
	}
	r.index = i.Index
	if err := r.nl.addAddress(r.index, hub.Adapter6); err != nil {
		log.Printf("Without IPv6: %v", err)
	} else {
		r.hasV6 = true
	}
	if err := errors.Join(r.nl.flush(table), r.nl.setRules(false, priority, table, mark)); err != nil {
		return fail(err)
	}
	physical := hub.NewPhysical(func(fd uintptr, _ bool) error {
		return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	})
	dns := vnet.NewResolver(resolver, resolver6)
	engine := vnet.New(vnet.Config{Device: r.tun, Addr4: adapter4, Addr6: adapter6, Direct: &tunnel.Direct{Control: physical.Control},
		Apps: &devices{neighbors: r.nl.neighbors, leases: p.Leases}, DNS: dns, Logf: log.Printf, Forward: true})
	r.core = hub.NewCore(physical, engine, dns, hub.Options{}, r.apply)
	r.Runner = hub.NewRunner(r.core, nil)
	r.follow()
	if r.unwatch, err = watch(r.poke); err != nil {
		r.Close()
		return nil, err
	}
	go r.track()
	return r, nil
}

func (r *Router) poke() {
	select {
	case r.events <- struct{}{}:
	default:
	}
}

// track follows the internet connection. The system changes in bursts, and
// its DNS servers without notice.
func (r *Router) track() {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.closed:
			return
		case <-r.events:
			select {
			case <-r.closed:
				return
			case <-time.After(time.Second):
			}
		case <-tick.C:
		}
		if r.follow() {
			r.mu.Lock()
			s := r.settings
			r.mu.Unlock()
			// Names of the Always direct list may lead elsewhere now.
			if err := r.Apply(&s); err != nil {
				log.Print(err)
			}
			r.Runner.Moved()
		}
	}
}

// follow takes in where the internet is now, and reports whether that
// changed.
func (r *Router) follow() bool {
	servers := resolveServers(r.paths.Resolv)
	v4, v6 := r.nl.hasDefault(false), r.nl.hasDefault(true)
	now := fmt.Sprint(servers, v4, v6)
	r.mu.Lock()
	defer r.mu.Unlock()
	if now == r.network {
		return false
	}
	r.network = now
	r.core.Physical.Set(servers, v6)
	log.Printf("Internet connection: IPv4 %v, IPv6 %v, DNS servers %v", v4, v6, servers)
	return true
}

// Apply runs the router by s.
func (r *Router) Apply(s *Settings) error {
	r.mu.Lock()
	r.settings = *s
	r.mu.Unlock()
	o := s.Options
	o.Direct = slices.Clone(o.Direct)
	for _, host := range s.DirectHosts {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		found, err := r.core.Physical.Resolver().LookupNetIP(ctx, "ip", host)
		cancel()
		if err != nil {
			log.Printf("Always direct %s: %v", host, err)
			continue
		}
		for _, a := range found {
			a = a.Unmap()
			o.Direct = append(o.Direct, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	// The core applies a plan with each step, so the interfaces come first.
	r.core.With(func() { r.interfaces, r.rules = s.Interfaces, false })
	err := r.core.SetOptions(o)
	r.Runner.Set(s.Tunnels)
	return err
}

// apply brings routes, rules and DNS in line with the plan.
func (r *Router) apply(p *hub.Plan) error {
	want := make(map[entry]bool)
	for _, d := range p.Routes {
		want[entry{d, unix.RTN_UNICAST}] = true
	}
	if len(p.Routes) > 0 {
		for _, d := range p.Direct {
			if want[entry{d, unix.RTN_UNICAST}] {
				continue
			}
			want[entry{d.Masked(), unix.RTN_THROW}] = true
		}
	}
	if p.Blocks {
		// These hold what the adapter carries if the engine ever dies.
		want[entry{netip.MustParsePrefix("0.0.0.0/0"), unix.RTN_UNREACHABLE}] = true
		want[entry{netip.MustParsePrefix("::/0"), unix.RTN_UNREACHABLE}] = true
	}
	for e := range want {
		if r.applied[e] || e.dst.Addr().Is6() && !r.hasV6 {
			continue
		}
		if err := r.nl.addRoute(e, table, r.index); err != nil {
			return fmt.Errorf("route %s: %w", e.dst, err)
		}
		r.applied[e] = true
	}
	for e := range r.applied {
		if want[e] {
			continue
		}
		if err := r.nl.delRoute(e, table, r.index); err != nil {
			return fmt.Errorf("remove the route %s: %w", e.dst, err)
		}
		delete(r.applied, e)
	}
	on := len(want) > 0
	if dns := p.DNS(); on != r.rules || dns != r.dnsOn {
		text := ""
		if on {
			text = ruleset(r.tun.Name, r.interfaces, dns)
		}
		if err := nft(text); err != nil {
			return err
		}
		if err := r.nl.setRules(on, priority, table, mark); err != nil {
			return err
		}
		r.rules, r.dnsOn = on, dns
		forgetNames()
	}
	return nil
}

// forgetNames has the router's DNS server drop the answers it remembers,
// which another server gave.
func forgetNames() { exec.Command("killall", "-q", "-HUP", "dnsmasq").Run() }

// ruleset is what the engine needs of the firewall. Connections from
// outside keep the mark that leads their answers back out, and lookups of
// the router's own DNS server go to the engine's.
func ruleset(adapter string, interfaces []string, dns bool) string {
	var lan []string
	for _, i := range append([]string{"lo", adapter}, interfaces...) {
		lan = append(lan, fmt.Sprintf("%q", i))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet splitwire {\n")
	fmt.Fprintf(&b, "\tchain arrive {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "\t\tct state new iifname != { %s } ct mark set %#x\n", strings.Join(lan, ", "), mark)
	fmt.Fprintf(&b, "\t\tct mark %#x meta mark set %#x\n\t}\n", mark, mark)
	fmt.Fprintf(&b, "\tchain leave {\n\t\ttype route hook output priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "\t\tct mark %#x meta mark set %#x\n\t}\n", mark, mark)
	if dns {
		fmt.Fprintf(&b, "\tchain lookups {\n\t\ttype nat hook output priority dstnat; policy accept;\n")
		fmt.Fprintf(&b, "\t\tmeta mark %#x accept\n\t\toifname \"lo\" accept\n", mark)
		fmt.Fprintf(&b, "\t\tmeta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to %s\n", resolver)
		fmt.Fprintf(&b, "\t\tmeta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 dnat ip6 to %s\n\t}\n", resolver6)
	}
	fmt.Fprintf(&b, "}\n")
	return b.String()
}

// nft replaces the engine's table of the firewall; an empty text removes
// it.
func nft(text string) error {
	c := exec.Command("nft", "-f", "-")
	c.Stdin = strings.NewReader("table inet splitwire\ndelete table inet splitwire\n" + text)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Close ends the tunnels and leaves the system as it was.
func (r *Router) Close() {
	close(r.closed)
	if r.unwatch != nil {
		r.unwatch()
	}
	r.Runner.Close()
	r.core.Close()
	if err := errors.Join(r.nl.flush(table), r.nl.setRules(false, priority, table, mark), nft("")); err != nil {
		log.Printf("Clean up: %v", err)
	}
	r.nl.close()
}
