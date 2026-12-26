package hub

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"splitwire/internal/link"
	"splitwire/internal/route"
	"splitwire/internal/tunnel"
	"splitwire/internal/vnet"
)

type nothing struct{ closed bool }

func (*nothing) DialTCP(context.Context, tunnel.Target) (net.Conn, error) {
	return nil, errors.New("nothing")
}
func (*nothing) OpenUDP(context.Context, tunnel.Target) (tunnel.UDP, error) {
	return nil, errors.New("nothing")
}
func (n *nothing) Close() error { n.closed = true; return nil }

// What a tunnel is for stays blocked when the system refuses a route,
// whether that happens as the tunnel is reserved or as it connects.
func TestReservation(t *testing.T) {
	d, _ := link.Pipe(1500)
	dns := vnet.NewResolver(Resolver, netip.Addr{})
	e := vnet.New(vnet.Config{Device: d, Addr4: Adapter4.Addr(), Addr6: Adapter6.Addr(), Direct: &nothing{}, DNS: dns})
	refuse := 0
	var plan Plan
	c := NewCore(NewPhysical(nil), e, dns, Options{}, func(p *Plan) error {
		plan = *p
		if refuse > 0 {
			refuse--
			return errors.New("a route is refused")
		}
		return nil
	})
	defer c.Close()
	home := Tunnel{Name: "home", Ranges: prefixes("0.0.0.0/0")}
	check := func(when string, running bool) {
		t.Helper()
		f := route.Flow{Dst: netip.MustParseAddrPort("203.0.113.7:443")}
		if got := route.Compile(plan.policy).Decide(&f); got != "home" || len(plan.Routes) == 0 {
			t.Errorf("%s: traffic goes %s, with the routes %v", when, got, plan.Routes)
		}
		if up := e.Streams("home") != nil; up != running {
			t.Errorf("%s: running is %t", when, up)
		}
	}
	refuse = 1
	if c.Reserve(home) == nil {
		t.Error("nobody heard that the reservation had a problem")
	}
	check("reserved", false)
	for refuse = range 3 {
		first := refuse > 0
		s := new(nothing)
		if err := c.AddStreams(home, s); (err != nil) != first || s.closed != first {
			t.Errorf("connected with %v, closed %t", err, s.closed)
		}
		check("connected", !first)
		if !first {
			c.Remove("home")
			c.Reserve(home)
		}
	}
	if err := c.AddStreams(home, new(nothing)); err != nil {
		t.Fatal(err)
	}
	check("at last", true)
}
