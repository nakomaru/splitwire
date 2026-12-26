package oracle

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"splitwire/internal/link"
	"splitwire/internal/route"
	"splitwire/internal/tunnel"
	"splitwire/internal/vless"
	"splitwire/internal/vnet"
)

// home is the apps' side of an adapter.
type home struct{ link.Device }

func (h home) Send(pkts [][]byte) {
	for _, b := range pkts {
		h.Write(b)
	}
}

func (h home) Receive(f func([][]byte)) {
	go func() {
		for h.Read(f) == nil {
		}
	}()
}

func (h home) Addr(v6 bool) netip.Addr {
	if v6 {
		return netip.Addr{}
	}
	return netip.MustParseAddr("10.200.0.2")
}

type byDestination map[uint16]string

func (b byDestination) Find(_ uint8, _, dst netip.AddrPort) (route.App, bool) {
	return route.App{Paths: []string{b[dst.Port()]}}, true
}

// TestEngine carries two apps through two Xray servers at once, over the
// whole engine.
func TestEngine(t *testing.T) {
	inside, outside := link.Pipe(1500)
	apps := byDestination{}
	e := vnet.New(vnet.Config{Device: inside, Addr4: home{}.Addr(false), Direct: &tunnel.Direct{}, Apps: apps, Logf: t.Logf})
	defer e.Close()
	client := vnet.NewClient(home{outside})
	policy := route.Policy{}
	var targets []tunnel.Target
	for _, name := range []string{"one", "two"} {
		c, err := vless.New(server(t, vless.Vision, "reality", false))
		if err != nil {
			t.Fatal(err)
		}
		if err := e.AddStreams(name, c); err != nil {
			t.Fatal(err)
		}
		to := listen(t, func(c net.Conn) { io.Copy(c, c) })
		targets = append(targets, to)
		apps[to.Addr.Port()] = "/" + name
		policy.Tunnels = append(policy.Tunnels, route.Tunnel{Name: name, Split: route.Include, Apps: route.NewApps([]string{"/" + name}),
			Ranges: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
	}
	e.SetPolicy(policy)
	client.Attach()
	var wait sync.WaitGroup
	for i := range 12 {
		wait.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			c, err := client.DialTCP(ctx, targets[i%2])
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(20 * time.Second))
			echoes(t, c, 2<<20)
		})
	}
	wait.Wait()
	udp(t, client.OpenUDP, 1300)
}
