package vnet

import (
	"errors"
	"io"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"splitwire/internal/route"
	"splitwire/internal/tunnel"
)

// Open flows follow a change of the rules: one app socket goes out
// directly, waits for its tunnel, goes through it and comes back.
func TestRulesChange(t *testing.T) {
	f := newFixture(t)
	near, _ := newWireGuard(t, "wg", netip.MustParseAddr("10.5.0.2"))
	const to = "1.1.1.1:443"
	u := f.udp(t, "/app")
	goes := func(want string) {
		t.Helper()
		for end := time.Now().Add(4 * time.Second); ; {
			if err := u.WriteTo([]byte("hello"), tunnel.Target{Addr: netip.MustParseAddrPort(to)}); err != nil {
				t.Fatal(err)
			}
			u.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			b := make([]byte, 100)
			n, _, err := u.ReadFrom(b)
			if want == route.Block {
				if err == nil {
					t.Errorf("a waiting app got %q", b[:n])
				}
				return
			}
			if err == nil && strings.HasPrefix(string(b[:n]), want+" ") {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("it doesn't go through %s: %q, %v", want, b[:n], err)
			}
		}
	}
	all := func(name string) route.Policy {
		return route.Policy{Tunnels: []route.Tunnel{{Name: name, Ranges: everything}}}
	}
	goes("direct")
	c, err := f.dial("/app", to)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, len("direct\n"))); err != nil {
		t.Fatal(err)
	}
	// Rules that leave the flows where they are leave them alone.
	f.e.SetPolicy(route.Policy{Strict: true})
	b := make([]byte, 5)
	c.Write([]byte("hello"))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Errorf("rules that change nothing for it: %q, %v", b, err)
	}
	for _, name := range []string{"wg", "vless"} {
		f.e.SetPolicy(all(name))
		if name == "wg" {
			if _, err := c.Read(b); !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("a direct connection goes on beside the tunnel: %v", err)
			}
		}
		goes(route.Block)
		if name == "wg" {
			f.e.AddPackets(name, near)
		} else {
			f.e.AddStreams(name, newStreams(name))
		}
		f.e.SetPolicy(all(name))
		goes(name)
	}
	f.e.SetPolicy(route.Policy{})
	goes("direct")
}

// A flow whose app the system fails to name is blocked beside an include
// tunnel, and tried again a little later.
func TestUnnamed(t *testing.T) {
	f := newFixture(t)
	f.e.AddStreams("vless", newStreams("vless"))
	f.e.SetPolicy(route.Policy{LocalDirect: true, Tunnels: []route.Tunnel{include("vless", "/vless")}})
	u := f.udp(t, "")
	if a, err := ask(t, u, "1.1.1.1:443", []byte("x")); err == nil {
		t.Errorf("an app without a name got %q", a)
	}
	f.check(t, "", "192.168.1.1:80", "direct")
	f.check(t, "/other", "1.1.1.1:443", "direct")
	f.apps.mu.Lock()
	f.apps.ports[u.local.Port()] = "/vless"
	f.apps.mu.Unlock()
	for end := time.Now().Add(2 * sweepEvery); ; {
		u.WriteTo([]byte("x"), tunnel.Target{Addr: netip.MustParseAddrPort("1.1.1.1:443")})
		u.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		b := make([]byte, 100)
		if n, _, err := u.ReadFrom(b); err == nil {
			if !strings.HasPrefix(string(b[:n]), "vless ") {
				t.Errorf("it goes through %q", b[:n])
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("it stays blocked although the system names it now")
		}
	}
}
