package vnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"splitwire/internal/link"
	"splitwire/internal/packet"
	"splitwire/internal/route"
	"splitwire/internal/tcp"
	"splitwire/internal/tunnel"
	"splitwire/internal/udpio"
	"splitwire/internal/wg"
)

var (
	home4 = netip.MustParseAddr("10.200.0.2")
	home6 = netip.MustParseAddr("fd00:200::2")
	dns4  = netip.MustParseAddr("10.200.0.1")
)

// adapter is the apps' side of a device: what apps send leaves through it.
type adapter struct {
	link.Device
	mu sync.Mutex
	f  func([][]byte)
}

func newAdapter(d link.Device) *adapter {
	a := &adapter{Device: d}
	go func() {
		for d.Read(func(pkts [][]byte) {
			a.mu.Lock()
			f := a.f
			a.mu.Unlock()
			if f != nil {
				f(pkts)
			}
		}) == nil {
		}
	}()
	return a
}

func (a *adapter) Send(pkts [][]byte) {
	for _, b := range pkts {
		a.Write(b)
	}
}
func (a *adapter) Receive(f func([][]byte)) { a.mu.Lock(); a.f = f; a.mu.Unlock() }
func (a *adapter) Addr(v6 bool) netip.Addr {
	if v6 {
		return home6
	}
	return home4
}

// apps finds programs by their port.
type apps struct {
	mu    sync.Mutex
	ports map[uint16]string
	next  uint16
}

func (a *apps) port(name string) uint16 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.next++
	a.ports[a.next] = name
	return a.next
}

func (a *apps) Find(_ uint8, src, _ netip.AddrPort) (route.App, bool) {
	time.Sleep(time.Millisecond) // the system takes a moment
	a.mu.Lock()
	defer a.mu.Unlock()
	if n := a.ports[src.Port()]; n != "" {
		return route.App{Paths: []string{n, `C:\Windows\explorer.exe`}}, true
	}
	return route.App{}, false
}

// world answers every connection and datagram with its name first and what
// it was sent after that.
type world struct {
	name  string
	t     tunnel.Packets
	stack *tcp.Stack
	names atomic.Pointer[map[string]netip.Addr]
}

func newWorld(name string, t tunnel.Packets) *world {
	w := &world{name: name, t: t}
	w.stack = tcp.New(tcp.Config{MTU: t.MTU(), Send: func(b []byte) { t.Send([][]byte{b}) }})
	t.Receive(func(pkts [][]byte) {
		var p packet.Packet
		for _, b := range pkts {
			if p.Parse(b) == nil {
				w.input(&p)
			}
		}
		w.stack.Flush()
	})
	return w
}

func (w *world) input(p *packet.Packet) {
	switch {
	case p.Proto == packet.TCP:
		if w.stack.Input(p) || !tcp.IsSYN(p) {
			return
		}
		if c, err := w.stack.Accept(p); err == nil {
			if p.DstPort == 81 {
				c.Refuse()
				return
			}
			c.Complete()
			go echo(c, w.name)
		}
	case p.Proto == packet.UDP:
		k := p.Key.Reverse()
		if a := w.answer(p.DstPort, p.Payload(), p.SrcAddr()); a != nil {
			w.t.Send([][]byte{packet.AppendUDP(nil, &k, a)})
		}
	default:
		if a := packet.AppendEcho(nil, p); a != nil {
			w.t.Send([][]byte{a})
		}
	}
}

func (w *world) answer(port uint16, b []byte, from netip.AddrPort) []byte {
	if port != 53 {
		return fmt.Appendf(nil, "%s %s %s", w.name, from, b)
	}
	var m dnsmessage.Message
	if m.Unpack(b) != nil {
		return nil
	}
	m.Response = true
	q := m.Questions[0]
	if a, ok := (*w.names.Load())[q.Name.String()]; ok && q.Type == dnsmessage.TypeA {
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: a.As4()}}}
	}
	out, _ := m.Pack()
	return out
}

func echo(c net.Conn, name string) {
	defer c.Close()
	io.WriteString(c, name+"\n")
	io.Copy(c, c)
}

// streams is a tunnel of connections whose far end is a world.
type streams struct {
	w      *world
	client *Client
	mu     sync.Mutex
	last   tunnel.Target
}

func newStreams(name string) *streams {
	a, b := link.Pipe(9000)
	return &streams{w: newWorld(name, newAdapter(b)), client: func() *Client { c := NewClient(newAdapter(a)); c.Attach(); return c }()}
}

func (s *streams) DialTCP(ctx context.Context, t tunnel.Target) (net.Conn, error) {
	s.mu.Lock()
	s.last = t
	s.mu.Unlock()
	return s.client.DialTCP(ctx, t)
}
func (s *streams) OpenUDP(ctx context.Context, t tunnel.Target) (tunnel.UDP, error) {
	return s.client.OpenUDP(ctx, t)
}
func (s *streams) Close() error { return s.client.Close() }

// onLoopback keeps test sockets off the network, where Windows Firewall would
// ask about each test binary.
func onLoopback(v6 bool, port uint16) (*udpio.Conn, error) {
	if v6 {
		return udpio.ListenOn("udp6", netip.AddrPortFrom(netip.IPv6Loopback(), port), nil)
	}
	return udpio.ListenOn("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port), nil)
}

func newWireGuard(t testing.TB, name string, addr netip.Addr) (*wg.Tunnel, *world) {
	t.Helper()
	hk := wg.NewPrivateKey()
	fk := wg.NewPrivateKey()
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	far, err := wg.NewTunnel(wg.Config{PrivateKey: fk, Listen: onLoopback, Peers: []wg.PeerConfig{{PublicKey: hk.Public(), AllowedIPs: all}}}, addr, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	near, err := wg.NewTunnel(wg.Config{PrivateKey: hk, Listen: onLoopback, Peers: []wg.PeerConfig{{PublicKey: fk.Public(), AllowedIPs: all,
		Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), far.Port())}}}, addr, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { near.Close(); far.Close() })
	return near, newWorld(name, far)
}

type fixture struct {
	e      *Engine
	apps   *apps
	client *Client // whose packets leave through the adapter
	a      *adapter
	direct *streams
	dns    *Resolver
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	inside, outside := link.Pipe(1500)
	f := &fixture{apps: &apps{ports: make(map[uint16]string), next: 40000}, direct: newStreams("direct"), a: newAdapter(outside),
		dns: NewResolver(dns4, netip.Addr{})}
	f.e = New(Config{Device: inside, Addr4: home4, Addr6: home6, Direct: f.direct, Apps: f.apps, DNS: f.dns, Logf: t.Logf})
	f.client = NewClient(f.a)
	f.a.Receive(func(pkts [][]byte) {
		var p packet.Packet
		for _, b := range pkts {
			if p.Parse(b) == nil && p.Proto == packet.TCP {
				if !f.client.tcp.Input(&p) && tcp.IsSYN(&p) {
					c, err := f.client.tcp.Accept(&p)
					if err == nil {
						c.Complete()
						go echo(c, "home")
					}
				}
			} else {
				f.client.Input(&p)
			}
		}
		f.client.tcp.Flush()
	})
	t.Cleanup(f.e.Close)
	return f
}

func (f *fixture) dial(app, to string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dst := netip.MustParseAddrPort(to)
	src := home4
	if dst.Addr().Is6() {
		src = home6
	}
	return f.client.tcp.Dial(ctx, netip.AddrPortFrom(src, f.apps.port(app)), dst)
}

// through names the world that a connection of app's to an address reaches,
// after checking that data passes.
func (f *fixture) through(app, to string) (string, error) {
	c, err := f.dial(app, to)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	sent := bytes.Repeat([]byte("0123456789abcdef"), 20000)
	go func() {
		c.Write(sent)
		c.(*tcp.Conn).CloseWrite()
	}()
	b, err := io.ReadAll(c)
	if err != nil {
		return "", err
	}
	name, rest, _ := bytes.Cut(b, []byte("\n"))
	if !bytes.Equal(rest, sent) {
		return "", fmt.Errorf("%s returned %d bytes of %d", name, len(rest), len(sent))
	}
	return string(name), nil
}

func (f *fixture) check(t *testing.T, app, to, want string) {
	t.Helper()
	got, err := f.through(app, to)
	if want == route.Block {
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("%s to %s: got %q, %v, want it refused", app, to, got, err)
		}
		return
	}
	if err != nil || got != want {
		t.Errorf("%s to %s went through %q, %v, want %s", app, to, got, err, want)
	}
}

var everything = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

func include(name string, files ...string) route.Tunnel {
	return route.Tunnel{Name: name, Split: route.Include, Apps: route.NewApps(files), Ranges: everything}
}

// TestSplits runs several split tunnels of both kinds at once.
func TestSplits(t *testing.T) {
	f := newFixture(t)
	policy := route.Policy{LocalDirect: true, Direct: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	for i := range 4 {
		name := fmt.Sprintf("wg%d", i)
		// All tunnels have the same address, as those of one provider do.
		near, _ := newWireGuard(t, name, netip.MustParseAddr("10.5.0.2"))
		if err := f.e.AddPackets(name, near); err != nil {
			t.Fatal(err)
		}
		s := fmt.Sprintf("vless%d", i)
		if err := f.e.AddStreams(s, newStreams(s)); err != nil {
			t.Fatal(err)
		}
		policy.Tunnels = append(policy.Tunnels, include(name, `C:\`+name+`.exe`), include(s, `C:\`+s+`.exe`))
	}
	office, _ := newWireGuard(t, "office", netip.MustParseAddr("10.9.0.2"))
	f.e.AddPackets("office", office)
	rest := newStreams("rest")
	f.e.AddStreams("rest", rest)
	policy.Tunnels = append(policy.Tunnels,
		route.Tunnel{Name: "office", Ranges: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")}},
		route.Tunnel{Name: "rest", Split: route.Exclude, Apps: route.NewApps([]string{`C:\game.exe`}), Ranges: everything},
		include("down", `C:\down.exe`))
	f.e.SetPolicy(policy)

	var wait sync.WaitGroup
	for range 3 {
		for i := range 4 {
			for _, kind := range []string{"wg", "vless"} {
				name := fmt.Sprintf("%s%d", kind, i)
				wait.Go(func() { f.check(t, `c:\`+name+`.EXE`, "1.1.1.1:443", name) })
			}
		}
		wait.Go(func() { f.check(t, `C:\other.exe`, "1.1.1.1:443", "rest") })
		wait.Go(func() { f.check(t, `C:\other.exe`, "[2001:db8::1]:443", "rest") })
		wait.Go(func() { f.check(t, `C:\game.exe`, "1.1.1.1:443", "direct") })
		wait.Go(func() { f.check(t, `C:\other.exe`, "10.9.3.3:443", "office") })
		wait.Go(func() { f.check(t, `C:\other.exe`, "192.168.1.1:80", "direct") })
		wait.Go(func() { f.check(t, `C:\wg0.exe`, "192.168.1.1:80", "direct") })
		wait.Go(func() { f.check(t, `C:\wg0.exe`, "203.0.113.9:80", "wg0") })
		wait.Go(func() { f.check(t, `C:\other.exe`, "203.0.113.9:80", "direct") })
		wait.Go(func() { f.check(t, `C:\down.exe`, "1.1.1.1:443", route.Block) })
		// WireGuard here has no IPv6, so its app must not leak it.
		wait.Go(func() { f.check(t, `C:\wg0.exe`, "[2001:db8::1]:443", route.Block) })
		// Refusals pass through both kinds.
		wait.Go(func() { f.check(t, `C:\wg0.exe`, "1.1.1.1:81", route.Block) })
		wait.Go(func() { f.check(t, `C:\vless0.exe`, "1.1.1.1:81", route.Block) })
	}
	wait.Wait()

	f.e.Remove("wg0")
	f.check(t, `C:\wg0.exe`, "1.1.1.1:443", route.Block)
	f.check(t, `C:\wg1.exe`, "1.1.1.1:443", "wg1")
}

// TestRemove checks that open connections end with their tunnel.
func TestRemove(t *testing.T) {
	f := newFixture(t)
	near, _ := newWireGuard(t, "wg", netip.MustParseAddr("10.5.0.2"))
	f.e.AddPackets("wg", near)
	f.e.AddStreams("vless", newStreams("vless"))
	f.e.SetPolicy(route.Policy{Tunnels: []route.Tunnel{include("wg", "/wg"), include("vless", "/vless")}})
	for _, name := range []string{"wg", "vless"} {
		c, err := f.dial("/"+name, "1.1.1.1:443")
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, len(name)+1)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(name, err)
		}
		f.e.Remove(name)
		c.Write([]byte("still there?"))
		if n, err := c.Read(b); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("%s: read %d, %v after its tunnel went, want a reset", name, n, err)
		}
	}
}

func (f *fixture) udp(t *testing.T, app string) *clientUDP {
	t.Helper()
	f.client.mu.Lock()
	defer f.client.mu.Unlock()
	// The client takes only its own ports, so the app gets one of them.
	a := netip.AddrPortFrom(home4, f.client.port())
	u := &clientUDP{c: f.client, local: a, in: make(chan datagram, 64), done: make(chan struct{})}
	u.deadline.Store(new(time.Time))
	f.client.udp[a] = u
	f.apps.mu.Lock()
	f.apps.ports[a.Port()] = app
	f.apps.mu.Unlock()
	return u
}

func ask(t *testing.T, u tunnel.UDP, to string, b []byte) (string, error) {
	t.Helper()
	if err := u.WriteTo(b, tunnel.Target{Addr: netip.MustParseAddrPort(to)}); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(3 * time.Second))
	r := make([]byte, 65535)
	n, from, err := u.ReadFrom(r)
	if err == nil && from.String() != to {
		t.Errorf("answer from %s, want %s", from, to)
	}
	return string(r[:n]), err
}

func TestUDP(t *testing.T) {
	f := newFixture(t)
	near, _ := newWireGuard(t, "wg", netip.MustParseAddr("10.5.0.2"))
	f.e.AddPackets("wg", near)
	f.e.AddStreams("vless", newStreams("vless"))
	f.e.SetPolicy(route.Policy{Tunnels: []route.Tunnel{include("wg", "/wg"), include("vless", "/vless"), include("down", "/down")}})
	for _, name := range []string{"wg", "vless", "direct"} {
		u := f.udp(t, "/"+name)
		var seen string
		for _, to := range []string{"1.1.1.1:443", "8.8.8.8:3478", "1.1.1.1:443"} {
			a, err := ask(t, u, to, []byte("hello"))
			var world, from, text string
			fmt.Sscan(a, &world, &from, &text)
			if err != nil || world != name || text != "hello" {
				t.Errorf("%s: got %q, %v", name, a, err)
			}
			// One app socket is one address to every server.
			if seen != "" && seen != from {
				t.Errorf("%s: servers see %s and %s", name, seen, from)
			}
			seen = from
		}
	}
	if a, err := ask(t, f.udp(t, "/down"), "1.1.1.1:443", []byte("x")); err == nil {
		t.Errorf("an app whose tunnel is down got %q", a)
	}
}

// TestInbound opens a connection from the far end of a tunnel to an app.
func TestInbound(t *testing.T) {
	f := newFixture(t)
	near, w := newWireGuard(t, "wg", netip.MustParseAddr("10.5.0.2"))
	f.e.AddPackets("wg", near)
	f.e.SetPolicy(route.Policy{Tunnels: []route.Tunnel{include("wg", "/wg")}})
	f.check(t, "/wg", "1.1.1.1:443", "wg") // so that the far end knows where to send
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := w.stack.Dial(ctx, netip.MustParseAddrPort("10.5.0.1:50000"), netip.MustParseAddrPort("10.5.0.2:8080"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "home\n" {
		t.Fatalf("got %q, %v", b, err)
	}
}

func query(t *testing.T, name string) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDNS(t *testing.T) {
	f := newFixture(t)
	near, w := newWireGuard(t, "wg", netip.MustParseAddr("10.5.0.2"))
	w.names.Store(&map[string]netip.Addr{"git.office.example.": netip.MustParseAddr("198.51.100.7")})
	f.direct.w.names.Store(&map[string]netip.Addr{"example.com.": netip.MustParseAddr("192.0.2.5")})
	s := newStreams("vless")
	s.w.names.Store(&map[string]netip.Addr{"video.example.": netip.MustParseAddr("192.0.2.6")})
	f.e.AddPackets("wg", near)
	f.e.AddStreams("vless", s)
	server := []netip.AddrPort{netip.MustParseAddrPort("9.9.9.9:53")}
	f.dns.SetRules([]DNSRule{{"", route.Direct, server}, {"office.example", "wg", server}, {"video.example", "vless", server}, {"gone.example", "down", server}})
	f.e.SetPolicy(route.Policy{Tunnels: []route.Tunnel{{Name: "vless", Hosts: []string{"video.example"}}, {Name: "wg", Hosts: []string{"office.example"}}}})
	u := f.udp(t, `C:\Windows\System32\svchost.exe`)
	for name, want := range map[string]string{"git.office.example.": "198.51.100.7", "example.com.": "192.0.2.5", "video.example.": "192.0.2.6"} {
		a, err := ask(t, u, "10.200.0.1:53", query(t, name))
		if err != nil {
			t.Fatal(name, err)
		}
		var m dnsmessage.Message
		if err := m.Unpack([]byte(a)); err != nil || m.ID != 77 || len(m.Answers) != 1 {
			t.Fatalf("%s: %+v, %v", name, m, err)
		}
		if got := netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A).String(); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
	a, err := ask(t, u, "10.200.0.1:53", query(t, "x.gone.example."))
	var m dnsmessage.Message
	if err != nil || m.Unpack([]byte(a)) != nil || m.RCode != dnsmessage.RCodeServerFailure || len(m.Questions) != 1 {
		t.Errorf("a name whose tunnel is down: %+v, %v", m, err)
	}
	// The name decides the tunnel, and a tunnel that opens connections
	// hears it.
	f.check(t, "/any", "192.0.2.6:443", "vless")
	if s.last.Host != "video.example" {
		t.Errorf("the tunnel was asked for %q", s.last)
	}
	f.check(t, "/any", "198.51.100.7:443", "wg")
	f.check(t, "/any", "192.0.2.5:443", "direct")

	c, err := f.dial("/any", "10.200.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	// The worlds answer DNS over UDP only, so over TCP their echo comes
	// back, which is no DNS message; an answer of any kind shows the path.
	writeMessage(c, query(t, "x.gone.example."))
	if b, err := readMessage(c); err != nil || m.Unpack(b) != nil || m.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("over TCP: %+v, %v", m, err)
	}
}
