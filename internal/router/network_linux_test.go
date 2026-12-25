package router

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"splitwire/internal/tunnel"
	"splitwire/internal/vnet"
	"splitwire/internal/wg"
)

// These tests build a small internet out of network namespaces: two
// computers behind a router, and a server outside that is also the far end
// of two tunnels. They need root and change nothing outside the namespaces.

func TestMain(m *testing.M) {
	if h := os.Getenv("SPLITWIRE_HELPER"); h != "" {
		if err := helper(strings.Fields(h)); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// helper is what the test binary does inside a namespace.
func helper(args []string) error {
	switch args[0] {
	case "get":
		c, err := net.DialTimeout("tcp", args[1], 3*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		fmt.Print(line)
		return err
	case "lookup":
		r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, args[1])
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		a, err := r.LookupNetIP(ctx, "ip4", args[2])
		if err != nil {
			return err
		}
		fmt.Println(a[0])
		return nil
	case "say":
		if err := say(args[1], args[2]); err != nil {
			return err
		}
		fmt.Println("ready")
		select {}
	case "world":
		return world(args[1:])
	}
	return fmt.Errorf("no helper %s", args[0])
}

// say answers every connection with a name.
func say(address, name string) error {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			fmt.Fprintf(c, "%s %s\n", name, host)
			c.Close()
		}
	}()
	return nil
}

// sayDNS answers every lookup with an address.
func sayDNS(address, answer string) error {
	c, err := net.ListenPacket("udp", address)
	if err != nil {
		return err
	}
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil {
				continue
			}
			m.Response, m.Additionals = true, nil
			if q := m.Questions[0]; q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60},
					Body: &dnsmessage.AResource{A: netip.MustParseAddr(answer).As4()}}}
			}
			if out, err := m.Pack(); err == nil {
				c.WriteTo(out, from)
			}
		}
	}()
	return nil
}

// far is a server's end of a WireGuard tunnel as an adapter.
type far struct {
	*wg.Tunnel
	in chan [][]byte
}

func (f *far) Read(use func([][]byte)) error {
	p, ok := <-f.in
	if !ok {
		return net.ErrClosed
	}
	use(p)
	return nil
}
func (f *far) Write(b []byte) error { f.Send([][]byte{append([]byte(nil), b...)}); return nil }

// inner leads every connection of a tunnel to one server of this computer,
// and lookups to another.
type inner struct {
	tunnel.Direct
	web, dns netip.AddrPort
}

func (i *inner) DialTCP(ctx context.Context, _ tunnel.Target) (net.Conn, error) {
	return i.Direct.DialTCP(ctx, tunnel.Target{Addr: i.web})
}

func (i *inner) OpenUDP(ctx context.Context, _ tunnel.Target) (tunnel.UDP, error) {
	u, err := i.Direct.OpenUDP(ctx, tunnel.Target{Addr: i.dns})
	return &redirected{u, i.dns}, err
}

type redirected struct {
	tunnel.UDP
	to netip.AddrPort
}

func (r *redirected) WriteTo(b []byte, _ tunnel.Target) error {
	return r.UDP.WriteTo(b, tunnel.Target{Addr: r.to})
}

func (r *redirected) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	n, _, err := r.UDP.ReadFrom(b)
	return n, netip.MustParseAddrPort("10.64.0.1:53"), err
}

// world is the internet: args are pairs of a tunnel's name and its two keys.
func world(args []string) error {
	if err := say("0.0.0.0:80", "direct"); err != nil {
		return err
	}
	if err := sayDNS("1.1.1.1:53", "10.0.0.1"); err != nil {
		return err
	}
	for i := 0; i+2 < len(args); i += 3 {
		name := args[i]
		web, dns := fmt.Sprintf("127.0.0.1:%d", 8000+i), fmt.Sprintf("127.0.0.1:%d", 8001+i)
		if err := say(web, name); err != nil {
			return err
		}
		if err := sayDNS(dns, fmt.Sprintf("10.0.0.%d", 100+i)); err != nil {
			return err
		}
		all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		t, err := wg.NewTunnel(wg.Config{PrivateKey: key(args[i+1]), ListenPort: uint16(51820 + i),
			Peers: []wg.PeerConfig{{PublicKey: key(args[i+2]), AllowedIPs: all}}}, netip.MustParseAddr("10.64.0.1"), netip.Addr{})
		if err != nil {
			return err
		}
		f := &far{t, make(chan [][]byte, 256)}
		t.Receive(func(p [][]byte) {
			var kept [][]byte
			for _, b := range p {
				kept = append(kept, append([]byte(nil), b...))
			}
			f.in <- kept
		})
		vnet.New(vnet.Config{Device: f, Addr4: netip.MustParseAddr("10.64.0.1"), Forward: true,
			Direct: &inner{web: netip.MustParseAddrPort(web), dns: netip.MustParseAddrPort(dns)}})
	}
	fmt.Println("ready")
	select {}
}

func key(s string) (k wg.Key) {
	b, _ := base64.StdEncoding.DecodeString(s)
	copy(k[:], b)
	return k
}

type lab struct {
	t *testing.T
	n string // the namespaces' prefix
}

func (l *lab) sh(script string) string {
	l.t.Helper()
	out, err := exec.Command("sh", "-ec", strings.ReplaceAll(script, "NS_", l.n)).CombinedOutput()
	if err != nil {
		l.t.Fatalf("%s\n%v: %s", script, err, out)
	}
	return string(out)
}

// in has the test binary help inside a namespace.
func (l *lab) in(where string, args ...string) *exec.Cmd {
	self, _ := os.Executable()
	c := exec.Command("ip", append([]string{"netns", "exec", l.n + where}, self)...)
	c.Env = append(os.Environ(), "SPLITWIRE_HELPER="+strings.Join(args, " "))
	return c
}

func (l *lab) check(what, where, want string, args ...string) {
	l.t.Helper()
	out, err := l.in(where, args...).CombinedOutput()
	got := strings.TrimSpace(string(out))
	if want == "" && err == nil || want != "" && !strings.HasPrefix(got, want) {
		l.t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

// start runs a command until the test ends, and waits for a line of its
// output.
func (l *lab) start(c *exec.Cmd, line string) *exec.Cmd {
	l.t.Helper()
	r, w := io.Pipe()
	c.Stdout, c.Stderr = w, w
	if err := c.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { c.Process.Kill(); c.Wait(); w.Close() })
	seen := make(chan bool, 1)
	go func() {
		s := bufio.NewScanner(r)
		for s.Scan() {
			l.t.Logf("%s", s.Text())
			if strings.Contains(s.Text(), line) {
				select {
				case seen <- true:
				default:
				}
			}
		}
	}()
	select {
	case <-seen:
	case <-time.After(10 * time.Second):
		l.t.Fatalf("%v does not say %q", c.Args, line)
	}
	return c
}

func TestNetwork(t *testing.T) {
	if os.Getenv("SPLITWIRE_NETNS") == "" {
		t.Skip("set SPLITWIRE_NETNS=1 to build a network of namespaces, as root")
	}
	l := &lab{t, fmt.Sprintf("sw%d", os.Getpid()%10000)}
	t.Cleanup(func() {
		for _, n := range []string{"a", "b", "r", "w"} {
			exec.Command("ip", "netns", "del", l.n+n).Run()
		}
	})
	l.sh(`
for n in a b r w; do ip netns add NS_$n; ip -n NS_$n link set lo up; done
r() { ip netns exec NS_r "$@"; }
r sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
r ip link add br-lan address 02:00:00:00:77:01 type bridge
r ip addr add 192.168.77.1/24 dev br-lan
r ip link set br-lan up
for c in a:10 b:11; do
  n=${c%:*}; i=${c#*:}
  ip link add NS_$n type veth peer name eth0 netns NS_$n address 02:00:00:00:77:$i
  ip link set NS_$n netns NS_r
  r ip link set NS_$n master br-lan up
  ip -n NS_$n addr add 192.168.77.$i/24 dev eth0
  ip -n NS_$n link set eth0 up
  ip -n NS_$n route add default via 192.168.77.1
done
ip link add NS_w type veth peer name eth0 netns NS_w
ip link set NS_w netns NS_r name wan
r ip addr add 203.0.113.2/24 dev wan
r ip link set wan up
r ip route add default via 203.0.113.1
ip -n NS_w addr add 203.0.113.1/24 dev eth0
ip -n NS_w addr add 1.1.1.1/32 dev lo
ip -n NS_w link set eth0 up
r nft -f - <<X
table ip lab {
  chain post { type nat hook postrouting priority srcnat; oifname "wan" masquerade; }
  chain pre { type nat hook prerouting priority dstnat; iifname "wan" tcp dport 8080 dnat to 192.168.77.10:80; }
}
X
`)
	near := [2]wg.Key{wg.NewPrivateKey(), wg.NewPrivateKey()}
	end := [2]wg.Key{wg.NewPrivateKey(), wg.NewPrivateKey()}
	text := func(k wg.Key) string { return base64.StdEncoding.EncodeToString(k[:]) }
	l.start(l.in("w", "world", "one", text(end[0]), text(near[0].Public()), "two", text(end[1]), text(near[1].Public())), "ready")

	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i, n := range []string{"one", "two"} {
		// The first server goes by a name, which the engine looks up
		// outside every tunnel.
		write(n+".conf", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.64.0.%d/32\nDNS = 10.64.0.1\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.1:%d\n",
			text(near[i]), 2, text(end[i].Public()), 51820+3*i))
	}
	write("resolv", "nameserver 1.1.1.1\n")
	write("leases", "0 02:00:00:00:77:10 192.168.77.10 desk *\n")
	settings := func(s string) { write("settings", "config splitwire main\n"+s) }
	const both = "config tunnel one\n option enabled 1\n option mode include\n list device desk\n" +
		"config tunnel two\n option enabled 1\n option mode include\n list device 192.168.77.11\n"
	settings(both)

	bin := filepath.Join(dir, "splitwired")
	build := exec.Command("go", "build", "-o", bin, "splitwire/cmd/splitwired")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	daemon := func() *exec.Cmd {
		return exec.Command("ip", "netns", "exec", l.n+"r", bin, "-config", filepath.Join(dir, "settings"), "-tunnels", dir,
			"-socket", filepath.Join(dir, "sock"), "-resolv", filepath.Join(dir, "resolv"), "-leases", filepath.Join(dir, "leases"), "run")
	}
	l.start(l.in("a", "say", "0.0.0.0:80", "desk"), "ready")

	l.check("before", "a", "direct 203.0.113.2", "get", "1.1.1.1:80")
	d := l.start(daemon(), "two is up")
	time.Sleep(200 * time.Millisecond)
	l.check("a computer by name", "a", "one", "get", "1.1.1.1:80")
	l.check("a computer by address", "b", "two", "get", "1.1.1.1:80")
	l.check("the router", "r", "direct 203.0.113.2", "get", "1.1.1.1:80")
	l.check("the local network", "b", "desk 192.168.77.11", "get", "192.168.77.10:80")
	l.check("a connection from outside", "w", "desk 203.0.113.1", "get", "203.0.113.2:8080")
	l.check("a lookup of the router's", "r", "10.0.0.10", "lookup", "1.1.1.1:53", "a.example")

	// One tunnel for everyone, but for one computer and one address.
	settings("list direct 203.0.113.0/24\nconfig tunnel two\n option enabled 1\n option mode exclude\n list device 02:00:00:00:77:10\n")
	d.Process.Signal(syscall.SIGHUP)
	time.Sleep(1500 * time.Millisecond)
	l.check("an excluded computer", "a", "direct", "get", "1.1.1.1:80")
	l.check("any other computer", "b", "two", "get", "1.1.1.1:80")
	l.check("the router", "r", "two", "get", "1.1.1.1:80")
	l.check("Always direct", "b", "direct", "get", "203.0.113.1:80")

	// Without the engine nothing leaves another way, until it returns.
	d.Process.Kill()
	d.Wait()
	l.check("after the engine died", "b", "", "get", "1.1.1.1:80")
	settings(both)
	d = l.start(daemon(), "two is up")
	time.Sleep(200 * time.Millisecond)
	l.check("after the engine returned", "b", "two", "get", "1.1.1.1:80")

	d.Process.Signal(os.Interrupt)
	d.Wait()
	l.check("after a clean end", "b", "direct 203.0.113.2", "get", "1.1.1.1:80")
	if left := l.sh("ip -n NS_r rule; ip netns exec NS_r nft list tables; ip -n NS_r route show table all"); strings.Contains(left, "5357") || strings.Contains(left, "splitwire") {
		t.Errorf("what the engine leaves behind:\n%s", left)
	}
}
