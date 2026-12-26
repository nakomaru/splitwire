//go:build linux

package phone

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"splitwire/internal/packet"
)

// app stands for the Android app.
type app struct {
	t       *testing.T
	c       *net.UnixConn
	p       *Phone
	reports chan Report
	owners  map[string][]string // packages by source
}

func newApp(t *testing.T) *app {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	engine, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	p := open(engine)
	go func() { done <- p.serve() }()
	a := &app{t: t, c: c, p: p, reports: make(chan Report, 1000), owners: map[string][]string{
		"198.18.53.2:1001": {"com.game"}, "198.18.53.2:1002": {"com.other"}}}
	t.Cleanup(func() {
		c.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the engine outlives the app")
		}
	})
	go func() {
		s := bufio.NewScanner(c)
		for s.Scan() {
			var r Report
			if err := json.Unmarshal(s.Bytes(), &r); err != nil {
				t.Error(err)
			}
			if r.Op == "who" {
				a.order(Order{Op: "owner", ID: r.ID, Packages: a.owners[r.Src]}, -1)
				continue
			}
			a.reports <- r
		}
	}()
	return a
}

func (a *app) order(o Order, fd int) {
	b, _ := json.Marshal(o)
	var oob []byte
	if fd >= 0 {
		oob = unix.UnixRights(fd)
	}
	a.c.WriteMsgUnix(append(b, '\n'), oob, nil)
}

// plan waits for the last plan of a burst.
func (a *app) plan() Report {
	a.t.Helper()
	var last Report
	wait := 3 * time.Second
	for {
		select {
		case r := <-a.reports:
			if r.Op == "plan" {
				last, wait = r, 300*time.Millisecond
			}
		case <-time.After(wait):
			if last.Op == "" {
				a.t.Fatal("no plan")
			}
			return last
		}
	}
}

// adapter gives the engine an adapter whose packets the test sees.
func (a *app) adapter(serial int) int {
	a.t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		a.t.Fatal(err)
	}
	a.t.Cleanup(func() { unix.Close(fds[0]) })
	unix.SetsockoptTimeval(fds[0], unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	a.order(Order{Op: "tun", Serial: serial}, fds[1])
	unix.Close(fds[1])
	return fds[0]
}

func say(t *testing.T, fd int, port int, to netip.AddrPort) *packet.Packet {
	t.Helper()
	k := packet.NewKey(packet.UDP, netip.MustParseAddrPort(fmt.Sprintf("198.18.53.2:%d", port)), to)
	unix.Write(fd, packet.AppendUDP(nil, &k, []byte("hello")))
	b := make([]byte, 2000)
	n, err := unix.Read(fd, b)
	for err == unix.EINTR {
		n, err = unix.Read(fd, b)
	}
	if err == unix.EAGAIN {
		return nil
	}
	if err != nil {
		t.Fatalf("port %d: %v", port, err)
	}
	p := new(packet.Packet)
	if err := p.Parse(b[:n]); err != nil {
		t.Fatal(err)
	}
	return p
}

// down is a tunnel whose server is not there.
const down = "[VLESS]\nServer = 127.0.0.1:1\nID = 6ba7b810-9dad-11d1-80b4-00c04fd430c8\nServerName = a.example\n[SplitWire]\nMode = %s\nApp = com.game\n"

func TestPhone(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 100)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			echo.WriteTo(b[:n], from)
		}
	}()
	to := echo.LocalAddr().(*net.UDPAddr).AddrPort()

	a := newApp(t)
	a.order(Order{Op: "network", Servers: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, -1)
	a.order(Order{Op: "settings", AllowLAN: true, Tunnels: []Tunnel{{"my games", fmt.Sprintf(down, "include")}, {"bad", "nonsense"}}}, -1)
	p := a.plan()
	if !slices.Equal(p.Apps, []string{"com.game"}) || len(p.Routes) != 2 || p.DNS != "198.18.53.1" {
		t.Errorf("a tunnel for one app plans %+v", p)
	}
	fd := a.adapter(p.Serial)
	if r := say(t, fd, 1001, to); r != nil {
		t.Errorf("the app of a tunnel without a server got %+v", r.Key)
	}
	if r := say(t, fd, 1002, to); r == nil || string(r.Payload()) != "hello" {
		t.Errorf("another app got %+v", r)
	}

	// A change of the plan brings another adapter, which replaces the first.
	a.order(Order{Op: "settings", AllowLAN: true, Tunnels: []Tunnel{{"games", fmt.Sprintf(down, "exclude")}}}, -1)
	if p = a.plan(); p.Apps != nil {
		t.Errorf("a tunnel for all but one app plans %+v", p)
	}
	next := a.adapter(p.Serial)
	if r := say(t, next, 1001, to); r == nil || r.Proto != packet.UDP {
		t.Errorf("the excluded app got %+v", r)
	}
	if n, err := unix.Read(fd, make([]byte, 10)); n != 0 || err != nil {
		t.Errorf("the first adapter is still open: %d, %v", n, err)
	}

	a.order(Order{Op: "settings"}, -1)
	if p = a.plan(); len(p.Routes) != 0 {
		t.Errorf("without tunnels the plan is %+v", p)
	}
	a.order(Order{Op: "settings", Tunnels: []Tunnel{{"my games", fmt.Sprintf(down, "full")}, {"bad", "nonsense"}}}, -1)
	for r := range a.reports {
		if r.Op == "states" && len(r.Tunnels) == 2 {
			if r.Tunnels[0].Name != "bad" || r.Tunnels[0].State != "failed" || r.Tunnels[1].Name != "my games" {
				t.Errorf("the tunnels are %+v", r.Tunnels)
			}
			break
		}
	}
}

// Questions about apps are answered while a change of settings takes its
// time, a connection whose app stays unknown does not leave outside the
// tunnel, and with the kill switch nothing does while a tunnel cannot be
// read.
func TestPhoneCareful(t *testing.T) {
	a := newApp(t)
	busy, free := make(chan struct{}), make(chan struct{})
	go a.p.core.With(func() { close(busy); <-free })
	<-busy
	a.order(Order{Op: "settings"}, -1)
	to := netip.MustParseAddrPort("127.0.0.1:9")
	start := time.Now()
	if got, _ := a.p.Find(packet.UDP, netip.MustParseAddrPort("198.18.53.2:1002"), to); !slices.Equal(got.Paths, []string{"com.other"}) || time.Since(start) > time.Second {
		t.Errorf("during a change the app is %v after %s", got.Paths, time.Since(start))
	}
	close(free)

	far := netip.MustParseAddrPort("203.0.113.5:9")
	a.order(Order{Op: "settings", Tunnels: []Tunnel{{"games", fmt.Sprintf(down, "include")}}}, -1)
	fd := a.adapter(a.plan().Serial)
	if r := say(t, fd, 1003, far); r == nil || r.Proto != packet.ICMP {
		t.Errorf("an app without a name got %+v", r)
	}

	a.order(Order{Op: "settings", KillSwitch: true, Tunnels: []Tunnel{{"games", fmt.Sprintf(down, "include")}, {"bad", "nonsense"}}}, -1)
	p := a.plan()
	if p.Apps != nil || len(p.Routes) != 2 {
		t.Errorf("a tunnel that cannot be read plans %+v", p)
	}
	fd = a.adapter(p.Serial)
	if r := say(t, fd, 1002, far); r == nil || r.Proto != packet.ICMP {
		t.Errorf("beside a tunnel that cannot be read, an app got %+v", r)
	}
	a.order(Order{Op: "settings", KillSwitch: true, Tunnels: []Tunnel{{"bad", "nonsense"}}}, -1)
	if p = a.plan(); len(p.Routes) != 2 {
		t.Errorf("a tunnel that cannot be read plans %+v on its own", p)
	}
}
