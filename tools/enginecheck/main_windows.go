// Command enginecheck tries SplitWire's engine on a real Windows network
// adapter. It carries only addresses that are set aside for documentation,
// so the computer's other traffic does not notice, and it removes its
// adapter when it ends. The Wintun driver stays installed.
//
// It needs administrator rights. With -internet it also downloads a file
// with and without the engine, to compare the speed on the real network.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"splitwire/internal/bootstrap"
	"splitwire/internal/hub"
	"splitwire/internal/procs"
	"splitwire/internal/route"
	"splitwire/internal/tunnel"
)

var failed int

func report(ok bool, name, format string, args ...any) {
	word := "ok  "
	if !ok {
		word = "FAIL"
		failed++
	}
	fmt.Printf("%s %-34s %s\n", word, name, fmt.Sprintf(format, args...))
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		child(os.Args[2:])
		return
	}
	dir := flag.String("dir", "", "folder for wintun.dll and copies of this program (required)")
	internet := flag.Bool("internet", false, "also compare the speed of downloads from the internet")
	size := flag.Int("size", 50, "megabytes of each download with -internet")
	flag.Parse()
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	if *dir == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*dir, *internet, *size); err != nil {
		report(false, "run", "%v", err)
	}
	if failed > 0 {
		fmt.Printf("%d checks failed\n", failed)
		os.Exit(1)
	}
	fmt.Println("all checks passed")
}

func run(dir string, internet bool, size int) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("this needs administrator rights")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	dll, err := bootstrap.WintunIn(ctx, dir)
	cancel()
	if err != nil {
		return err
	}
	v := windows.RtlGetVersion()
	fmt.Printf("Windows %d.%d.%d, %s, %d processors, %s\n", v.MajorVersion, v.MinorVersion, v.BuildNumber, runtime.GOARCH, runtime.NumCPU(), runtime.Version())
	if err := split(dir, dll); err != nil {
		return err
	}
	for _, mtu := range []int{1500, 9000, 65535} {
		if err := speed(dll, mtu); err != nil {
			return err
		}
	}
	if internet {
		return download(dll, size)
	}
	return nil
}

var within = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}

// copyOf is this program under another name, which makes it another app.
func copyOf(dir, name string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, name)
	return p, os.WriteFile(p, b, 0o755)
}

// split runs several tunnels at once and sees which one each app gets.
func split(dir, dll string) error {
	start := time.Now()
	h, err := hub.Open(dll, 1500, hub.Options{KillSwitch: true, AllowLAN: true, Within: within})
	if err != nil {
		return err
	}
	defer h.Close()
	report(true, "adapter", "up after %d ms", time.Since(start).Milliseconds())

	apps := make(map[string]string)
	for _, n := range []string{"one.exe", "two.exe", "three.exe", "launcher.exe", "game.exe", "other.exe", "down.exe", "left.exe"} {
		if apps[n], err = copyOf(dir, n); err != nil {
			return err
		}
		defer os.Remove(apps[n])
	}
	include := func(name string, files ...string) hub.Tunnel {
		t := hub.Tunnel{Name: name, Split: route.Include, Ranges: everywhere}
		for _, f := range files {
			t.Apps = append(t.Apps, apps[f])
		}
		return t
	}
	// Every WireGuard tunnel has the same address, as those of one provider
	// have.
	a4, a6 := netip.MustParseAddr("10.5.0.2"), netip.MustParseAddr("fd00:5::2")
	for _, t := range []hub.Tunnel{include("wg-one", "one.exe"), include("wg-two", "two.exe"), include("wg-launcher", "launcher.exe"),
		{Name: "wg-rest", Split: route.Exclude, Apps: []string{apps["left.exe"]}, Ranges: everywhere}} {
		near, w, err := newWorld(t.Name, a4, a6)
		if err != nil {
			return err
		}
		defer w.close()
		if err := h.AddPackets(t, near, nil); err != nil {
			return err
		}
	}
	s, err := newLocal("stream-three")
	if err != nil {
		return err
	}
	if err := h.AddStreams(include("stream-three", "three.exe"), s); err != nil {
		return err
	}
	gone, w, err := newWorld("down", a4, a6)
	if err != nil {
		return err
	}
	defer w.close()
	w.close()
	if err := h.AddPackets(include("down", "down.exe"), gone, nil); err != nil {
		return err
	}

	type test struct{ app, args, want string }
	tests := []test{
		{"one.exe", "tcp 198.51.100.1:443", "wg-one"}, {"two.exe", "tcp 198.51.100.1:443", "wg-two"},
		{"three.exe", "tcp 198.51.100.1:443", "stream-three"}, {"other.exe", "tcp 198.51.100.1:443", "wg-rest"},
		{"one.exe", "tcp [2001:db8::1]:443", "wg-one"}, {"other.exe", "tcp [2001:db8::1]:443", "wg-rest"},
		{"one.exe", "udp 203.0.113.5:3478", "wg-one"}, {"two.exe", "udp 203.0.113.5:3478", "wg-two"},
		{"other.exe", "udp 203.0.113.5:3478", "wg-rest"},
		{"launcher.exe", "launch " + apps["game.exe"] + " tcp 198.51.100.1:443", "wg-launcher"},
		{"down.exe", "tcp 198.51.100.1:443", "nothing"},
		// Its traffic leaves directly, where nobody has these addresses.
		{"left.exe", "tcp 198.51.100.1:443", "nothing"},
	}
	var wait sync.WaitGroup
	for _, t := range tests {
		wait.Go(func() {
			out, err := exec.Command(apps[t.app], append([]string{"child"}, strings.Fields(t.args)...)...).CombinedOutput()
			got := strings.TrimSpace(string(out))
			if err != nil {
				got += " " + err.Error()
			}
			report(got == t.want, t.app+" "+strings.Fields(t.args)[0], "got %q, want %q", got, t.want)
		})
	}
	wait.Wait()

	f := procs.NewFinder()
	defer f.Close()
	c, err := net.Dial("tcp", "198.51.100.1:7")
	if err != nil {
		return err
	}
	defer c.Close()
	src, dst := c.LocalAddr().(*net.TCPAddr).AddrPort(), c.RemoteAddr().(*net.TCPAddr).AddrPort()
	const looks = 300
	begin, right := time.Now(), 0
	for range looks {
		if a, _ := f.Find(6, src, dst); a.PID == uint32(os.Getpid()) {
			right++
		}
	}
	report(right == looks, "app lookup", "%d of %d right, %d µs each", right, looks, time.Since(begin).Microseconds()/looks)
	return nil
}

// child is what the copies do.
func child(args []string) {
	switch args[0] {
	case "launch":
		// Start the game and leave, as launchers do. The game connects once
		// this process is gone.
		cmd := exec.Command(args[1], append([]string{"child", "wait"}, args[2:]...)...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			fmt.Println(err)
		}
		time.Sleep(1500 * time.Millisecond)
	case "wait":
		time.Sleep(4 * time.Second)
		child(args[1:])
	default:
		c, err := net.DialTimeout(args[0], args[1], 5*time.Second)
		if err != nil {
			fmt.Println("nothing")
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if args[0] == "udp" {
			c.Write([]byte("hello"))
		}
		b := make([]byte, 1500)
		n, err := c.Read(b)
		if err != nil {
			fmt.Println("nothing")
			return
		}
		name, _, _ := bytes.Cut(b[:n], []byte("\n"))
		fmt.Println(string(name))
	}
}

// cpu is the processor time this process has used.
func cpu() time.Duration {
	var created, ended, kernel, user windows.Filetime
	windows.GetProcessTimes(windows.CurrentProcess(), &created, &ended, &kernel, &user)
	ticks := func(f windows.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration(ticks(kernel)+ticks(user)) * 100 // they count 100 ns
}

// speed measures one connection through each kind of tunnel, with both ends
// on this computer.
func speed(dll string, mtu int) error {
	h, err := hub.Open(dll, mtu, hub.Options{Within: within})
	if err != nil {
		return err
	}
	defer h.Close()
	near, w, err := newWorld("wg", netip.MustParseAddr("10.5.0.2"), netip.Addr{})
	if err != nil {
		return err
	}
	defer w.close()
	if err := h.AddPackets(hub.Tunnel{Name: "wg", Ranges: within[:1]}, near, nil); err != nil {
		return err
	}
	s, err := newLocal("stream")
	if err != nil {
		return err
	}
	if err := h.AddStreams(hub.Tunnel{Name: "stream", Ranges: within[1:2]}, s); err != nil {
		return err
	}
	for _, t := range []struct{ name, host string }{{"stream", "203.0.113.1"}, {"wireguard", "198.51.100.1"}} {
		name := fmt.Sprintf("%s, MTU %d", t.name, mtu)
		down, busy, err := flood(t.host, true)
		if err != nil {
			return fmt.Errorf("%s down: %w", name, err)
		}
		report(true, name+" down", "%.2f Gbit/s, %.1f processors", down, busy)
		up, busy, err := flood(t.host, false)
		if err != nil {
			return fmt.Errorf("%s up: %w", name, err)
		}
		report(true, name+" up", "%.2f Gbit/s, %.1f processors", up, busy)
		ping, open, err := latency(t.host)
		if err != nil {
			return fmt.Errorf("%s latency: %w", name, err)
		}
		report(true, name+" latency", "%d µs there and back, %d µs to connect", ping.Microseconds(), open.Microseconds())
	}
	return nil
}

const floodFor = 3 * time.Second

func flood(host string, down bool) (gbit, processors float64, err error) {
	port := portSink
	if down {
		port = portFlow
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()
	b := make([]byte, 256<<10)
	rand.Read(b)
	var n int64
	start, used := time.Now(), cpu()
	for time.Since(start) < floodFor {
		var m int
		if down {
			m, err = c.Read(b)
		} else {
			m, err = c.Write(b)
		}
		n += int64(m)
		if err != nil {
			return 0, 0, err
		}
	}
	if !down {
		c.(*net.TCPConn).CloseWrite()
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		line, err := io.ReadAll(c)
		if err != nil {
			return 0, 0, err
		}
		if got := strings.TrimSpace(string(line)); got != strconv.FormatInt(n, 10) {
			return 0, 0, fmt.Errorf("%s bytes arrived of %d", got, n)
		}
	}
	d := time.Since(start)
	return float64(n) * 8 / d.Seconds() / 1e9, (cpu() - used).Seconds() / d.Seconds(), nil
}

func latency(host string) (ping, open time.Duration, err error) {
	var pings, opens []time.Duration
	for range 30 {
		start := time.Now()
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(portEcho)), 5*time.Second)
		if err != nil {
			return 0, 0, err
		}
		opens = append(opens, time.Since(start))
		b := make([]byte, 100)
		for range 20 {
			start := time.Now()
			c.Write(b)
			if _, err := io.ReadFull(c, b); err != nil {
				c.Close()
				return 0, 0, err
			}
			pings = append(pings, time.Since(start))
		}
		c.Close()
	}
	slices.Sort(pings)
	slices.Sort(opens)
	return pings[len(pings)/2], opens[len(opens)/2], nil
}

// download compares the real network with and without the engine. The
// engine carries only the addresses of the server.
func download(dll string, size int) error {
	const host = "speed.cloudflare.com"
	addrs, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip4", host)
	if err != nil {
		return err
	}
	fetch := func() (float64, error) {
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp4", netip.AddrPortFrom(addrs[0].Unmap(), 443).String())
		}}
		defer tr.CloseIdleConnections()
		start := time.Now()
		r, err := (&http.Client{Transport: tr, Timeout: 2 * time.Minute}).Get(fmt.Sprintf("https://%s/__down?bytes=%d", host, size*1000000))
		if err != nil {
			return 0, err
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			return 0, errors.New(r.Status)
		}
		n, err := io.Copy(io.Discard, r.Body)
		return float64(n) * 8 / time.Since(start).Seconds() / 1e6, err
	}
	var plain, through []string
	for range 3 {
		v, err := fetch()
		if err != nil {
			return err
		}
		plain = append(plain, fmt.Sprintf("%.0f", v))
		h, err := hub.Open(dll, 1500, hub.Options{Within: []netip.Prefix{netip.PrefixFrom(addrs[0].Unmap(), 32)}})
		if err != nil {
			return err
		}
		// A tunnel for nobody here sends everything through the engine and
		// out again directly.
		s, err := newLocal("nobody")
		if err == nil {
			err = h.AddStreams(hub.Tunnel{Name: "nobody", Split: route.Include, Apps: []string{`C:\nobody.exe`}, Ranges: everywhere}, s)
		}
		if err == nil {
			v, err = fetch()
		}
		h.Close()
		if err != nil {
			return err
		}
		through = append(through, fmt.Sprintf("%.0f", v))
	}
	report(true, "internet without the engine", "%s Mbit/s", strings.Join(plain, ", "))
	report(true, "internet through the engine", "%s Mbit/s", strings.Join(through, ", "))
	return nil
}

var _ tunnel.Streams = (*local)(nil)
