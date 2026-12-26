package vnet

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"splitwire/internal/link"
	"splitwire/internal/route"
	"splitwire/internal/tunnel"
)

var (
	tunAddr = netip.MustParsePrefix("10.200.0.2/24")
	tunHost = "10.200.0.9"
)

// loopback is a tunnel of connections that end at a server of this
// computer.
type loopback struct {
	tunnel.Direct
	to netip.AddrPort
}

func (l *loopback) DialTCP(ctx context.Context, _ tunnel.Target) (net.Conn, error) {
	return l.Direct.DialTCP(ctx, tunnel.Target{Addr: l.to})
}

func newTUN(t testing.TB, mtu int) link.Device {
	t.Helper()
	d, err := link.NewTUN("swtest%d", tunAddr, mtu)
	if err != nil {
		if os.Geteuid() == 0 && os.Getenv("SPLITWIRE_TUN") != "" {
			t.Fatal(err)
		}
		t.Skip("no TUN here: ", err)
	}
	return d
}

func serve(t testing.TB, f func(net.Conn)) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort()
}

// TestKernel has the TCP of Linux as the app.
func TestKernel(t *testing.T) {
	d := newTUN(t, 1500)
	to := serve(t, func(c net.Conn) { io.Copy(c, c); c.(*net.TCPConn).CloseWrite() })
	e := New(Config{Device: d, Addr4: tunAddr.Addr(), Direct: &loopback{to: to}, Logf: t.Logf})
	defer e.Close()
	sent := make([]byte, 8<<20)
	rand.Read(sent)
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			c, err := net.Dial("tcp4", tunHost+":7")
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			go func() { c.Write(sent); c.(*net.TCPConn).CloseWrite() }()
			if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, sent) {
				t.Errorf("got %d bytes, %v", len(got), err)
			}
		})
	}
	wait.Wait()
	e.SetPolicy(route.Policy{Tunnels: []route.Tunnel{{Name: "down", Ranges: everything}}})
	if c, err := net.Dial("tcp4", tunHost+":7"); err == nil {
		c.Close()
		t.Error("connected through a tunnel that is not there")
	}
}

// BenchmarkKernel is one connection of an app: up to a server, or down
// from one.
func BenchmarkKernel(b *testing.B) {
	const chunk = 1 << 20
	for _, way := range []string{"up", "down"} {
		b.Run(way, func(b *testing.B) {
			d := newTUN(b, 1500)
			done := make(chan struct{}, 1)
			to := serve(b, func(c net.Conn) {
				if way == "up" {
					io.CopyN(io.Discard, c, int64(b.N)*chunk)
					done <- struct{}{}
				} else {
					buf := make([]byte, chunk)
					for range b.N {
						c.Write(buf)
					}
				}
				c.Close()
			})
			e := New(Config{Device: d, Addr4: tunAddr.Addr(), Direct: &loopback{to: to}})
			defer e.Close()
			c, err := net.Dial("tcp4", tunHost+":7")
			if err != nil {
				b.Fatal(err)
			}
			defer c.Close()
			b.SetBytes(chunk)
			b.ResetTimer()
			if way == "up" {
				buf := make([]byte, chunk)
				for range b.N {
					if _, err := c.Write(buf); err != nil {
						b.Fatal(err)
					}
				}
				<-done
			} else if n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{io.LimitReader(c, int64(b.N)*chunk)}, make([]byte, chunk)); n != int64(b.N)*chunk {
				b.Fatal(n, err)
			}
		})
	}
}
