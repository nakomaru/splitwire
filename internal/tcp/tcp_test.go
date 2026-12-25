package tcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"splitwire/internal/packet"
)

// faults describe a network.
type faults struct {
	delay   time.Duration
	jitter  time.Duration
	loss    float64
	rate    float64 // bytes a second, or 0
	backlog int     // bytes queued before the rate drops the rest
}

// path carries packets one way.
type path struct {
	faults
	mu    sync.Mutex
	rng   *rand.Rand
	queue chan timed
	free  time.Time
	lost  int
	done  chan struct{}
}

type timed struct {
	at  time.Time
	pkt []byte
}

func newPath(f faults, seed uint64) *path {
	return &path{
		faults: f,
		rng:    rand.New(rand.NewPCG(seed, 7)),
		queue:  make(chan timed, 1<<16),
		done:   make(chan struct{}),
	}
}

func (l *path) send(pkt []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.loss > 0 && l.rng.Float64() < l.loss {
		l.lost++
		return
	}
	now := time.Now()
	at := now
	if l.rate > 0 {
		if l.free.Before(now) {
			l.free = now
		}
		if l.free.Sub(now).Seconds()*l.rate > float64(l.backlog) {
			l.lost++
			return
		}
		l.free = l.free.Add(time.Duration(float64(len(pkt)) / l.rate * 1e9))
		at = l.free
	}
	at = at.Add(l.delay)
	if l.jitter > 0 {
		at = at.Add(time.Duration(l.rng.Int64N(int64(l.jitter))))
	}
	select {
	case l.queue <- timed{at, bytes.Clone(pkt)}:
	default:
		l.lost++
	}
}

// deliver hands the packets to in when they are due, and calls flush after
// each batch.
func (l *path) deliver(in func([]byte), flush func()) {
	if l.jitter > 0 {
		// Reordering needs a timer for each packet, and one goroutine that
		// runs in.
		ready := make(chan []byte, 1<<16)
		go func() {
			for {
				select {
				case t := <-l.queue:
					time.AfterFunc(time.Until(t.at), func() { ready <- t.pkt })
				case <-l.done:
					return
				}
			}
		}()
		for {
			select {
			case p := <-ready:
				in(p)
				flush()
			case <-l.done:
				return
			}
		}
	}
	for {
		select {
		case t := <-l.queue:
			if d := time.Until(t.at); d > 0 {
				time.Sleep(d)
			}
			in(t.pkt)
			for range 63 {
				if len(l.queue) == 0 || l.delay > 0 {
					break
				}
				in((<-l.queue).pkt)
			}
			flush()
		case <-l.done:
			return
		}
	}
}

var (
	clientAddr = netip.MustParseAddr("10.8.0.2")
	serverAddr = netip.MustParseAddrPort("203.0.113.7:80")
)

// wire joins two stacks. SYNs that reach the server are accepted and passed
// to handle.
func wire(t testing.TB, mtu int, local bool, there, back faults, handle func(*Conn)) *Stack {
	t.Helper()
	up, down := newPath(there, 1), newPath(back, 2)
	client := New(Config{MTU: mtu, Send: up.send, Local: local})
	server := New(Config{MTU: mtu, Send: down.send, Local: local})
	into := func(s *Stack, accept bool) func([]byte) {
		return func(b []byte) {
			var p packet.Packet
			if err := p.Parse(b); err != nil {
				t.Error(err)
				return
			}
			if !p.ChecksumOK() {
				t.Error("bad checksum")
			}
			if s.Input(&p) {
				return
			}
			if accept && IsSYN(&p) {
				c, err := s.Accept(&p)
				if err != nil {
					return
				}
				if handle == nil {
					c.Refuse()
					return
				}
				c.Complete()
				go handle(c)
				return
			}
			if r := AppendReset(nil, &p); r != nil {
				s.cfg.Send(r)
			}
		}
	}
	go up.deliver(into(server, true), server.Flush)
	go down.deliver(into(client, false), client.Flush)
	t.Cleanup(func() {
		client.Close()
		server.Close()
		close(up.done)
		close(down.done)
	})
	return client
}

func dial(t testing.TB, s *Stack, port uint16) *Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := s.Dial(ctx, netip.AddrPortFrom(clientAddr, port), serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func echo(c *Conn) {
	io.Copy(c, struct{ io.Reader }{c})
	c.CloseWrite()
}

// transfer sends n random bytes both ways at once and checks them.
func transfer(t testing.TB, c net.Conn, n int, seed uint64) {
	t.Helper()
	var key [32]byte
	key[0] = byte(seed)
	c.SetDeadline(time.Now().Add(60 * time.Second))
	sum := sha256.New()
	errs := make(chan error, 1)
	go func() {
		w := io.MultiWriter(c, sum)
		_, err := io.CopyBuffer(w, io.LimitReader(rand.NewChaCha8(key), int64(n)), make([]byte, 37<<10))
		if err == nil {
			err = c.(interface{ CloseWrite() error }).CloseWrite()
		}
		errs <- err
	}()
	got := sha256.New()
	m, err := io.Copy(got, struct{ io.Reader }{c})
	if err != nil {
		t.Fatalf("read after %d bytes: %v", m, err)
	}
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	if m != int64(n) || !bytes.Equal(sum.Sum(nil), got.Sum(nil)) {
		t.Fatalf("got %d of %d bytes, or others", m, n)
	}
}

func TestTransfer(t *testing.T) {
	for _, c := range []struct {
		name string
		path faults
		mtu  int
		n    int
		lo   bool
	}{
		{"local", faults{}, 1500, 64 << 20, true},
		{"local jumbo", faults{}, 9000, 64 << 20, true},
		{"delay", faults{delay: 10 * time.Millisecond}, 1420, 16 << 20, false},
		{"loss", faults{delay: 5 * time.Millisecond, loss: 0.02}, 1420, 4 << 20, false},
		{"heavy loss", faults{delay: 2 * time.Millisecond, loss: 0.15}, 1420, 256 << 10, false},
		{"reordering", faults{delay: 5 * time.Millisecond, jitter: 2 * time.Millisecond}, 1420, 4 << 20, false},
		{"bottleneck", faults{delay: 10 * time.Millisecond, rate: 20e6, backlog: 200 << 10}, 1420, 16 << 20, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := wire(t, c.mtu, c.lo, c.path, c.path, echo)
			start := time.Now()
			transfer(t, dial(t, s, 5000), c.n, 1)
			t.Logf("%.0f Mbit/s", float64(c.n)*8/time.Since(start).Seconds()/1e6)
			for range 100 {
				if s.Len() == 0 {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			if c.lo {
				t.Fatalf("%d connections left", s.Len())
			}
		})
	}
}

func TestMany(t *testing.T) {
	s := wire(t, 1500, true, faults{}, faults{}, echo)
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() { transfer(t, dial(t, s, uint16(6000+i)), 100<<10, uint64(i)) })
	}
	wg.Wait()
}

func TestRefused(t *testing.T) {
	s := wire(t, 1500, true, faults{}, faults{}, nil)
	_, err := s.Dial(context.Background(), netip.AddrPortFrom(clientAddr, 5000), serverAddr)
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatal(err)
	}
}

func TestDialCanceled(t *testing.T) {
	s := New(Config{MTU: 1500, Send: func([]byte) {}})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := s.Dial(ctx, netip.AddrPortFrom(clientAddr, 5000), serverAddr)
	if !errors.Is(err, context.DeadlineExceeded) || s.Len() != 0 {
		t.Fatal(err, s.Len())
	}
}

// A slow reader closes the window, and the data flows on once it reads.
func TestSlowReader(t *testing.T) {
	release := make(chan struct{})
	got := make(chan int64, 1)
	s := wire(t, 1500, true, faults{}, faults{}, func(c *Conn) {
		<-release
		n, _ := io.Copy(io.Discard, struct{ io.Reader }{c})
		got <- n
	})
	c := dial(t, s, 5000)
	c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	n, err := c.Write(make([]byte, 8<<20))
	if !errors.Is(err, os.ErrDeadlineExceeded) || n < 1<<20 || n > 3<<20 {
		t.Fatalf("wrote %d bytes: %v", n, err)
	}
	c.SetWriteDeadline(time.Time{})
	close(release)
	m, err := c.Write(make([]byte, 8<<20))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	select {
	case g := <-got:
		if g != int64(n+m) {
			t.Fatalf("got %d of %d bytes", g, n+m)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("stuck")
	}
}

// Closing with unread bytes resets the peer.
func TestCloseUnread(t *testing.T) {
	s := wire(t, 1500, true, faults{}, faults{}, func(c *Conn) {
		io.ReadFull(c, make([]byte, 1))
		time.Sleep(50 * time.Millisecond)
		c.Close()
	})
	c := dial(t, s, 5000)
	c.Write(make([]byte, 100))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatal(err)
	}
}

func TestReadDeadline(t *testing.T) {
	s := wire(t, 1500, true, faults{}, faults{}, func(*Conn) {})
	c := dial(t, s, 5000)
	c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}

func BenchmarkLocal(b *testing.B) {
	for _, mtu := range []int{1500, 9000, 65535} {
		b.Run(map[int]string{1500: "1500", 9000: "9000", 65535: "65535"}[mtu], func(b *testing.B) {
			s := wire(b, mtu, true, faults{}, faults{}, func(c *Conn) { io.Copy(io.Discard, struct{ io.Reader }{c}) })
			c := dial(b, s, 5000)
			buf := make([]byte, 256<<10)
			b.SetBytes(int64(len(buf)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.Write(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
