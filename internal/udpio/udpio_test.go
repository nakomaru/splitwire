package udpio

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func pair(t testing.TB) (a, b *Conn) {
	t.Helper()
	open := func() *Conn {
		c, err := ListenOn("udp4", netip.MustParseAddrPort("127.0.0.1:0"), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	return open(), open()
}

// Runs arrive as the datagrams that were sent, with and without help from
// the kernel.
func TestRuns(t *testing.T) {
	for _, segments := range []bool{true, false} {
		a, b := pair(t)
		if !a.segments.Load() {
			t.Log("no segmentation offload here")
		}
		if !segments {
			a.segments.Store(false)
		}
		var want [][]byte
		for _, size := range []int{1, 500, 1400} {
			for _, count := range []int{1, 2, 63, 90} {
				var run []byte
				for i := range count {
					n := size
					if i == count-1 {
						n = (size + 1) / 2
					}
					d := bytes.Repeat([]byte{byte(i + 1)}, n)
					want = append(want, d)
					run = append(run, d...)
				}
				if err := a.Send(run, size, b.LocalAddr()); err != nil {
					t.Fatal(err)
				}
			}
		}
		buf := make([]byte, BufferSize)
		b.c.SetReadDeadline(time.Now().Add(5 * time.Second))
		for len(want) > 0 {
			n, size, src, err := b.Receive(buf)
			if err != nil {
				t.Fatal(err)
			}
			if src != a.LocalAddr() {
				t.Fatalf("from %s", src)
			}
			for run := buf[:n]; len(run) > 0; {
				d := run[:min(size, len(run))]
				run = run[len(d):]
				if !bytes.Equal(d, want[0]) {
					t.Fatalf("got %d bytes of %d, want %d of %d", len(d), d[0], len(want[0]), want[0][0])
				}
				want = want[1:]
			}
		}
	}
}

func BenchmarkSend(b *testing.B) {
	for _, segments := range []bool{true, false} {
		b.Run(fmt.Sprintf("runs=%t", segments), func(b *testing.B) {
			from, to := pair(b)
			from.segments.Store(segments && from.segments.Load())
			go func() {
				buf := make([]byte, BufferSize)
				for {
					if _, _, _, err := to.Receive(buf); err != nil {
						return
					}
				}
			}()
			run := make([]byte, 45*1420)
			b.SetBytes(int64(len(run)))
			for b.Loop() {
				if err := from.Send(run, 1420, to.LocalAddr()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
