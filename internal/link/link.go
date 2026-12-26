// Package link holds the network adapters the engine reads apps' packets
// from.
package link

import (
	"net"
	"sync"
)

// Device is a network adapter of the system, from the inside: reading gives
// the IP packets apps send, and writing delivers packets to them.
type Device interface {
	// Read waits for packets and calls f with a batch of them. The packets
	// are only valid during the call, and f may change them in place.
	Read(f func(pkts [][]byte)) error
	// Write delivers one IP packet. It may be called from any goroutine,
	// does not keep the slice, and drops the packet when the system does
	// not keep up.
	Write(pkt []byte) error
	// MTU is the largest packet either way.
	MTU() int
	// Close ends the adapter and any Read under way.
	Close() error
}

// Pipe is a pair of devices in memory: what one writes, the other reads.
func Pipe(mtu int) (Device, Device) {
	a, b := make(chan []byte, 4096), make(chan []byte, 4096)
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done) }) }
	return &pipe{in: a, out: b, mtu: mtu, done: done, stop: stop}, &pipe{in: b, out: a, mtu: mtu, done: done, stop: stop}
}

type pipe struct {
	in, out chan []byte
	mtu     int
	done    chan struct{}
	stop    func()
	batch   [][]byte
}

func (p *pipe) Read(f func([][]byte)) error {
	select {
	case b := <-p.in:
		p.batch = append(p.batch[:0], b)
	case <-p.done:
		return net.ErrClosed
	}
	for len(p.batch) < 64 {
		select {
		case b := <-p.in:
			p.batch = append(p.batch, b)
			continue
		default:
		}
		break
	}
	f(p.batch)
	return nil
}

func (p *pipe) Write(b []byte) error {
	select {
	case p.out <- append([]byte(nil), b...):
	case <-p.done:
		return net.ErrClosed
	default:
	}
	return nil
}

func (p *pipe) MTU() int     { return p.mtu }
func (p *pipe) Close() error { p.stop(); return nil }
