package link

import (
	"net"
	"sync"
	"sync/atomic"
)

// Switch is a device whose adapter can be exchanged while it runs, for
// systems that make a new adapter for each change of its settings.
type Switch struct {
	mtu    int
	cur    atomic.Pointer[Device]
	mu     sync.Mutex
	moved  *sync.Cond
	closed bool
}

// NewSwitch returns a device without an adapter: nothing arrives, and what
// is written is dropped.
func NewSwitch(mtu int) *Switch {
	s := &Switch{mtu: mtu}
	s.moved = sync.NewCond(&s.mu)
	return s
}

// Set puts d, or nothing for nil, in the place of the last adapter and
// closes that one.
func (s *Switch) Set(d Device) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		if d != nil {
			d.Close()
		}
		return
	}
	var p *Device
	if d != nil {
		p = &d
	}
	if old := s.cur.Swap(p); old != nil {
		(*old).Close()
	}
	s.moved.Broadcast()
}

// Read implements Device.
func (s *Switch) Read(f func([][]byte)) error {
	for {
		p := s.cur.Load()
		if p != nil && (*p).Read(f) == nil {
			return nil
		}
		s.mu.Lock()
		for !s.closed && s.cur.Load() == p {
			s.moved.Wait()
		}
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
	}
}

// Write implements Device.
func (s *Switch) Write(b []byte) error {
	if p := s.cur.Load(); p != nil {
		return (*p).Write(b)
	}
	return nil
}

// MTU implements Device.
func (s *Switch) MTU() int { return s.mtu }

// Close implements Device.
func (s *Switch) Close() error {
	s.Set(nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.moved.Broadcast()
	return nil
}
