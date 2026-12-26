package wg

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"splitwire/internal/packet"
	"splitwire/internal/route"
	"splitwire/internal/udpio"
)

// Protocol limits (whitepaper, section 6.1).
const (
	rekeyAfterMessages  = 1 << 60
	rejectAfterMessages = 1<<64 - 1<<13 - 1
	rekeyAfter          = 120 * time.Second
	rejectAfter         = 180 * time.Second
	rekeyAttempt        = 90 * time.Second
	rekeyTimeout        = 5 * time.Second
	keepaliveTimeout    = 10 * time.Second
	cookieLife          = 120 * time.Second
	// minInitiationGap bounds how often one peer may start a handshake.
	minInitiationGap = 20 * time.Millisecond
)

// DefaultMTU fits a tunnel over IPv6 on an ordinary Ethernet path.
const DefaultMTU = 1420

// PeerConfig describes a peer.
type PeerConfig struct {
	PublicKey, PresharedKey Key
	// Endpoint is where the peer listens. A peer without one is reached
	// once it has spoken.
	Endpoint   netip.AddrPort
	AllowedIPs []netip.Prefix
	// Keepalive is the interval of packets that hold the path open; zero
	// sends none.
	Keepalive time.Duration
}

// Config describes a device.
type Config struct {
	PrivateKey Key
	ListenPort uint16
	MTU        int
	Peers      []PeerConfig
	Disguise   Disguise
	// Listen opens the sockets that reach peers; nil opens ordinary ones.
	Listen func(v6 bool, port uint16) (*udpio.Conn, error)
	// Deliver takes the IP packets that arrive. Calls never overlap, and
	// the packets are only valid until it returns.
	Deliver func(pkts [][]byte)
	// Logf reports events; nil discards them.
	Logf func(format string, args ...any)
}

// Device is a running WireGuard interface.
type Device struct {
	cfg   Config
	id    *identity
	peers []*Peer
	byKey map[Key]*Peer
	// allowed maps destinations to peers, and checks sources.
	allowed route.Prefixes[*Peer]

	mu      sync.RWMutex
	indices map[uint32]*slot
	socks   [2]*udpio.Conn // IPv4 and IPv6
	closed  bool

	work      chan *job
	incoming  chan *job
	control   chan controlMessage
	inFlight  atomic.Int32 // jobs in incoming
	deliverMu sync.Mutex
	pkts      [][]byte
	done      chan struct{}
	wg        sync.WaitGroup
}

// slot is what a receiver index stands for: a handshake under way or the
// keys that came of it.
type slot struct {
	peer *Peer
	keys *keypair
}

type controlMessage struct {
	kind int
	b    []byte
	src  netip.AddrPort
}

// New starts a device.
func New(cfg Config) (*Device, error) {
	if cfg.Listen == nil {
		cfg.Listen = func(v6 bool, port uint16) (*udpio.Conn, error) { return udpio.Listen(v6, port, nil) }
	}
	if cfg.MTU == 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	cfg.Disguise.fill()
	d := &Device{
		cfg: cfg, id: newIdentity(cfg.PrivateKey),
		byKey: make(map[Key]*Peer), indices: make(map[uint32]*slot),
		work: make(chan *job, 1024), incoming: make(chan *job, 1024),
		control: make(chan controlMessage, 64), done: make(chan struct{}),
	}
	var needs [2]bool
	for _, pc := range cfg.Peers {
		r, err := newRemote(d.id, pc.PublicKey, pc.PresharedKey)
		if err != nil {
			return nil, err
		}
		if d.byKey[pc.PublicKey] != nil {
			return nil, errors.New("wg: two peers have one public key")
		}
		p := newPeer(d, r, pc)
		d.peers = append(d.peers, p)
		d.byKey[pc.PublicKey] = p
		for _, a := range pc.AllowedIPs {
			d.allowed.Insert(a, p)
		}
		if pc.Endpoint.IsValid() {
			needs[family(pc.Endpoint.Addr())] = true
		}
	}
	// A device that only waits for peers makes do with one family.
	waiting := needs == [2]bool{}
	var failed error
	for i, need := range needs {
		if !need && !waiting {
			continue
		}
		s, err := cfg.Listen(i == 1, cfg.ListenPort)
		if err != nil {
			failed = err
			continue
		}
		d.socks[i] = s
	}
	if failed != nil && (!waiting || d.socks == [2]*udpio.Conn{}) {
		d.Close()
		return nil, failed
	}
	for range min(runtime.GOMAXPROCS(0), 16) {
		d.wg.Go(d.crypt)
	}
	d.wg.Go(d.deliverLoop)
	d.wg.Go(d.controlLoop)
	for _, s := range d.socks {
		if s != nil {
			d.wg.Go(func() { d.receive(s) })
		}
	}
	for _, p := range d.peers {
		d.wg.Go(p.sendLoop)
		if p.keepalive > 0 {
			p.Handshake()
		}
	}
	return d, nil
}

func family(a netip.Addr) int {
	if a.Unmap().Is4() {
		return 0
	}
	return 1
}

// Close stops the device and forgets its keys.
func (d *Device) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	close(d.done)
	for _, s := range d.socks {
		if s != nil {
			s.Close()
		}
	}
	d.mu.Unlock()
	for _, p := range d.peers {
		p.stop()
	}
	d.wg.Wait()
}

// Rebind replaces the sockets, after the network they were bound to
// changed. Sessions go on: peers follow the new address.
func (d *Device) Rebind() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errors.New("wg: the device is closed")
	}
	var failed error
	for i, old := range d.socks {
		if old == nil {
			continue
		}
		port := old.LocalAddr().Port()
		old.Close()
		s, err := d.cfg.Listen(i == 1, port)
		if err != nil {
			// The closed socket stays, so that the next call tries again.
			failed = errors.Join(failed, err)
			continue
		}
		d.socks[i] = s
		d.wg.Go(func() { d.receive(s) })
	}
	for _, p := range d.peers {
		go p.keepAlive()
	}
	return failed
}

// Port is the port the device listens on.
func (d *Device) Port() uint16 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, s := range d.socks {
		if s != nil {
			return s.LocalAddr().Port()
		}
	}
	return 0
}

// Peers lists the peers in the order of the configuration.
func (d *Device) Peers() []*Peer { return d.peers }

func (d *Device) transmit(b []byte, size int, dst netip.AddrPort) error {
	if !dst.IsValid() {
		return errors.New("wg: the peer has no endpoint yet")
	}
	d.mu.RLock()
	s := d.socks[family(dst.Addr())]
	d.mu.RUnlock()
	if s == nil {
		return errors.New("wg: no socket for the endpoint's address family")
	}
	return s.Send(b, size, dst)
}

// newIndex reserves a random receiver index.
func (d *Device) newIndex(s *slot) uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	for {
		if i := rand.Uint32(); d.indices[i] == nil {
			d.indices[i] = s
			return i
		}
	}
}

func (d *Device) dropIndex(i uint32) {
	d.mu.Lock()
	delete(d.indices, i)
	d.mu.Unlock()
}

func (d *Device) index(i uint32) *slot {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.indices[i]
}

// Send encrypts IP packets to the peers that own their destinations. It
// copies the packets, never blocks on the network, and drops what no peer
// takes or a full queue cannot hold.
func (d *Device) Send(pkts [][]byte) {
	for len(pkts) > 0 {
		p := d.peerFor(pkts[0])
		n := 1
		for n < len(pkts) && d.peerFor(pkts[n]) == p {
			n++
		}
		if p != nil {
			p.send(pkts[:n])
		}
		pkts = pkts[n:]
	}
}

func (d *Device) peerFor(pkt []byte) *Peer {
	if len(d.peers) == 1 && d.peers[0].everything {
		return d.peers[0]
	}
	var a netip.Addr
	switch {
	case len(pkt) >= packet.IPv4Len && pkt[0]>>4 == 4:
		a = netip.AddrFrom4([4]byte(pkt[16:20]))
	case len(pkt) >= packet.IPv6Len && pkt[0]>>4 == 6:
		a = netip.AddrFrom16([16]byte(pkt[24:40]))
	default:
		return nil
	}
	p, _, _ := d.allowed.Lookup(a)
	return p
}

// owns reports whether p may send pkt, and cuts pkt to its length.
func (d *Device) owns(p *Peer, pkt []byte) []byte {
	var a netip.Addr
	n := 0
	switch {
	case len(pkt) >= packet.IPv4Len && pkt[0]>>4 == 4:
		n = int(binary.BigEndian.Uint16(pkt[2:]))
		a = netip.AddrFrom4([4]byte(pkt[12:16]))
	case len(pkt) >= packet.IPv6Len && pkt[0]>>4 == 6:
		n = packet.IPv6Len + int(binary.BigEndian.Uint16(pkt[4:]))
		a = netip.AddrFrom16([16]byte(pkt[8:24]))
	}
	if n < packet.IPv4Len || n > len(pkt) {
		return nil
	}
	if len(d.peers) > 1 || !p.everything {
		if q, _, _ := d.allowed.Lookup(a); q != p {
			return nil
		}
	}
	return pkt[:n]
}

// receive reads a socket until it closes.
func (d *Device) receive(s *udpio.Conn) {
	failures := 0
	for {
		j := getJob()
		n, size, src, err := s.Receive(j.buf[:])
		if err != nil {
			putJob(j)
			d.mu.RLock()
			current := !d.closed && (d.socks[0] == s || d.socks[1] == s)
			d.mu.RUnlock()
			// Windows reports an earlier send that nobody took as an error
			// here. A socket that only fails is given up on.
			if failures++; !current || failures > 100 {
				return
			}
			time.Sleep(time.Duration(failures) * time.Millisecond)
			continue
		}
		failures = 0
		j.src = src
		var last *slot
		var lastIndex uint32
		for b := j.buf[:n]; len(b) > 0; {
			m, kind := d.cfg.Disguise.unwrap(b[:min(size, len(b))])
			b = b[min(size, len(b)):]
			switch kind {
			case 0:
			case typeTransport:
				i := binary.LittleEndian.Uint32(m[4:])
				if last == nil || i != lastIndex {
					last, lastIndex = d.index(i), i
				}
				if last != nil && last.keys != nil {
					j.parts = append(j.parts, part{b: m, keys: last.keys})
				}
			default:
				select {
				case d.control <- controlMessage{kind, append([]byte(nil), m...), src}:
				default:
				}
			}
		}
		if len(j.parts) == 0 {
			putJob(j)
			continue
		}
		// A few packets on a quiet path are quicker handled here than
		// passed around.
		if len(j.parts) <= inlineParts && d.inFlight.Load() == 0 {
			j.open()
			d.deliver(j)
			putJob(j)
			continue
		}
		j.sealing = false
		d.inFlight.Add(1)
		select {
		case d.incoming <- j:
			select {
			case d.work <- j:
			case <-d.done:
				return
			}
		case <-d.done:
			return
		}
	}
}

func (d *Device) crypt() {
	for {
		select {
		case j := <-d.work:
			if j.sealing {
				j.seal()
			} else {
				j.open()
			}
			j.ready <- struct{}{}
		case <-d.done:
			return
		}
	}
}

func (d *Device) deliverLoop() {
	for {
		select {
		case j := <-d.incoming:
			select {
			case <-j.ready:
			case <-d.done:
				return
			}
			d.deliver(j)
			putJob(j)
			d.inFlight.Add(-1)
		case <-d.done:
			return
		}
	}
}

// deliver passes on the packets of a decrypted job, in order.
func (d *Device) deliver(j *job) {
	d.deliverMu.Lock()
	defer d.deliverMu.Unlock()
	now := time.Now()
	for i := range j.parts {
		m := &j.parts[i]
		if m.plain == nil || !m.keys.replay.accept(m.counter) {
			continue
		}
		p := m.keys.peer
		if !p.received(m.keys, len(m.b), len(m.plain) > 0, j.src, now) {
			continue
		}
		if len(m.plain) == 0 {
			continue
		}
		if pkt := d.owns(p, m.plain); pkt != nil {
			d.pkts = append(d.pkts, pkt)
		}
	}
	if len(d.pkts) > 0 {
		d.cfg.Deliver(d.pkts)
		clear(d.pkts)
		d.pkts = d.pkts[:0]
	}
}

func (d *Device) controlLoop() {
	for {
		select {
		case m := <-d.control:
			switch m.kind {
			case typeInitiation:
				d.gotInitiation(m)
			case typeResponse:
				d.gotResponse(m)
			case typeCookie:
				d.gotCookie(m)
			}
		case <-d.done:
			return
		}
	}
}

func (d *Device) gotInitiation(m controlMessage) {
	if !d.id.checkMAC1(m.b) {
		return
	}
	var h handshake
	var p *Peer
	_, ts, err := h.readInitiation(d.id, m.b, func(k Key) *remote {
		if p = d.byKey[k]; p == nil {
			return nil
		}
		return p.remote
	})
	if err != nil {
		return
	}
	p.respond(&h, ts, m.src)
}

func (d *Device) gotResponse(m controlMessage) {
	if !d.id.checkMAC1(m.b) {
		return
	}
	if s := d.index(binary.LittleEndian.Uint32(m.b[8:])); s != nil && s.keys == nil {
		s.peer.complete(m.b, m.src)
	}
}

func (d *Device) gotCookie(m controlMessage) {
	if s := d.index(binary.LittleEndian.Uint32(m.b[4:])); s != nil {
		s.peer.gotCookie(m.b)
	}
}
