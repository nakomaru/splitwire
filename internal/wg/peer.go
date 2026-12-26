package wg

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"splitwire/internal/udpio"
)

const (
	// maxStaged is how many packets wait for a handshake, and maxQueued
	// how many for the network.
	maxStaged = 128
	maxQueued = 2048
)

// keypair is a session.
type keypair struct {
	peer          *Peer
	send, receive cipher.AEAD
	local, remote uint32
	created       time.Time
	initiator     bool
	counter       uint64 // the next to send; the peer's mu guards it
	replay        replay // only deliver touches it
}

// Peer is the other end of a tunnel.
type Peer struct {
	d          *Device
	remote     *remote
	keepalive  time.Duration
	everything bool // its AllowedIPs hold every address

	rx, tx atomic.Uint64
	queued atomic.Int32
	out    chan *job

	mu       sync.Mutex
	stopped  bool
	endpoint netip.AddrPort

	// next is a session this side answered, which counts once the peer
	// uses it. previous still opens packets sent before the switch.
	current, previous, next *keypair

	hs        *handshake
	hsSlot    *slot
	hsStart   time.Time // of the first attempt
	hsSent    time.Time // of the last
	hsRetry   time.Duration
	lastStamp [timestampSize]byte
	lastInit  time.Time
	lastShake time.Time

	mac1     [16]byte // of the last handshake message sent
	cookie   [16]byte
	cookieAt time.Time

	staged [][]byte

	// lastSent is when anything went out. unanswered is when data first
	// went out since anything came in, and owed when data first came in
	// since anything went out; zero when neither holds.
	lastSent, unanswered, owed time.Time
	timer                      *time.Timer
	armed                      time.Time
}

func newPeer(d *Device, r *remote, c PeerConfig) *Peer {
	p := &Peer{d: d, remote: r, keepalive: c.Keepalive, endpoint: c.Endpoint, out: make(chan *job, maxQueued)}
	var v4, v6 bool
	for _, a := range c.AllowedIPs {
		if a.Bits() == 0 {
			v4, v6 = v4 || a.Addr().Is4(), v6 || a.Addr().Is6()
		}
	}
	p.everything = v4 && v6
	return p
}

// PublicKey is the peer's key.
func (p *Peer) PublicKey() Key { return p.remote.public }

// Status describes a peer.
type Status struct {
	Endpoint      netip.AddrPort
	LastHandshake time.Time
	Rx, Tx        uint64
}

// Status is the peer's state now.
func (p *Peer) Status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Status{p.endpoint, p.lastShake, p.rx.Load(), p.tx.Load()}
}

func (p *Peer) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	if p.timer != nil {
		p.timer.Stop()
	}
	p.current, p.previous, p.next, p.hs, p.staged = nil, nil, nil, nil, nil
}

// usable reports whether k may still seal packets.
func (k *keypair) usable(now time.Time) bool {
	return k != nil && now.Sub(k.created) < rejectAfter && k.counter < rejectAfterMessages
}

// send seals pkts and hands them to the network, or stages them until there
// is a session.
func (p *Peer) send(pkts [][]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	now := time.Now()
	if !p.current.usable(now) {
		for _, b := range pkts {
			if len(p.staged) >= maxStaged {
				p.staged = p.staged[1:]
			}
			p.staged = append(p.staged, bytes.Clone(b))
		}
		p.initiate(now, false)
		return
	}
	p.sealLocked(pkts, now)
}

func (p *Peer) sealLocked(pkts [][]byte, now time.Time) {
	k := p.current
	pad := p.d.cfg.Disguise.Padding[typeTransport-1]
	types := p.d.cfg.Disguise.Types[typeTransport-1]
	var j *job
	data := false
	for _, b := range pkts {
		n := (len(b) + 15) &^ 15
		if len(b) <= p.d.cfg.MTU {
			n = min(n, p.d.cfg.MTU)
		}
		size := pad + transportHeader + n + tagSize
		if j != nil && (len(j.parts) == maxParts || size > j.size || j.n%j.size != 0 || j.n+size > len(j.buf)) {
			p.submit(j)
			j = nil
		}
		if size > udpio.BufferSize {
			continue
		}
		if j == nil {
			j = getJob()
			j.size, j.dst = size, p.endpoint
		}
		m := j.buf[j.n : j.n+size]
		if pad > 0 {
			rand.Read(m[:pad])
			m = m[pad:]
		}
		binary.LittleEndian.PutUint32(m, types.pick())
		binary.LittleEndian.PutUint32(m[4:], k.remote)
		binary.LittleEndian.PutUint64(m[8:], k.counter)
		clear(m[transportHeader+copy(m[transportHeader:], b) : transportHeader+n])
		j.parts = append(j.parts, part{b: m, keys: k, counter: k.counter})
		j.n += size
		k.counter++
		data = data || len(b) > 0
	}
	if j != nil {
		p.submit(j)
	}
	p.lastSent, p.owed = now, time.Time{}
	if data && p.unanswered.IsZero() {
		p.unanswered = now
	}
	if k.counter > rekeyAfterMessages || (k.initiator && now.Sub(k.created) > rekeyAfter) {
		p.initiate(now, false)
	}
	p.arm(now)
}

// submit passes a filled job on. A short one on an idle path goes out
// directly.
func (p *Peer) submit(j *job) {
	n := int32(len(j.parts))
	if p.queued.Load() == 0 && n <= inlineParts {
		j.seal()
		p.transmit(j)
		putJob(j)
		return
	}
	if p.queued.Load()+n > maxQueued {
		putJob(j)
		return
	}
	j.sealing = true
	select {
	case p.out <- j:
		p.queued.Add(n)
	default:
		putJob(j)
		return
	}
	select {
	case p.d.work <- j:
	case <-p.d.done:
	}
}

func (p *Peer) transmit(j *job) {
	if p.d.transmit(j.buf[:j.n], j.size, j.dst) == nil {
		p.tx.Add(uint64(j.n))
	}
}

func (p *Peer) sendLoop() {
	for {
		select {
		case j := <-p.out:
			select {
			case <-j.ready:
			case <-p.d.done:
				return
			}
			p.transmit(j)
			n := int32(len(j.parts))
			putJob(j)
			p.queued.Add(-n)
		case <-p.d.done:
			return
		}
	}
}

// Handshake starts a handshake unless one is under way.
func (p *Peer) Handshake() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.initiate(time.Now(), false)
}

func (p *Peer) keepAlive() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.stopped {
		return
	}
	if p.current.usable(now) {
		p.sealLocked([][]byte{nil}, now)
	} else {
		p.initiate(now, false)
	}
}

// initiate sends a handshake initiation. retry marks another attempt at the
// handshake under way.
func (p *Peer) initiate(now time.Time, retry bool) {
	if p.stopped || !p.endpoint.IsValid() || (p.hs != nil && !retry) {
		return
	}
	if !retry {
		if now.Sub(p.hsSent) < rekeyTimeout && !p.hsSent.IsZero() && now.Sub(p.lastShake) < rekeyTimeout {
			return
		}
		p.hsStart = now
	}
	p.dropHandshake()
	s := &slot{peer: p}
	h := new(handshake)
	b, err := h.initiate(p.d.id, p.remote, p.d.newIndex(s), now)
	if err != nil {
		p.d.dropIndex(h.local)
		return
	}
	p.hs, p.hsSlot, p.hsSent = h, s, now
	p.hsRetry = rekeyTimeout + time.Duration(mrand.Int64N(int64(time.Second/3)))
	for _, junk := range p.d.cfg.Disguise.prelude() {
		p.d.transmit(junk, len(junk), p.endpoint)
	}
	p.sendHandshake(b, typeInitiation, now)
	p.arm(now)
}

func (p *Peer) sendHandshake(b []byte, kind int, now time.Time) {
	var cookie *[16]byte
	if !p.cookieAt.IsZero() && now.Sub(p.cookieAt) < cookieLife {
		cookie = &p.cookie
	}
	p.d.cfg.Disguise.mark(b, kind)
	p.mac1 = addMACs(b, p.remote, cookie)
	b = p.d.cfg.Disguise.wrap(b, kind)
	if err := p.d.transmit(b, len(b), p.endpoint); err != nil {
		p.d.cfg.Logf("handshake with %s: %v", p.endpoint, err)
	}
	p.tx.Add(uint64(len(b)))
	p.lastSent = now
}

func (p *Peer) dropHandshake() {
	if p.hs != nil {
		p.d.dropIndex(p.hs.local)
		p.hs, p.hsSlot = nil, nil
	}
}

// respond answers the initiation that h has read.
func (p *Peer) respond(h *handshake, ts [timestampSize]byte, src netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.stopped || bytes.Compare(ts[:], p.lastStamp[:]) <= 0 || now.Sub(p.lastInit) < minInitiationGap {
		return
	}
	p.lastStamp, p.lastInit = ts, now
	k := &keypair{peer: p, created: now}
	b, err := h.respond(p.remote, p.d.newIndex(&slot{peer: p, keys: k}))
	if err != nil {
		p.d.dropIndex(h.local)
		return
	}
	k.send, k.receive = h.keys(false)
	k.local, k.remote = h.local, h.remoteID
	p.retire(&p.next, k)
	p.endpoint = src
	p.sendHandshake(b, typeResponse, now)
}

// retire replaces the session in place with k.
func (p *Peer) retire(place **keypair, k *keypair) {
	if old := *place; old != nil {
		p.d.dropIndex(old.local)
	}
	*place = k
}

// complete finishes this side's handshake with the response b.
func (p *Peer) complete(b []byte, src netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.hs
	if h == nil || h.local != binary.LittleEndian.Uint32(b[8:]) {
		return
	}
	if h.readResponse(p.d.id, p.remote, b) != nil {
		return
	}
	now := time.Now()
	k := &keypair{peer: p, created: now, initiator: true, local: h.local, remote: h.remoteID}
	k.send, k.receive = h.keys(true)
	p.d.mu.Lock()
	p.d.indices[h.local] = &slot{peer: p, keys: k}
	p.d.mu.Unlock()
	p.hs, p.hsSlot = nil, nil
	p.retire(&p.previous, p.current)
	p.current = k
	p.retire(&p.next, nil)
	p.endpoint = src
	p.established(now)
	// The responder may only send once it has heard from this side.
	if !p.flushStaged(now) {
		p.sealLocked([][]byte{nil}, now)
	}
}

func (p *Peer) established(now time.Time) {
	p.lastShake = now
	p.unanswered = time.Time{}
	p.d.cfg.Logf("handshake with %s done", p.endpoint)
}

func (p *Peer) flushStaged(now time.Time) bool {
	if len(p.staged) == 0 {
		return false
	}
	pkts := p.staged
	p.staged = nil
	p.sealLocked(pkts, now)
	return true
}

func (p *Peer) gotCookie(b []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, err := openCookie(b, p.remote, &p.mac1); err == nil {
		p.cookie, p.cookieAt = c, time.Now()
	}
}

// received notes a genuine message of n bytes in session k, and reports
// false when the session is too old for it to count.
func (p *Peer) received(k *keypair, n int, data bool, src netip.AddrPort, now time.Time) bool {
	p.rx.Add(uint64(n))
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || now.Sub(k.created) >= rejectAfter {
		return false
	}
	p.endpoint = src
	p.unanswered = time.Time{}
	if k == p.next {
		p.retire(&p.previous, p.current)
		p.current, p.next = k, nil
		p.dropHandshake()
		p.established(now)
		p.flushStaged(now)
	}
	if data && p.owed.IsZero() {
		p.owed = now
		p.arm(now)
	}
	if k == p.current && k.initiator && now.Sub(k.created) > rejectAfter-keepaliveTimeout-rekeyTimeout {
		p.initiate(now, false)
	}
	return true
}

// deadline is when the peer next has something to do, or zero.
func (p *Peer) deadline() time.Time {
	var next time.Time
	add := func(t time.Time, d time.Duration) {
		if !t.IsZero() && (next.IsZero() || t.Add(d).Before(next)) {
			next = t.Add(d)
		}
	}
	if p.hs != nil {
		add(p.hsSent, p.hsRetry)
	} else {
		add(p.unanswered, keepaliveTimeout+rekeyTimeout)
	}
	add(p.owed, keepaliveTimeout)
	if p.keepalive > 0 {
		add(p.lastSent, p.keepalive)
	}
	if p.current != nil {
		add(p.current.created, 3*rejectAfter)
	}
	return next
}

// arm sets the timer. A timer that fires early is set again, so it moves
// only to come sooner.
func (p *Peer) arm(now time.Time) {
	next := p.deadline()
	if next.IsZero() || p.stopped || (!p.armed.IsZero() && !next.Before(p.armed)) {
		return
	}
	p.armed = next
	wait := max(next.Sub(now), 0)
	if p.timer == nil {
		p.timer = time.AfterFunc(wait, p.tick)
	} else {
		p.timer.Reset(wait)
	}
}

func (p *Peer) tick() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armed = time.Time{}
	if p.stopped {
		return
	}
	now := time.Now()
	due := func(t time.Time, d time.Duration) bool { return !t.IsZero() && now.Sub(t) >= d }
	switch {
	case p.hs != nil && due(p.hsSent, p.hsRetry):
		if now.Sub(p.hsStart) >= rekeyAttempt {
			p.dropHandshake()
			p.staged, p.unanswered = nil, time.Time{}
			p.d.cfg.Logf("%s does not answer", p.endpoint)
		} else {
			p.initiate(now, true)
		}
	case p.hs == nil && due(p.unanswered, keepaliveTimeout+rekeyTimeout):
		p.unanswered = time.Time{}
		p.initiate(now, false)
	}
	if due(p.owed, keepaliveTimeout) || (p.keepalive > 0 && due(p.lastSent, p.keepalive)) {
		p.owed = time.Time{}
		if p.current.usable(now) {
			p.sealLocked([][]byte{nil}, now)
		} else if p.keepalive > 0 {
			p.lastSent = now
			p.initiate(now, false)
		}
	}
	if p.current != nil && due(p.current.created, 3*rejectAfter) {
		p.retire(&p.current, nil)
		p.retire(&p.previous, nil)
		p.retire(&p.next, nil)
	}
	p.arm(now)
}
