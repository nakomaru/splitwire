package tcp

import (
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"splitwire/internal/packet"
)

type state uint8

const (
	synSent state = iota
	synReceived
	established
	finWait1
	finWait2
	closeWait
	closing
	lastAck
	timeWait
	closed
)

const (
	delayedAck = 25 * time.Millisecond
	minRTO     = 200 * time.Millisecond
	firstRTO   = time.Second
	maxRTO     = 60 * time.Second
	// maxTries is how often a segment goes unanswered before the
	// connection fails, and maxSYNs how often a SYN does.
	maxTries = 12
	maxSYNs  = 6
	// orphanWait bounds how long a closed connection waits for the peer's
	// end of stream.
	orphanWait     = time.Minute
	timeWaitLocal  = time.Second
	timeWaitRemote = 30 * time.Second
)

// sent is a segment in flight.
type sent struct {
	seq, end uint32
	at       int64
	tries    uint8
	sacked   bool
	lost     bool
}

// gap is a range of bytes that arrived beyond a hole.
type gap struct{ from, to uint32 }

// Conn is a TCP connection. It implements net.Conn.
type Conn struct {
	s *Stack
	// out is the key of the segments it sends, in that of the ones that
	// arrive.
	out, in packet.Key

	mu           sync.Mutex
	rCond, wCond sync.Cond
	state        state
	// held keeps the answer to a SYN back until Complete.
	held  bool
	dirty bool
	err   error

	// Sending. sndBuf starts at the byte sndUna.
	iss, sndUna, sndNxt uint32
	sndWnd              uint32
	sndWl1, sndWl2      uint32
	maxWnd              uint32
	sndScale            uint8
	sndMSS              int
	sndBuf              ring
	// The end of the stream takes a sequence number of its own, until it
	// is acknowledged.
	finQueued, finSent, finDone bool
	flight                      []sent // a window on flightBuf
	flightBuf                   []sent
	sackOK                      bool
	cc                          congestion
	recovering                  bool
	recoverTo                   uint32
	dupAcks                     int
	rackAt                      int64
	rackEnd                     uint32
	tries                       int
	// The newest segment with an acknowledgment went from ackSeq to ackEnd.
	ackSeq, ackEnd uint32
	// heard is when the peer last answered.
	heard        int64
	srtt, rttvar int64
	minRTT       int64
	probed       bool

	// Receiving. rcvBuf starts at the first byte the reader has not taken.
	rcvNxt, rcvAdv uint32
	rcvScale       uint8
	rcvMSS         int
	rcvBuf         ring
	gaps           []gap
	finAt          uint32
	finKnown, eof  bool
	ackDue         int
	readClosed     bool

	// Deadlines on the stack's clock; zero is off. The timer fires at
	// armed.
	tRTO, tAck, tReorder, tProbe, tPersist, tEnd int64
	armed                                        int64
	timer                                        *time.Timer

	rDeadline, wDeadline deadline
}

func newConn(s *Stack, out packet.Key) *Conn {
	c := &Conn{s: s, out: out, in: out.Reverse()}
	c.rCond.L, c.wCond.L = &c.mu, &c.mu
	c.iss = rand.Uint32()
	c.sndUna, c.sndNxt = c.iss, c.iss
	c.sndMSS = min(536, s.mss(out.V6))
	c.rcvMSS = s.mss(out.V6)
	c.cc.unlimited = s.cfg.Local
	return c
}

var segPool = sync.Pool{New: func() any { b := make([]byte, 65535+64); return &b }}

// window is the space the peer may fill, in the units of the header.
func (c *Conn) window() uint16 {
	free := uint32(max(0, c.s.cfg.Buffer-c.rcvBuf.n))
	// The right edge never moves back.
	if edge := c.rcvAdv - c.rcvNxt; int32(edge) > 0 && free < edge {
		free = edge
	}
	if c.state == synSent || c.state == synReceived {
		free = min(free, 65535)
		c.rcvAdv = c.rcvNxt + free
		return uint16(free)
	}
	w := min(free>>c.rcvScale, 65535)
	c.rcvAdv = maxSeq(c.rcvAdv, c.rcvNxt+w<<c.rcvScale)
	return uint16(w)
}

func (c *Conn) synOpts(b []byte) []byte {
	mss := c.s.mss(c.out.V6)
	b = append(b, optMSS, 4, byte(mss>>8), byte(mss))
	if c.state == synSent || c.sndScale != noScale {
		b = append(b, 1, optScale, 3, windowScale)
	}
	if c.state == synSent || c.sackOK {
		b = append(b, 1, 1, optSACKOK, 2)
	}
	return b
}

// noScale marks a peer that did not offer window scaling until the
// handshake is over.
const noScale = 0xff

func (c *Conn) synOptions(opts []byte) {
	c.sndScale = noScale
	c.sndMSS = 536
	eachOption(opts, func(kind byte, d []byte) {
		switch {
		case kind == optMSS && len(d) == 2:
			c.sndMSS = max(64, int(binary.BigEndian.Uint16(d)))
		case kind == optScale && len(d) == 1:
			c.sndScale = min(d[0], 14)
			c.rcvScale = windowScale
		case kind == optSACKOK:
			c.sackOK = true
		}
	})
	c.sndMSS = min(c.sndMSS, c.s.mss(c.out.V6))
	c.cc.mss = float64(c.sndMSS)
}

func (c *Conn) sendSYN() {
	var o [16]byte
	flags := uint8(packet.SYN)
	if c.state == synReceived {
		flags |= packet.ACK
	}
	var b [96]byte
	pkt := appendSegment(b[:0], &c.out, c.iss, c.ackField(), flags, c.window(), c.synOpts(o[:0]))
	c.sndNxt = c.iss + 1
	c.ackSeq, c.ackEnd = c.iss, c.sndNxt
	c.flight = c.flight[:0]
	c.addFlight(sent{seq: c.iss, end: c.iss + 1, at: c.s.now(), tries: uint8(min(c.tries, 100))})
	c.tRTO = c.s.now() + min(int64(firstRTO)<<c.tries, int64(maxRTO))
	c.arm()
	c.s.cfg.Send(pkt)
}

func (c *Conn) ackField() uint32 {
	if c.state == synSent {
		return 0
	}
	return c.rcvNxt
}

// Complete answers the SYN of an accepted connection.
func (c *Conn) Complete() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held && c.state == synReceived {
		c.held = false
		c.sendSYN()
	}
}

// Refuse resets an accepted connection that was not completed.
func (c *Conn) Refuse() { c.abort(syscall.ECONNREFUSED, true) }

// send transmits the bytes from seq to end, with a FIN when end lies past
// the queued data.
func (c *Conn) send(seq, end uint32) {
	flags := uint8(packet.ACK)
	n := int(end - seq)
	off := int(seq - c.sndUna)
	if c.finQueued && off+n > c.sndBuf.n {
		flags |= packet.FIN
		n--
	}
	if n > 0 && off+n == c.sndBuf.n {
		flags |= packet.PSH
	}
	bp := segPool.Get().(*[]byte)
	b := *bp
	var o [maxSACKs*8 + 4]byte
	opts := c.sackOpts(o[:0], n)
	h := putHeader(b, &c.out, seq, c.rcvNxt, flags, c.window(), opts, n)
	x, y := c.sndBuf.slices(off, n)
	copy(b[h+copy(b[h:], x):], y)
	packet.PutChecksum(b[packet.IPLen(c.out.V6):h+n], &c.out)
	c.ackSeq, c.ackEnd = seq, end
	if upTo(end, c.sndUna+c.sndWnd) {
		c.ackDue, c.tAck = 0, 0 // beyond the window, nobody reads it
	}
	c.s.cfg.Send(b[:h+n])
	segPool.Put(bp)
}

// sackOpts lists the ranges beyond holes, the newest first, when they fit
// beside n bytes of payload.
func (c *Conn) sackOpts(b []byte, n int) []byte {
	if !c.sackOK || len(c.gaps) == 0 || n+4+8*maxSACKs > c.sndMSS {
		return nil
	}
	k := min(len(c.gaps), maxSACKs)
	b = append(b, 1, 1, optSACK, byte(2+8*k))
	for i := range k {
		g := c.gaps[len(c.gaps)-1-i]
		b = binary.BigEndian.AppendUint32(b, g.from)
		b = binary.BigEndian.AppendUint32(b, g.to)
	}
	return b
}

// bareSeq is the sequence number of segments without data. A peer whose
// window has shrunk ignores one from beyond it.
func (c *Conn) bareSeq() uint32 {
	if edge := c.sndUna + c.sndWnd; c.state != synSent && c.state != synReceived && before(edge, c.sndNxt) {
		return edge
	}
	return c.sndNxt
}

func (c *Conn) sendAck() {
	var o [maxSACKs*8 + 4]byte
	var b [128]byte
	seq := c.bareSeq()
	c.ackSeq, c.ackEnd = seq, seq
	pkt := appendSegment(b[:0], &c.out, seq, c.rcvNxt, packet.ACK, c.window(), c.sackOpts(o[:0], 0))
	c.ackDue, c.tAck = 0, 0
	c.s.cfg.Send(pkt)
}

// addFlight appends to the segments in flight. Their window slides along
// flightBuf, and moves back to its start when it reaches the end of a
// buffer that is at least half empty.
func (c *Conn) addFlight(f sent) {
	if len(c.flight) == cap(c.flight) {
		if len(c.flight) > cap(c.flightBuf)/2 || cap(c.flightBuf) == 0 {
			c.flightBuf = make([]sent, max(16, 2*len(c.flight)))
		}
		c.flight = c.flightBuf[:copy(c.flightBuf[:cap(c.flightBuf)], c.flight)]
	}
	c.flight = append(c.flight, f)
}

func (c *Conn) dropFlight(n int) {
	if n == len(c.flight) {
		c.flight = c.flightBuf[:0]
	} else {
		c.flight = c.flight[n:]
	}
}

// queued is the sequence number after everything there is to send.
func (c *Conn) queued() uint32 {
	end := c.sndUna + uint32(c.sndBuf.n)
	if c.finQueued && !c.finDone {
		end++
	}
	return end
}

// pipe counts the bytes thought to be on the way.
func (c *Conn) pipe() int {
	if !c.recovering && len(c.flight) > 0 {
		return int(c.sndNxt - c.sndUna)
	}
	n := 0
	for i := range c.flight {
		if f := &c.flight[i]; !f.sacked && !f.lost {
			n += int(f.end - f.seq)
		}
	}
	return n
}

// push sends what the windows allow: lost segments first, then new data.
func (c *Conn) push() {
	switch c.state {
	case established, closeWait, finWait1, closing, lastAck:
	default:
		return
	}
	now := c.s.now()
	pipe, cwnd := c.pipe(), c.cc.window()
	if c.recovering {
		for i := range c.flight {
			f := &c.flight[i]
			if !f.lost {
				continue
			}
			if pipe >= cwnd {
				c.arm()
				return
			}
			f.lost, f.at = false, now
			f.tries++
			pipe += int(f.end - f.seq)
			c.send(f.seq, f.end)
		}
	}
	end := c.queued()
	for before(c.sndNxt, end) {
		n := int(end - c.sndNxt)
		room := int(int32(c.sndUna + c.sndWnd - c.sndNxt))
		if room <= 0 {
			break
		}
		if pipe >= cwnd {
			break
		}
		n = min(n, c.sndMSS)
		if n > room {
			// A sliver of window waits for more, unless nothing is on the
			// way to open it.
			if room < c.sndMSS && uint32(room) < c.maxWnd/2 && len(c.flight) > 0 {
				break
			}
			n = room
		}
		seq := c.sndNxt
		c.sndNxt += uint32(n)
		if c.finQueued && c.sndNxt == end {
			c.finSent = true
		}
		c.addFlight(sent{seq: seq, end: c.sndNxt, at: now})
		pipe += n
		c.send(seq, c.sndNxt)
	}
	if len(c.flight) > 0 {
		if c.tRTO == 0 {
			c.tRTO = now + c.rto()
			c.armProbe(now)
		}
		c.tPersist = 0
	} else if before(c.sndNxt, end) && c.tPersist == 0 {
		c.tPersist = now + c.rto()
	}
	c.arm()
}

// armProbe schedules a tail loss probe, which finds a lost last segment
// long before the retransmission timeout does (RFC 8985).
func (c *Conn) armProbe(now int64) {
	c.tProbe = 0
	if c.s.cfg.Local || c.recovering || c.probed || c.srtt == 0 || !c.sackOK {
		return
	}
	d := 2*c.srtt + int64(2*time.Millisecond)
	if len(c.flight) == 1 {
		d += int64(delayedAck) * 2
	}
	if d < c.rto() {
		c.tProbe = now + d
	}
}

func (c *Conn) rto() int64 {
	if c.srtt == 0 {
		return int64(firstRTO)
	}
	d := max(c.srtt+max(4*c.rttvar, int64(time.Millisecond)), int64(minRTO))
	return min(d<<min(c.tries, 10), int64(maxRTO))
}

func (c *Conn) sampleRTT(d int64) {
	if d <= 0 {
		d = 1
	}
	if c.srtt == 0 {
		c.srtt, c.rttvar = d, d/2
	} else {
		diff := c.srtt - d
		if diff < 0 {
			diff = -diff
		}
		c.rttvar += (diff - c.rttvar) / 4
		c.srtt += (d - c.srtt) / 8
	}
	if c.minRTT == 0 || d < c.minRTT {
		c.minRTT = d
	}
}

// arm sets the timer to the earliest deadline. The timer is not moved
// later: it fires, finds nothing due and is set again, which costs less
// than moving it with each segment.
func (c *Conn) arm() {
	next := int64(0)
	for _, t := range [...]int64{c.tRTO, c.tAck, c.tReorder, c.tProbe, c.tPersist, c.tEnd} {
		if t != 0 && (next == 0 || t < next) {
			next = t
		}
	}
	if next == 0 || (c.armed != 0 && c.armed <= next) {
		return
	}
	c.armed = next
	d := time.Duration(max(0, next-c.s.now()))
	if c.timer == nil {
		c.timer = time.AfterFunc(d, c.fire)
	} else {
		c.timer.Reset(d)
	}
}

func (c *Conn) fire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.armed = 0
	if c.state == closed {
		return
	}
	now := c.s.now()
	due := func(t *int64) bool {
		if *t == 0 || *t > now {
			return false
		}
		*t = 0
		return true
	}
	if due(&c.tEnd) {
		if c.state != timeWait {
			c.failLocked(errIdle, true)
		} else {
			c.failLocked(net.ErrClosed, false)
		}
		return
	}
	if due(&c.tAck) && c.ackDue != 0 {
		c.sendAck()
	}
	if due(&c.tReorder) {
		c.detectLoss(now)
		c.push()
	}
	if due(&c.tProbe) && len(c.flight) > 0 {
		c.probed = true
		if end := c.queued(); before(c.sndNxt, end) && int32(c.sndUna+c.sndWnd-c.sndNxt) >= int32(c.sndMSS) {
			seq := c.sndNxt
			c.sndNxt += min(end-seq, uint32(c.sndMSS))
			c.finSent = c.finSent || (c.finQueued && c.sndNxt == end)
			c.addFlight(sent{seq: seq, end: c.sndNxt, at: now})
			c.send(seq, c.sndNxt)
		} else {
			f := &c.flight[len(c.flight)-1]
			f.at = now
			f.tries++
			c.send(f.seq, f.end)
		}
	}
	if due(&c.tPersist) && before(c.sndNxt, c.queued()) && len(c.flight) == 0 {
		// One byte past the window makes the peer tell it again.
		c.tries++
		seq := c.sndNxt
		c.sndNxt++
		c.finSent = c.finSent || (c.finQueued && c.sndNxt == c.queued())
		c.addFlight(sent{seq: seq, end: c.sndNxt, at: now, tries: 1})
		c.send(seq, c.sndNxt)
		c.tRTO = now + c.rto()
	}
	if due(&c.tRTO) && len(c.flight) > 0 {
		c.timeout(now)
	}
	if c.state != closed {
		c.arm()
	}
}

// timeout handles a retransmission timeout: everything not known to have
// arrived counts as lost.
func (c *Conn) timeout(now int64) {
	c.tries++
	limit := maxTries
	if c.state == synSent || c.state == synReceived {
		limit = maxSYNs
	}
	// A peer that keeps answering that its window is shut is alive, so its
	// connection stays for as long as the app keeps it open.
	waiting := c.sndWnd == 0 && !c.readClosed && now-c.heard < 2*int64(maxRTO)
	if c.tries > limit && !waiting {
		c.failLocked(syscall.ETIMEDOUT, c.state != synSent)
		return
	}
	if c.state == synSent || c.state == synReceived {
		c.sendSYN()
		return
	}
	if c.sndWnd != 0 || c.sndNxt-c.sndUna > 1 {
		c.cc.timeout(int(c.sndNxt-c.sndUna), now)
	}
	c.recovering, c.recoverTo = true, c.sndNxt
	for i := range c.flight {
		f := &c.flight[i]
		f.lost = !f.sacked
	}
	c.tRTO = now + c.rto()
	c.tProbe = 0
	c.push()
}

// input processes one segment. It reports false for a SYN that opens a new
// connection where this one has ended.
func (c *Conn) input(p *packet.Packet) bool {
	if !c.s.cfg.Local && !p.ChecksumOK() {
		return true
	}
	h := parseHeader(p.Transport())
	data := p.Payload()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.state {
	case closed:
		return false
	case synSent:
		c.inputSynSent(&h)
		return true
	case timeWait:
		if h.flags&(packet.SYN|packet.ACK) == packet.SYN && before(c.rcvNxt, h.seq) {
			c.failLocked(net.ErrClosed, false)
			return false
		}
	}
	if c.held {
		// The peer repeats its SYN, or gave up.
		if h.flags&packet.RST != 0 {
			c.failLocked(syscall.ECONNRESET, false)
		}
		return true
	}
	if h.flags&packet.RST != 0 {
		if h.seq == c.rcvNxt || (c.state == synReceived && upTo(c.rcvNxt, h.seq)) {
			c.failLocked(syscall.ECONNRESET, false)
		} else if upTo(c.rcvNxt, h.seq) && before(h.seq, c.rcvAdv) {
			c.sendAck()
		}
		return true
	}
	if h.flags&packet.SYN != 0 {
		if c.state == synReceived {
			c.sendSYN()
		} else {
			c.sendAck()
		}
		return true
	}
	end := h.seq + uint32(len(data))
	if h.flags&packet.FIN != 0 {
		end++
	}
	// A segment wholly outside the window only earns an acknowledgment.
	if !(upTo(c.rcvNxt, end) && (before(h.seq, c.rcvAdv) || h.seq == c.rcvNxt)) || (end == c.rcvNxt && h.seq != end) {
		if end != h.seq || h.seq != c.rcvNxt {
			c.sendAck()
		}
		if h.flags&packet.ACK == 0 || !upTo(h.seq, c.rcvNxt) {
			return true
		}
		data, end = nil, h.seq
		h.flags &^= packet.FIN
	}
	if h.flags&packet.ACK == 0 {
		return true
	}
	if c.state == synReceived {
		if h.ack != c.iss+1 {
			c.s.cfg.Send(AppendReset(nil, p))
			return true
		}
		c.finishHandshake(h.wnd, h.seq, h.ack)
	}
	if !c.acked(&h, len(data) > 0 || h.flags&packet.FIN != 0) {
		return true
	}
	if len(data) > 0 || h.flags&packet.FIN != 0 {
		c.receive(h.seq, data, h.flags&packet.FIN != 0)
	}
	if c.state != closed {
		c.push()
	}
	return true
}

func (c *Conn) finishHandshake(wnd uint16, seq, ack uint32) {
	now := c.s.now()
	if len(c.flight) > 0 && c.tries == 0 {
		c.sampleRTT(now - c.flight[0].at)
	}
	if c.sndScale == noScale {
		c.sndScale, c.rcvScale = 0, 0
	}
	c.flight = c.flight[:0]
	c.tRTO, c.tries = 0, 0
	c.sndUna, c.sndNxt = c.iss+1, c.iss+1
	c.rackEnd = c.sndNxt
	if c.state == synReceived {
		c.sndWnd = uint32(wnd) << c.sndScale
	} else {
		c.sndWnd = uint32(wnd)
	}
	c.maxWnd = c.sndWnd
	c.sndWl1, c.sndWl2 = seq, ack
	c.state = established
	c.cc.start()
	c.rCond.Broadcast()
	c.wCond.Broadcast()
}

func (c *Conn) inputSynSent(h *header) {
	if h.flags&packet.ACK != 0 && h.ack != c.iss+1 {
		if h.flags&packet.RST == 0 {
			c.s.cfg.Send(appendSegment(nil, &c.out, h.ack, 0, packet.RST, 0, nil))
		}
		return
	}
	if h.flags&packet.RST != 0 {
		if h.flags&packet.ACK != 0 {
			c.failLocked(syscall.ECONNREFUSED, false)
		}
		return
	}
	if h.flags&packet.SYN == 0 || h.flags&packet.ACK == 0 {
		return
	}
	c.rcvNxt = h.seq + 1
	c.rcvAdv = c.rcvNxt
	c.synOptions(h.opts)
	c.finishHandshake(h.wnd, h.seq, h.ack)
	c.sendAck()
}

// acked processes the acknowledgment in h, and reports false when the
// segment must be dropped.
func (c *Conn) acked(h *header, hasData bool) bool {
	if before(c.sndNxt, h.ack) {
		c.sendAck()
		return false
	}
	now := c.s.now()
	c.heard = now
	if before(h.ack, c.sndUna) {
		return true
	}
	advanced := int(h.ack - c.sndUna)
	wnd := uint32(h.wnd) << c.sndScale
	sameWindow := wnd == c.sndWnd
	wasShut := c.sndWnd == 0
	if before(c.sndWl1, h.seq) || (c.sndWl1 == h.seq && upTo(c.sndWl2, h.ack)) {
		c.sndWnd = wnd
		c.sndWl1, c.sndWl2 = h.seq, h.ack
		c.maxWnd = max(c.maxWnd, wnd)
		if wnd != 0 {
			c.tPersist = 0
		}
		if before(c.ackEnd, h.ack) || before(h.ack+wnd, c.ackSeq) {
			// The peer drops a segment from outside its window with the
			// acknowledgment that it carries: one that it has already, or
			// one that counted on window it took back.
			c.ackDue = max(c.ackDue, 2*c.rcvMSS)
			c.markDirty()
		}
	}
	newest := int64(0)
	if advanced > 0 {
		c.dupAcks = 0
		i := 0
		for i < len(c.flight) && upTo(c.flight[i].end, h.ack) {
			f := &c.flight[i]
			if !f.sacked {
				c.delivered(f, now)
			}
			if f.tries == 0 && f.at > newest {
				newest = f.at
			}
			i++
		}
		if i < len(c.flight) && before(c.flight[i].seq, h.ack) {
			c.flight[i].seq = h.ack
		}
		c.dropFlight(i)
		n := advanced
		if c.finSent && !c.finDone && h.ack == c.sndNxt {
			c.finDone = true
			n--
		}
		c.sndBuf.drop(n)
		c.sndUna = h.ack
		c.tries = 0
		c.probed = false
		if newest != 0 {
			c.sampleRTT(now - newest)
		}
		if c.recovering && !before(c.sndUna, c.recoverTo) {
			c.recovering = false
		}
		c.wCond.Broadcast()
	}
	if wasShut && c.sndWnd != 0 && len(c.flight) > 0 {
		// The peer dropped what arrived while its window was shut, so that
		// goes out again now and not at the next timeout, which may be a
		// minute away.
		c.tries = 0
		for i := range c.flight {
			c.flight[i].lost = !c.flight[i].sacked
		}
		c.recovering, c.recoverTo = true, c.sndNxt
		c.tRTO = now + c.rto()
	}
	sacked := 0
	if c.sackOK && len(h.opts) > 0 && len(c.flight) > 0 {
		sacked = c.takeSACKs(h.opts, now)
	}
	if advanced == 0 && !hasData && sameWindow && len(c.flight) > 0 && !c.sackOK {
		c.dupAcks++
		if c.dupAcks == 3 && !c.recovering {
			c.flight[0].lost = true
			c.enterRecovery(now)
		}
	} else if advanced > 0 && c.recovering && !c.sackOK && len(c.flight) > 0 && c.flight[0].at < now-c.srtt {
		// A partial acknowledgment without SACK names the next hole.
		c.flight[0].lost = true
	}
	if c.sackOK && (sacked > 0 || c.recovering || advanced > 0) && len(c.flight) > 0 {
		c.detectLoss(now)
	}
	if advanced > 0 && !c.recovering {
		c.cc.acked(advanced, now, c.srtt, c.minRTT, newest, int(c.sndNxt-c.sndUna)+advanced)
	}
	if advanced > 0 {
		if len(c.flight) == 0 {
			c.tRTO, c.tProbe, c.tReorder = 0, 0, 0
		} else {
			c.tRTO = now + c.rto()
			c.armProbe(now)
		}
		if c.finDone {
			c.finAcked()
		}
	}
	return c.state != closed
}

// delivered notes that f arrived, for loss detection by time (RACK).
func (c *Conn) delivered(f *sent, now int64) {
	if f.tries > 0 && now-f.at < c.minRTT {
		return // the original arrived, not the copy
	}
	if f.at > c.rackAt || (f.at == c.rackAt && before(c.rackEnd, f.end)) {
		c.rackAt, c.rackEnd = f.at, f.end
	}
}

func (c *Conn) takeSACKs(opts []byte, now int64) int {
	n := 0
	eachOption(opts, func(kind byte, d []byte) {
		if kind != optSACK {
			return
		}
		for ; len(d) >= 8; d = d[8:] {
			from, to := binary.BigEndian.Uint32(d), binary.BigEndian.Uint32(d[4:])
			if !before(from, to) || before(from, c.sndUna) || before(c.sndNxt, to) {
				continue
			}
			lo, hi := 0, len(c.flight)
			for lo < hi {
				if m := (lo + hi) / 2; before(c.flight[m].seq, from) {
					lo = m + 1
				} else {
					hi = m
				}
			}
			for ; lo < len(c.flight) && upTo(c.flight[lo].end, to); lo++ {
				if f := &c.flight[lo]; !f.sacked {
					f.sacked, f.lost = true, false
					c.delivered(f, now)
					n++
				}
			}
		}
	})
	return n
}

// detectLoss marks the segments that were sent well before one that has
// arrived. How well before is a quarter of the round trip, so mere
// reordering costs nothing.
func (c *Conn) detectLoss(now int64) {
	c.tReorder = 0
	if c.rackAt == 0 {
		return
	}
	slack := min(c.minRTT/4, c.srtt)
	wait := int64(0)
	lost := false
	for i := range c.flight {
		f := &c.flight[i]
		if f.sacked || f.lost {
			continue
		}
		if f.at > c.rackAt || (f.at == c.rackAt && !before(f.end, c.rackEnd)) {
			if f.tries == 0 {
				break // later segments were sent later still
			}
			continue
		}
		if left := f.at + c.srtt + slack - now; left > 0 {
			wait = max(wait, left)
			continue
		}
		f.lost, lost = true, true
	}
	if wait > 0 {
		c.tReorder = now + wait
	}
	if lost && !c.recovering {
		c.enterRecovery(now)
	}
}

func (c *Conn) enterRecovery(now int64) {
	c.recovering, c.recoverTo = true, c.sndNxt
	c.tProbe = 0
	c.cc.loss(now)
}

func (c *Conn) finAcked() {
	switch c.state {
	case finWait1:
		c.state = finWait2
		if c.readClosed {
			c.tEnd = c.s.now() + int64(orphanWait)
			c.arm()
		}
	case closing:
		c.enterTimeWait()
	case lastAck:
		c.failLocked(net.ErrClosed, false)
	}
}

func (c *Conn) enterTimeWait() {
	c.state = timeWait
	d := timeWaitRemote
	if c.s.cfg.Local {
		d = timeWaitLocal
	}
	c.tRTO, c.tProbe, c.tReorder, c.tPersist = 0, 0, 0, 0
	c.tEnd = c.s.now() + int64(d)
	c.arm()
	c.sndBuf.free()
	c.rCond.Broadcast()
	c.wCond.Broadcast()
}

// receive takes the bytes from seq on, and the end of the stream after them
// when fin is set.
func (c *Conn) receive(seq uint32, data []byte, fin bool) {
	if c.state >= closeWait || c.eof {
		c.sendAck()
		return
	}
	if d := int32(c.rcvNxt - seq); d > 0 {
		data = data[min(int(d), len(data)):]
		seq = c.rcvNxt
	}
	cut := false
	if room := int(int32(c.rcvAdv - seq)); len(data) > room {
		data, fin, cut = data[:max(0, room)], false, true
	}
	if c.readClosed && len(data) > 0 {
		// Nobody will read this: the peer must know that it is lost.
		c.failLocked(net.ErrClosed, true)
		return
	}
	end := seq + uint32(len(data))
	if fin {
		c.finKnown, c.finAt = true, end
	}
	hole := seq != c.rcvNxt
	if len(data) > 0 {
		off := c.rcvBuf.n + int(seq-c.rcvNxt)
		c.rcvBuf.put(off, data)
		if hole {
			c.addGap(gap{seq, end})
		} else {
			c.rcvBuf.n += len(data)
			c.rcvNxt = end
		}
	}
	filled := false
	for len(c.gaps) > 0 && upTo(c.gaps[0].from, c.rcvNxt) {
		if g := c.gaps[0]; before(c.rcvNxt, g.to) {
			c.rcvBuf.n += int(g.to - c.rcvNxt)
			c.rcvNxt = g.to
		}
		c.gaps = append(c.gaps[:0], c.gaps[1:]...)
		filled = true
	}
	c.rcvBuf.ahead = len(c.gaps) > 0
	if c.finKnown && c.rcvNxt == c.finAt {
		c.rcvNxt++
		c.rcvAdv = maxSeq(c.rcvAdv, c.rcvNxt)
		c.eof = true
		c.sendAck()
		switch c.state {
		case established:
			c.state = closeWait
		case finWait1:
			c.state = closing
		case finWait2:
			c.enterTimeWait()
		}
		c.rCond.Broadcast()
		return
	}
	if !hole {
		c.rCond.Broadcast()
	}
	if hole || filled || cut {
		// What did not fit may be a probe, whose sender waits to hear how
		// large the window is.
		c.sendAck()
		return
	}
	c.ackDue += len(data)
	c.markDirty()
}

// markDirty has Flush look at the connection.
func (c *Conn) markDirty() {
	if !c.dirty {
		c.dirty = true
		c.s.dirty = append(c.s.dirty, c)
	}
}

func (c *Conn) addGap(g gap) {
	i := 0
	for i < len(c.gaps) && before(c.gaps[i].to, g.from) {
		i++
	}
	j := i
	for j < len(c.gaps) && upTo(c.gaps[j].from, g.to) {
		if before(c.gaps[j].from, g.from) {
			g.from = c.gaps[j].from
		}
		g.to = maxSeq(g.to, c.gaps[j].to)
		j++
	}
	c.gaps = append(c.gaps[:i], append([]gap{g}, c.gaps[j:]...)...)
}

// failLocked ends the connection at once, telling the peer when reset is
// set. The reader still gets the bytes that arrived before a plain end.
func (c *Conn) failLocked(err error, reset bool) {
	if c.state == closed {
		return
	}
	if reset {
		if c.state == synReceived && c.sndNxt == c.iss {
			c.s.cfg.Send(appendSegment(nil, &c.out, 0, c.rcvNxt, packet.RST|packet.ACK, 0, nil))
		} else {
			c.s.cfg.Send(appendSegment(nil, &c.out, c.bareSeq(), c.rcvNxt, packet.RST|packet.ACK, 0, nil))
		}
	}
	c.state = closed
	if c.err == nil {
		c.err = err
	}
	if c.timer != nil {
		c.timer.Stop()
	}
	c.sndBuf.free()
	if c.readClosed {
		c.rcvBuf.free()
	}
	c.flight, c.flightBuf, c.gaps = nil, nil, nil
	c.rCond.Broadcast()
	c.wCond.Broadcast()
	c.s.remove(c)
}

func (c *Conn) abort(err error, reset bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failLocked(err, reset)
}

// Reset ends the connection at once and tells the peer.
func (c *Conn) Reset() { c.abort(net.ErrClosed, true) }

// Key is the key of the packets the peer sends.
func (c *Conn) Key() packet.Key { return c.in }

// PeerSeq is the next sequence number expected from the peer.
func (c *Conn) PeerSeq() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rcvNxt
}

// Read implements net.Conn.
func (c *Conn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if c.readClosed {
			return 0, net.ErrClosed
		}
		if c.rcvBuf.n > 0 {
			break
		}
		if c.eof {
			return 0, io.EOF
		}
		if c.err != nil {
			return 0, c.err
		}
		if c.rDeadline.passed {
			return 0, os.ErrDeadlineExceeded
		}
		if len(b) == 0 {
			return 0, nil
		}
		c.rCond.Wait()
	}
	n := c.rcvBuf.read(b)
	if c.state == closed || c.eof {
		return n, nil
	}
	// The peer hears of new space once there is enough to matter.
	space := uint32(c.s.cfg.Buffer - c.rcvBuf.n)
	if edge := c.rcvAdv - c.rcvNxt; space > edge && (space-edge >= uint32(c.s.cfg.Buffer/4) || edge < uint32(2*c.rcvMSS)) {
		c.sendAck()
	}
	return n, nil
}

// Write implements net.Conn.
func (c *Conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0
	for {
		if c.err != nil {
			return total, c.err
		}
		if c.finQueued {
			return total, net.ErrClosed
		}
		if len(b) == 0 {
			return total, nil
		}
		if c.wDeadline.passed {
			return total, os.ErrDeadlineExceeded
		}
		if room := c.s.cfg.Buffer - c.sndBuf.n; room > 0 {
			n := min(room, len(b))
			c.sndBuf.append(b[:n])
			b = b[n:]
			total += n
			c.push()
			continue
		}
		c.wCond.Wait()
	}
}

// CloseWrite ends the stream to the peer after the bytes written so far.
func (c *Conn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeWriteLocked()
}

func (c *Conn) closeWriteLocked() error {
	if c.err != nil {
		return c.err
	}
	switch c.state {
	case established:
		c.state = finWait1
	case closeWait:
		c.state = lastAck
	default:
		return nil
	}
	c.finQueued = true
	c.wCond.Broadcast()
	c.push()
	return nil
}

// Close implements net.Conn. Bytes already written still go out. The peer
// gets a reset when bytes it sent were never read.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readClosed {
		return nil
	}
	c.readClosed = true
	c.rDeadline.stop()
	c.wDeadline.stop()
	c.rCond.Broadcast()
	switch {
	case c.state == closed:
		c.rcvBuf.free()
	case c.rcvBuf.n > 0 || c.state == synSent || c.state == synReceived:
		c.failLocked(net.ErrClosed, c.state != synSent)
	default:
		c.closeWriteLocked()
		if c.state == finWait2 {
			c.tEnd = c.s.now() + int64(orphanWait)
			c.arm()
		}
	}
	return nil
}

// LocalAddr implements net.Conn.
func (c *Conn) LocalAddr() net.Addr { return net.TCPAddrFromAddrPort(c.out.SrcAddr()) }

// RemoteAddr implements net.Conn.
func (c *Conn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.out.DstAddr()) }

// deadline is the state of a read or write deadline.
type deadline struct {
	passed bool
	timer  *time.Timer
	gen    int
}

func (d *deadline) stop() {
	d.gen++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
}

func (c *Conn) setDeadline(d *deadline, cond *sync.Cond, t time.Time) {
	d.stop()
	d.passed = false
	if t.IsZero() {
		return
	}
	left := time.Until(t)
	if left <= 0 {
		d.passed = true
		cond.Broadcast()
		return
	}
	gen := d.gen
	d.timer = time.AfterFunc(left, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if d.gen == gen {
			d.passed = true
			cond.Broadcast()
		}
	})
}

// SetDeadline implements net.Conn.
func (c *Conn) SetDeadline(t time.Time) error {
	c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

// SetReadDeadline implements net.Conn.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setDeadline(&c.rDeadline, &c.rCond, t)
	return nil
}

// SetWriteDeadline implements net.Conn.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setDeadline(&c.wDeadline, &c.wCond, t)
	return nil
}
