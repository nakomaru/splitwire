package vnet

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"splitwire/internal/packet"
	"splitwire/internal/route"
	"splitwire/internal/tcp"
	"splitwire/internal/tunnel"
)

// DNSRule says who answers the names below a domain.
type DNSRule struct {
	// Suffix is the domain; empty for every name.
	Suffix string
	// Outbound is the tunnel the queries take, or route.Direct.
	Outbound string
	// Servers are asked in order, the next one when the last is silent.
	Servers []netip.AddrPort
}

// Resolver answers the DNS queries apps send to its address by passing them
// to the servers its rules name, and remembers which name each address was
// given for.
type Resolver struct {
	server [2]netip.Addr
	rules  atomic.Pointer[[]DNSRule]
	busy   chan struct{}

	mu     sync.RWMutex
	names  map[netip.Addr]learned
	askers map[askerKey]*asker
}

type learned struct {
	host string
	at   int64
}

const (
	maxQueries = 512
	maxNames   = 1 << 16
)

// NewResolver returns a resolver at the given addresses. Either may be
// invalid.
func NewResolver(server4, server6 netip.Addr) *Resolver {
	r := &Resolver{server: [2]netip.Addr{server4, server6}, busy: make(chan struct{}, maxQueries), names: make(map[netip.Addr]learned)}
	r.rules.Store(new([]DNSRule))
	return r
}

// SetRules replaces the rules. The longest domain that holds a name decides.
func (r *Resolver) SetRules(rules []DNSRule) {
	rules = slices.Clone(rules)
	for i := range rules {
		rules[i].Suffix = strings.ToLower(strings.Trim(rules[i].Suffix, "."))
	}
	slices.SortStableFunc(rules, func(a, b DNSRule) int { return len(b.Suffix) - len(a.Suffix) })
	r.rules.Store(&rules)
}

func (r *Resolver) rule(host string) (DNSRule, bool) {
	for _, d := range *r.rules.Load() {
		if d.Suffix == "" || route.Under(host, d.Suffix) {
			return d, true
		}
	}
	return DNSRule{}, false
}

// HostOf returns the name a was last looked up by, or "".
func (r *Resolver) HostOf(a netip.Addr) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.names[a].host
}

func (r *Resolver) serves(p *packet.Packet) bool {
	a := p.DstAddr().Addr()
	return a == r.server[0] || a == r.server[1]
}

// answerDNS handles a packet for the resolver's address.
func (e *Engine) answerDNS(p *packet.Packet) {
	r := e.cfg.DNS
	switch {
	case p.Proto == packet.UDP && p.DstPort == 53:
		select {
		case r.busy <- struct{}{}:
		default:
			return // the app asks again
		}
		k, q := p.Key.Reverse(), slices.Clone(p.Payload())
		go func() {
			defer func() { <-r.busy }()
			if a := r.resolve(e, q, false); a != nil {
				if packet.IPLen(k.V6)+packet.UDPLen+len(a) > e.cfg.Device.MTU() {
					a = truncated(a)
				}
				e.toApp(packet.AppendUDP(nil, &k, a))
			}
		}()
	case p.Proto == packet.TCP && p.DstPort == 53:
		if e.tcp.Input(p) {
			return
		}
		if !tcp.IsSYN(p) {
			e.refuse(p)
			return
		}
		if c, err := e.tcp.Accept(p); err == nil {
			c.Complete()
			go r.serveTCP(e, c)
		}
	default:
		if a := packet.AppendEcho(nil, p); a != nil {
			e.toApp(a)
		} else if p.Proto == packet.TCP {
			e.refuse(p)
		} else if a := packet.AppendError(nil, p, packet.PortUnreachable, 0); a != nil {
			e.toApp(a)
		}
	}
}

func (r *Resolver) serveTCP(e *Engine, c net.Conn) {
	defer c.Close()
	for {
		c.SetReadDeadline(time.Now().Add(idleDNS))
		q, err := readMessage(c)
		if err != nil {
			return
		}
		a := r.resolve(e, q, true)
		if a == nil || writeMessage(c, a) != nil {
			return
		}
	}
}

func readMessage(c io.Reader) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func writeMessage(c io.Writer, b []byte) error {
	if len(b) > 65535 {
		return errors.New("DNS message too long")
	}
	_, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}

// resolve returns the answer to the query q, or nil when q is not one.
func (r *Resolver) resolve(e *Engine, q []byte, overTCP bool) []byte {
	var ps dnsmessage.Parser
	h, err := ps.Start(q)
	if err != nil || h.Response {
		return nil
	}
	question, err := ps.Question()
	if err != nil {
		return failure(q, dnsmessage.RCodeFormatError)
	}
	host := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	d, ok := r.rule(host)
	if !ok || len(d.Servers) == 0 {
		return failure(q, dnsmessage.RCodeRefused)
	}
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	a, err := e.ask(ctx, d, q, overTCP)
	if err != nil {
		e.cfg.Logf("DNS for %s through %s: %v", host, d.Outbound, err)
		return failure(q, dnsmessage.RCodeServerFailure)
	}
	r.learn(host, a)
	return a
}

// ask sends q to the servers of d, a moment apart, and returns the first
// answer.
func (e *Engine) ask(ctx context.Context, d DNSRule, q []byte, overTCP bool) ([]byte, error) {
	o := e.outbound(d.Outbound)
	if o == nil {
		return nil, errors.New("the tunnel is not up")
	}
	s := o.dialer()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		a   []byte
		err error
	}
	results := make(chan result, len(d.Servers))
	next, waiting := 0, 0
	start := func() {
		if next == len(d.Servers) {
			return
		}
		to := tunnel.Target{Addr: d.Servers[next]}
		next++
		waiting++
		go func() {
			var a []byte
			var err error
			if overTCP {
				a, err = askTCP(ctx, s, to, q)
			} else {
				a, err = e.cfg.DNS.asker(o, to).ask(ctx, s, q)
			}
			results <- result{a, err}
		}()
	}
	start()
	tick := time.NewTicker(1500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case r := <-results:
			waiting--
			if r.err == nil {
				return r.a, nil
			}
			start()
			if waiting == 0 {
				return nil, r.err
			}
		case <-tick.C:
			start()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func askTCP(ctx context.Context, s tunnel.Streams, to tunnel.Target, q []byte) ([]byte, error) {
	c, err := s.DialTCP(ctx, to)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })()
	if err := writeMessage(c, q); err != nil {
		return nil, err
	}
	return readMessage(c)
}

// asker is a socket to one server that queries share, because opening one
// costs some tunnels round trips.
type asker struct {
	to  tunnel.Target
	mu  sync.Mutex
	far tunnel.UDP
	// waiting has the queries under way by the ID they were sent with.
	waiting map[uint16]*asked
	used    time.Time
}

type asked struct {
	q      []byte
	answer chan []byte
}

type askerKey struct {
	out *outbound
	to  netip.AddrPort
}

// idleAsker is how long an unused socket to a server stays open.
const idleAsker = 2 * time.Minute

func (r *Resolver) asker(o *outbound, to tunnel.Target) *asker {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := askerKey{o, to.Addr}
	a := r.askers[k]
	if a == nil {
		a = &asker{to: to, waiting: make(map[uint16]*asked)}
		if r.askers == nil {
			r.askers = make(map[askerKey]*asker)
		}
		r.askers[k] = a
	}
	return a
}

// ask sends q and waits for its answer.
func (a *asker) ask(ctx context.Context, s tunnel.Streams, q []byte) ([]byte, error) {
	w := &asked{q: q, answer: make(chan []byte, 1)}
	a.mu.Lock()
	// A random ID keeps strangers from answering first.
	id := uint16(rand.Uint32())
	for a.waiting[id] != nil {
		id++
	}
	a.waiting[id] = w
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.waiting, id)
		a.mu.Unlock()
	}()
	out := slices.Clone(q)
	binary.BigEndian.PutUint16(out, id)
	// A lost datagram is worth more tries on the same socket.
	for wait := time.Second; ; wait *= 2 {
		if err := a.send(ctx, s, out); err != nil {
			return nil, err
		}
		tm := time.NewTimer(wait)
		select {
		case b := <-w.answer:
			tm.Stop()
			copy(b[:2], q[:2])
			return b, nil
		case <-tm.C:
		case <-ctx.Done():
			tm.Stop()
			return nil, ctx.Err()
		}
	}
}

// send sends b on the socket, on a new one if the last has failed.
func (a *asker) send(ctx context.Context, s tunnel.Streams, b []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.used = time.Now()
	if a.far != nil {
		if a.far.WriteTo(b, a.to) == nil {
			return nil
		}
		a.far.Close()
		a.far = nil
	}
	far, err := s.OpenUDP(ctx, a.to)
	if err != nil {
		return err
	}
	a.far = far
	go a.receive(far)
	return far.WriteTo(b, a.to)
}

func (a *asker) receive(far tunnel.UDP) {
	defer far.Close()
	b := make([]byte, 65535)
	for {
		far.SetReadDeadline(time.Now().Add(idleAsker / 2))
		n, from, err := far.ReadFrom(b)
		a.mu.Lock()
		if err != nil {
			var ne net.Error
			idle := errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
			if !idle || a.far != far || time.Since(a.used) > idleAsker {
				if a.far == far {
					a.far = nil
				}
				a.mu.Unlock()
				return
			}
		} else if from == a.to.Addr && n >= 12 {
			// Anyone can send to the socket: the server and the question
			// have to match too.
			id := binary.BigEndian.Uint16(b)
			if w := a.waiting[id]; w != nil && answers(b[:n], w.q) {
				select {
				case w.answer <- slices.Clone(b[:n]):
				default:
				}
			}
		}
		a.mu.Unlock()
	}
}

// forgetOutbound closes the sockets through o.
func (r *Resolver) forgetOutbound(o *outbound) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, a := range r.askers {
		if k.out != o && o != nil {
			continue
		}
		delete(r.askers, k)
		go func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.far != nil {
				a.far.Close()
				a.far = nil
			}
		}()
	}
}

// answers reports whether a is a response to the query q, whatever its ID.
func answers(a, q []byte) bool {
	if len(a) < 12 || len(q) < 12 || a[2]&0x80 == 0 {
		return false
	}
	var pa, pq dnsmessage.Parser
	if _, err := pa.Start(a); err != nil {
		return false
	}
	if _, err := pq.Start(q); err != nil {
		return false
	}
	x, err := pa.Question()
	if err != nil {
		return a[3]&15 != 0 // an error may leave the question out
	}
	y, err := pq.Question()
	return err == nil && x.Type == y.Type && x.Class == y.Class && strings.EqualFold(x.Name.String(), y.Name.String())
}

// question cuts m after its question, keeping the ID and question count.
func question(m []byte) []byte {
	at := 12
	for at < len(m) && m[at] != 0 {
		if m[at]&0xc0 != 0 {
			return m[:12:12]
		}
		at += int(m[at]) + 1
	}
	if at+5 > len(m) {
		return m[:12:12]
	}
	return m[: at+5 : at+5]
}

func failure(q []byte, code dnsmessage.RCode) []byte {
	a := slices.Clone(question(q))
	a[2] = a[2]&0x79 | 0x80
	a[3] = 0x80 | byte(code)
	clear(a[4:12])
	if len(a) > 12 {
		a[5] = 1
	}
	return a
}

// truncated is the answer a without its records, which makes the app ask
// again over TCP.
func truncated(a []byte) []byte {
	t := failure(a, 0)
	t[2] = a[2] | 2
	t[3] = a[3]
	return t
}

// learn notes the addresses the answer a gives for host.
func (r *Resolver) learn(host string, a []byte) {
	var ps dnsmessage.Parser
	if h, err := ps.Start(a); err != nil || h.RCode != dnsmessage.RCodeSuccess {
		return
	}
	if ps.SkipAllQuestions() != nil {
		return
	}
	now := time.Now().UnixNano()
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		h, err := ps.AnswerHeader()
		if err != nil {
			return
		}
		var at netip.Addr
		switch h.Type {
		case dnsmessage.TypeA:
			rr, err := ps.AResource()
			if err != nil {
				return
			}
			at = netip.AddrFrom4(rr.A)
		case dnsmessage.TypeAAAA:
			rr, err := ps.AAAAResource()
			if err != nil {
				return
			}
			at = netip.AddrFrom16(rr.AAAA).Unmap()
		default:
			if ps.SkipAnswer() != nil {
				return
			}
			continue
		}
		if len(r.names) >= maxNames {
			r.forget(now)
		}
		r.names[at] = learned{host, now}
	}
}

// forget drops the older half of the names.
func (r *Resolver) forget(now int64) {
	ages := make([]int64, 0, len(r.names))
	for _, l := range r.names {
		ages = append(ages, l.at)
	}
	slices.Sort(ages)
	mid := ages[len(ages)/2]
	for a, l := range r.names {
		if l.at <= mid {
			delete(r.names, a)
		}
	}
}
