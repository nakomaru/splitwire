//go:build linux

// Package phone runs the engine beside SplitWire's Android app. The app owns
// what only an app can have, the VPN service and its adapter, and this side
// does the rest. They talk over a Unix socket in lines of JSON.
package phone

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"splitwire/internal/config"
	"splitwire/internal/hub"
	"splitwire/internal/link"
	"splitwire/internal/route"
	"splitwire/internal/tunnel"
	"splitwire/internal/vnet"
)

// Order is a message from the app.
type Order struct {
	Op string `json:"op"` // settings, network, tun, owner

	// settings
	KillSwitch bool     `json:"killSwitch,omitempty"`
	AllowLAN   bool     `json:"allowLan,omitempty"`
	Direct     []string `json:"direct,omitempty"`
	Tunnels    []Tunnel `json:"tunnels,omitempty"`

	// network: the DNS servers of the network under the VPN, and whether
	// that has IPv6.
	Servers []netip.Addr `json:"servers,omitempty"`
	V6      bool         `json:"v6,omitempty"`

	// tun, with the adapter's file descriptor, answers the plan with the
	// same serial; without one the VPN is off.
	Serial int `json:"serial,omitempty"`

	// owner answers a question.
	ID       uint64   `json:"id,omitempty"`
	Packages []string `json:"packages,omitempty"`
}

// Tunnel is a tunnel that should run.
type Tunnel struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// Report is a message to the app.
type Report struct {
	Op string `json:"op"` // plan, who, states

	// plan: what the VPN should carry. No routes means no VPN.
	Serial int            `json:"serial,omitempty"`
	Routes []netip.Prefix `json:"routes,omitempty"`
	DNS    string         `json:"dns,omitempty"`
	// Apps are the only packages that the VPN is for, with * for any part
	// of a name; empty for every app.
	Apps []string `json:"apps,omitempty"`

	// who asks which app owns a connection.
	ID    uint64 `json:"id,omitempty"`
	Proto uint8  `json:"proto,omitempty"`
	Src   string `json:"src,omitempty"`
	Dst   string `json:"dst,omitempty"`

	// states
	Tunnels []State `json:"tunnels,omitempty"`
}

// State is how a tunnel does.
type State struct {
	Name  string `json:"name"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
	Since int64  `json:"since,omitempty"` // Unix milliseconds
	// Seen is when the server last agreed to a key or a connection, in
	// Unix milliseconds; 0 for never.
	Seen int64  `json:"seen,omitempty"`
	Rx   uint64 `json:"rx,omitempty"`
	Tx   uint64 `json:"tx,omitempty"`
}

// Phone is the engine's side.
type Phone struct {
	c      *net.UnixConn
	dev    *link.Switch
	core   *hub.Core
	runner *hub.Runner

	send sync.Mutex

	mu      sync.Mutex
	serial  int
	planned string
	// next is the newest plan. While holding, as before the first settings
	// and during a change of them, it waits, so that the app never takes
	// the adapter down in between.
	next    *Report
	holding bool
	asked   uint64
	asks    map[uint64]chan []string
	// include reports that every tunnel is for listed apps only, and apps
	// lists them.
	include bool
	apps    []string
}

// Serve runs the engine until the app closes c.
func Serve(c *net.UnixConn) error { return open(c).serve() }

func open(c *net.UnixConn) *Phone {
	p := &Phone{c: c, dev: link.NewSwitch(hub.DefaultMTU), asks: make(map[uint64]chan []string), holding: true}
	// The system keeps the app's own sockets, and with them this
	// process's, out of the VPN.
	physical := hub.NewPhysical(nil)
	dns := vnet.NewResolver(hub.Resolver, netip.Addr{})
	engine := vnet.New(vnet.Config{Device: p.dev, Addr4: hub.Adapter4.Addr(), Addr6: hub.Adapter6.Addr(),
		Direct: &tunnel.Direct{}, Apps: p, DNS: dns, Logf: log.Printf})
	p.core = hub.NewCore(physical, engine, dns, hub.Options{}, p.apply)
	p.runner = hub.NewRunner(p.core, p.tell)
	return p
}

func (p *Phone) serve() error {
	defer func() {
		p.runner.Close()
		p.core.Close()
	}()
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				p.tell()
			}
		}
	}()
	return p.listen()
}

// listen carries out the app's orders.
func (p *Phone) listen() error {
	var buf []byte
	var fds []int
	// Settings can take a while, as a tunnel that ends says goodbye first.
	// The app's answers to questions do not wait for them.
	slow, over := make(chan Order, 64), make(chan struct{})
	go func() {
		defer close(over)
		for o := range slow {
			if o.Op == "network" {
				p.core.Physical.Set(o.Servers, o.V6)
				p.runner.Moved()
			} else {
				p.set(&o)
			}
		}
	}()
	defer func() {
		close(slow)
		<-over
		for _, fd := range fds {
			unix.Close(fd)
		}
	}()
	b, oob := make([]byte, 1<<16), make([]byte, unix.CmsgSpace(4*8))
	for {
		n, on, _, _, err := p.c.ReadMsgUnix(b, oob)
		if on > 0 {
			got, perr := descriptors(oob[:on])
			fds = append(fds, got...)
			if perr != nil {
				return perr
			}
		}
		if n == 0 && (err == nil || errors.Is(err, io.EOF)) {
			return nil
		}
		if err != nil {
			return err
		}
		buf = append(buf, b[:n]...)
		for {
			line, rest, ok := bytes.Cut(buf, []byte("\n"))
			if !ok {
				break
			}
			var o Order
			if err := json.Unmarshal(line, &o); err != nil {
				return fmt.Errorf("an order of the app: %w", err)
			}
			buf = append(buf[:0], rest...)
			if o.Op == "settings" || o.Op == "network" {
				slow <- o
				continue
			}
			fd := -1
			if o.Op == "tun" && len(fds) > 0 {
				fd, fds = fds[0], fds[1:]
			}
			p.obey(&o, fd)
		}
	}
}

func descriptors(oob []byte) ([]int, error) {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	var out []int
	for i := range messages {
		if fds, err := unix.ParseUnixRights(&messages[i]); err == nil {
			out = append(out, fds...)
		}
	}
	for _, fd := range out {
		unix.CloseOnExec(fd)
	}
	return out, nil
}

func (p *Phone) obey(o *Order, fd int) {
	switch o.Op {
	case "owner":
		p.mu.Lock()
		if c := p.asks[o.ID]; c != nil {
			c <- o.Packages
			delete(p.asks, o.ID)
		}
		p.mu.Unlock()
	case "tun":
		p.mu.Lock()
		late := o.Serial != p.serial
		p.mu.Unlock()
		if fd < 0 {
			if !late {
				p.dev.Set(nil)
			}
			return
		}
		if late {
			// A newer plan is on its way to the app.
			unix.Close(fd)
			return
		}
		d, err := link.FromFD(fd, hub.DefaultMTU)
		if err != nil {
			log.Printf("The adapter: %v", err)
			return
		}
		p.dev.Set(d)
	}
}

// parse reads a configuration whose tunnel may have any name, which the
// parser, for Windows, does not take.
func parse(name, text string) (*config.Config, error) {
	c, err := config.Parse(text, "tunnel")
	if err == nil {
		c.WG.Name = name
	}
	return c, err
}

func (p *Phone) set(o *Order) {
	opts := hub.Options{KillSwitch: o.KillSwitch, AllowLAN: o.AllowLAN}
	d, err := config.ParseDirect(o.Direct)
	if err != nil {
		log.Print(err)
	}
	opts.Direct = d.Prefixes
	var want []hub.Wanted
	var apps []string
	include := true
	for _, t := range o.Tunnels {
		c, err := parse(t.Name, t.Text)
		if err != nil {
			want = append(want, hub.Wanted{Name: t.Name, Err: err, Key: t.Text})
			include = include && !o.KillSwitch // it may be for every app
			continue
		}
		include = include && c.Mode == config.ModeInclude
		apps = append(apps, c.Apps...)
		want = append(want, hub.Wanted{Config: c, Split: c.Mode != config.ModeFull, Key: t.Text})
	}
	slices.Sort(apps)
	p.mu.Lock()
	p.holding = true
	p.include, p.apps = include, slices.Compact(apps)
	p.mu.Unlock()
	if err := p.core.SetOptions(opts); err != nil {
		log.Print(err)
	}
	p.runner.Set(want)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.holding = false
	p.ask()
}

// apply asks the app for an adapter that follows the plan.
func (p *Phone) apply(plan *hub.Plan) error {
	r := Report{Op: "plan", Routes: plan.Routes}
	if plan.DNS() {
		r.DNS = hub.Resolver.String()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next = &r
	if !p.holding {
		p.ask()
	}
	return nil
}

// ask sends the newest plan to the app, where it differs from the last.
func (p *Phone) ask() {
	if p.next == nil {
		return
	}
	r := *p.next
	if p.include && len(r.Routes) > 0 {
		// The system itself keeps every other app out, at no cost.
		r.Apps = p.apps
	}
	if now := fmt.Sprint(r); now != p.planned {
		p.planned = now
		p.serial++
		r.Serial = p.serial
		p.report(&r)
	}
}

func (p *Phone) report(r *Report) {
	b, err := json.Marshal(r)
	if err != nil {
		log.Print(err)
		return
	}
	p.send.Lock()
	defer p.send.Unlock()
	p.c.Write(append(b, '\n'))
}

// tell reports the tunnels' states.
func (p *Phone) tell() {
	var all []State
	for _, s := range p.runner.States() {
		t := State{Name: s.Name, State: s.State, Error: s.Error}
		if !s.Since.IsZero() {
			t.Since = s.Since.UnixMilli()
		}
		for _, q := range s.Peers {
			t.Rx += q.RxBytes
			t.Tx += q.TxBytes
			if !q.LastHandshake.IsZero() {
				t.Seen = max(t.Seen, q.LastHandshake.UnixMilli())
			}
		}
		all = append(all, t)
	}
	slices.SortFunc(all, func(a, b State) int { return strings.Compare(a.Name, b.Name) })
	p.report(&Report{Op: "states", Tunnels: all})
}

// Find implements vnet.AppFinder: only the app may ask the system who owns a
// connection.
func (p *Phone) Find(proto uint8, src, dst netip.AddrPort) (route.App, bool) {
	answer := make(chan []string, 1)
	p.mu.Lock()
	p.asked++
	id := p.asked
	p.asks[id] = answer
	p.mu.Unlock()
	p.report(&Report{Op: "who", ID: id, Proto: proto, Src: src.String(), Dst: dst.String()})
	select {
	case packages := <-answer:
		return route.App{Paths: packages}, len(packages) > 0
	case <-time.After(2 * time.Second):
		p.mu.Lock()
		delete(p.asks, id)
		p.mu.Unlock()
		return route.App{}, false
	}
}
