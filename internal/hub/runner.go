package hub

import (
	"context"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"splitwire/internal/config"
	"splitwire/internal/stats"
)

// Wanted is a tunnel that should run.
type Wanted struct {
	// Name and Err stand for a tunnel whose configuration cannot be read.
	Name string
	Err  error

	Config *config.Config
	// Split limits it to the apps its mode picks.
	Split bool
	// Key changes whenever the tunnel has to connect again.
	Key string
}

func (w *Wanted) name() string {
	if w.Config == nil {
		return w.Name
	}
	return w.Config.WG.Name
}

// describe is what the rules know of w. An error leaves them the name.
func (w *Wanted) describe() (t Tunnel, err error) {
	if err = w.Err; err == nil {
		if t, err = describe(w.Config, w.Split); err == nil {
			return t, nil
		}
	}
	return Tunnel{Name: w.name(), Unread: true}, err
}

// States of a tunnel.
const (
	StateConnecting = "connecting"
	StateUp         = "up"
	StateFailed     = "failed"
)

// State is how a wanted tunnel does.
type State struct {
	Name  string
	State string
	// Error says why the last attempt failed.
	Error string       `json:",omitempty"`
	Since time.Time    `json:",omitzero"`
	Peers []stats.Peer `json:",omitempty"`
}

// Runner keeps a set of tunnels connected. What a tunnel is for is blocked
// until it is.
type Runner struct {
	core    *Core
	changed func()

	// setting serializes Set, which waits for tunnels to end, and mu guards
	// runs in between.
	setting sync.Mutex
	mu      sync.Mutex
	runs    map[string]*run
}

type run struct {
	want Wanted
	stop context.CancelFunc
	done chan struct{}
	kick chan struct{}

	mu    sync.Mutex
	state State
	conn  *Connection
}

// Waits between attempts, which grow from the first to the last.
const (
	firstRetry = 5 * time.Second
	lastRetry  = 5 * time.Minute
)

// NewRunner returns a runner without tunnels. changed, when not nil, is
// called after a tunnel changes state.
func NewRunner(c *Core, changed func()) *Runner {
	if changed == nil {
		changed = func() {}
	}
	return &Runner{core: c, changed: changed, runs: make(map[string]*run)}
}

// Set makes the running tunnels the wanted ones. A tunnel whose key stays
// the same stays connected.
func (r *Runner) Set(want []Wanted) {
	r.setting.Lock()
	defer r.setting.Unlock()
	keep := make(map[string]bool)
	r.mu.Lock()
	for _, w := range want {
		if q := r.runs[w.name()]; q != nil && q.want.Key == w.Key {
			keep[w.name()] = true
		}
	}
	var ended []*run
	for name, q := range r.runs {
		if !keep[name] {
			ended = append(ended, q)
			delete(r.runs, name)
		}
	}
	r.mu.Unlock()
	for _, q := range ended {
		r.end(q)
	}
	for _, w := range want {
		if keep[w.name()] {
			continue
		}
		ctx, stop := context.WithCancel(context.Background())
		q := &run{want: w, stop: stop, done: make(chan struct{}), kick: make(chan struct{}, 1), state: State{Name: w.name(), State: StateConnecting}}
		t, err := w.describe()
		if rerr := r.core.Reserve(t); rerr != nil {
			log.Printf("%s: %v", w.name(), rerr)
		}
		if err != nil {
			log.Printf("%s: %v", w.name(), err)
			q.state.State, q.state.Error = StateFailed, err.Error()
			close(q.done)
		} else {
			go r.keep(ctx, q)
		}
		r.mu.Lock()
		r.runs[w.name()] = q
		r.mu.Unlock()
	}
	r.changed()
}

func (r *Runner) end(q *run) {
	q.stop()
	<-q.done
	if err := r.core.Remove(q.want.name()); err != nil {
		log.Printf("%s: %v", q.want.name(), err)
	}
}

// keep connects q, trying again until it works.
func (r *Runner) keep(ctx context.Context, q *run) {
	defer close(q.done)
	for wait := firstRetry; ; wait = min(wait*2, lastRetry) {
		conn, err := r.core.Up(q.want.Config, q.want.Split)
		q.mu.Lock()
		if err == nil {
			q.conn = conn
			q.state = State{Name: q.state.Name, State: StateUp, Since: time.Now()}
		} else {
			q.state.State, q.state.Error = StateFailed, err.Error()
		}
		q.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		r.changed()
		if err == nil {
			log.Printf("%s is up", q.want.name())
			return
		}
		log.Printf("%s: %v; trying again in %s", q.want.name(), err, wait)
		select {
		case <-ctx.Done():
			return
		case <-q.kick:
			wait = firstRetry / 2
		case <-time.After(wait):
		}
	}
}

// Moved has every tunnel follow the physical network, and the ones that
// wait try again now.
func (r *Runner) Moved() {
	r.core.Moved()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, q := range r.runs {
		select {
		case q.kick <- struct{}{}:
		default:
		}
	}
}

// States lists the wanted tunnels by name.
func (r *Runner) States() []State {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]State, 0, len(r.runs))
	for _, q := range r.runs {
		q.mu.Lock()
		s := q.state
		if q.conn != nil {
			s.Peers = q.conn.Peers()
		}
		q.mu.Unlock()
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b State) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Close ends every tunnel.
func (r *Runner) Close() { r.Set(nil) }
