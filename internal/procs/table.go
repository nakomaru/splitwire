// Package procs finds the program that owns a connection of this computer,
// and the programs that started it.
package procs

import (
	"sync"
	"time"

	"splitwire/internal/route"
)

// process is a running program, or one that has ended and started others.
type process struct {
	pid, parent uint32
	// exe is the file's name in a listing, and path its full path.
	exe, path string
	started   uint64
	// gone is when a look at the system no longer showed it.
	gone time.Time
}

// tree remembers processes and who started them. Windows forgets the parent
// of a process once it ends, but a game goes on belonging to its launcher.
type tree struct {
	mu   sync.Mutex
	byID map[uint32]*process
	// old are processes that ended, or whose ID another process took, by ID,
	// newest last.
	old map[uint32][]*process
}

// update takes in what the system shows now. describe fills in what a
// listing leaves out, for processes seen for the first time.
func (t *tree) update(now time.Time, list []process, describe func(*process)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byID == nil {
		t.byID, t.old = make(map[uint32]*process), make(map[uint32][]*process)
	}
	seen := make(map[uint32]bool, len(list))
	for _, p := range list {
		seen[p.pid] = true
		q := t.byID[p.pid]
		if q != nil && q.parent == p.parent && q.exe == p.exe {
			continue
		}
		if q != nil {
			t.retireLocked(q, now)
		}
		n := p
		describe(&n)
		t.byID[p.pid] = &n
	}
	for id, p := range t.byID {
		if !seen[id] {
			t.retireLocked(p, now)
			delete(t.byID, id)
		}
	}
	t.pruneLocked(now)
}

func (t *tree) retireLocked(p *process, now time.Time) {
	p.gone = now
	t.old[p.pid] = append(t.old[p.pid], p)
}

// pruneLocked forgets ended processes that no running one descends from.
func (t *tree) pruneLocked(now time.Time) {
	if len(t.old) == 0 {
		return
	}
	keep := make(map[*process]bool)
	for _, p := range t.byID {
		for a := t.parentLocked(p); a != nil && !keep[a]; a = t.parentLocked(a) {
			keep[a] = true
		}
	}
	for id, list := range t.old {
		kept := list[:0]
		for _, p := range list {
			// The children of one that just ended may not have been seen.
			if keep[p] || now.Sub(p.gone) < 10*time.Second {
				kept = append(kept, p)
			}
		}
		if len(kept) == 0 {
			delete(t.old, id)
		} else {
			t.old[id] = kept
		}
	}
}

// parentLocked is who started p: the process with its parent's ID that
// started before it. IDs are used again, so a later one is a stranger.
func (t *tree) parentLocked(p *process) *process {
	if p.parent == 0 || p.parent == p.pid {
		return nil
	}
	before := func(q *process) bool { return q.started == 0 || p.started == 0 || q.started <= p.started }
	if q := t.byID[p.parent]; q != nil && q != p && before(q) {
		return q
	}
	list := t.old[p.parent]
	for i := len(list) - 1; i >= 0; i-- {
		if list[i] != p && before(list[i]) {
			return list[i]
		}
	}
	return nil
}

// app describes the process with an ID, and reports false when it is not
// known.
func (t *tree) app(pid uint32) (route.App, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.byID[pid]
	if p == nil {
		return route.App{PID: pid}, false
	}
	a := route.App{PID: pid}
	for depth := 0; p != nil && depth < 64; depth++ {
		if p.path != "" {
			a.Paths = append(a.Paths, p.path)
		} else if depth == 0 {
			// The first path names the program itself.
			a.Paths = append(a.Paths, "")
		}
		p = t.parentLocked(p)
	}
	return a, true
}

// batcher runs a look at the system for many callers at once. Each gets a
// result that was begun after it asked.
type batcher[T any] struct {
	mu      sync.Mutex
	running *look[T]
	next    *look[T]
}

type look[T any] struct {
	done chan struct{}
	v    T
}

func (b *batcher[T]) get(f func() T) T {
	b.mu.Lock()
	if b.running != nil {
		// The look under way began too early.
		if b.next == nil {
			b.next = &look[T]{done: make(chan struct{})}
		}
		l := b.next
		b.mu.Unlock()
		<-l.done
		return l.v
	}
	l := &look[T]{done: make(chan struct{})}
	b.running = l
	b.mu.Unlock()
	l.v = f()
	close(l.done)
	b.mu.Lock()
	n := b.next
	b.running, b.next = n, nil
	b.mu.Unlock()
	if n != nil {
		go func() {
			for l := n; l != nil; {
				l.v = f()
				close(l.done)
				b.mu.Lock()
				b.running, b.next = b.next, nil
				l = b.running
				b.mu.Unlock()
			}
		}()
	}
	return l.v
}
