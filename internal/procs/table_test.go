package procs

import (
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTree(t *testing.T) {
	var tr tree
	now := time.Now()
	start := map[uint32]uint64{}
	look := func(l ...process) {
		now = now.Add(time.Minute)
		tr.update(now, l, func(p *process) { p.started = start[p.pid] })
	}
	check := func(pid uint32, want ...string) {
		t.Helper()
		if a, _ := tr.app(pid); !reflect.DeepEqual(a.Paths, want) {
			t.Errorf("process %d is %q, want %q", pid, a.Paths, want)
		}
	}
	shell := process{pid: 1, path: "shell"}
	launcher, game := process{pid: 2, parent: 1, path: "launcher"}, process{pid: 3, parent: 2, path: "game"}
	start[1], start[2], start[3] = 10, 20, 30
	look(shell, launcher, game)
	check(3, "game", "launcher", "shell")
	// The launcher ends, and the game goes on.
	look(shell, game)
	look(shell, game)
	check(3, "game", "launcher", "shell")
	// A stranger takes the launcher's ID.
	start[2], start[4] = 40, 50
	look(shell, game, process{pid: 2, parent: 1, exe: "stranger", path: "stranger"}, process{pid: 4, parent: 2, path: "child"})
	check(3, "game", "launcher", "shell")
	check(4, "child", "stranger", "shell")
	// Once nothing descends from it, the launcher is forgotten.
	look(shell)
	look(shell)
	if len(tr.old) != 0 {
		t.Errorf("%d ended processes remain", len(tr.old))
	}
	if _, ok := tr.app(3); ok {
		t.Error("the game is still known")
	}
	// Processes that claim to start each other do not loop.
	start = map[uint32]uint64{}
	look(process{pid: 5, parent: 6, path: "a"}, process{pid: 6, parent: 5, path: "b"})
	tr.app(5)
}

// TestBatcher checks that nobody gets a result begun before they asked.
func TestBatcher(t *testing.T) {
	var b batcher[int64]
	var clock, looks atomic.Int64
	var wait sync.WaitGroup
	for range 2000 {
		wait.Go(func() {
			asked := clock.Add(1)
			if got := b.get(func() int64 { looks.Add(1); v := clock.Add(1); time.Sleep(100 * time.Microsecond); return v }); got < asked {
				t.Errorf("asked at %d, got a look from %d", asked, got)
			}
		})
	}
	wait.Wait()
	if looks.Load() >= 2000 {
		t.Error("every caller looked for itself")
	}
}
