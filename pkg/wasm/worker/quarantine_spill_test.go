package worker

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
)

// signalProc is an adopted worker that records the signals it gets.
type signalProc struct {
	mu   sync.Mutex
	sigs []syscall.Signal
	done chan struct{}
}

func newSignalProc() *signalProc { return &signalProc{done: make(chan struct{})} }

func (p *signalProc) Pid() int { return 1 }
func (p *signalProc) Signal(sig syscall.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sigs = append(p.sigs, sig)
	return nil
}
func (p *signalProc) Done() <-chan struct{} { return p.done }
func (p *signalProc) Close() error          { return nil }

func (p *signalProc) killed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.sigs {
		if s == syscall.SIGKILL {
			return true
		}
	}
	return false
}

// #2336: the audit drain quarantines the worker of a spill folder that
// broke the rules. The worker is found by the folder it was started with,
// or, for one a previous sandboxd started (adopted, so its folder name is
// not known), by its sandbox. Every other worker is left alone.
func TestQuarantineSpillFolder(t *testing.T) {
	dir := t.TempDir()
	sup := NewSupervisor(nil)
	type slot struct {
		key, label string // label "" is a slot with no spec (adopted)
		proc       *signalProc
	}
	slots := []*slot{
		{key: "own", label: "sb-own"},
		{key: "adopted"},
		{key: "warm-0"},
		{key: "other", label: "sb-other"},
	}
	sup.mu.Lock()
	for _, sl := range slots {
		sl.proc = newSignalProc()
		st := &slotState{sandboxID: sl.key, socketPath: filepath.Join(dir, sl.key+".sock"), proc: sl.proc, done: make(chan struct{})}
		st.spec.spillLabel = sl.label
		sup.slots[sl.key] = st
	}
	sup.mu.Unlock()
	t.Cleanup(func() {
		// Supervisors are listed weakly: this one stays listed until it is
		// collected, so with -count above 1 it must hold no slot a later
		// run's call could match (it found two workers, by GC timing).
		sup.mu.Lock()
		for _, sl := range slots {
			delete(sup.slots, sl.key)
		}
		sup.mu.Unlock()
		for _, sl := range slots {
			quarantined.Delete(filepath.Join(dir, sl.key+".sock"))
		}
	})
	warmLabel := spillLabel(spawnSpec{}, filepath.Join(dir, "warm-0.sock"))

	for _, tc := range []struct {
		name, label, sandboxID string
		want                   string // the slot quarantined, "" for none
	}{
		{"the folder it was started with", "sb-own", "own", "own"},
		{"adopted: by its sandbox", "sb-adopted", "adopted", "adopted"},
		{"a warm slot: the folder named for its socket", warmLabel, "", "warm-0"},
		{"no worker has the folder", "sb-gone", "gone", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := map[string]bool{}
			for _, sl := range slots {
				before[sl.key] = sl.proc.killed()
			}
			want := 0
			if tc.want != "" {
				want = 1
			}
			if got := QuarantineSpillFolder(tc.label, tc.sandboxID, "spill folder test"); got != want {
				t.Fatalf("quarantined %d workers, want %d", got, want)
			}
			// The next pass of the drain finds the folder again: the worker
			// is quarantined already, so none is counted.
			if got := QuarantineSpillFolder(tc.label, tc.sandboxID, "spill folder test"); got != 0 {
				t.Fatalf("a second call quarantined %d workers", got)
			}
			for _, sl := range slots {
				if before[sl.key] {
					continue
				}
				sock := filepath.Join(dir, sl.key+".sock")
				hit := sl.key == tc.want
				if sl.proc.killed() != hit {
					t.Fatalf("slot %s killed = %v, want %v", sl.key, !hit, hit)
				}
				err := workerQuarantined(sock)
				if (err != nil) != hit {
					t.Fatalf("slot %s quarantined = %v, want %v", sl.key, err != nil, hit)
				}
				if hit {
					if !errors.Is(err, ErrWorkerQuarantined) || err.Error() != "wasm worker quarantined: it broke the protocol (spill folder test)" {
						t.Fatalf("quarantine error = %v", err)
					}
					if err := sup.Ensure(context.Background(), sl.key, sock); !errors.Is(err, ErrWorkerQuarantined) {
						t.Fatalf("Ensure on the quarantined slot = %v", err)
					}
				}
			}
		})
	}
	if slots[3].proc.killed() {
		t.Fatal("a worker no folder named was killed")
	}
}
