package service

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// quarantineReasons swaps quarantineSpillFolder for a recorder that keeps
// each call's reason. A call for hold ("" for none) waits until free is
// called; held closes when that call returns.
type quarantineReasons struct {
	mu      sync.Mutex
	labels  []string
	why     map[string]string
	hold    string
	release chan struct{}
	held    chan struct{}
	free    func()
}

func recordQuarantineReasons(t *testing.T, hold string) *quarantineReasons {
	t.Helper()
	q := &quarantineReasons{why: map[string]string{}, hold: hold,
		release: make(chan struct{}), held: make(chan struct{})}
	old := quarantineSpillFolder
	var heldOnce sync.Once
	quarantineSpillFolder = func(label, sandboxID, why string) int {
		q.mu.Lock()
		q.labels = append(q.labels, label+"/"+sandboxID)
		q.why[label] = why
		q.mu.Unlock()
		if q.hold != "" && label == q.hold {
			<-q.release
			defer heldOnce.Do(func() { close(q.held) })
		}
		return 1
	}
	var freeOnce sync.Once
	q.free = func() { freeOnce.Do(func() { close(q.release) }) }
	t.Cleanup(func() {
		// A held call must end before the swap back.
		q.free()
		if hold != "" && q.has(hold) {
			<-q.held
		}
		quarantineSpillFolder = old
	})
	return q
}

func (q *quarantineReasons) has(label string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	_, ok := q.why[label]
	return ok
}

func (q *quarantineReasons) reason(label string) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.why[label]
}

func (q *quarantineReasons) list() []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.labels)
}

// drainCapSink starts a sink with the cap on and one pass at its start
// only. sb-first breaks the rules from the start with its lock held, so
// the drain cannot take it and the start pass quarantines its worker: once
// that call is seen, the only pass has sized the folders, and a folder made
// after it is the drain's alone.
func drainCapSink(t *testing.T, q *quarantineReasons) (*fileAuditSink, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "audit")
	root := filepath.Join(dir, auditlog.WorkerSpillDirName)
	spillCapFolder(t, root, "", -1)
	spillCapFolder(t, root, "sb-first", auditlog.WorkerSpillMaxBytes+1)
	holdSpillLocks(t, root)
	s, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{wasmSpillMax: 1 << 30, wasmSpillEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	spillCapWait(t, "the start pass's quarantine of sb-first", func() bool { return q.has("sb-first") })
	return s, root
}

// overCapWhy is the reason a pass gives the worker of a folder whose spill
// file is size bytes.
func overCapWhy(label string, size int64) string {
	return spillQuarantineWhy(spillFolder{name: label, spill: size}.broken())
}

// #2635: with the cap on, the drain claims a worker's spill file over the
// per-worker cap before any pass sizes it (the drain lists the folders
// about once a second, a pass runs every 10 s). It chains the gap, removes
// the file unread, and the cap quarantines the worker that wrote it, for
// the reason a pass would give. Before, the worker was never stopped.
func TestDrainQuarantinesAnOversizeWorkerSpill(t *testing.T) {
	q := recordQuarantineReasons(t, "")
	tooLarge0 := auditSpillTooLargeTotal.Value()
	_, root := drainCapSink(t, q)
	// The start pass's cut of sb-first is one gap.
	spillCapWait(t, "the start pass's cut", func() bool { return auditSpillTooLargeTotal.Value() == tooLarge0+1 })
	size := int64(auditlog.WorkerSpillMaxBytes + 1)
	spill := filepath.Join(spillCapFolder(t, root, "sb-x", int(size)), auditlog.SpillFileName)
	spillCapWait(t, "the drain to remove sb-x's spill file", func() bool {
		_, err := os.Lstat(spill)
		return os.IsNotExist(err)
	})
	spillCapWait(t, "sb-x's quarantine", func() bool { return q.has("sb-x") })
	if got, want := q.reason("sb-x"), overCapWhy("sb-x", size); got != want {
		t.Fatalf("sb-x quarantined for %q, want the pass's reason %q", got, want)
	}
	if d := auditSpillTooLargeTotal.Value() - tooLarge0; d != 2 {
		t.Fatalf("%d spill_too_large gaps counted, want 2: sb-first's cut and the drain's for sb-x", d)
	}
	if got := q.list(); !slices.Equal(got, []string{"sb-first/first", "sb-x/x"}) {
		t.Fatalf("quarantine calls %v, want sb-first's then sb-x's", got)
	}
}

// The drain runs on the audit writer holding spillMu. It starts the
// quarantine and goes on: while the call is held, audit writes go through
// and neither spillMu nor the audit file lock is kept. Waiting there would
// hold every audit write on the node for up to the cap's wait.
func TestDrainDoesNotWaitForTheQuarantine(t *testing.T) {
	q := recordQuarantineReasons(t, "sb-x")
	s, root := drainCapSink(t, q)
	spillCapFolder(t, root, "sb-x", auditlog.WorkerSpillMaxBytes+1)
	spillCapWait(t, "sb-x's quarantine to start", func() bool { return q.has("sb-x") })

	synced := make(chan error, 1)
	go func() { synced <- s.Sync() }()
	select {
	case err := <-synced:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("an audit write waited for a held quarantine")
	}
	free := func(what string, try func() bool) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); !try(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s was kept while a quarantine was held", what)
			}
		}
	}
	free("spillMu", func() bool {
		if !s.spillMu.TryLock() {
			return false
		}
		s.spillMu.Unlock()
		return true
	})
	free("the audit file lock", func() bool {
		_, err := auditlog.WithExistingFileLock(s.lockPath, func() error { return nil })
		if err != nil && !errors.Is(err, auditlog.ErrLockBusy) {
			t.Fatal(err)
		}
		return err == nil
	})
	q.free()
	<-q.held
}

// The handoff stops only a live worker's own folder, as a pass does: not
// the root folder, which every worker kept root shares, nor a retired one,
// whose worker is stopped already. A call in flight is not started again.
// No cap: nothing.
func TestDrainedOverCapHandsOnlyAWorkersOwnFolder(t *testing.T) {
	q := recordQuarantineReasons(t, "sb-x")
	var none *spillCap
	none.drainedOverCap("sb-x", 1)
	c := &spillCap{stop: make(chan struct{}), quarantining: map[string]bool{}, wait: time.Second}
	t.Cleanup(func() { close(c.stop) })
	size := int64(auditlog.WorkerSpillMaxBytes + 7)
	for _, label := range []string{"", auditlog.WorkerSpillRetiredPrefix + "sb-x", "sb-x", "sb-x"} {
		c.drainedOverCap(label, size)
	}
	spillCapWait(t, "sb-x's quarantine to start", func() bool { return q.has("sb-x") })
	q.free()
	<-q.held
	spillCapWait(t, "sb-x's call to end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return !c.quarantining["sb-x"]
	})
	if got := q.list(); !slices.Equal(got, []string{"sb-x/x"}) {
		t.Fatalf("quarantine calls %v, want one for sb-x", got)
	}
	if got, want := q.reason("sb-x"), overCapWhy("sb-x", size); got != want {
		t.Fatalf("sb-x quarantined for %q, want %q", got, want)
	}
}

// With the cap off the drain does as before: one gap, the file removed
// unread, and no quarantine.
func TestDrainWithoutTheCapQuarantinesNone(t *testing.T) {
	q := recordQuarantineReasons(t, "")
	dir := filepath.Join(t.TempDir(), "audit")
	root := filepath.Join(dir, auditlog.WorkerSpillDirName)
	spill := filepath.Join(spillCapFolder(t, root, "sb-x", auditlog.WorkerSpillMaxBytes+1), auditlog.SpillFileName)
	tooLarge0 := auditSpillTooLargeTotal.Value()
	s, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s.spillCap != nil {
		t.Fatal("the cap is on with no wasmSpillMax")
	}
	spillCapWait(t, "the drain to remove sb-x's spill file", func() bool {
		_, err := os.Lstat(spill)
		return os.IsNotExist(err)
	})
	s.Close()
	if d := auditSpillTooLargeTotal.Value() - tooLarge0; d != 1 {
		t.Fatalf("%d spill_too_large gaps counted, want 1", d)
	}
	if got := q.list(); len(got) != 0 {
		t.Fatalf("quarantine calls %v with the cap off", got)
	}
}
