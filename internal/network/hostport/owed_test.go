package hostport

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

// flakyFlush is a conntrack flusher that fails while fail is set, the way
// a process without CAP_NET_ADMIN fails. ports holds the flushes that
// worked.
type flakyFlush struct {
	mu    sync.Mutex
	fail  bool
	ports []int
}

func (f *flakyFlush) flush(hp int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("operation not permitted")
	}
	f.ports = append(f.ports, hp)
	return nil
}

func (f *flakyFlush) set(fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = fail
}

func (f *flakyFlush) flushed() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Sorted(slices.Values(f.ports))
}

// A conntrack flush that fails is not lost (#2116). Its rules are already
// gone, so a later attempt finds nothing to remove. Each path that
// flushes (Remove, Set to nil, Reconcile, Clear) owes the host port it
// could not flush, and the next attempt flushes it.
func TestFailedFlushIsRetried(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   func(f *Forwarder) error
		// alwaysFlushes: Set to nil flushes on every call, rules or not (a
		// restarted helper may not know what an earlier one removed).
		alwaysFlushes bool
	}{
		{"Remove", func(f *Forwarder) error { return f.Remove(22000) }, false},
		{"Set nil", func(f *Forwarder) error { return f.Set(22000, nil) }, true},
		{"Reconcile", func(f *Forwarder) error { return f.Reconcile(nil) }, false},
		{"Clear", func(f *Forwarder) error { return f.Clear() }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMem()
			fl := &flakyFlush{fail: true}
			f := New(m, fl.flush)
			if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
				t.Fatal(err)
			}
			if err := tc.op(f); err == nil || !strings.Contains(err.Error(), "flush conntrack hp=22000") {
				t.Fatalf("with the flush failing: %v, want its error", err)
			}
			for _, c := range []string{"nat/" + ChainNAT, "nat/" + ChainPost, "filter/" + ChainFwd} {
				if len(m.chains[c]) != 0 {
					t.Fatalf("%s keeps %v: the rules go even when the flush fails", c, m.chains[c])
				}
			}
			fl.set(false)
			if err := tc.op(f); err != nil {
				t.Fatalf("the retry: %v", err)
			}
			if got := fl.flushed(); !slices.Equal(got, []int{22000}) {
				t.Fatalf("flushes after the retry = %v, want [22000]", got)
			}
			if err := tc.op(f); err != nil || !tc.alwaysFlushes && len(fl.flushed()) != 1 {
				t.Fatalf("a third call: err=%v flushes=%v, want nothing owed", err, fl.flushed())
			}
		})
	}
}

// A delete that fails half way still owes the host ports whose rules it
// removed: the retry removes the rest and flushes them all.
func TestPartialDeleteOwesTheFlushes(t *testing.T) {
	m := newMem()
	earlier := New(m, nil)
	if err := earlier.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
		t.Fatal(err)
	}
	if err := earlier.Ensure(22001, dnat("10.1.0.9:22001", true)); err != nil {
		t.Fatal(err)
	}
	fl := &flakyFlush{}
	// Six rules, deleted chain by chain: the sixth and last Delete fails,
	// after every rule of one port and two of the other are gone.
	f := New(&failNthDelete{memBackend: m, n: 6}, fl.flush)
	if err := f.Clear(); err == nil {
		t.Fatal("the injected delete failure was hidden")
	}
	if err := f.Clear(); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if got := fl.flushed(); !slices.Equal(got, []int{22000, 22001}) {
		t.Fatalf("flushes = %v, want [22000 22001]", got)
	}
}

// A host port that gets a new target before its owed flush runs is not
// flushed: its connections now belong to the new target, and a port that
// is still wanted is never flushed.
func TestOwedPortTakenAgainIsNotFlushed(t *testing.T) {
	m := newMem()
	fl := &flakyFlush{fail: true}
	f := New(m, fl.flush)
	if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(22000); err == nil {
		t.Fatal("the flush failure was hidden")
	}
	next := dnat("10.0.0.9:5432", true)
	if err := f.Ensure(22000, next); err != nil {
		t.Fatal(err)
	}
	fl.set(false)
	if err := f.Reconcile(map[int]Target{22000: next}); err != nil {
		t.Fatal(err)
	}
	if got := fl.flushed(); len(got) != 0 {
		t.Fatalf("flushed %v, want nothing: 22000 has a target again", got)
	}
}
