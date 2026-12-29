package hostport

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
)

// flowTable stands in for the conntrack table: host-port flows by name,
// each with its original destination port and reply source, and both
// flushes over them. While fail is set both fail.
type flowTable struct {
	mu    sync.Mutex
	fail  bool
	flows map[string]tracked
	whole int // flushes of a whole port
	stale int // flushes of a port's stale flows
}

type tracked struct {
	hp    int
	reply netip.AddrPort
}

func newFlowTable() *flowTable { return &flowTable{flows: map[string]tracked{}} }

func (c *flowTable) add(name string, hp int, reply string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flows[name] = tracked{hp, netip.MustParseAddrPort(reply)}
}

func (c *flowTable) set(fail bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fail = fail
}

func (c *flowTable) flush(hp int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		return errors.New("operation not permitted")
	}
	c.whole++
	for name, fl := range c.flows {
		if fl.hp == hp {
			delete(c.flows, name)
		}
	}
	return nil
}

func (c *flowTable) flushStale(hp int, keep []Target) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		return errors.New("operation not permitted")
	}
	c.stale++
	for name, fl := range c.flows {
		if staleFlow(hp, uint16(fl.hp), fl.reply, keep) {
			delete(c.flows, name)
		}
	}
	return nil
}

func (c *flowTable) left() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(func(yield func(string) bool) {
		for name := range c.flows {
			if !yield(name) {
				return
			}
		}
	})
}

// A host port whose rules went while its flush failed, and that got a
// target again before a flush worked, still has its old flows: each keeps
// the DNAT it was made with, so it still reaches the old target (#2137).
// The owed flush cuts those and keeps the new target's: at once when it
// works (Ensure, Set, the end of a Reconcile), else on the next retry. A
// port that went from Redirect to DNAT (a wake) keeps the connection that
// woke it too. When the port's rules go again, the whole port is flushed.
func TestOwedPortTakenAgainLosesOnlyItsOldFlows(t *testing.T) {
	const hp = 22000
	old := dnat("10.0.0.5:5432", true)
	next := dnat("10.0.0.9:5432", true)
	wake := Target{Kind: Redirect, RedirectPort: 21215}
	ensure := func(t Target) func(*Forwarder) error {
		return func(f *Forwarder) error { return f.Ensure(hp, t) }
	}
	set := func(t Target) func(*Forwarder) error {
		return func(f *Forwarder) error { return f.Set(hp, &t) }
	}
	reconcile := func(t Target) func(*Forwarder) error {
		return func(f *Forwarder) error { return f.Reconcile(map[int]Target{hp: t}) }
	}
	for _, tc := range []struct {
		name string
		// takes give the port its targets again, in order, with the
		// flush failing; a flow to each target follows its take.
		takes   []func(*Forwarder) error
		flows   []string // reply source of the flow after each take
		works   bool     // the flush works by the takes
		removed bool     // the port loses its rules again after the takes
		left    []string
		whole   bool // the whole port was flushed
	}{
		{"Ensure, the flush works", []func(*Forwarder) error{ensure(next)}, []string{"10.0.0.9:5432"}, true, false, []string{"flow1"}, false},
		{"Set, the flush works", []func(*Forwarder) error{set(next)}, []string{"10.0.0.9:5432"}, true, false, []string{"flow1"}, false},
		{"Reconcile, the flush works", []func(*Forwarder) error{reconcile(next)}, []string{"10.0.0.9:5432"}, true, false, []string{"flow1"}, false},
		{"Ensure, then a retry", []func(*Forwarder) error{ensure(next)}, []string{"10.0.0.9:5432"}, false, false, []string{"flow1"}, false},
		{"Set, then a retry", []func(*Forwarder) error{set(next)}, []string{"10.0.0.9:5432"}, false, false, []string{"flow1"}, false},
		{"the same target again", []func(*Forwarder) error{ensure(old)}, []string{"10.0.0.5:5432"}, false, false, []string{"flow0", "flow1"}, false},
		{"a wake: Redirect, then DNAT", []func(*Forwarder) error{ensure(wake), ensure(next)}, []string{"192.0.2.10:21215", "10.0.0.9:5432"}, false, false, []string{"flow1", "flow2"}, false},
		{"its rules go again", []func(*Forwarder) error{ensure(next)}, []string{"10.0.0.9:5432"}, false, true, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ct := newFlowTable()
			f := New(newMem(), ct.flush)
			f.SetStaleFlowFlusher(ct.flushStale)
			if err := f.Ensure(hp, old); err != nil {
				t.Fatal(err)
			}
			ct.add("flow0", hp, "10.0.0.5:5432")
			ct.add("other port", hp+1, "10.0.0.5:5432")
			ct.set(true)
			if err := f.Remove(hp); err == nil {
				t.Fatal("the flush failure was hidden")
			}
			for i, take := range tc.takes {
				if tc.works && i == len(tc.takes)-1 {
					ct.set(false)
				}
				if err := take(f); err != nil {
					t.Fatalf("take %d: %v", i, err)
				}
				ct.add("flow"+string(rune('1'+i)), hp, tc.flows[i])
			}
			if !tc.works {
				if got := f.Owed(); !slices.Equal(got, []int{hp}) {
					t.Fatalf("owed %v with the flush failing, want [%d]", got, hp)
				}
				if tc.removed {
					if err := f.Remove(hp); err == nil {
						t.Fatal("the flush failure was hidden")
					}
				}
				ct.set(false)
				if err := f.retryOwedPort(hp); err != nil {
					t.Fatal(err)
				}
			}
			if got := f.Owed(); len(got) != 0 {
				t.Fatalf("still owed %v", got)
			}
			if got := ct.left(); !slices.Equal(got, append(slices.Clone(tc.left), "other port")) {
				t.Fatalf("flows left %v, want %v and the other port's", got, tc.left)
			}
			if (ct.whole > 0) != tc.whole {
				t.Fatalf("%d whole-port flushes, want any: %v", ct.whole, tc.whole)
			}
		})
	}
}

// A flush that fails when the port gets its target again does not fail
// the call that set the rules: they are right, and the flush stays owed.
// With the stale-flow flusher taken away, the debt goes as before #2137.
func TestOwedPortTakenAgainFlushFailure(t *testing.T) {
	const hp = 22000
	ct := newFlowTable()
	m := newMem()
	f := New(m, ct.flush)
	f.SetStaleFlowFlusher(ct.flushStale)
	if err := f.Ensure(hp, dnat("10.0.0.5:5432", true)); err != nil {
		t.Fatal(err)
	}
	ct.set(true)
	_ = f.Remove(hp)
	next := dnat("10.0.0.9:5432", true)
	if err := f.Ensure(hp, next); err != nil {
		t.Fatalf("Ensure failed with the stale flush: %v", err)
	}
	if err := f.Set(hp, &next); err != nil {
		t.Fatalf("Set failed with the stale flush: %v", err)
	}
	if err := f.Reconcile(map[int]Target{hp: next}); err == nil {
		t.Fatal("Reconcile hid the failed flush")
	}
	if got := f.Owed(); !slices.Equal(got, []int{hp}) {
		t.Fatalf("owed %v, want [%d]", got, hp)
	}
	if len(m.chains["nat/"+ChainNAT]) != 1 {
		t.Fatalf("the rules are not in: %v", m.chains["nat/"+ChainNAT])
	}
	f.SetStaleFlowFlusher(nil)
	ct.set(false)
	if err := f.retryOwedPort(hp); err != nil {
		t.Fatal(err)
	}
	if got := f.Owed(); len(got) != 0 || ct.whole != 0 || ct.stale != 0 {
		t.Fatalf("owed %v, %d whole and %d stale flushes: want the debt dropped, nothing flushed", got, ct.whole, ct.stale)
	}
}

// A Remove whose rule delete failed leaves the port's rules in memory and
// a flush owed. An Ensure of the same target re-asserts the rules and
// narrows the debt, so the flush keeps that target's flows.
func TestOwedPortReassertedKeepsItsFlows(t *testing.T) {
	const hp = 22000
	ct := newFlowTable()
	m := newMem()
	f := New(m, ct.flush)
	f.SetStaleFlowFlusher(ct.flushStale)
	d := dnat("10.0.0.5:5432", true)
	if err := f.Ensure(hp, d); err != nil {
		t.Fatal(err)
	}
	ct.add("flow0", hp, "10.0.0.5:5432")
	m.failOn = "Delete"
	if err := f.Remove(hp); err == nil {
		t.Fatal("the delete failure was hidden")
	}
	m.failOn = ""
	if err := f.Ensure(hp, d); err != nil {
		t.Fatal(err)
	}
	if got := f.Owed(); len(got) != 0 {
		t.Fatalf("still owed %v", got)
	}
	if got := ct.left(); !slices.Equal(got, []string{"flow0"}) || ct.whole != 0 {
		t.Fatalf("flows left %v after %d whole-port flushes: want [flow0], none", got, ct.whole)
	}
}

// A flow's reply source tells which target it reaches.
func TestStaleFlow(t *testing.T) {
	d := dnat("10.0.0.9:5432", true)
	r := Target{Kind: Redirect, RedirectPort: 21215}
	for _, tc := range []struct {
		name  string
		port  uint16
		reply string
		keep  []Target
		stale bool
	}{
		{"another host port", 22001, "10.0.0.5:5432", []Target{d}, false},
		{"the old DNAT target", 22000, "10.0.0.5:5432", []Target{d}, true},
		{"the new DNAT target", 22000, "10.0.0.9:5432", []Target{d}, false},
		{"the new target's address, another port", 22000, "10.0.0.9:80", []Target{d}, true},
		{"an IPv4-mapped reply", 22000, "[::ffff:10.0.0.9]:5432", []Target{d}, false},
		{"redirected", 22000, "192.0.2.10:21215", []Target{r}, false},
		{"redirected, another port", 22000, "192.0.2.10:21216", []Target{r}, true},
		{"kept by the second target", 22000, "192.0.2.10:21215", []Target{d, r}, false},
		{"nothing kept", 22000, "10.0.0.9:5432", nil, true},
		{"an unknown kind keeps nothing", 22000, "10.0.0.9:5432", []Target{{Kind: Kind(9), Addr: d.Addr}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := staleFlow(22000, tc.port, netip.MustParseAddrPort(tc.reply), tc.keep); got != tc.stale {
				t.Fatalf("staleFlow = %v, want %v", got, tc.stale)
			}
		})
	}
}
