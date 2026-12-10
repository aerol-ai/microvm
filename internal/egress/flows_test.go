package egress

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock is a settable clock shared by a gateway and its MemBackend, so
// a test decides when each attach, detach and packet happens.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// flowFixture drives one gateway through holders and packets.
type flowFixture struct {
	t   *testing.T
	g   *Gateway
	be  *MemBackend
	clk *fakeClock
}

func newFlowFixture(t *testing.T) *flowFixture {
	t.Helper()
	clk := newFakeClock()
	be := NewMemBackend()
	be.Clock = clk.Now
	f := &flowFixture{t: t, be: be, clk: clk}
	f.g = f.newGateway()
	return f
}

func (f *flowFixture) newGateway() *Gateway {
	f.t.Helper()
	g := New(Options{Backend: f.be, Now: f.clk.Now, Layout: LayoutConfig{DNSPort: 53054, ProxyPort: 15080}})
	if err := g.Bootstrap(); err != nil {
		f.t.Fatal(err)
	}
	return g
}

func (f *flowFixture) attach(id string, ip netip.Addr, allow ...string) {
	f.t.Helper()
	if err := f.g.Attach(Spec{ID: id, IP: ip, AllowOut: allow}); err != nil {
		f.t.Fatal(err)
	}
}

// detach is sandboxd's Detach while the sandbox still has ip (a runtime's
// ReleasingAddress: containerd, Firecracker, a pause container).
func (f *flowFixture) detach(id string, ip netip.Addr) {
	f.t.Helper()
	if err := f.g.Detach(id, ip, AddressHeld); err != nil {
		f.t.Fatal(err)
	}
}

// detachFreed is a Detach after the runtime may have freed ip (Docker's
// own address on a plain container, a retried Detach).
func (f *flowFixture) detachFreed(id string, ip netip.Addr) {
	f.t.Helper()
	if err := f.g.Detach(id, ip, AddressFreed); err != nil {
		f.t.Fatal(err)
	}
}

func (f *flowFixture) sync(specs ...Spec) {
	f.t.Helper()
	if err := f.g.Sync(specs); err != nil {
		f.t.Fatal(err)
	}
}

// refused is a packet from src to port that the layout refused now.
func (f *flowFixture) refused(src netip.Addr, port uint16) {
	f.be.Refresh(SetRejectedFlows, Elem{Src: src, Dst: flowDst, Port: port}, f.clk.Now())
}

// credits reads a flow set and keys each element by its port.
func (f *flowFixture) credits(set string) map[uint16]Flow {
	f.t.Helper()
	flows, err := f.g.ReadFlows(set)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[uint16]Flow{}
	for _, fl := range flows {
		out[fl.Port] = fl
	}
	return out
}

var flowDst = netip.MustParseAddr("203.0.113.7")

// TestReadFlowsCreditsTheHolderAtTheTime is the flow-attribution
// regression: a rejected_flows element goes to the sandbox that held its
// source address when its last packet passed. Before the fix it went to
// whoever held the address at the read, so a recycled address handed the
// previous holder's refusals (their destinations) to the next sandbox.
func TestReadFlowsCreditsTheHolderAtTheTime(t *testing.T) {
	type want struct {
		id      string
		current bool
	}
	cases := []struct {
		name string
		run  func(f *flowFixture)
		want map[uint16]want
	}{
		{"the current holder gets its refusal", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
		}, map[uint16]want{9001: {"a", true}}},
		{"reuse within one read interval", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(500 * time.Millisecond)
			f.detach("a", ipA)
			f.clk.Add(100 * time.Millisecond)
			f.attach("b", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9002)
			f.clk.Add(100 * time.Millisecond)
		}, map[uint16]want{9001: {"a", false}, 9002: {"b", true}}},
		{"a retried detach ends the time once", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
			f.detach("a", ipA)
			f.clk.Add(time.Second)
			f.detach("a", ipA)
			f.attach("b", ipA, "pypi.org")
		}, map[uint16]want{9001: {"a", false}}},
		{"the new holder repeats the old holder's flow", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
			f.detach("a", ipA)
			f.attach("b", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001) // b's own packet refreshes the element
		}, map[uint16]want{9001: {"b", true}}},
		{"a new owner purges a holder that never detached", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
			f.attach("b", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.detach("a", ipA) // late, and skipped: b owns the address (D5)
		}, map[uint16]want{9001: {"", false}}},
		{"a packet right after the attach is not placed", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(10 * time.Millisecond)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
		}, map[uint16]want{9001: {"", false}}},
		{"a packet right before the detach is not placed", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(10 * time.Millisecond)
			f.detach("a", ipA)
			f.clk.Add(time.Second)
		}, map[uint16]want{9001: {"", false}}},
		{"a same-holder re-attach keeps its time", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
			f.attach("a", ipA, "pypi.org", "github.com") // a policy change
			f.attach("a", ipA, "pypi.org", "github.com") // and its retry
			f.clk.Add(time.Second)
		}, map[uint16]want{9001: {"a", true}}},
		{"a detach after the runtime freed the address credits the old holder with nothing more", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001) // a's own
			f.clk.Add(time.Second)
			// Docker freed a's address with its container; b got it and
			// met a's entry before a's Detach came.
			f.refused(ipA, 9002)
			f.clk.Add(100 * time.Millisecond)
			f.detachFreed("a", ipA)
			f.clk.Add(100 * time.Millisecond)
			f.attach("b", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9003)
		}, map[uint16]want{9001: {"", false}, 9002: {"", false}, 9003: {"b", true}}},
		{"a detach retried after a failed one credits the old holder with nothing more", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.be.FailApply = errors.New("netlink busy")
			if err := f.g.Detach("a", ipA, AddressHeld); !errors.Is(err, ErrUnavailable) {
				f.t.Fatalf("detach = %v, want the kernel error", err)
			}
			f.be.FailApply = nil
			f.clk.Add(time.Second)
			f.refused(ipA, 9002) // the address went on, and its next sandbox met a's entry
			f.clk.Add(time.Second)
			f.detachFreed("a", ipA) // sandboxd's retry
		}, map[uint16]want{9001: {"", false}, 9002: {"", false}}},
		{"a sandbox that moves gives up its old address's flows", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
			f.attach("a", ipB, "pypi.org")
			f.clk.Add(time.Second)
			f.attach("b", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipB, 9002)
		}, map[uint16]want{9001: {"", false}, 9002: {"a", true}}},
		{"a sandbox that moves to an address starts its time there", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.attach("x", ipB, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipB, 9001) // x's
			f.clk.Add(time.Second)
			f.detach("x", ipB)
			f.clk.Add(100 * time.Millisecond)
			f.attach("a", ipB, "pypi.org") // a moves into x's old address
			f.clk.Add(time.Second)
			f.refused(ipB, 9002)
		}, map[uint16]want{9001: {"x", false}, 9002: {"a", true}}},
		{"a slow dump that reads the time at its start places only what it can", func(f *flowFixture) {
			f.attach("x", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001) // x's, 100 ms before it leaves
			f.clk.Add(100 * time.Millisecond)
			f.detach("x", ipA)
			f.clk.Add(50 * time.Millisecond)
			f.attach("b", ipA, "pypi.org")
			f.clk.Add(time.Second)
			// The kernel reads the time left at once, then the dump takes
			// 1 s: the packet may be anywhere in a 1 s window, which
			// covers the handover, so it is not b's and not surely x's.
			f.be.DumpHook = func(after bool) {
				if after {
					f.clk.Add(time.Second)
				}
			}
		}, map[uint16]want{9001: {"", false}}},
		{"a slow dump that reads the time at its end places only what it can", func(f *flowFixture) {
			f.attach("x", ipA, "pypi.org")
			f.clk.Add(2 * time.Second)
			f.detach("x", ipA)
			f.clk.Add(10 * time.Millisecond)
			f.attach("b", ipA, "pypi.org")
			f.clk.Add(100 * time.Millisecond)
			f.refused(ipA, 9001) // b's, 110 ms after x left
			f.clk.Add(time.Second)
			// The dump takes 1 s before the kernel reads the time left.
			f.be.DumpHook = func(after bool) {
				if !after {
					f.clk.Add(time.Second)
				}
			}
		}, map[uint16]want{9001: {"", false}}},
		{"a sync keeps a confirmed holder's time", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
			f.sync(allowSpec("a", ipA, "pypi.org"))
		}, map[uint16]want{9001: {"a", true}}},
		{"a sync that hands the address on credits no one with the earlier flows", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
			f.sync(allowSpec("b", ipA, "pypi.org"))
			f.clk.Add(time.Second)
			f.refused(ipA, 9002)
		}, map[uint16]want{9001: {"", false}, 9002: {"b", true}}},
		{"a sync that moves a holder starts its time at the new address", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.attach("b", ipB, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipB, 9001)
			f.clk.Add(time.Second)
			f.sync(allowSpec("a", ipB, "pypi.org"))
			f.clk.Add(time.Second)
			f.refused(ipB, 9002)
		}, map[uint16]want{9001: {"", false}, 9002: {"a", true}}},
		{"an element with no time left is not placed", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			if err := f.be.Apply([]Op{{Set: SetRejectedFlows, Elems: []Elem{{Src: ipA, Dst: flowDst, Port: 9001}}}}); err != nil {
				f.t.Fatal(err)
			}
		}, map[uint16]want{9001: {"", false}}},
		{"an element with more time left than the timeout is not placed", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.be.Refresh(SetRejectedFlows, Elem{Src: ipA, Dst: flowDst, Port: 9001}, f.clk.Now().Add(time.Second))
		}, map[uint16]want{9001: {"", false}}},
		{"a source no one holds", func(f *flowFixture) {
			f.refused(ipB, 9001)
			f.clk.Add(time.Second)
		}, map[uint16]want{9001: {"", false}}},
		{"after a restart only what follows sandboxd's sync is credited", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
			specs := f.g.Specs()
			f.g = f.newGateway() // same kernel sets (D13), a new process
			if err := f.g.Restore(specs); err != nil {
				f.t.Fatal(err)
			}
			f.clk.Add(time.Second)
			f.refused(ipA, 9002) // before the sync: the holder is unconfirmed
			if got := f.credits(SetRejectedFlows); got[9001].SandboxID != "" || got[9002].SandboxID != "" {
				f.t.Fatalf("restored holder credited before its sync: %+v", got)
			}
			f.clk.Add(time.Second)
			f.sync(allowSpec("a", ipA, "pypi.org"))
			f.clk.Add(time.Second)
			f.refused(ipA, 9003)
		}, map[uint16]want{9001: {"", false}, 9002: {"", false}, 9003: {"a", true}}},
		{"a restored holder that leaves before its sync keeps nothing", func(f *flowFixture) {
			f.attach("a", ipA, "pypi.org")
			specs := f.g.Specs()
			f.g = f.newGateway()
			if err := f.g.Restore(specs); err != nil {
				f.t.Fatal(err)
			}
			f.clk.Add(time.Second)
			f.refused(ipA, 9001)
			f.clk.Add(time.Second)
			f.detach("a", ipA)
		}, map[uint16]want{9001: {"", false}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFlowFixture(t)
			tc.run(f)
			got := f.credits(SetRejectedFlows)
			if len(got) != len(tc.want) {
				t.Fatalf("flows = %+v, want %d", got, len(tc.want))
			}
			for port, w := range tc.want {
				fl := got[port]
				if fl.SandboxID != w.id || fl.Current != w.current {
					t.Fatalf("port %d credited to %q (current %v), want %q (current %v)", port, fl.SandboxID, fl.Current, w.id, w.current)
				}
				if w.id != "" && fl.Mode != ModeAllowlist {
					t.Fatalf("port %d mode %q", port, fl.Mode)
				}
			}
		})
	}
}

// TestReadFlowsDatesThePacket: the element's time left dates its last
// packet, and a learn-mode holder's flows carry its mode.
func TestReadFlowsDatesThePacket(t *testing.T) {
	f := newFlowFixture(t)
	if err := f.g.Attach(Spec{ID: "a", IP: ipA, Learn: true}); err != nil {
		t.Fatal(err)
	}
	f.clk.Add(time.Second)
	at := f.clk.Now()
	f.be.Refresh(SetLearnFlows, Elem{Src: ipA, Dst: flowDst, Port: 5432}, at)
	f.clk.Add(1500 * time.Millisecond)
	fl := f.credits(SetLearnFlows)[5432]
	if fl.SandboxID != "a" || fl.Mode != ModeLearn || !fl.At.Equal(at) {
		t.Fatalf("flow = %+v, want a's learn flow at %v", fl, at)
	}
}

// TestFlowAfter: a read is a new packet only when it surely passed after
// the other read. Two reads of one packet, each off by up to a jiffy, never
// are; a slow read's window keeps out what passed inside it.
func TestFlowAfter(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	// read is a read of a packet at t0+at that took took.
	read := func(at, took time.Duration) Flow {
		f := Flow{At: t0.Add(at)}
		f.Earliest, f.Latest = f.At.Add(-flowClockSlack), f.At.Add(took+flowClockSlack)
		return f
	}
	for _, tc := range []struct {
		name  string
		f, g  Flow
		after bool
	}{
		{"the same estimate", read(0, 0), read(0, 0), false},
		{"a jiffy off each way", read(19*time.Millisecond, 0), read(0, 0), false},
		{"further apart than two reads of one packet", read(20*time.Millisecond, 0), read(0, 0), true},
		{"inside a slow read's window", read(110*time.Millisecond, 0), read(0, 100*time.Millisecond), false},
		{"a slow later read of the same packet is not after", read(0, 100*time.Millisecond), read(0, 0), false},
		{"past a slow read's window", read(120*time.Millisecond, 0), read(0, 100*time.Millisecond), true},
		{"before", read(0, 0), read(40*time.Millisecond, 0), false},
		{"no time", Flow{}, read(0, 0), false},
		{"after a read with no time", read(0, 0), Flow{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.f.After(tc.g); got != tc.after {
				t.Fatalf("After = %v, want %v", got, tc.after)
			}
		})
	}
}

// TestReadFlowsForgetsOldTenures: a holder's time at an address is kept
// only while an element it made can still be alive.
func TestReadFlowsForgetsOldTenures(t *testing.T) {
	f := newFlowFixture(t)
	f.attach("a", ipA, "pypi.org")
	f.clk.Add(time.Second)
	f.refused(ipA, 9001)
	f.clk.Add(time.Second)
	f.detach("a", ipA)
	f.attach("a2", ipB, "pypi.org")
	f.detach("a2", ipB)
	if got := f.credits(SetRejectedFlows)[9001].SandboxID; got != "a" {
		t.Fatalf("credited to %q, want a", got)
	}
	f.clk.Add(FlowSetTTL + time.Second)
	if got := f.credits(SetRejectedFlows); len(got) != 0 {
		t.Fatalf("an element outlived its timeout: %+v", got)
	}
	f.g.mu.RLock()
	n := len(f.g.past)
	f.g.mu.RUnlock()
	if n != 0 {
		t.Fatalf("%d sources still keep old tenures", n)
	}
}

// TestReadFlowsKeepsTheNewestTenures: an address reused more than
// maxPastTenures times within FlowSetTTL keeps only the newest holders; the
// oldest one's elements go to no one rather than to another sandbox.
func TestReadFlowsKeepsTheNewestTenures(t *testing.T) {
	f := newFlowFixture(t)
	for i := 0; i <= maxPastTenures; i++ {
		id := fmt.Sprintf("sb-%d", i)
		f.attach(id, ipA, "pypi.org")
		f.clk.Add(100 * time.Millisecond)
		f.refused(ipA, uint16(9000+i))
		f.clk.Add(100 * time.Millisecond)
		f.detach(id, ipA)
	}
	got := f.credits(SetRejectedFlows)
	if fl := got[9000]; fl.SandboxID != "" {
		t.Fatalf("the oldest holder's element went to %q, want no one", fl.SandboxID)
	}
	for i := 1; i <= maxPastTenures; i++ {
		if fl := got[uint16(9000+i)]; fl.SandboxID != fmt.Sprintf("sb-%d", i) {
			t.Fatalf("port %d went to %q, want sb-%d", 9000+i, fl.SandboxID, i)
		}
	}
	f.g.mu.RLock()
	n := len(f.g.past[ipA])
	f.g.mu.RUnlock()
	if n != maxPastTenures {
		t.Fatalf("%d tenures kept, want %d", n, maxPastTenures)
	}
}

// TestReadFlowsListFails: a failed listing returns the error and credits
// nothing.
func TestReadFlowsListFails(t *testing.T) {
	f := newFlowFixture(t)
	f.be.DropLayout()
	if flows, err := f.g.ReadFlows(SetRejectedFlows); err == nil || flows != nil {
		t.Fatalf("ReadFlows = %v, %v; want the listing error", flows, err)
	}
}

// TestReadFlowsDetachRacingANewOwner: a Detach still writing the kernel
// when another sandbox's Attach purges the same holder keeps no time for
// it. The new owner's purge was not clean, so the holder's last flows may
// be the new owner's; the late Detach must not make them the holder's.
func TestReadFlowsDetachRacingANewOwner(t *testing.T) {
	f := newFlowFixture(t)
	f.attach("a", ipA, "pypi.org")
	f.clk.Add(time.Second)
	f.refused(ipA, 9001)
	f.clk.Add(time.Second)
	inWrite, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	f.be.BeforeApply = func(ops []Op) {
		for _, op := range ops {
			// The Detach's removal of a's source is held; the purge
			// inside b's Attach, the second one, goes through.
			if op.Del && op.Set == SetFQDNSrc && first.CompareAndSwap(false, true) {
				close(inWrite)
				<-release
				return
			}
		}
	}
	done := make(chan error, 1)
	go func() { done <- f.g.Detach("a", ipA, AddressHeld) }()
	<-inWrite
	f.clk.Add(100 * time.Millisecond)
	f.attach("b", ipA, "pypi.org")
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	f.clk.Add(time.Second)
	if fl := f.credits(SetRejectedFlows)[9001]; fl.SandboxID != "" {
		t.Fatalf("credited to %q after an unclean handover, want no one", fl.SandboxID)
	}
	f.g.mu.RLock()
	n := len(f.g.past[ipA])
	f.g.mu.RUnlock()
	if n != 0 {
		t.Fatalf("%d tenures kept for a holder purged by a new owner", n)
	}
}

// TestReadFlowsDuringHandovers runs reads while one address passes from
// sandbox to sandbox (run with -race): no read ever credits a packet to a
// sandbox other than the one that sent it, and once the churn stops every
// packet has gone to its sender.
func TestReadFlowsDuringHandovers(t *testing.T) {
	f := newFlowFixture(t)
	const cycles = 40
	var (
		mu    sync.Mutex
		wrong []string
	)
	check := func(flows []Flow) {
		mu.Lock()
		defer mu.Unlock()
		for _, fl := range flows {
			if fl.SandboxID != "" && fl.SandboxID != fmt.Sprintf("sb-%d", fl.Port) {
				wrong = append(wrong, fmt.Sprintf("port %d credited to %s", fl.Port, fl.SandboxID))
			}
		}
	}
	stop, stopped, reading := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for n := 0; ; n++ {
			if n == 1 {
				close(reading)
			}
			select {
			case <-stop:
				return
			default:
			}
			if flows, err := f.g.ReadFlows(SetRejectedFlows); err == nil {
				check(flows)
			}
		}
	}()
	<-reading
	for i := 1; i <= cycles; i++ {
		id := fmt.Sprintf("sb-%d", i)
		f.attach(id, ipA, "pypi.org")
		f.clk.Add(200 * time.Millisecond)
		f.refused(ipA, uint16(i))
		f.clk.Add(200 * time.Millisecond)
		switch {
		case i%3 == 0:
			continue // left for the next attach to purge
		case i%5 == 0:
			f.detachFreed(id, ipA) // a teardown after the runtime freed it
		default:
			f.detach(id, ipA)
		}
		f.clk.Add(10 * time.Millisecond)
	}
	close(stop)
	<-stopped
	flows, err := f.g.ReadFlows(SetRejectedFlows)
	if err != nil {
		t.Fatal(err)
	}
	check(flows)
	if len(wrong) > 0 {
		t.Fatalf("misattributed: %v", wrong)
	}
	for _, fl := range flows {
		// A holder purged by the next attach, or detached once the address
		// may have been freed, left uncleanly: nothing of it is placed.
		purged := fl.Port%3 == 0 && fl.Port != cycles
		freed := fl.Port%5 == 0 && fl.Port%3 != 0
		if credited := fl.SandboxID != ""; credited == (purged || freed) {
			t.Fatalf("port %d credited to %q", fl.Port, fl.SandboxID)
		}
	}
}
