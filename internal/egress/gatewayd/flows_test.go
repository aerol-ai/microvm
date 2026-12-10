package gatewayd

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
)

// testClock is a settable clock for the gateway core and its MemBackend.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

var (
	flowIP  = netip.MustParseAddr("10.88.0.10")
	flowIP2 = netip.MustParseAddr("10.88.0.11")
	flowDst = netip.MustParseAddr("203.0.113.7")
)

// flowDaemon is an idle daemon on a test clock, with the refusal time of
// every port it played.
type flowDaemon struct {
	t   *testing.T
	d   *Daemon
	be  *egress.MemBackend
	clk *testClock
	dir string
	at  map[uint16][]time.Time
}

func newFlowDaemon(t *testing.T) *flowDaemon {
	t.Helper()
	clk := &testClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	be := egress.NewMemBackend()
	be.Clock = clk.Now
	f := &flowDaemon{t: t, be: be, clk: clk, dir: t.TempDir(), at: map[uint16][]time.Time{}}
	f.d = f.start()
	return f
}

// start runs a daemon process on the shared state dir, kernel and clock.
func (f *flowDaemon) start() *Daemon {
	f.t.Helper()
	d, err := New(Config{
		StateDir: f.dir, DNSPort: 53054, ProxyPort: 15080,
		DNSUpstreams: []string{"127.0.0.1:1"}, AuditBuffer: 100, LearnMax: 64,
		HeartbeatInterval: time.Hour, FlowReadInterval: time.Hour, SnapshotDebounce: time.Hour,
	}, Deps{Backend: f.be, Now: f.clk.Now}, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return d
}

func (f *flowDaemon) attach(spec egress.Spec) {
	f.t.Helper()
	if err := f.d.gw.Attach(spec); err != nil {
		f.t.Fatal(err)
	}
}

// detach is a Detach while the sandbox still has ip.
func (f *flowDaemon) detach(id string, ip netip.Addr) {
	f.t.Helper()
	if err := f.d.gw.Detach(id, ip, egress.AddressHeld); err != nil {
		f.t.Fatal(err)
	}
}

// detachFreed is a Detach after the runtime may have freed ip.
func (f *flowDaemon) detachFreed(id string, ip netip.Addr) {
	f.t.Helper()
	if err := f.d.gw.Detach(id, ip, egress.AddressFreed); err != nil {
		f.t.Fatal(err)
	}
}

func (f *flowDaemon) refused(src netip.Addr, port uint16) {
	f.at[port] = append(f.at[port], f.clk.Now())
	f.be.Refresh(egress.SetRejectedFlows, egress.Elem{Src: src, Dst: flowDst, Port: port}, f.clk.Now())
}

// rejects drains the published firewall_reject events: their ports by
// sandbox, each checked to carry its refusal's time.
func (f *flowDaemon) rejects() map[string][]uint16 {
	f.t.Helper()
	out := map[string][]uint16{}
	for _, e := range f.d.Events().TakeAllForTest() {
		if e.Kind != "audit" || e.Reason != "firewall_reject" {
			continue
		}
		_, p, _ := strings.Cut(e.Destination, ":")
		port, _ := strconv.Atoi(p)
		if want := f.at[uint16(port)]; !slices.ContainsFunc(want, e.Time.Equal) {
			f.t.Fatalf("event %+v: time %v, want a refusal's %v", e, e.Time, want)
		}
		out[e.SandboxID] = append(out[e.SandboxID], uint16(port))
	}
	return out
}

func allowSpec(id string, ip netip.Addr) egress.Spec {
	return egress.Spec{ID: id, IP: ip, AllowOut: []string{"pypi.org"}}
}

// TestReadFlowsPublishesToTheHolderAtTheTime is the attribution regression
// at the audit stream: a firewall_reject event names the sandbox that held
// the source address when the refusal happened, once, with the refusal's
// time. Before the fix a recycled address's next holder got the previous
// holder's refusals (with their destinations) when the read came after the
// handover, and the event carried the read's time.
func TestReadFlowsPublishesToTheHolderAtTheTime(t *testing.T) {
	cases := []struct {
		name         string
		run          func(f *flowDaemon)
		want         map[string][]uint16
		unattributed uint64
	}{
		{"reuse within one read interval", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(500 * time.Millisecond)
			f.detach("a", flowIP)
			f.clk.Add(100 * time.Millisecond)
			f.attach(allowSpec("b", flowIP))
			f.clk.Add(time.Second)
		}, map[string][]uint16{"a": {9001}}, 0},
		{"the next holder is refused the same destination", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.d.readFlows()
			f.clk.Add(time.Second)
			f.detach("a", flowIP)
			f.attach(allowSpec("b", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001) // refreshes a's element: b's own refusal
		}, map[string][]uint16{"a": {9001}, "b": {9001}}, 0},
		{"a retried detach", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(time.Second)
			f.detach("a", flowIP)
			f.detach("a", flowIP)
			f.attach(allowSpec("b", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9002)
		}, map[string][]uint16{"a": {9001}, "b": {9002}}, 0},
		{"a detach after the runtime freed the address", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(time.Second)
			f.detachFreed("a", flowIP)
			f.attach(allowSpec("b", flowIP))
			f.clk.Add(time.Second)
		}, map[string][]uint16{}, 1},
		{"a same-holder re-attach", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(time.Second)
			f.attach(egress.Spec{ID: "a", IP: flowIP, AllowOut: []string{"pypi.org", "github.com"}})
			f.clk.Add(time.Second)
		}, map[string][]uint16{"a": {9001}}, 0},
		{"a new owner purges a holder that never detached", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(time.Second)
			f.attach(allowSpec("b", flowIP))
			f.clk.Add(time.Second)
		}, map[string][]uint16{}, 1},
		{"a probe's refusals are its own and never published", func(f *flowDaemon) {
			f.attach(allowSpec(probePrefix+"169.254.0.9", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(time.Second)
			f.detach(probePrefix+"169.254.0.9", flowIP)
			f.attach(allowSpec("b", flowIP))
			f.clk.Add(time.Second)
		}, map[string][]uint16{}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFlowDaemon(t)
			tc.run(f)
			f.d.readFlows()
			f.d.readFlows() // a second read publishes nothing again
			if got := f.rejects(); fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("firewall_reject events = %v, want %v", got, tc.want)
			}
			if n := f.d.DeniedCounts()[reasonUnattributed]; n != tc.unattributed {
				t.Fatalf("%s = %d, want %d", reasonUnattributed, n, tc.unattributed)
			}
		})
	}
}

// TestReadFlowsCountsARefusalOnce: one refusal read under two names, a
// sandbox's and no one's, counts once in the denied totals, under the name
// its first read gave; the sandbox still gets its event.
func TestReadFlowsCountsARefusalOnce(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		run                   func(f *flowDaemon)
		events                map[string][]uint16
		rejects, unattributed uint64
	}{
		{"credited, then no one's once its holder's time is gone", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(time.Second)
			f.d.readFlows()
			f.detachFreed("a", flowIP)
			f.clk.Add(time.Second)
			f.d.readFlows()
		}, map[string][]uint16{"a": {9001}}, 1, 0},
		{"no one's on a slow read, then credited on a fast one", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(100 * time.Millisecond)
			f.detach("a", flowIP)
			f.clk.Add(time.Second)
			f.be.DumpHook = func(after bool) {
				if after {
					f.clk.Add(time.Second)
				}
			}
			f.d.readFlows()
			f.be.DumpHook = nil
			f.clk.Add(time.Second)
			f.d.readFlows()
		}, map[string][]uint16{"a": {9001}}, 0, 1},
		{"a repeat by the same sandbox, then no one's", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(time.Second)
			f.d.readFlows()
			f.refused(flowIP, 9001) // deduped: a was told about this destination
			f.clk.Add(time.Second)
			f.d.readFlows()
			f.detachFreed("a", flowIP)
			f.clk.Add(time.Second)
			f.d.readFlows()
		}, map[string][]uint16{"a": {9001}}, 1, 0},
		{"the next holder's own refusal still counts", func(f *flowDaemon) {
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(time.Second)
			f.d.readFlows()
			f.detach("a", flowIP)
			f.attach(allowSpec("b", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.clk.Add(time.Second)
			f.d.readFlows()
		}, map[string][]uint16{"a": {9001}, "b": {9001}}, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFlowDaemon(t)
			tc.run(f)
			if got := f.rejects(); fmt.Sprint(got) != fmt.Sprint(tc.events) {
				t.Fatalf("firewall_reject events = %v, want %v", got, tc.events)
			}
			counts := f.d.DeniedCounts()
			if counts["firewall_reject"] != tc.rejects || counts[reasonUnattributed] != tc.unattributed {
				t.Fatalf("counted firewall_reject %d, %s %d; want %d, %d",
					counts["firewall_reject"], reasonUnattributed, counts[reasonUnattributed], tc.rejects, tc.unattributed)
			}
		})
	}
}

// TestReadFlowsAfterRestart: the flow sets outlive the gateway process
// (D13) and its dedupe memory, so after a restart the elements already
// there go to no one, whoever sandboxd's Sync names as the holder now; a
// refusal after the Sync goes to that holder.
func TestReadFlowsAfterRestart(t *testing.T) {
	for _, holder := range []string{"a", "b"} {
		t.Run("synced holder "+holder, func(t *testing.T) {
			f := newFlowDaemon(t)
			f.attach(allowSpec("a", flowIP))
			f.clk.Add(time.Second)
			f.refused(flowIP, 9001)
			f.d.saveNow()
			f.clk.Add(time.Second)
			f.d = f.start() // restores "a" from the snapshot
			f.d.readFlows()
			if got := f.rejects(); len(got) != 0 {
				t.Fatalf("published before the sync: %v", got)
			}
			f.clk.Add(time.Second)
			if err := f.d.gw.Sync([]egress.Spec{allowSpec(holder, flowIP)}); err != nil {
				t.Fatal(err)
			}
			f.d.readFlows()
			if got := f.rejects(); len(got) != 0 {
				t.Fatalf("an element from before the restart was published: %v", got)
			}
			f.clk.Add(time.Second)
			f.refused(flowIP, 9002)
			f.d.readFlows()
			if got := f.rejects(); fmt.Sprint(got) != fmt.Sprint(map[string][]uint16{holder: {9002}}) {
				t.Fatalf("after the sync: %v", got)
			}
			if n := f.d.DeniedCounts()[reasonUnattributed]; n != 1 {
				t.Fatalf("%s = %d, want 1", reasonUnattributed, n)
			}
		})
	}
}

// learnedCIDRs is a recording's unnamed destinations.
func learnedCIDRs(f *flowDaemon, id string) []string {
	f.t.Helper()
	r := f.d.heldRecorder(id)
	if r == nil {
		return nil
	}
	return r.Snapshot().CIDRs
}

// TestReadFlowsLearnModeReuse (F3): a learn-mode sandbox's recording never
// takes in an earlier holder's flows from its recycled address; the
// sandbox that left still gets the flows it made; and one destroyed since
// gets no recording back.
func TestReadFlowsLearnModeReuse(t *testing.T) {
	f := newFlowDaemon(t)
	first, second := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2")
	f.attach(egress.Spec{ID: "a", IP: flowIP, Learn: true})
	f.clk.Add(time.Second)
	f.be.Refresh(egress.SetLearnFlows, egress.Elem{Src: flowIP, Dst: first, Port: 5432}, f.clk.Now())
	f.d.readFlows() // a holds the address: its recording starts
	f.clk.Add(time.Second)
	f.be.Refresh(egress.SetLearnFlows, egress.Elem{Src: flowIP, Dst: second, Port: 5432}, f.clk.Now())
	f.clk.Add(500 * time.Millisecond)
	f.detach("a", flowIP)
	f.clk.Add(100 * time.Millisecond)
	f.attach(egress.Spec{ID: "b", IP: flowIP, Learn: true})
	// c learned at another address and was destroyed before the read.
	f.attach(egress.Spec{ID: "c", IP: flowIP2, Learn: true})
	f.clk.Add(time.Second)
	f.be.Refresh(egress.SetLearnFlows, egress.Elem{Src: flowIP2, Dst: first, Port: 5432}, f.clk.Now())
	f.clk.Add(time.Second)
	f.detach("c", flowIP2)
	if err := f.d.forgetLearned("c"); err != nil {
		t.Fatal(err)
	}
	f.clk.Add(time.Second)
	f.d.readFlows()
	if got := learnedCIDRs(f, "a"); len(got) != 2 {
		t.Fatalf("a's recording = %v, want both of its flows", got)
	}
	if got := learnedCIDRs(f, "b"); len(got) != 0 {
		t.Fatalf("b recorded the earlier holder's flows: %v", got)
	}
	if f.d.heldRecorder("c") != nil {
		t.Fatal("a destroyed sandbox's recording came back")
	}
}

// TestReadFlowsDuringDetach runs flow reads while the address passes from
// sandbox to sandbox (run with -race): no event ever names a sandbox other
// than the one that was refused, and every cleanly detached one gets its
// refusal exactly once.
func TestReadFlowsDuringDetach(t *testing.T) {
	f := newFlowDaemon(t)
	const cycles = 30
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
			f.d.readFlows()
		}
	}()
	<-reading
	for i := 1; i <= cycles; i++ {
		id := fmt.Sprintf("sb-%d", i)
		f.attach(allowSpec(id, flowIP))
		f.clk.Add(200 * time.Millisecond)
		f.be.Refresh(egress.SetRejectedFlows, egress.Elem{Src: flowIP, Dst: flowDst, Port: uint16(i)}, f.clk.Now())
		f.clk.Add(200 * time.Millisecond)
		f.detach(id, flowIP)
		f.clk.Add(10 * time.Millisecond)
	}
	close(stop)
	<-stopped
	f.d.readFlows()
	got := map[string]int{}
	for _, e := range f.d.Events().TakeAllForTest() {
		if e.Kind != "audit" {
			continue
		}
		if want := "sb-" + strings.TrimPrefix(e.Destination, flowDst.String()+":"); e.SandboxID != want {
			t.Fatalf("event %+v names %s, want %s", e, e.SandboxID, want)
		}
		got[e.SandboxID]++
	}
	for i := 1; i <= cycles; i++ {
		if n := got[fmt.Sprintf("sb-%d", i)]; n != 1 {
			t.Fatalf("sb-%d got %d events, want 1 (all: %v)", i, n, got)
		}
	}
}
