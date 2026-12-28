package cluster

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

// leaseFeed is one way a node's snapshot reaches a server's leases. read
// is the moment the node reads its snapshot; deliver stores what it read.
type leaseFeed struct {
	name    string
	read    func(c *capacityLeaseCache, node string)
	deliver func(c *capacityLeaseCache, node string, snap capacity.Snapshot, now time.Time)
}

// leaseFeeds are the two feeds (ER8, D28). The pull takes its mark when
// its request goes out; the push sends the mark from its last answer.
func leaseFeeds() []leaseFeed {
	var pullMark uint64
	var pushMark CapacityPushMark
	return []leaseFeed{
		{
			name: "pull",
			read: func(c *capacityLeaseCache, _ string) { pullMark = c.unreportedMark() },
			deliver: func(c *capacityLeaseCache, node string, snap capacity.Snapshot, now time.Time) {
				c.setReported(node, snap, now, pullMark)
			},
		},
		{
			name: "push",
			read: func(*capacityLeaseCache, string) {},
			deliver: func(c *capacityLeaseCache, node string, snap capacity.Snapshot, now time.Time) {
				pushMark = c.takePush(node, CapacityPush{Snapshot: snap, Mark: pushMark}, now)
			},
		},
	}
}

func pushTestSnap(cpu int) capacity.Snapshot {
	return capacity.Snapshot{HostCPUCores: cpu, HostMemoryTotalMB: 1024, CanAdmit: true}
}

func unreportedCPU(c *capacityLeaseCache, node string) float64 {
	sum, _, _ := c.unreported.load(node)
	return sum.CPU
}

// The lease rules hold whichever feed stores the snapshot: one table over
// both (Phase 1 item 6).
func TestCapacityLeaseRulesBothFeeds(t *testing.T) {
	const node = "w-1"
	worker := []Member{{NodeID: node, Role: config.NodeRoleWorker, Alive: true}}
	exchange := func(f leaseFeed, c *capacityLeaseCache, snap capacity.Snapshot, now time.Time) {
		f.read(c, node)
		f.deliver(c, node, snap, now)
	}
	rules := []struct {
		name string
		run  func(t *testing.T, f leaseFeed, c *capacityLeaseCache)
	}{
		{"a delivery makes the lease fresh", func(t *testing.T, f leaseFeed, c *capacityLeaseCache) {
			now := time.Now()
			exchange(f, c, pushTestSnap(8), now)
			m := c.apply(worker, now)[0]
			if m.CapacityStale || m.Capacity.HostCPUCores != 8 || !c.freshLease(node, now) || c.lastHeard(node).IsZero() {
				t.Fatalf("after a delivery: %+v, heard %v", m, c.lastHeard(node))
			}
		}},
		{"no delivery for the lease time makes it stale", func(t *testing.T, f leaseFeed, c *capacityLeaseCache) {
			now := time.Now()
			exchange(f, c, pushTestSnap(8), now)
			if m := c.apply(worker, now.Add(c.ttl+time.Second))[0]; !m.CapacityStale {
				t.Fatalf("lease past its time: %+v", m)
			}
		}},
		{"the newest delivery wins", func(t *testing.T, f leaseFeed, c *capacityLeaseCache) {
			now := time.Now()
			exchange(f, c, pushTestSnap(8), now)
			exchange(f, c, pushTestSnap(12), now)
			if m := c.apply(worker, now)[0]; m.Capacity.HostCPUCores != 12 {
				t.Fatalf("lease = %d cores", m.Capacity.HostCPUCores)
			}
		}},
		{"load is cleared within two deliveries", func(t *testing.T, f leaseFeed, c *capacityLeaseCache) {
			now := time.Now()
			exchange(f, c, pushTestSnap(8), now)
			c.unreported.recordFor(node, "sb-1", capacity.Request{CPU: 2})
			// The pull clears it at the first; the push at the second, as
			// its mark comes from the answer before.
			exchange(f, c, pushTestSnap(8), now)
			exchange(f, c, pushTestSnap(8), now)
			if cpu := unreportedCPU(c, node); cpu != 0 {
				t.Fatalf("unreported CPU = %v, want 0", cpu)
			}
		}},
		{"load recorded after the read is kept", func(t *testing.T, f leaseFeed, c *capacityLeaseCache) {
			now := time.Now()
			exchange(f, c, pushTestSnap(8), now)
			f.read(c, node)
			c.unreported.recordFor(node, "sb-2", capacity.Request{CPU: 3})
			f.deliver(c, node, pushTestSnap(8), now)
			if cpu := unreportedCPU(c, node); cpu != 3 {
				t.Fatalf("unreported CPU = %v, want 3: the snapshot may not show sb-2", cpu)
			}
		}},
		{"on first contact, load recorded after the read is kept", func(t *testing.T, f leaseFeed, c *capacityLeaseCache) {
			c.unreported.recordFor(node, "sb-3", capacity.Request{CPU: 1})
			f.read(c, node)
			c.unreported.recordFor(node, "sb-4", capacity.Request{CPU: 1})
			f.deliver(c, node, pushTestSnap(8), time.Now())
			if cpu := unreportedCPU(c, node); cpu < 1 {
				t.Fatalf("unreported CPU = %v: cleared load recorded after the read", cpu)
			}
		}},
	}
	for _, rule := range rules {
		for _, f := range leaseFeeds() {
			t.Run(f.name+"/"+rule.name, func(t *testing.T) {
				rule.run(t, f, newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil))
			})
		}
	}
}

// A mark this server never handed out clears nothing and locks nothing
// out: a restart's new epoch, or a number past the counter.
func TestTakePushMarks(t *testing.T) {
	const node = "w-1"
	c := newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil)
	c.unreported.recordFor(node, "sb-1", capacity.Request{CPU: 1})
	first := c.takePush(node, CapacityPush{Snapshot: pushTestSnap(8)}, time.Now())
	if first.Epoch != c.pushEpoch || first.Seq != 1 {
		t.Fatalf("first answer = %+v", first)
	}
	for _, bad := range []CapacityPushMark{
		{Epoch: "another-process", Seq: first.Seq},
		{Epoch: c.pushEpoch, Seq: first.Seq + 100},
	} {
		c.takePush(node, CapacityPush{Snapshot: pushTestSnap(9), Mark: bad}, time.Now())
		if unreportedCPU(c, node) != 1 {
			t.Fatalf("mark %+v cleared load", bad)
		}
	}
	// The real mark still works after both.
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(10), Mark: first}, time.Now())
	if unreportedCPU(c, node) != 0 {
		t.Fatal("the mark this server handed out cleared nothing")
	}
	if m := c.apply([]Member{{NodeID: node, Alive: true, Role: config.NodeRoleWorker}}, time.Now())[0]; m.Capacity.HostCPUCores != 10 {
		t.Fatalf("lease = %d cores", m.Capacity.HostCPUCores)
	}
	if other := newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil); other.pushEpoch == c.pushEpoch || other.pushEpoch == "" {
		t.Fatalf("epochs %q and %q", c.pushEpoch, other.pushEpoch)
	}
}

// A node's first push to this server process (it restarted: no mark; or
// this server did: an old epoch) is stored at once, though the lease
// holds a higher mark, and it clears nothing (BYOC M1 review, wiring P3).
// A same-epoch mark below the lease's is still dropped.
func TestTakePushFirstPushAfterARestart(t *testing.T) {
	const node = "w-1"
	cores := func(c *capacityLeaseCache) int {
		return c.apply([]Member{{NodeID: node, Alive: true, Role: config.NodeRoleWorker}}, time.Now())[0].Capacity.HostCPUCores
	}
	c := newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil)
	c.unreported.recordFor(node, "sb-1", capacity.Request{CPU: 1})
	first := c.takePush(node, CapacityPush{Snapshot: pushTestSnap(8)}, time.Now())
	c.unreported.recordFor(node, "sb-2", capacity.Request{CPU: 1})
	second := c.takePush(node, CapacityPush{Snapshot: pushTestSnap(9), Mark: first}, time.Now())
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(10), Mark: second}, time.Now())
	if cores(c) != 10 || unreportedCPU(c, node) != 0 {
		t.Fatalf("before the restart: %d cores, %v unreported", cores(c), unreportedCPU(c, node))
	}
	c.unreported.recordFor(node, "sb-3", capacity.Request{CPU: 1})
	var last CapacityPushMark
	for i, tc := range []struct {
		mark  CapacityPushMark
		cores int
	}{
		{CapacityPushMark{}, 12}, // the node restarted
		{CapacityPushMark{Epoch: "old-process", Seq: second.Seq}, 13}, // this server did
	} {
		last = c.takePush(node, CapacityPush{Snapshot: pushTestSnap(12 + i), Mark: tc.mark}, time.Now())
		if cores(c) != tc.cores {
			t.Fatalf("push %d (mark %+v): lease %d cores, want %d", i, tc.mark, cores(c), tc.cores)
		}
		if unreportedCPU(c, node) != 1 {
			t.Fatalf("push %d (mark %+v) cleared load", i, tc.mark)
		}
	}
	// The order check still holds within one epoch: the answer's mark
	// clears, and an older mark of this epoch is dropped.
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(20), Mark: last}, time.Now())
	if cores(c) != 20 || unreportedCPU(c, node) != 0 {
		t.Fatalf("in order: %d cores, %v unreported", cores(c), unreportedCPU(c, node))
	}
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(21), Mark: first}, time.Now())
	if cores(c) != 20 {
		t.Fatalf("an older mark of this epoch replaced the lease: %d cores", cores(c))
	}
}

// TestTakePushDropsALatePush is the regression test for BYOC M1 review r2
// (wiring P3, the late push after cbccc4837): a restarted node's first
// push is sent, the node gives up on it and pushes again, and the first
// one reaches the server last. It must not replace the newer lease: the
// newer push's mark already cleared the load the late snapshot misses.
func TestTakePushDropsALatePush(t *testing.T) {
	const node = "w-1"
	cores := func(c *capacityLeaseCache) int {
		return c.apply([]Member{{NodeID: node, Alive: true, Role: config.NodeRoleWorker}}, time.Now())[0].Capacity.HostCPUCores
	}
	c := newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil)
	c.unreported.recordFor(node, "sb-1", capacity.Request{CPU: 1})
	// Push 1 (8 cores) is in flight. Push 2 is the node's retry: unmarked
	// too, since push 1 never answered.
	second := c.takePush(node, CapacityPush{Snapshot: pushTestSnap(9), Boot: "b-2", Count: 2}, time.Now())
	// Push 3 carries push 2's answer: its snapshot shows sb-1, so the
	// mark clears it.
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(10), Mark: second, Boot: "b-2", Count: 3}, time.Now())
	if cores(c) != 10 || unreportedCPU(c, node) != 0 {
		t.Fatalf("in order: %d cores, %v unreported", cores(c), unreportedCPU(c, node))
	}
	// Push 1 arrives now.
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(8), Boot: "b-2", Count: 1}, time.Now())
	if cores(c) != 10 {
		t.Fatalf("a late push replaced the lease: %d cores, want 10 (sb-1 is counted nowhere)", cores(c))
	}
	// So is a late marked push, and a push sent twice.
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(7), Mark: second, Boot: "b-2", Count: 2}, time.Now())
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(6), Mark: second, Boot: "b-2", Count: 3}, time.Now())
	if cores(c) != 10 {
		t.Fatalf("a late marked push replaced the lease: %d cores", cores(c))
	}
	// A new boot is the node's restart: its first push is its newest.
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(11), Boot: "b-3", Count: 1}, time.Now())
	if cores(c) != 11 {
		t.Fatalf("a restarted node's first push was dropped: %d cores", cores(c))
	}
	// A push with no order is taken as before.
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(12)}, time.Now())
	if cores(c) != 12 {
		t.Fatalf("a push with no order was dropped: %d cores", cores(c))
	}
	// The order goes with the node.
	c.retain(map[string]struct{}{"w-2": {}})
	c.mu.Lock()
	_, kept := c.pushSeen[node]
	c.mu.Unlock()
	if kept {
		t.Fatal("retain kept the push order of a node that left")
	}
}

// TestTakePushDropsALatePushFromAnEarlierProcess is the regression test for
// #1946 item 3: a node's process sends a push, the node restarts, its new
// process pushes, and the old process's push reaches the server last. It
// must not replace the new process's lease: it is older, though its boot is
// not the current one. It carries an answer from before the restart, and
// that tells it apart.
func TestTakePushDropsALatePushFromAnEarlierProcess(t *testing.T) {
	const node = "w-1"
	cores := func(c *capacityLeaseCache) int {
		return c.apply([]Member{{NodeID: node, Alive: true, Role: config.NodeRoleWorker}}, time.Now())[0].Capacity.HostCPUCores
	}
	before := pushesFromAnEarlierProcess.Value()
	c := newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil)
	// The old process, b-1, pushes twice and is answered.
	m1 := c.takePush(node, CapacityPush{Snapshot: pushTestSnap(8), Boot: "b-1", Count: 1}, time.Now())
	m2 := c.takePush(node, CapacityPush{Snapshot: pushTestSnap(8), Mark: m1, Boot: "b-1", Count: 2}, time.Now())
	if m1.Answer == 0 || m2.Answer <= m1.Answer {
		t.Fatalf("answers not numbered in order: %d then %d", m1.Answer, m2.Answer)
	}
	// Its third push (7 cores, carrying m2) is in flight when the node
	// restarts. The new process, b-2, pushes.
	n1 := c.takePush(node, CapacityPush{Snapshot: pushTestSnap(11), Boot: "b-2", Count: 1}, time.Now())
	if cores(c) != 11 {
		t.Fatalf("the restarted process's first push: %d cores, want 11", cores(c))
	}
	// The old process's push arrives now.
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(7), Mark: m2, Boot: "b-1", Count: 3}, time.Now())
	if cores(c) != 11 {
		t.Fatalf("a late push from the old process replaced the lease: %d cores, want 11", cores(c))
	}
	if got := pushesFromAnEarlierProcess.Value() - before; got != 1 {
		t.Fatalf("earlier-process drops counted %d, want 1", got)
	}
	// The new process goes on as before.
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(12), Mark: n1, Boot: "b-2", Count: 2}, time.Now())
	if cores(c) != 12 {
		t.Fatalf("the new process's next push: %d cores, want 12", cores(c))
	}

	// A late push with no answer to go by (from a process this server never
	// answered, or another epoch's) is still taken as a restart. Then the
	// current process loses one push, and the one after is taken.
	c2 := newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil)
	// Other nodes' pushes first, so this node's answers are past 1: the
	// other epoch's answer 1 below would read as older if it counted.
	for i := range 2 {
		c2.takePush("other-node", CapacityPush{Snapshot: pushTestSnap(1), Boot: "o-1", Count: uint64(i + 1)}, time.Now())
	}
	a1 := c2.takePush(node, CapacityPush{Snapshot: pushTestSnap(11), Boot: "b-2", Count: 1}, time.Now())
	c2.takePush(node, CapacityPush{Snapshot: pushTestSnap(7), Mark: CapacityPushMark{Epoch: "other-server", Answer: 1}, Boot: "b-1", Count: 9}, time.Now())
	if cores(c2) != 7 {
		t.Fatalf("a push with no order to go by: %d cores, want 7 (taken as a restart)", cores(c2))
	}
	a2 := c2.takePush(node, CapacityPush{Snapshot: pushTestSnap(12), Mark: a1, Boot: "b-2", Count: 2}, time.Now())
	if cores(c2) != 7 {
		t.Fatalf("the push right after: %d cores, want 7 (dropped once)", cores(c2))
	}
	c2.takePush(node, CapacityPush{Snapshot: pushTestSnap(13), Mark: a2, Boot: "b-2", Count: 3}, time.Now())
	if cores(c2) != 13 {
		t.Fatalf("the current process's next push: %d cores, want 13", cores(c2))
	}
}

// TestCapacityPushMarkAnswerOnTheWire: an older node echoes a mark without
// Answer, which reads as 0 (no order), and a new node echoes it whole.
func TestCapacityPushMarkAnswerOnTheWire(t *testing.T) {
	raw, err := json.Marshal(CapacityPush{Mark: CapacityPushMark{Epoch: "e", Seq: 3, Answer: 7}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"answer":7`) {
		t.Fatalf("mark on the wire: %s", raw)
	}
	var old struct {
		Mark struct {
			Epoch string `json:"epoch,omitempty"`
			Seq   uint64 `json:"seq,omitempty"`
		} `json:"mark"`
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	echoed, _ := json.Marshal(CapacityPush{Mark: CapacityPushMark{Epoch: old.Mark.Epoch, Seq: old.Mark.Seq}})
	var back CapacityPush
	if err := json.Unmarshal(echoed, &back); err != nil {
		t.Fatal(err)
	}
	if back.Mark.Answer != 0 || back.Mark.Seq != 3 {
		t.Fatalf("an older node's echo: %+v", back.Mark)
	}
}

// TestTakePushOrderAndWriteAreOne is the regression test for BYOC M1
// review r3: two pushes of one process are in flight at once (the node
// gave up on the first and sent the next). The newer one arrives right
// after the older one passed the order check. It must not be stored first
// and then overwritten by the older one.
func TestTakePushOrderAndWriteAreOne(t *testing.T) {
	const node = "w-1"
	c := newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil)
	newerDone := make(chan struct{})
	var first atomic.Bool
	pushOrderedHook = func() {
		// Only the older push waits here; the newer one passes straight on.
		if !first.CompareAndSwap(false, true) {
			return
		}
		// The older push passed the check. The newer one runs now; it can
		// finish only if the older one's write is not yet held to its check.
		go func() {
			c.takePush(node, CapacityPush{Snapshot: pushTestSnap(9), Boot: "b-1", Count: 2}, time.Now())
			close(newerDone)
		}()
		select {
		case <-newerDone:
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Cleanup(func() { pushOrderedHook = nil })
	c.takePush(node, CapacityPush{Snapshot: pushTestSnap(8), Boot: "b-1", Count: 1}, time.Now())
	select {
	case <-newerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the newer push never ended")
	}
	cores := c.apply([]Member{{NodeID: node, Alive: true, Role: config.NodeRoleWorker}}, time.Now())[0].Capacity.HostCPUCores
	if cores != 9 {
		t.Fatalf("lease has %d cores after both pushes, want the newer push's 9", cores)
	}
}

// The node names its process in every push and numbers its rounds, the
// same number to every server in one round.
func TestCapacityPusherNumbersItsRounds(t *testing.T) {
	var (
		mu   sync.Mutex
		sent = map[string][]CapacityPush{}
	)
	p := &capacityPusher{
		servers: func() []Member { return []Member{{NodeID: "orch-1"}, {NodeID: "orch-2"}} },
		send: func(_ context.Context, s Member, push CapacityPush) (CapacityPushMark, error) {
			mu.Lock()
			defer mu.Unlock()
			sent[s.NodeID] = append(sent[s.NodeID], push)
			return CapacityPushMark{}, nil
		},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		boot:   "b-1",
	}
	p.source.Store(new(func() capacity.Snapshot))
	*p.source.Load() = func() capacity.Snapshot { return pushTestSnap(4) }
	p.round(context.Background())
	p.round(context.Background())
	for _, id := range []string{"orch-1", "orch-2"} {
		var got []string
		for _, push := range sent[id] {
			got = append(got, fmt.Sprintf("%s/%d", push.Boot, push.Count))
		}
		if !slices.Equal(got, []string{"b-1/1", "b-1/2"}) {
			t.Fatalf("%s got boot/count %v, want b-1/1 then b-1/2", id, got)
		}
	}
}

func pushTestLeaf(t *testing.T, cts map[string]*ClusterTLS, id string) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(cts[id].nodeCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// Only a node that owns sandboxes and sits at a link address may push.
func TestCheckCapacityPush(t *testing.T) {
	cts := linkTestTLS(t, map[string]string{
		"w-1": JoinRoleWorker, "gw-1": JoinRoleIngress, "anon": "", "w-flat": JoinRoleWorker, "w-new": JoinRoleWorker,
	})
	idx := newGossipMemberIndex()
	idx.replace([]Member{
		{NodeID: "w-1", Role: JoinRoleWorker, Alive: true, InternalURL: linkInternalURL("w-1")},
		{NodeID: "gw-1", Role: JoinRoleIngress, Alive: true, InternalURL: linkInternalURL("gw-1")},
		{NodeID: "anon", Alive: true, InternalURL: linkInternalURL("anon")},
		{NodeID: "w-flat", Role: JoinRoleWorker, Alive: true, InternalURL: "https://10.0.0.7:7002"},
	})
	c := &Cluster{nodeID: "orch-1", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: idx},
		capacityLeases: newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil),
		link:           &orchestratorLink{}, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, tc := range []struct {
		node, want string
	}{
		{"w-1", ""},
		{"gw-1", "owns no sandboxes"},
		{"anon", "owns no sandboxes"},
		{"w-flat", "not a node behind the link"},
		{"w-new", "not a node behind the link"},
	} {
		pushed, refused := capacityPushes.Value(), capacityPushRefused.Value()
		mark, err := c.takeCapacityPush(tc.node, pushTestLeaf(t, cts, tc.node), CapacityPush{Snapshot: pushTestSnap(4)})
		if tc.want == "" {
			if err != nil || mark.Epoch == "" || capacityPushes.Value() != pushed+1 || !c.capacityLeases.freshLease(tc.node, time.Now()) {
				t.Fatalf("%s: %+v %v", tc.node, mark, err)
			}
			continue
		}
		if !errors.Is(err, ErrCapacityPushRefused) || !strings.Contains(err.Error(), tc.want) || capacityPushRefused.Value() != refused+1 {
			t.Fatalf("%s: err %v, want %q", tc.node, err, tc.want)
		}
		if c.capacityLeases.hasLease(tc.node) {
			t.Fatalf("%s: a refused push left a lease", tc.node)
		}
	}
}

// The sweep pulls every node but those at a link address.
func TestCapacitySweepSkipsPushedNodes(t *testing.T) {
	idx := newGossipMemberIndex()
	idx.replace([]Member{
		{NodeID: "w-flat", InternalURL: "https://w-flat", Role: config.NodeRoleWorker, Alive: true},
		{NodeID: "w-link", InternalURL: linkInternalURL("w-link"), Role: config.NodeRoleWorker, Alive: true},
	})
	var mu sync.Mutex
	var hosts []string
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		hosts = append(hosts, r.URL.Host)
		mu.Unlock()
		body, _ := json.Marshal(pushTestSnap(4))
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
	})
	c := &Cluster{
		nodeID:         "orch-1",
		gossip:         &gossipNode{memberIndex: idx},
		capacityLeases: newCapacityLeaseCache("orch-1", nil, 5*time.Second, nil),
		internalClient: &http.Client{Transport: rt},
	}
	c.refreshCapacityLeases(context.Background())
	if !slices.Equal(hosts, []string{"w-flat"}) {
		t.Fatalf("swept %v, want only w-flat", hosts)
	}
	if !c.capacityLeases.freshLease("w-flat", time.Now()) || c.capacityLeases.hasLease("w-link") {
		t.Fatal("leases after the sweep")
	}
	// A pushed lease outlives the sweep while its node is listed.
	c.capacityLeases.takePush("w-link", CapacityPush{Snapshot: pushTestSnap(4)}, time.Now())
	c.refreshCapacityLeases(context.Background())
	if !c.capacityLeases.freshLease("w-link", time.Now()) {
		t.Fatal("the sweep dropped a pushed lease")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The internal server's push route: no hook is 404, a bad body 400, a
// refusal 403, and an accepted push answers its mark.
func TestInternalServerCapacityPush(t *testing.T) {
	cts := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "w-1": JoinRoleWorker})
	srv, err := startInternalServer("127.0.0.1:0", cts["orch-1"], func(context.Context, []byte) error { return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.SetPeerAuthorizer(func(string) bool { return true })
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cts["w-1"].clientConfig()}}
	post := func(body string) (int, string) {
		t.Helper()
		resp, err := client.Post("https://"+srv.Addr()+InternalCapacityPushPath, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	good, _ := json.Marshal(CapacityPush{Snapshot: pushTestSnap(4)})
	if code, _ := post(string(good)); code != http.StatusNotFound {
		t.Fatalf("no hook: %d", code)
	}
	var got struct {
		peer string
		push CapacityPush
	}
	refuse := false
	srv.SetCapacityPushHandler(func(peerID string, leaf *x509.Certificate, p CapacityPush) (CapacityPushMark, error) {
		got.peer, got.push = peerID, p
		if refuse {
			return CapacityPushMark{}, fmt.Errorf("%w: test", ErrCapacityPushRefused)
		}
		return CapacityPushMark{Epoch: "e1", Seq: 7}, nil
	})
	if code, _ := post("{not json"); code != http.StatusBadRequest {
		t.Fatalf("bad body: %d", code)
	}
	code, body := post(string(good))
	var mark CapacityPushMark
	if code != http.StatusOK || json.Unmarshal([]byte(body), &mark) != nil || mark != (CapacityPushMark{Epoch: "e1", Seq: 7}) {
		t.Fatalf("push = %d %q", code, body)
	}
	if got.peer != "w-1" || got.push.Snapshot.HostCPUCores != 4 {
		t.Fatalf("hook saw %+v", got)
	}
	refuse = true
	if code, body := post(string(good)); code != http.StatusForbidden || !strings.Contains(body, "capacity push refused") {
		t.Fatalf("refusal = %d %q", code, body)
	}
	srv.SetCapacityPushHandler(nil)
	if code, _ := post(string(good)); code != http.StatusNotFound {
		t.Fatalf("hook removed: %d", code)
	}
}

// The node's round: one snapshot read per round, each server's last
// answer sent back, a failure keeps the last mark, and a server out of
// view starts again from no mark.
func TestCapacityPusherRound(t *testing.T) {
	var (
		mu      sync.Mutex
		sent    = map[string][]CapacityPushMark{}
		fail    = map[string]bool{}
		reads   int
		servers = []Member{{NodeID: "orch-1"}, {NodeID: "orch-2"}}
	)
	seq := uint64(0)
	p := &capacityPusher{
		servers: func() []Member { return servers },
		send: func(_ context.Context, s Member, push CapacityPush) (CapacityPushMark, error) {
			mu.Lock()
			defer mu.Unlock()
			sent[s.NodeID] = append(sent[s.NodeID], push.Mark)
			if fail[s.NodeID] {
				return CapacityPushMark{}, errors.New("link down")
			}
			seq++
			return CapacityPushMark{Epoch: s.NodeID, Seq: seq}, nil
		},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ctx := context.Background()
	p.round(ctx) // no source: nothing goes out
	if len(sent) != 0 {
		t.Fatalf("pushed with no source: %v", sent)
	}
	p.source.Store(new(func() capacity.Snapshot))
	*p.source.Load() = func() capacity.Snapshot { reads++; return pushTestSnap(4) }

	p.round(ctx)
	if reads != 1 || len(sent["orch-1"]) != 1 || len(sent["orch-2"]) != 1 || sent["orch-1"][0] != (CapacityPushMark{}) {
		t.Fatalf("first round: reads %d, sent %v", reads, sent)
	}
	firstMarks := map[string]CapacityPushMark{"orch-1": p.marks["orch-1"], "orch-2": p.marks["orch-2"]}

	fail["orch-2"] = true
	failures := agentCapacityPushFailures.Value()
	p.round(ctx)
	if sent["orch-1"][1] != firstMarks["orch-1"] || sent["orch-2"][1] != firstMarks["orch-2"] {
		t.Fatalf("second round sent %v, want the first answers %v", sent, firstMarks)
	}
	if p.marks["orch-2"] != firstMarks["orch-2"] || agentCapacityPushFailures.Value() != failures+1 {
		t.Fatalf("a failed push changed the mark to %+v", p.marks["orch-2"])
	}

	servers = []Member{{NodeID: "orch-1"}}
	p.round(ctx)
	if _, ok := p.marks["orch-2"]; ok || reads != 3 {
		t.Fatalf("marks %v, reads %d", p.marks, reads)
	}
	servers = nil
	p.round(ctx)
	if reads != 3 {
		t.Fatal("read a snapshot with no server in view")
	}

	// run pushes at once and stops with its context.
	servers = []Member{{NodeID: "orch-1"}}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { p.run(runCtx, time.Hour); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(sent["orch-1"])
		mu.Unlock()
		if n >= 4 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(sent["orch-1"]) < 4 {
		t.Fatalf("run did not push at once: %v", sent["orch-1"])
	}
}

// A node pushes at once when its view names a new leader, not a round
// later: the new leader may hold no lease for it yet (route-wall review
// P3). The same leader, or none, starts no extra round.
func TestCapacityPusherPushesOnANewLeader(t *testing.T) {
	defer func(d time.Duration) { capacityPushLeaderCheck = d }(capacityPushLeaderCheck)
	capacityPushLeaderCheck = 5 * time.Millisecond
	var (
		leader atomic.Value
		rounds atomic.Int32
	)
	leader.Store("orch-1")
	p := &capacityPusher{
		servers: func() []Member { return []Member{{NodeID: "orch-1"}, {NodeID: "orch-2"}} },
		leader:  func() string { return leader.Load().(string) },
		send: func(_ context.Context, s Member, _ CapacityPush) (CapacityPushMark, error) {
			if s.NodeID == "orch-1" {
				rounds.Add(1)
			}
			return CapacityPushMark{}, nil
		},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	p.source.Store(new(func() capacity.Snapshot))
	*p.source.Load() = func() capacity.Snapshot { return pushTestSnap(4) }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.run(ctx, time.Hour); close(done) }()
	defer func() { cancel(); <-done }()
	waitRounds := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for rounds.Load() < want && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if got := rounds.Load(); got != want {
			t.Fatalf("%d rounds, want %d", got, want)
		}
	}
	waitRounds(1)
	// Many leader checks pass with the same leader, then with none.
	time.Sleep(20 * capacityPushLeaderCheck)
	leader.Store("")
	time.Sleep(20 * capacityPushLeaderCheck)
	waitRounds(1)
	leader.Store("orch-2")
	waitRounds(2)
	time.Sleep(20 * capacityPushLeaderCheck)
	waitRounds(2)

	// A pusher that reads no leader runs on the interval alone.
	if (&capacityPusher{}).currentLeader() != "" {
		t.Fatal("no leader func, but a leader")
	}
}

// Route-wall review round 2 P3: the view is the cell's, and a cell whose
// LeaderID flaps on every leader check gets one early round per interval,
// not one per check.
func TestCapacityPusherFlappingLeaderPushesOnceAnInterval(t *testing.T) {
	defer func(d time.Duration) { capacityPushLeaderCheck = d }(capacityPushLeaderCheck)
	capacityPushLeaderCheck = time.Millisecond
	var (
		reads  atomic.Int64
		rounds atomic.Int32
	)
	p := &capacityPusher{
		servers: func() []Member { return []Member{{NodeID: "orch-1"}} },
		// A different leader at every read.
		leader: func() string { return fmt.Sprintf("orch-%d", reads.Add(1)) },
		send: func(context.Context, Member, CapacityPush) (CapacityPushMark, error) {
			rounds.Add(1)
			return CapacityPushMark{}, nil
		},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	p.source.Store(new(func() capacity.Snapshot))
	*p.source.Load() = func() capacity.Snapshot { return pushTestSnap(4) }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.run(ctx, time.Hour); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for reads.Load() < 200 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if n := reads.Load(); n < 200 {
		t.Fatalf("only %d leader checks ran", n)
	}
	// The first round, and one early round for the first change.
	if got := rounds.Load(); got != 2 {
		t.Fatalf("%d rounds over %d leader changes in one interval, want 2", got, reads.Load())
	}
}

// SetCapacityPushSource is a no-op on a node that pushes nothing.
func TestSetCapacityPushSourceNoPusher(t *testing.T) {
	var nilAgent *Agent
	nilAgent.SetCapacityPushSource(func() capacity.Snapshot { return capacity.Snapshot{} })
	(&Agent{}).SetCapacityPushSource(func() capacity.Snapshot { return capacity.Snapshot{} })
	a := &Agent{link: &agentLink{push: &capacityPusher{}}}
	a.SetCapacityPushSource(func() capacity.Snapshot { return pushTestSnap(2) })
	if fn := a.link.push.source.Load(); fn == nil || (*fn)().HostCPUCores != 2 {
		t.Fatal("source not set")
	}
	a.SetCapacityPushSource(nil)
	if a.link.push.source.Load() != nil {
		t.Fatal("source not cleared")
	}
}
