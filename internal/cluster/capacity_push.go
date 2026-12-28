package cluster

// Capacity push: Phase 1 item 6 of plans/managed-sandbox-plane.md (ER8,
// D28).
//
// A node behind the link sends its capacity snapshot to every
// orchestrator node every SB_CAPACITY_GOSSIP_INTERVAL. Without it, each
// orchestrator node's sweep (capacity_lease.go) pulls the snapshot through
// a gateway, and over a WAN the sweep's 300 ms quick probe misses every
// time. Both feeds end in capacityLeaseCache.setReported, so the lease
// rules stay in capacity_lease.go:
//
//	flat cluster  server --GET /v1/capacity------------------> node
//	link          node --POST /internal/capacity--> gateway --> server
//
// pullsCapacity is the one choice of feed. A node at a link address is
// pushed: the sweep skips it, and only such nodes push (startAgentLink
// starts the push with SB_CLUSTER_ORCHESTRATOR=remote). Every other node
// is pulled, as before, by the sweep and by the leader's on-demand fetch
// (capacity_lease_ondemand.go). A pushed node is never pulled: its
// /v1/capacity refuses an orchestrator node (the data-route wall, Phase
// 4 d). After a leader change the new leader holds the last push it took
// as a follower, if a gateway's report had listed the node there by then,
// and the node pushes again as soon as its view names the new leader
// (capacityPusher.run), not a round later.
//
// The mark. A pulled snapshot clears the unreported load this server
// recorded before it sent the request (capacity_unreported.go). A pushed
// snapshot is read on the node at a time this server cannot see, so the
// server hands the mark out instead:
//
//	node                                   server
//	 push 1 {snapshot A, no mark} ------->  stores A, clears nothing
//	        <------------------- {mark M1}  M1 taken before the answer
//	 reads snapshot B after M1 arrived
//	 push 2 {snapshot B, M1} ------------>  stores B, clears up to M1
//
// Everything at or before M1 was recorded before the answer left, so
// before B was read, and B shows it: the pull's rule with the request and
// the answer swapped. A node never clears load its snapshot may not show,
// whatever the network delays. The epoch names this server's process: the
// counter starts again at a restart, so a mark from before one clears
// nothing.

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
)

// InternalCapacityPushPath is where a node behind the link pushes its
// capacity to an orchestrator node, on the internal mTLS server.
const InternalCapacityPushPath = "/internal/capacity"

// capacityPushMaxBytes caps a push's body. A snapshot lists the node's
// templates, WASM modules, warm pools and the creates it is admitting;
// thousands of each fit well inside it.
const capacityPushMaxBytes = 4 << 20

// ErrCapacityPushRefused is a push this server does not store: the node
// cannot own sandboxes, or this server pulls it instead.
var ErrCapacityPushRefused = errors.New("cluster: capacity push refused")

// CapacityPush is one push.
type CapacityPush struct {
	Snapshot capacity.Snapshot `json:"snapshot"`
	// Mark is this server's answer to the node's last push to it, or zero.
	// It says how much unreported load Snapshot covers.
	Mark CapacityPushMark `json:"mark"`
	// Boot names the node's process and Count is this push's place in
	// its pushes. A push that ends late (the node gave up on it and sent
	// the next) can reach the server after a newer one; these let the
	// server drop it (pushOrder). "" is a node that sends no order.
	Boot  string `json:"boot,omitempty"`
	Count uint64 `json:"count,omitempty"`
}

// CapacityPushMark is a position in one server's unreported load: the
// answer to a push, sent back with the next one.
type CapacityPushMark struct {
	Epoch string `json:"epoch,omitempty"`
	Seq   uint64 `json:"seq,omitempty"`
	// Answer numbers this server's answers, in the order it gave them
	// (capacityLeaseCache.pushAnswers). A push carries the Answer of its
	// process's last answer from this server, which tells a late push from
	// a node's previous process from its restart (pushOrderLocked, #1946
	// item 3). A node from before it echoes none: 0, no order, as before.
	Answer uint64 `json:"answer,omitempty"`
}

// pullsCapacity reports whether this server's sweep pulls m's capacity.
// A node at a link address pushes its own.
func pullsCapacity(m Member) bool {
	return !isLinkInternalURL(m.InternalURL)
}

// newPushEpoch names one capacityLeaseCache's unreported-load counter.
func newPushEpoch() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// takePush stores nodeID's pushed snapshot and returns the mark for its
// next push.
func (c *capacityLeaseCache) takePush(nodeID string, p CapacityPush, now time.Time) CapacityPushMark {
	next := CapacityPushMark{Epoch: c.pushEpoch, Seq: c.unreportedMark(), Answer: c.pushAnswers.Add(1)}
	// The Answer of the last answer this push's process had from this
	// server process; 0 when it had none, or it was another epoch's.
	var lastAnswer uint64
	if p.Mark.Epoch == c.pushEpoch {
		lastAnswer = p.Mark.Answer
	}
	// A push older than one this server already took from the same node
	// process holds an older snapshot. Storing it would put back load the
	// newer push's mark cleared, unmarked or not (BYOC M1 review r2). The
	// check runs under the lease write's lock: two pushes of one process
	// in flight at once (the node gave up on the first) cannot both pass
	// it and then store in the wrong order (review r3).
	admit := func() bool {
		ok := c.pushOrderLocked(nodeID, p.Boot, p.Count, lastAnswer, next.Answer)
		if ok && pushOrderedHook != nil {
			pushOrderedHook()
		}
		return ok
	}
	// A mark this server never handed out (another epoch, or past the
	// counter) clears nothing: zero is always safe.
	if p.Mark.Epoch != c.pushEpoch {
		// The node's first push to this server process: it restarted (no
		// mark), or this server did (an old epoch). Its snapshot is the
		// node's newest, so it replaces the lease whatever mark that
		// holds; setReported's order check would drop it for a round
		// (BYOC M1 review, wiring P3).
		c.putReported(nodeID, p.Snapshot, now, 0, false, admit)
		return next
	}
	var mark uint64
	if p.Mark.Seq <= next.Seq {
		mark = p.Mark.Seq
	}
	c.putReported(nodeID, p.Snapshot, now, mark, true, admit)
	return next
}

// pushOrderedHook, when set (tests only), runs after a push passed the
// order check, before its lease is written.
var pushOrderedHook func()

// pushOrderLocked reports whether a push from nodeID's process boot,
// number count, is newer than every push this server took from that
// process, and records it if so. A new boot is the node's restart: its
// push is newer, unless it is a late push from the process the current
// boot replaced (#1946 item 3). The node's processes run one after the
// other, so that process's last answer from this server (lastAnswer) came
// before the current boot's first push was taken (since): a restarted
// process cannot hold an answer from before it began. A push with no
// answer to go by (lastAnswer 0: its first push here, an older node,
// another epoch) is taken as a restart, as before. thisAnswer is the
// answer this push gets. The caller holds c.mu.
//
// A late push from a process this server never answered is still taken
// as a restart (no order to go by). Then the current process's next push
// carries an answer from before it, and is dropped; the one after carries
// the answer to that one, and is taken. One push is lost, where the old
// rule kept the late push's older snapshot for one round.
func (c *capacityLeaseCache) pushOrderLocked(nodeID, boot string, count, lastAnswer, thisAnswer uint64) bool {
	if boot == "" {
		return true
	}
	cur, ok := c.pushSeen[nodeID]
	if ok && cur.boot == boot {
		if count <= cur.count {
			return false
		}
		cur.count = count
		c.pushSeen[nodeID] = cur
		return true
	}
	if ok && lastAnswer != 0 && lastAnswer < cur.since {
		pushesFromAnEarlierProcess.Add(1)
		return false
	}
	if c.pushSeen == nil {
		c.pushSeen = make(map[string]pushPos)
	}
	c.pushSeen[nodeID] = pushPos{boot: boot, count: count, since: thisAnswer}
	return true
}

// pushesFromAnEarlierProcess counts pushes dropped because they came from
// a node process its restart had already replaced (pushOrderLocked).
var pushesFromAnEarlierProcess = expvar.NewInt("aerolvm_cluster_capacity_push_earlier_process_total")

// pushPos is the newest push a server took from one node process.
type pushPos struct {
	boot  string
	count uint64
	// since is the answer this server gave the first push it took from
	// this boot.
	since uint64
}

// takeCapacityPush is the internal server's push hook on an orchestrator
// node with the link. leaf is the pushing node's verified certificate.
func (c *Cluster) takeCapacityPush(peerID string, leaf *x509.Certificate, p CapacityPush) (CapacityPushMark, error) {
	if err := c.checkCapacityPush(peerID, leaf); err != nil {
		capacityPushRefused.Add(1)
		// A node keeps pushing every interval, so the line is spaced out.
		if c.link != nil {
			c.link.pushLog.Warn(c.logger, peerID, "cluster: refused a capacity push", "node_id", peerID, "error", err)
		}
		return CapacityPushMark{}, err
	}
	capacityPushes.Add(1)
	return c.capacityLeases.takePush(peerID, p, time.Now()), nil
}

// checkCapacityPush allows a push only from a node that may own sandboxes
// and that this server knows at a link address: a gateway's report put it
// there, and nothing pulls it.
func (c *Cluster) checkCapacityPush(peerID string, leaf *x509.Certificate) error {
	role := PeerRole(c, peerID, leaf)
	if strings.TrimSpace(role) == "" || !CanOwnSandboxRole(role) {
		return fmt.Errorf("%w: node %q (role %q) owns no sandboxes", ErrCapacityPushRefused, peerID, role)
	}
	m, ok := c.gossip.lookupMember(peerID)
	if !ok || pullsCapacity(m) {
		return fmt.Errorf("%w: node %q is not a node behind the link", ErrCapacityPushRefused, peerID)
	}
	return nil
}
