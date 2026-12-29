package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"github.com/hashicorp/memberlist"
	"github.com/hashicorp/raft"
)

// Regression tests for the active cluster version's effects outside the
// FSM (active_version.go): placement skips members below it, voter
// auto-join keeps old servers out of Raft, joins are checked against it,
// and gossip carries the CPU type a rollout needs.

func TestJoinVersionRuleWithRolloutAndActiveVersion(t *testing.T) {
	c := gossipCluster(t, Member{NodeID: "srv-a", Alive: true, Role: config.NodeRoleServer, Version: "v1.2.3"})
	// Before any active version: today's rule.
	if !c.joinVersionAllowed(JoinRoleWorker, "v1.2.3", 0) || c.joinVersionAllowed(JoinRoleWorker, "v9", 13) {
		t.Fatal("rule before the active version")
	}
	if c.joinVersion() != version.Version {
		t.Fatal("join version with no rollout")
	}
	applyDenyLogAt(t, c.fsm, 1, activeCmd(13, 0, "v1.2.3", 1))
	cases := []struct {
		v    string
		fv   int
		want bool
	}{{"v9", 13, true}, {"v9", 14, true}, {"v1.2.2", 12, false}, {"v1.2.3", 0, true}, {"v0", 0, false}, {version.Version, 0, true}, {"", 13, false}}
	for _, tc := range cases {
		if got := c.joinVersionAllowed(JoinRoleWorker, tc.v, tc.fv); got != tc.want {
			t.Fatalf("active set: joinVersionAllowed(%s, %d) = %v", tc.v, tc.fv, got)
		}
	}
	// During a rollout only its target and previous version may join; a
	// finalizing rollout takes only its target. New nodes install the
	// version the rollout moves to.
	r := newTestRollout("r1", "v2", &RolloutNodeRecord{NodeID: "srv-a", State: upgradewire.NodePending})
	r.PreviousVersion = "v1.2.3"
	applyDenyLogAt(t, c.fsm, 2, command{Op: opRolloutCommand, StampUnixNano: 2, RolloutCmd: &RolloutCommand{Event: evApply, New: r, Target: "v2"}})
	for _, tc := range []struct {
		v    string
		fv   int
		want bool
	}{{"v2", 13, true}, {"v1.2.3", 13, true}, {"v3", 14, false}, {version.Version, 13, false}} {
		if got := c.joinVersionAllowed(JoinRoleWorker, tc.v, tc.fv); got != tc.want {
			t.Fatalf("rollout: joinVersionAllowed(%s, %d) = %v", tc.v, tc.fv, got)
		}
	}
	if c.joinVersion() != "v2" {
		t.Fatalf("join version during a rollout = %s", c.joinVersion())
	}
	c.fsm.rollout.State = upgradewire.StateFinalizing
	if c.joinVersionAllowed(JoinRoleWorker, "v1.2.3", 13) || !c.joinVersionAllowed(JoinRoleWorker, "v2", 13) {
		t.Fatal("finalizing rollout took the previous version")
	}
	c.fsm.rollout.State, c.fsm.rollout.Direction = upgradewire.StateRollingBack, upgradewire.DirectionRollback
	if c.joinVersion() != "v1.2.3" {
		t.Fatalf("join version during a rollback = %s", c.joinVersion())
	}
}

func TestGossipCarriesArch(t *testing.T) {
	d := newGossipDelegate("n1", "", "http://n1:21212", "", "n1:7000", "https://n1:7002", config.NodeRoleWorker, "", nil)
	enc := d.NodeMeta(memberlist.MetaMaxSize)
	if !strings.Contains(string(enc), `"ar":"`) {
		t.Fatalf("meta = %s, want ar", enc)
	}
	m := memberFromMemberlistNode(&memberlist.Node{Name: "n1", State: memberlist.StateAlive, Meta: enc})
	if m.Arch == "" || m.Arch != d.arch {
		t.Fatalf("decoded arch = %q", m.Arch)
	}
	if self := (&gossipNode{delegate: d}).selfMember(); self.Arch != d.arch {
		t.Fatalf("self arch = %q", self.Arch)
	}
	// The largest realistic meta still fits with ar on the first tiers.
	label := strings.Repeat("n", 63)
	big := &gossipDelegate{
		nodeID: label, nodeName: label, apiURL: "https://" + label + ".example.com:21212", dataPlaneHost: label + ".example.com",
		raftAddr: "10.255.255.255:7000", internalURL: "https://" + label + ".example.com:7002", role: config.NodeRoleServer,
		publicHost: label + ".example.com", buildVersion: "v10.20.30-rc.10+g0123456789ab-dirty", arch: "riscv64",
	}
	big.patScope = "host"
	big.refreshMeta()
	out := big.NodeMeta(memberlist.MetaMaxSize)
	var meta nodeMeta
	if len(out) > memberlist.MetaMaxSize || json.Unmarshal(out, &meta) != nil || meta.RaftAddr == "" || meta.FSMOpsVersion != fsmOpsVersion || meta.Arch != "riscv64" {
		t.Fatalf("largest meta = %d bytes: %+v", len(out), meta)
	}
}

// A worker or gateway reads the active version from a server
// (PublicInternalActiveVersionPath), so it offers what the version turns on
// exactly when a server would (a sealed env: service ConfidentialInfo). It
// asks at most once per TTL, answered or not; until a server answers, and
// from a server too old to know the route, it reads 0, which offers
// nothing; a failed refresh keeps the last answer.
func TestAgentActiveFSMOpsVersion(t *testing.T) {
	var calls atomic.Int32
	var fail, old atomic.Bool
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PublicInternalActiveVersionPath || r.Method != http.MethodGet || old.Load() {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		if fail.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(ActiveVersionResponse{FSMOpsVersion: ConfidentialEnvFSMOpsVersion})
	}), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleIngress})

	expire := func() {
		agent.activeVersion.mu.Lock()
		agent.activeVersion.fetchedAt = time.Now().Add(-2 * activeVersionTTL)
		agent.activeVersion.mu.Unlock()
	}
	old.Store(true)
	if got := agent.ActiveFSMOpsVersion(); got != 0 {
		t.Fatalf("a server without the route: fv %d, want 0", got)
	}
	old.Store(false)
	if got := agent.ActiveFSMOpsVersion(); got != 0 || calls.Load() != 0 {
		t.Fatalf("within the TTL of a failed ask: fv %d after %d calls, want 0 and no new ask", got, calls.Load())
	}
	expire()
	if got := agent.ActiveFSMOpsVersion(); got != ConfidentialEnvFSMOpsVersion || calls.Load() != 1 {
		t.Fatalf("first read: fv %d after %d calls, want %d after 1", got, calls.Load(), ConfidentialEnvFSMOpsVersion)
	}
	if got := agent.ActiveFSMOpsVersion(); got != ConfidentialEnvFSMOpsVersion || calls.Load() != 1 {
		t.Fatalf("within the TTL: fv %d after %d calls, want no new call", got, calls.Load())
	}
	expire()
	fail.Store(true)
	if got := agent.ActiveFSMOpsVersion(); got != ConfidentialEnvFSMOpsVersion || calls.Load() != 2 {
		t.Fatalf("failed refresh: fv %d after %d calls, want the last answer after a retry", got, calls.Load())
	}
	if got := agent.ActiveFSMOpsVersion(); got != ConfidentialEnvFSMOpsVersion || calls.Load() != 2 {
		t.Fatalf("after a failed refresh: fv %d after %d calls, want the last answer and no new ask", got, calls.Load())
	}
	if (*Agent)(nil).ActiveFSMOpsVersion() != 0 || (*Cluster)(nil).ActiveFSMOpsVersion() != 0 {
		t.Fatal("nil clients must read 0")
	}
}

// A server that fails is asked once per TTL, however many callers ask the
// agent at once or one after another: a cold GET /v1/confidential, or a
// burst of them, waits on one ask at most, and a node that never had an
// answer still reads 0.
func TestAgentActiveVersionFailureWaitsTheTTL(t *testing.T) {
	var calls atomic.Int32
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "boom", http.StatusServiceUnavailable)
	}), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleIngress})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := agent.ActiveFSMOpsVersion(); got != 0 {
				t.Errorf("fv %d from a failing server, want 0", got)
			}
		}()
	}
	wg.Wait()
	for range 4 {
		if got := agent.ActiveFSMOpsVersion(); got != 0 {
			t.Fatalf("fv %d from a failing server, want 0", got)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d asks inside one TTL of a failing server, want 1", n)
	}
	agent.activeVersion.mu.Lock()
	agent.activeVersion.fetchedAt = time.Now().Add(-activeVersionTTL - time.Second)
	agent.activeVersion.mu.Unlock()
	if got := agent.ActiveFSMOpsVersion(); got != 0 || calls.Load() != 2 {
		t.Fatalf("after the TTL: fv %d after %d asks, want 0 after 2", got, calls.Load())
	}
}

// activeVersionCluster is a one-server Raft cluster for the no-rollout
// step of the active version (reconcileActiveVersion). Its rollout loop is
// stopped, so only the test runs the step, and its log is kept so a test
// can count what the step said.
func activeVersionCluster(t *testing.T) (*Cluster, func() string) {
	t.Helper()
	return activeVersionClusterWith(t, nil)
}

// oneServerElectionWait bounds activeVersionCluster's wait for its one
// server to elect itself and catch up. This is set-up, not what the tests
// check. Raft writes the new term and its own vote to disk, synced, before
// it counts that vote. When the writes take longer than the election
// timeout (250-500 ms here, TestMain), the vote and the timer are both
// ready, raft picks one at random, and a timer pick starts the election
// again at the next term, with the same writes. So the wait is a run of
// coin flips, each one as long as the writes. 10 s ran out on a CI runner
// that ran five test binaries at once (#2601). With a planted 1 s per
// write, 28 of 200 elections had no leader after 10 s, and none after
// 30 s. The wait returns as soon as it holds, so a healthy run pays
// nothing for it.
const oneServerElectionWait = 30 * time.Second

// activeVersionClusterWith is activeVersionCluster with edit applied to
// the config before New: a test of a remote cell sets
// ClusterLinkListenAddr, so New builds the link before its loops start.
func activeVersionClusterWith(t *testing.T, edit func(*config.Config)) (*Cluster, func() string) {
	t.Helper()
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	var logs strings.Builder
	lw := &lockedWriter{w: &logs}
	c, cleanup := newTestClusterLogged(t, "srv-a", config.NodeRoleServer, true, nil, edit, lw)
	t.Cleanup(cleanup)
	waitForLeader(t, c, oneServerElectionWait)
	c.rolloutStop()
	return c, func() string {
		lw.mu.Lock()
		defer lw.mu.Unlock()
		return logs.String()
	}
}

// fakeRaftPorts numbers the addresses addRaftServer gives out.
var fakeRaftPorts atomic.Int32

// addRaftServer puts nodeID in the Raft configuration as a server the
// leader cannot reach. It is a non-voter so the one-server test cluster
// keeps its quorum: the active version counts every server in the
// configuration alike, since each one replays the log.
func addRaftServer(t *testing.T, c *Cluster, nodeID string) {
	t.Helper()
	// Raft refuses two servers on one address; low ports nothing listens on.
	addr := raft.ServerAddress(fmt.Sprintf("127.0.0.1:%d", fakeRaftPorts.Add(1)%1000+1))
	if err := c.raft.raft.AddNonvoter(raft.ServerID(nodeID), addr, 0, 2*time.Second).Error(); err != nil {
		t.Fatal(err)
	}
}

func removeRaftServer(t *testing.T, c *Cluster, nodeID string) {
	t.Helper()
	if err := c.raft.raft.RemoveServer(raft.ServerID(nodeID), 0, 2*time.Second).Error(); err != nil {
		t.Fatal(err)
	}
}

// avMember is a gossip member on the build of fv.
func avMember(id, role string, alive bool, fv int) Member {
	return Member{NodeID: id, Role: role, Alive: alive, FSMOpsVersion: fv, Version: fmt.Sprintf("v0.%d.0", fv)}
}

// activeVersionHoldLog is the start of every line the step logs when it
// holds the version back. downWayOut and noVersionWayOut are words of the
// two ways out a line gives: for a server that is down, and for a live one
// that sends no version.
const (
	activeVersionHoldLog = "the active cluster version waits"
	downWayOut           = "SB_DEAD_OWNER_GRACE"
	noVersionWayOut      = "gossip record is over the size limit"
)

// The no-rollout step moves the active version up to the lowest version
// every live member runs, and never past a server in the Raft
// configuration: a server that is down still replays the log when it comes
// back, before the leader can take it out of Raft, so it counts at the
// version gossip last heard from it. A server gossip knows nothing about
// may run any build, so it holds the version where it is. A worker or
// ingress node is not in Raft and replays nothing, so a dead one does not
// count. Issue #1795.
func TestReconcileActiveVersionCountsEveryRaftServer(t *testing.T) {
	newFV, oldFV := fsmOpsVersion, fsmOpsVersion-1
	const server, worker = config.NodeRoleServer, config.NodeRoleWorker
	cases := []struct {
		name string
		// servers are in the Raft configuration besides this one.
		servers []string
		// members are gossip's view besides this one.
		members []Member
		// from is the active version before the step; 0 is never written.
		from int
		// want is the active version after it, and wantRelease its build
		// when it moved.
		want        int
		wantRelease string
		// wantHold is a word the step's one hold line must carry; empty
		// means it logs no hold. wantWayOut is the way out that line
		// gives (the down one when empty).
		wantHold   string
		wantWayOut string
		// rollout is the state of a rollout in the FSM; empty is none.
		rollout string
	}{
		{name: "a dead server holds the version at its last build", servers: []string{"srv-b"},
			members: []Member{avMember("srv-b", server, false, oldFV), avMember("wkr-1", worker, true, newFV)},
			from:    oldFV, want: oldFV, wantHold: "srv-b"},
		{name: "a dead worker does not hold it",
			members: []Member{avMember("wkr-dead", worker, false, oldFV), avMember("wkr-1", worker, true, newFV)},
			from:    oldFV, want: newFV, wantRelease: version.Version},
		{name: "a server gossip has never heard of holds it", servers: []string{"srv-c"},
			members: []Member{avMember("wkr-1", worker, true, newFV)},
			from:    oldFV, want: oldFV, wantHold: "srv-c"},
		{name: "a dead server whose meta has no version holds it", servers: []string{"srv-b"},
			members: []Member{avMember("srv-b", server, false, 0), avMember("wkr-1", worker, true, newFV)},
			from:    oldFV, want: oldFV, wantHold: "srv-b"},
		// The live floor stops the move too: one live worker between
		// the active version and the servers' floor.
		{name: "a live worker between the two: the version moves only up to it",
			members: []Member{avMember("wkr-1", worker, true, oldFV)},
			from:    oldFV - 1, want: oldFV, wantRelease: fmt.Sprintf("v0.%d.0", oldFV)},
		// A rollout that is not over owns the version (finalize moves
		// it), even when every member already runs the new build.
		{name: "a rollout that is not over: no move and no hold line",
			members: []Member{avMember("wkr-1", worker, true, newFV)},
			from:    oldFV, want: oldFV, rollout: upgradewire.StatePaused},
		// A live server that sends no version is not down: the leader
		// never takes it out of Raft for that, so its line gives its own
		// way out.
		{name: "the first write waits for a live server that sends no version", servers: []string{"srv-b"},
			members: []Member{avMember("srv-b", server, true, 0)},
			from:    0, want: 0, wantHold: "srv-b", wantWayOut: noVersionWayOut},
		{name: "a dead server already on the new build does not hold it", servers: []string{"srv-b"},
			members: []Member{avMember("srv-b", server, false, newFV), avMember("wkr-1", worker, true, newFV)},
			from:    oldFV, want: newFV, wantRelease: version.Version},
		{name: "a dead server between the two: the version moves only up to it", servers: []string{"srv-b"},
			members: []Member{avMember("srv-b", server, false, oldFV), avMember("wkr-1", worker, true, newFV)},
			from:    oldFV - 1, want: oldFV, wantRelease: fmt.Sprintf("v0.%d.0", oldFV)},
		{name: "a live server on the old build holds it, as before", servers: []string{"srv-b"},
			members: []Member{avMember("srv-b", server, true, oldFV), avMember("wkr-1", worker, true, newFV)},
			from:    oldFV, want: oldFV},
		{name: "one server: the live members decide",
			members: []Member{avMember("wkr-1", worker, true, newFV), avMember("wkr-dead", worker, false, oldFV)},
			from:    oldFV, want: newFV, wantRelease: version.Version},
		{name: "one server with a live worker on the old build", members: []Member{avMember("wkr-1", worker, true, oldFV)},
			from: oldFV, want: oldFV},
		{name: "the first write waits for a server gossip has never heard of", servers: []string{"srv-c"},
			from: 0, want: 0, wantHold: "srv-c"},
		{name: "the first write counts a dead server at its last build", servers: []string{"srv-b"},
			members: []Member{avMember("srv-b", server, false, oldFV)},
			from:    0, want: oldFV, wantRelease: fmt.Sprintf("v0.%d.0", oldFV)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, logs := activeVersionCluster(t)
			if tc.from > 0 {
				setActive(t, c, 1, tc.from, 0, "")
			}
			for _, id := range tc.servers {
				addRaftServer(t, c, id)
			}
			if tc.rollout != "" {
				c.fsm.mu.Lock()
				c.fsm.rollout = newTestRollout("r1", "v2")
				c.fsm.rollout.State = tc.rollout
				c.fsm.mu.Unlock()
			}
			seedGossipView(t, c, append([]Member{c.gossip.selfMember()}, tc.members...))
			c.reconcileActiveVersion(context.Background())
			got, _ := c.ActiveVersion()
			if got.FV != tc.want {
				t.Fatalf("active version %d after the step from %d, want %d", got.FV, tc.from, tc.want)
			}
			if tc.wantRelease != "" && got.Release != tc.wantRelease {
				t.Fatalf("active release %q, want %q", got.Release, tc.wantRelease)
			}
			held := strings.Count(logs(), activeVersionHoldLog)
			switch {
			case tc.wantHold == "" && held != 0:
				t.Fatalf("logged a hold:\n%s", logs())
			case tc.wantHold != "" && (held != 1 || !strings.Contains(logs(), tc.wantHold)):
				t.Fatalf("want one hold line naming %s, got %d:\n%s", tc.wantHold, held, logs())
			}
			if tc.wantHold != "" {
				wayOut, other := downWayOut, noVersionWayOut
				if tc.wantWayOut != "" {
					wayOut, other = tc.wantWayOut, downWayOut
				}
				if !strings.Contains(logs(), wayOut) || strings.Contains(logs(), other) {
					t.Fatalf("the hold line gives the wrong way out, want %q:\n%s", wayOut, logs())
				}
			}
		})
	}
}

// The leader runs the step every 10 seconds; it says why the version waits
// once per change, not on every run. The way out for a server that does
// not come back is to take it out of Raft: the dead-owner loop does that
// once the server has been down for its grace, and an operator can do it
// at once. Then it holds nothing.
func TestReconcileActiveVersionLogsAHoldOncePerChange(t *testing.T) {
	newFV, oldFV := fsmOpsVersion, fsmOpsVersion-1
	ctx := context.Background()
	c, logs := activeVersionCluster(t)
	setActive(t, c, 1, oldFV, 0, "")
	addRaftServer(t, c, "srv-c")
	seedGossipView(t, c, []Member{c.gossip.selfMember(), avMember("wkr-1", config.NodeRoleWorker, true, newFV)})
	run := func(n int) {
		for range n {
			c.reconcileActiveVersion(ctx)
		}
	}
	run(3)
	if n := strings.Count(logs(), activeVersionHoldLog); n != 1 {
		t.Fatalf("%d hold lines after 3 runs, want 1:\n%s", n, logs())
	}
	// A second server gossip does not know: a new state, one more line.
	addRaftServer(t, c, "srv-d")
	run(3)
	if n := strings.Count(logs(), activeVersionHoldLog); n != 2 || !strings.Contains(logs(), "srv-d") {
		t.Fatalf("%d hold lines after a second unknown server, want 2:\n%s", n, logs())
	}
	// Both are taken out of Raft: nothing holds the version.
	removeRaftServer(t, c, "srv-c")
	removeRaftServer(t, c, "srv-d")
	run(1)
	if fv := c.ActiveFSMOpsVersion(); fv != newFV {
		t.Fatalf("active version %d once the servers left Raft, want %d", fv, newFV)
	}
	if n := strings.Count(logs(), activeVersionHoldLog); n != 2 {
		t.Fatalf("%d hold lines after the move, want 2:\n%s", n, logs())
	}
}

// A server gossip has not seen alive and a live one that sends no version
// hold the first write together. Each kind gets its own line with its own
// way out: the leader takes the first out of Raft after its grace, never
// the second. Each line comes once per change: when the live server starts
// to send its version, only the other is left, and its line comes again
// once. Review of #1822.
func TestReconcileActiveVersionSplitsUnseenFromNoVersion(t *testing.T) {
	ctx := context.Background()
	c, logs := activeVersionCluster(t)
	addRaftServer(t, c, "srv-b")
	addRaftServer(t, c, "srv-c")
	holdLines := func() []string {
		var out []string
		for _, line := range strings.Split(logs(), "\n") {
			if strings.Contains(line, activeVersionHoldLog) {
				out = append(out, line)
			}
		}
		return out
	}
	run := func(view ...Member) {
		seedGossipView(t, c, append([]Member{c.gossip.selfMember()}, view...))
		for range 3 {
			c.reconcileActiveVersion(ctx)
		}
	}
	run(avMember("srv-b", config.NodeRoleServer, true, 0))
	lines := holdLines()
	if len(lines) != 2 {
		t.Fatalf("%d hold lines after 3 runs, want 2 (one per kind):\n%s", len(lines), logs())
	}
	for _, line := range lines {
		switch {
		case strings.Contains(line, "srv-c"):
			if strings.Contains(line, "srv-b") || !strings.Contains(line, downWayOut) || strings.Contains(line, noVersionWayOut) {
				t.Fatalf("the line for the server gossip never saw: %s", line)
			}
		case strings.Contains(line, "srv-b"):
			if !strings.Contains(line, noVersionWayOut) || strings.Contains(line, downWayOut) {
				t.Fatalf("the line for the live server with no version: %s", line)
			}
		default:
			t.Fatalf("a hold line names neither server: %s", line)
		}
	}
	run(avMember("srv-b", config.NodeRoleServer, true, fsmOpsVersion))
	lines = holdLines()
	if len(lines) != 3 || !strings.Contains(lines[2], "srv-c") || strings.Contains(lines[2], "srv-b") {
		t.Fatalf("after srv-b sends its version: want one more line, for srv-c only:\n%s", logs())
	}
	if fv := c.ActiveFSMOpsVersion(); fv != 0 {
		t.Fatalf("the first write went ahead at %d while srv-c is unseen", fv)
	}
}

// A managed cell after a servers-only rollout: the servers run this build
// and the data plane, behind the link, an older one (a pin).
// The no-rollout step must never move the active version past the data
// plane, or every data-plane node would get no placements. A leader that
// just started has heard no gateway yet, so it waits for the first report
// (said once); it reads the data plane's version from the gateway's report
// itself, before that report reaches the member list; and it moves once
// the data plane runs the new build.
func TestReconcileActiveVersionWaitsForTheDataPlaneOverTheLink(t *testing.T) {
	// A remote cell's server: New builds its link before its loops start.
	c, logs := activeVersionClusterWith(t, func(cfg *config.Config) { cfg.ClusterLinkListenAddr = "127.0.0.1:0" })
	oldFV := fsmOpsVersion - 1
	setActive(t, c, 1, oldFV, 0, "")
	seedGossipView(t, c, []Member{c.gossip.selfMember()})
	ctx := context.Background()
	for range 3 {
		c.reconcileActiveVersion(ctx)
	}
	if got := c.ActiveFSMOpsVersion(); got != oldFV {
		t.Fatalf("active version %d before any gateway report, want %d", got, oldFV)
	}
	if n := strings.Count(logs(), "first gateway report"); n != 1 {
		t.Fatalf("%d hold lines for the first report, want 1:\n%s", n, logs())
	}
	// An older gateway reports its worker on the build before (fv
	// n-1), straight into the witness: the member list has not caught up.
	worker := func(fv int) LinkReport {
		return LinkReport{Members: []LinkMember{{NodeID: "wkr-remote", Role: config.NodeRoleWorker, FSMOpsVersion: fv, Version: fmt.Sprintf("v0.%d.0", fv)}}}
	}
	c.link.witness.record("gw-1", worker(oldFV))
	if _, ok := c.gossip.lookupMember("wkr-remote"); ok {
		t.Fatal("the member list already holds the worker; this case needs it not to")
	}
	c.reconcileActiveVersion(ctx)
	if got := c.ActiveFSMOpsVersion(); got != oldFV {
		t.Fatalf("active version %d with a data plane on %d", got, oldFV)
	}
	// The data plane's own rollout brought the worker to this build.
	c.recordLinkReport("gw-1", worker(fsmOpsVersion))
	c.reconcileActiveVersion(ctx)
	if got := c.ActiveFSMOpsVersion(); got != fsmOpsVersion {
		t.Fatalf("active version %d once the data plane runs %d", got, fsmOpsVersion)
	}
}

// The review of #2030 (a2aa903): a cell with no link, after a rollout of
// one half. The no-rollout step weighs live members only, so before the
// fix one worker's restart (a graceful leave marks it not alive at once)
// let it move the active version past the data plane's build, and the
// worker came back with no placements: the version never goes down. With
// ActiveVersion.Scoped set by that finalize, the step holds the version
// whether the data plane is live, gone or back, and says so once.
func TestReconcileActiveVersionHoldsAfterAScopedFinalize(t *testing.T) {
	c, logs := activeVersionCluster(t)
	oldFV := fsmOpsVersion - 1
	c.fsm.mu.Lock()
	c.fsm.activeVersion = &ActiveVersion{FV: oldFV, RolloutID: "r-servers", SetUnixNano: 1, Scoped: true}
	c.fsm.publishActiveLocked()
	c.fsm.mu.Unlock()
	self := c.gossip.selfMember()
	ctx := context.Background()
	for _, step := range []struct {
		name  string
		alive bool
	}{
		{"the worker on the older build, live", true},
		{"the worker restarting", false},
		{"the worker back", true},
	} {
		seedGossipView(t, c, []Member{self, avMember("wkr-1", config.NodeRoleWorker, step.alive, oldFV)})
		c.reconcileActiveVersion(ctx)
		if got := c.ActiveFSMOpsVersion(); got != oldFV {
			t.Fatalf("%s: active version %d, want %d", step.name, got, oldFV)
		}
		if c.memberObsolete(oldFV) {
			t.Fatalf("%s: the worker's build is obsolete", step.name)
		}
	}
	if n := strings.Count(logs(), "a rollout moved one half"); n != 1 {
		t.Fatalf("%d hold lines, want 1:\n%s", n, logs())
	}
}

// Cluster mode off, or a node with no Raft: the step does nothing.
func TestReconcileActiveVersionWithoutRaftIsANoop(t *testing.T) {
	(*Cluster)(nil).reconcileActiveVersion(context.Background())
	c := &Cluster{fsm: newPlacementFSM()}
	c.reconcileActiveVersion(context.Background())
	if c.ActiveFSMOpsVersion() != 0 {
		t.Fatal("a cluster with no Raft wrote an active version")
	}
}
