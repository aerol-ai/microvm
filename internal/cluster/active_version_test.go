package cluster

import (
	"encoding/json"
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
)

// Regression tests for the active cluster version's effects outside the
// FSM (active_version.go): placement skips members below it, voter
// auto-join keeps old servers out of Raft, joins are checked against it,
// and gossip carries the CPU type a rollout needs.

func TestJoinVersionRuleWithRolloutAndActiveVersion(t *testing.T) {
	c := gossipCluster(t, Member{NodeID: "srv-a", Alive: true, Role: config.NodeRoleServer, Version: "v1.2.3"})
	// Before any active version: today's rule.
	if !c.joinVersionAllowed("v1.2.3", 0) || c.joinVersionAllowed("v9", 13) {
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
		if got := c.joinVersionAllowed(tc.v, tc.fv); got != tc.want {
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
		if got := c.joinVersionAllowed(tc.v, tc.fv); got != tc.want {
			t.Fatalf("rollout: joinVersionAllowed(%s, %d) = %v", tc.v, tc.fv, got)
		}
	}
	if c.joinVersion() != "v2" {
		t.Fatalf("join version during a rollout = %s", c.joinVersion())
	}
	c.fsm.rollout.State = upgradewire.StateFinalizing
	if c.joinVersionAllowed("v1.2.3", 13) || !c.joinVersionAllowed("v2", 13) {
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
