package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The leader's refusal of a reservation reaches a tenant as the API's error
// text, so it must not name the worker; the leader logs the worker instead.
// Each case is one refusal in admitReservationCommand, run through the real
// method. Then the text is sent over both hops a refusal can take (the
// leader-forward one and the agent's control-plane one) and must come back
// exactly as the leader wrote it: same text, sentinel once, same errors.Is.
func TestLeaderRefusalsNameNoWorker(t *testing.T) {
	now := time.Now().Unix()
	reserve := func(id, owner string, spec *models.CreateSandboxRequest) command {
		return command{Op: opReserve, SandboxID: id, OwnerNodeID: owner, Spec: spec, IncarnationID: "inc-" + id, ExpiresUnix: now + 120}
	}
	small := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 64}
	cases := []struct {
		name     string
		reason   string
		sentinel error
		status   int
		cluster  func(t *testing.T) *Cluster
		cmd      command
		want     string // the whole tenant text, when it is fixed
	}{
		{
			name: "deleted node", reason: reservationRefusedNodeDeleted, sentinel: ErrNoPlacementTarget, status: http.StatusServiceUnavailable,
			cluster: func(t *testing.T) *Cluster {
				c := slotCluster(slotWorker("wkr-secret-gone", 8, containerAndFC))
				applyOp(t, c.fsm, denyCmd("wkr-secret-gone", 1))
				return c
			},
			cmd:  reserve("sb-1", "wkr-secret-gone", small),
			want: ErrNoPlacementTarget.Error() + ": the chosen worker was deleted from the cluster",
		},
		{
			name: "cordoned node", reason: reservationRefusedNodeCordoned, sentinel: ErrNoPlacementTarget, status: http.StatusServiceUnavailable,
			cluster: func(t *testing.T) *Cluster {
				c := slotCluster(slotWorker("wkr-secret-cordoned", 8, containerAndFC))
				applyOp(t, c.fsm, command{Op: opSetNodeDrainState, NodeID: "wkr-secret-cordoned", Drained: true})
				return c
			},
			cmd:  reserve("sb-1c", "wkr-secret-cordoned", small),
			want: ErrNoPlacementTarget.Error() + ": the chosen worker is cordoned",
		},
		{
			name: "not alive", reason: reservationRefusedNotAlive, sentinel: ErrNoPlacementTarget, status: http.StatusServiceUnavailable,
			cluster: func(*testing.T) *Cluster { return slotCluster() },
			cmd:     reserve("sb-2", "wkr-secret-ghost", small),
			want:    ErrNoPlacementTarget.Error() + ": the chosen worker is not an alive placement target",
		},
		{
			name: "no heartbeat", reason: reservationRefusedNoHeartbeat, sentinel: ErrNoPlacementTarget, status: http.StatusServiceUnavailable,
			cluster: func(*testing.T) *Cluster {
				m := slotWorker("wkr-secret-stale", 8, containerAndFC)
				m.CapacityStale = true
				return slotCluster(m)
			},
			cmd:  reserve("sb-3", "wkr-secret-stale", small),
			want: ErrNoPlacementTarget.Error() + ": the chosen worker has no fresh capacity heartbeat",
		},
		{
			name: "pending cap", reason: reservationRefusedPendingCap, sentinel: ErrCreateBackpressure, status: http.StatusTooManyRequests,
			cluster: func(t *testing.T) *Cluster {
				c := slotCluster(slotWorker("wkr-secret-busy", 8, containerAndFC))
				c.cfg.ClusterCreateMaxPendingPerWorker = 1
				applyOp(t, c.fsm, reserve("sb-held", "wkr-secret-busy", small))
				return c
			},
			cmd:  reserve("sb-4", "wkr-secret-busy", small),
			want: ErrCreateBackpressure.Error() + ": the chosen worker has 1 pending creates (cap 1)",
		},
		{
			name: "placement rule", reason: reservationRefusedPlacementRule, sentinel: ErrPlacementUnsatisfiable, status: http.StatusConflict,
			cluster: func(*testing.T) *Cluster {
				return slotCluster(labelledWorker("wkr-secret-a", zoneLabels("zone-a")))
			},
			cmd: reserve("sb-5", "wkr-secret-a", &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 64,
				Placement: &models.PlacementRule{Zone: "zone-b"}}),
			want: models.PlacementUnsatisfiableError(zoneLabels("zone-b")).Error(),
		},
		{
			name: "capacity", reason: reservationRefusedCapacity, sentinel: ErrCapacityExceeded, status: http.StatusServiceUnavailable,
			cluster: func(*testing.T) *Cluster { return slotCluster(slotWorker("wkr-secret-small", 1, containerAndFC)) },
			cmd:     reserve("sb-6", "wkr-secret-small", &models.CreateSandboxRequest{Image: "alpine", CPU: 4, MemoryMB: 64}),
			want:    ErrCapacityExceeded.Error() + ": the chosen worker cannot fit sandbox sb-6",
		},
		{
			name: "network slots", reason: reservationRefusedNetworkSlots, sentinel: ErrCapacityExceeded, status: http.StatusServiceUnavailable,
			cluster: func(*testing.T) *Cluster {
				return slotCluster(slotWorker("wkr-secret-net", 48, containerAndFC, netnsPool(256, 0)))
			},
			cmd:  reserve("sb-7", "wkr-secret-net", &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 64, Runtime: models.RuntimeDocker}),
			want: ErrCapacityExceeded.Error() + ": the chosen worker has no free network slot for docker sandbox sb-7",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.cluster(t)
			var logs bytes.Buffer
			c.logger = slog.New(slog.NewTextHandler(&logs, nil))
			before := expvarMapValue(reservationRefused, tc.reason)

			err := c.admitReservationCommand(tc.cmd)
			if !errors.Is(err, tc.sentinel) {
				t.Fatalf("refusal = %v, want %v", err, tc.sentinel)
			}
			if s := ApplyErrorStatus(err); s != tc.status {
				t.Fatalf("apply status = %d, want %d (unchanged)", s, tc.status)
			}
			text := err.Error()
			if text != tc.want {
				t.Errorf("tenant text = %q, want %q", text, tc.want)
			}
			assertTenantText(t, "leader", text, tc.sentinel)

			// The admin's copy: the leader's log names the worker and the
			// sandbox, and the counter has the reason only.
			line := logs.String()
			for _, want := range []string{"reason=" + tc.reason, "worker=" + tc.cmd.OwnerNodeID, "sandbox_id=" + tc.cmd.SandboxID} {
				if !strings.Contains(line, want) {
					t.Errorf("leader log %q lacks %q", line, want)
				}
			}
			if tc.reason == reservationRefusedPlacementRule && !strings.Contains(line, "zone=zone-b") {
				t.Errorf("leader log %q lacks the rule's labels", line)
			}
			if got := expvarMapValue(reservationRefused, tc.reason) - before; got != 1 {
				t.Errorf("aerolvm_cluster_reservation_refused_total{key=%q} moved by %d, want 1", tc.reason, got)
			}

			// After the leader-forward hop.
			hop := forwardApplyStatus(tc.status, text)
			if !errors.Is(hop, tc.sentinel) || hop.Error() != text {
				t.Errorf("after the leader-forward hop = %q, want %q matching %v", hop, text, tc.sentinel)
			}
			assertTenantText(t, "leader-forward hop", hop.Error(), tc.sentinel)

			// After the agent's control-plane hop.
			agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && (r.URL.Path == PublicInternalApplyPath || r.URL.Path == InternalAPIPath) {
					http.Error(w, text, tc.status)
					return
				}
				http.NotFound(w, r)
			}))
			viaAgent := agent.ReserveOnTarget(context.Background(), tc.cmd.SandboxID, PlacementTarget{NodeID: tc.cmd.OwnerNodeID}, small,
				PlacementSecrets{IncarnationID: "inc"}, time.Minute)
			if !errors.Is(viaAgent, tc.sentinel) || viaAgent.Error() != text {
				t.Errorf("after the agent hop = %q, want %q matching %v", viaAgent, text, tc.sentinel)
			}
		})
	}
}

// assertTenantText checks a refusal text a tenant can read: no worker name,
// and its sentinel exactly once.
func assertTenantText(t *testing.T, path, text string, sentinel error) {
	t.Helper()
	if strings.Contains(text, "wkr-secret") || strings.Contains(text, "worker wkr") {
		t.Errorf("%s: %q names the worker", path, text)
	}
	if n := strings.Count(text, sentinel.Error()); n != 1 {
		t.Errorf("%s: %q names %q %d times, want once", path, text, sentinel, n)
	}
}

// A refusal that is not about one worker, or no refusal, is neither counted
// nor logged.
func TestReportReservationRefusalIgnoresOtherErrors(t *testing.T) {
	var logs bytes.Buffer
	c := &Cluster{logger: slog.New(slog.NewTextHandler(&logs, nil))}
	for _, err := range []error{nil, ErrNotLeader, ErrCapacityExceeded} {
		c.reportReservationRefusal(err)
	}
	if logs.Len() != 0 {
		t.Fatalf("logged %q for errors that name no worker", logs.String())
	}
	// No logger: still counted, no panic.
	before := expvarMapValue(reservationRefused, reservationRefusedCapacity)
	(&Cluster{}).reportReservationRefusal(refuseOnWorker(reservationRefusedCapacity, reservationCommand{SandboxID: "sb", OwnerNodeID: "w"}, nil, ErrCapacityExceeded))
	if expvarMapValue(reservationRefused, reservationRefusedCapacity)-before != 1 {
		t.Fatal("a refusal on a node with no logger was not counted")
	}
}

// The same refusals on a real two-node cluster: the leader's own refusal and
// a follower's forwarded one read the same, and neither names a worker.
func TestLeaderRefusalsReadTheSameOnEveryPath(t *testing.T) {
	if testing.Short() {
		t.Skip("starts two raft nodes")
	}
	newNode := func(id string, bootstrap bool, peers []string) *Cluster {
		cfg := testClusterConfig(t, id, bootstrap, peers, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), t.TempDir())
		cfg.ClusterCreateMaxPendingPerWorker = 1
		c, cleanup := newTestClusterFromConfig(t, cfg)
		t.Cleanup(cleanup)
		return c
	}
	first := newNode("wkr-secret-a", true, nil)
	waitForLeader(t, first, 10*time.Second)
	second := newNode("wkr-secret-b", false, []string{first.gossip.ml.LocalNode().Address()})
	waitForVoter(t, first, second.nodeID, 20*time.Second)
	// Only first has capacity: second is a target with none. first serves
	// its /v1/capacity, which second, when it leads, fetches before it
	// admits a reservation onto first (serveCapacity).
	mux := http.NewServeMux()
	serveCapacity(mux, giveFreshCapacity(first))
	first.AttachInternalHandler(mux)
	waitForLeader(t, second, writeAfterVoterJoinsWait)

	ctx := context.Background()
	onFirst := PlacementTarget{NodeID: first.nodeID, APIURL: first.apiURL}
	spec := func(cpu float64, rule *models.PlacementRule) *models.CreateSandboxRequest {
		return &models.CreateSandboxRequest{Image: "alpine", CPU: cpu, MemoryMB: 64, Placement: rule}
	}
	reserveOn := func(target PlacementTarget, s *models.CreateSandboxRequest) func(c *Cluster, id string) error {
		return func(c *Cluster, id string) error {
			return c.ReserveOnTarget(ctx, id, target, s, PlacementSecrets{}, time.Minute)
		}
	}
	cases := []struct {
		name     string
		sentinel error
		write    func(c *Cluster, id string) error
	}{
		{"not alive", ErrNoPlacementTarget, reserveOn(PlacementTarget{NodeID: "wkr-secret-ghost"}, spec(1, nil))},
		{"no heartbeat", ErrNoPlacementTarget, reserveOn(PlacementTarget{NodeID: second.nodeID, APIURL: second.apiURL}, spec(1, nil))},
		{"placement rule", ErrPlacementUnsatisfiable, reserveOn(onFirst, spec(1, &models.PlacementRule{Zone: "zone-b"}))},
		{"capacity", ErrCapacityExceeded, reserveOn(onFirst, spec(64, nil))},
	}
	// Each case runs once with first leading and once with second leading.
	for _, phase := range []struct{ leader, other *Cluster }{{first, second}, {second, first}} {
		moveLeadership(t, phase.other, phase.leader)
		for i, tc := range cases {
			t.Run(phase.leader.nodeID+" leads/"+tc.name, func(t *testing.T) {
				local, hop := onLeaderAndFollower(t, first, second, func(c *Cluster, path string) error {
					return tc.write(c, "sb-refuse-"+string(rune('a'+i))+"-"+path)
				})
				checkSamePaths(t, local, hop, tc.sentinel)
			})
		}
	}
	// Last, as it fills first's one pending slot: a create past the cap,
	// with second still leading.
	incarnationID, err := MintIncarnationID()
	if err != nil {
		t.Fatal(err)
	}
	if err := whileLeaderUnavailable(t, func() error {
		return first.ReserveOnTarget(ctx, "sb-refuse-held", onFirst, spec(1, nil), PlacementSecrets{IncarnationID: incarnationID}, time.Minute)
	}); err != nil {
		t.Fatalf("the one pending create: %v", err)
	}
	t.Run("pending cap", func(t *testing.T) {
		local, hop := onLeaderAndFollower(t, first, second, func(c *Cluster, path string) error {
			return reserveOn(onFirst, spec(1, nil))(c, "sb-refuse-cap-"+path)
		})
		checkSamePaths(t, local, hop, ErrCreateBackpressure)
	})
}

// checkSamePaths checks the two answers to one refused write: both match
// sentinel, read alike up to the sandbox id the text quotes, and are fit
// for a tenant.
func checkSamePaths(t *testing.T, local, hop error, sentinel error) {
	t.Helper()
	if !errors.Is(local, sentinel) || !errors.Is(hop, sentinel) {
		t.Fatalf("leader-local = %v, forwarded = %v, want both %v", local, hop, sentinel)
	}
	same := func(text string) string {
		return strings.NewReplacer("-local", "", "-hop", "").Replace(text)
	}
	if same(local.Error()) != same(hop.Error()) {
		t.Errorf("leader-local %q and forwarded %q differ", local, hop)
	}
	t.Logf("leader-local: %q", local)
	t.Logf("forwarded:    %q", hop)
	assertTenantText(t, "leader-local", local.Error(), sentinel)
	assertTenantText(t, "forwarded", hop.Error(), sentinel)
}

// The two refusals of a create bound to one node (a built image, a snapshot
// only it holds) name no node either: the node holding the artifact is gone,
// or its default runtime is weaker than this deployment's. The node that
// placed the create logs which node it was.
func TestBoundNodeRefusalsNameNoNode(t *testing.T) {
	full := capacity.Snapshot{HostCPUCores: 4, HostMemoryTotalMB: 4096, CPUBudget: 4, MemoryBudgetMB: 4096}
	artifactGone := &Cluster{nodeID: "srv", apiURL: "http://srv", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: newGossipMemberIndex()}}
	artifactGone.gossip.memberIndex.replace([]Member{{NodeID: "wkr-secret-other", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://o", Capacity: full}})
	weaker := defaultRuntimeCluster(models.RuntimeGvisor, defaultWorker("wkr-secret-runc", runcPool, models.RuntimeDocker))
	for _, tc := range []struct {
		name     string
		c        *Cluster
		req      capacity.Request
		sentinel error
		want     string
	}{
		{"artifact node gone", artifactGone, capacity.Request{CPU: 1, MemoryMB: 128, RequiredNodeID: "wkr-secret-holder"},
			ErrArtifactNodeUnavailable, ErrArtifactNodeUnavailable.Error()},
		{"weaker default", weaker, capacity.Request{CPU: 1, MemoryMB: 128, RequiredNodeID: "wkr-secret-runc", DefaultRuntimeFloor: models.RuntimeGvisor},
			models.ErrDefaultRuntimeTooWeak, models.DefaultRuntimeTooWeakError(models.RuntimeDocker, models.RuntimeGvisor).Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			tc.c.logger = slog.New(slog.NewTextHandler(&logs, nil))
			_, err := tc.c.SelectPlacement(tc.req)
			if !errors.Is(err, tc.sentinel) || err.Error() != tc.want {
				t.Fatalf("refusal = %q, want %q matching %v", err, tc.want, tc.sentinel)
			}
			if strings.Contains(err.Error(), "wkr-secret") {
				t.Fatalf("%q names a node", err)
			}
			if line := logs.String(); !strings.Contains(line, "node="+tc.req.RequiredNodeID) {
				t.Fatalf("placing node's log %q lacks the node", line)
			}
		})
	}
	// Any other refusal is not logged here: nothing was hidden from it.
	var logs bytes.Buffer
	artifactGone.logger = slog.New(slog.NewTextHandler(&logs, nil))
	artifactGone.logBoundNodeRefusal(capacity.Request{RequiredNodeID: "wkr-secret-holder"}, candidateScan{}, ErrNoPlacementTarget)
	artifactGone.logBoundNodeRefusal(capacity.Request{}, candidateScan{}, ErrArtifactNodeUnavailable)
	if logs.Len() != 0 {
		t.Fatalf("logged %q", logs.String())
	}
}

// A create storm hits the pending cap many times a second: the leader logs
// it at most once per pendingCapLogEverySeconds, and counts every one.
func TestPendingCapRefusalLogIsSpacedOut(t *testing.T) {
	var logs bytes.Buffer
	c := &Cluster{logger: slog.New(slog.NewTextHandler(&logs, nil))}
	before := expvarMapValue(reservationRefused, reservationRefusedPendingCap)
	refusal := refuseOnWorker(reservationRefusedPendingCap, reservationCommand{SandboxID: "sb", OwnerNodeID: "w"}, nil, ErrCreateBackpressure)
	for range 5 {
		c.reportReservationRefusal(refusal)
	}
	if n := strings.Count(logs.String(), "reason=pending_cap"); n != 1 {
		t.Fatalf("logged %d pending-cap lines for a burst of 5, want 1", n)
	}
	if got := expvarMapValue(reservationRefused, reservationRefusedPendingCap) - before; got != 5 {
		t.Fatalf("counted %d, want 5", got)
	}
	// Once the gap has passed, the next one is logged again.
	c.lastPendingCapLogUnix.Store(time.Now().Unix() - pendingCapLogEverySeconds)
	c.reportReservationRefusal(refusal)
	if n := strings.Count(logs.String(), "reason=pending_cap"); n != 2 {
		t.Fatalf("after the gap: %d lines, want 2", n)
	}
	// Other reasons are not spaced out.
	capRefusal := refuseOnWorker(reservationRefusedCapacity, reservationCommand{SandboxID: "sb", OwnerNodeID: "w"}, nil, ErrCapacityExceeded)
	c.reportReservationRefusal(capRefusal)
	c.reportReservationRefusal(capRefusal)
	if n := strings.Count(logs.String(), "reason=capacity"); n != 2 {
		t.Fatalf("capacity lines = %d, want 2", n)
	}
}

// A server's "the bound node is gone" refusal names no node, so its text is
// exact and the agent turns it back into ErrArtifactNodeUnavailable: the API
// answers artifact_node_unavailable through this hop too. A server on an
// older build ends the text with the node's name; the agent maps that by
// prefix to the bare sentinel, so the code survives and the name is dropped.
// Any other text stays a plain error.
func TestAgentSelectPlacementCarriesArtifactNodeUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		server error
		want   bool
	}{
		{"current server", ErrArtifactNodeUnavailable, true},
		{"older server", fmt.Errorf("%w (node %q)", ErrArtifactNodeUnavailable, "wkr-secret-holder"), true},
		{"another refusal", fmt.Errorf("%w: wkr-secret-holder is draining", ErrNoPlacementTarget), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := newAgentControlPlaneHarness(t, (&agentControlPlaneCapture{}).handler(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != PublicInternalSelectPlacementPath {
					return false
				}
				_ = json.NewEncoder(w).Encode(SelectPlacementErrorResponse(tc.server))
				return true
			}), Member{NodeID: "gw", Alive: true, Role: config.NodeRoleIngress})
			_, err := agent.SelectPlacement(capacity.Request{CPU: 1, RequiredNodeID: "wkr-secret-holder"})
			if got := errors.Is(err, ErrArtifactNodeUnavailable); got != tc.want {
				t.Fatalf("agent err = %v: ErrArtifactNodeUnavailable %v, want %v", err, got, tc.want)
			}
			if !tc.want {
				return
			}
			if !errors.Is(err, ErrNoPlacementTarget) || err.Error() != ErrArtifactNodeUnavailable.Error() {
				t.Fatalf("agent err = %q, want exactly %q", err, ErrArtifactNodeUnavailable)
			}
			if strings.Contains(err.Error(), "wkr-secret") {
				t.Fatalf("agent err = %q names the node", err)
			}
		})
	}
}

// A server on an older build sends the mixed-node topology refusal with the
// node ids. The agent passes that refusal on to the tenant, so it sends
// this build's count instead and keeps ErrInvalidTopology (the API's 503
// with Retry-After). A current server's text passes as it is.
func TestAgentSelectPlacementDropsNodesFromAnOlderTopologyRefusal(t *testing.T) {
	current := (&mixedTopologyError{live: 11, nodes: []string{"wkr-mixed-1", "wkr-mixed-2"}}).Error()
	for _, tc := range []struct {
		name   string
		server string
	}{
		{"current server", current},
		{"older server", ErrInvalidTopology.Error() + ": clusters with more than 10 live nodes cannot include mixed or hybrid-role nodes (live=11 nodes=wkr-mixed-1,wkr-mixed-2); use dedicated server, worker, and ingress roles"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := newAgentControlPlaneHarness(t, (&agentControlPlaneCapture{}).handler(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != PublicInternalSelectPlacementPath {
					return false
				}
				_ = json.NewEncoder(w).Encode(SelectPlacementResponse{Error: tc.server})
				return true
			}), Member{NodeID: "gw", Alive: true, Role: config.NodeRoleIngress})
			_, err := agent.SelectPlacement(capacity.Request{CPU: 1})
			if !errors.Is(err, ErrInvalidTopology) || err.Error() != current {
				t.Fatalf("agent err = %v, want ErrInvalidTopology with %q", err, current)
			}
			if strings.Contains(err.Error(), "wkr-mixed") {
				t.Fatalf("agent err = %q names a node", err)
			}
		})
	}
}
