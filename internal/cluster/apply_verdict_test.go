package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/hashicorp/raft"
)

// A reservation/name conflict that fails an apply on the leader must survive
// the leader-forward hop as its sentinel, exactly like the superseded verdict
// does. Before this, the FSM's ErrReservationConflict fell through
// ApplyErrorStatus to a generic 500, so forwardApplyStatus could not tell it
// from a transient apply failure and dropped the sentinel. On a multi-node
// cluster that turned an Idempotency-Key create retry into a 503 instead of
// letting the create path's idempotent-replay branch (which keys off
// errors.Is(err, ErrReservationConflict)) route to the existing placement.
func TestApplyVerdictCarriesReservationAndNameConflicts(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
		sentinel error
	}{
		{
			name:     "reservation conflict",
			err:      fmt.Errorf("%w: %s already placed by %s", ErrReservationConflict, "sb-f55ddc035b458cf8", "node2"),
			wantCode: http.StatusConflict,
			sentinel: ErrReservationConflict,
		},
		{
			name:     "name conflict",
			err:      fmt.Errorf("%w: %q is held by %s", ErrNameConflict, "demo", "node3"),
			wantCode: http.StatusConflict,
			sentinel: ErrNameConflict,
		},
		{
			name:     "incarnation conflict",
			err:      fmt.Errorf("%w: reservation retry changed its incarnation", ErrIncarnationConflict),
			wantCode: http.StatusConflict,
			sentinel: ErrIncarnationConflict,
		},
		{
			// C2: a returning node's replay of a deleted lifecycle.
			name:     "deleted lifecycle",
			err:      fmt.Errorf("cluster: fsm apply: %w: sb-x incarnation %q", ErrPlacementDeleted, "inc-x"),
			wantCode: http.StatusConflict,
			sentinel: ErrPlacementDeleted,
		},
		{
			// A spec write based on an old copy (spec_version_fence.go).
			name:     "spec version conflict",
			err:      fmt.Errorf("cluster: fsm apply: %w: sb-x is at version 12, the write was based on 9", ErrSpecVersionConflict),
			wantCode: http.StatusConflict,
			sentinel: ErrSpecVersionConflict,
		},
		{
			// A move of a row a restore froze (restored_frozen.go).
			name:     "restored row frozen",
			err:      fmt.Errorf("cluster: fsm apply: %w: sb-x", ErrRestoredRowFrozen),
			wantCode: http.StatusConflict,
			sentinel: ErrRestoredRowFrozen,
		},
		{
			// A renew the leader holds back until every server applies it
			// (gateFenceFields): the target keeps its create running.
			name:     "reservation renew unavailable",
			err:      ErrReservationRenewUnavailable,
			wantCode: http.StatusConflict,
			sentinel: ErrReservationRenewUnavailable,
		},
		{
			name:     "superseded still carried",
			err:      fmt.Errorf("%w: template/worker-a", ErrArtifactCatalogSuperseded),
			wantCode: http.StatusConflict,
			sentinel: ErrArtifactCatalogSuperseded,
		},
		{
			name:     "ordinary apply failure is a 500 and carries no sentinel",
			err:      errors.New("disk full"),
			wantCode: http.StatusInternalServerError,
			sentinel: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The listener answers the forward with this status + message.
			got := ApplyErrorStatus(tc.err)
			if got != tc.wantCode {
				t.Fatalf("ApplyErrorStatus = %d, want %d", got, tc.wantCode)
			}
			// The forwarding client inverts it back into an error.
			round := forwardApplyStatus(got, tc.err.Error())
			if tc.sentinel == nil {
				// A generic failure must NOT be mistaken for any conflict
				// sentinel — the caller retries it unchanged.
				if errors.Is(round, ErrReservationConflict) || errors.Is(round, ErrNameConflict) || errors.Is(round, ErrArtifactCatalogSuperseded) || errors.Is(round, ErrIncarnationConflict) || errors.Is(round, ErrSpecVersionConflict) {
					t.Fatalf("generic failure round-tripped into a conflict sentinel: %v", round)
				}
				return
			}
			if !errors.Is(round, tc.sentinel) {
				t.Fatalf("leader-forward dropped the sentinel: forwardApplyStatus(%d, %q) = %v, want errors.Is %v",
					got, tc.err.Error(), round, tc.sentinel)
			}
		})
	}
}

// A reservation conflict answered by the control plane over the agent's
// (non-voter-ingress) apply hop must come back as the sentinel too, not a bare
// statusError. forwardApplyStatus covers the raft leader-forward hop; applyCommand
// covers this one. Before the fix a non-voter ingress 503'd an Idempotency-Key
// create retry on a multi-node cluster (seen live on cluster-hetero) because the
// create path's replay branch keys off errors.Is(err, ErrReservationConflict).
func TestAgentControlPlaneCarriesReservationAndNameConflicts(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		sentinel error
	}{
		{"reservation", "cluster: fsm apply: " + ErrReservationConflict.Error() + ": sb-x already placed by node2", ErrReservationConflict},
		{"name", "cluster: fsm apply: " + ErrNameConflict.Error() + ": \"demo\" is held by node3", ErrNameConflict},
		// UC-367 on cluster-hetero-lite: concurrent same-key creates through
		// two ingresses re-reserved one id, and the fence came back as a 500.
		{"incarnation", "cluster: fsm apply: " + ErrIncarnationConflict.Error() + ": reservation retry changed its incarnation", ErrIncarnationConflict},
		// Placement rules: the leader refused a reservation outside the
		// rule; an agent-routed create must still answer 409, not 503.
		{"placement rule", "worker w1: " + ErrPlacementUnsatisfiable.Error() + ": no node has the labels zone=z", ErrPlacementUnsatisfiable},
		// C2: a worker's ownership replay of a deleted lifecycle.
		{"deleted lifecycle", "cluster: fsm apply: " + ErrPlacementDeleted.Error() + ": sb-x incarnation \"inc\"", ErrPlacementDeleted},
		// A worker's spec write based on a copy a follower served late.
		{"spec version", "cluster: fsm apply: " + ErrSpecVersionConflict.Error() + ": sb-x is at version 12, the write was based on 9", ErrSpecVersionConflict},
		// A worker's forward of a move of a row a restore froze.
		{"restored row frozen", "cluster: fsm apply: " + ErrRestoredRowFrozen.Error() + ": sb-x", ErrRestoredRowFrozen},
		// A worker's renew that the leader holds back (gateFenceFields).
		{"reservation renew unavailable", ErrReservationRenewUnavailable.Error(), ErrReservationRenewUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && (r.URL.Path == PublicInternalApplyPath || r.URL.Path == InternalAPIPath) {
					http.Error(w, tc.body, http.StatusConflict)
					return
				}
				http.NotFound(w, r)
			}))
			err := agent.ReserveOnTarget(context.Background(), "sb-x",
				PlacementTarget{NodeID: "node2", APIURL: "http://node2"}, nil,
				PlacementSecrets{IncarnationID: "inc"}, time.Minute)
			if !errors.Is(err, tc.sentinel) {
				t.Fatalf("ReserveOnTarget over control plane = %v, want errors.Is %v", err, tc.sentinel)
			}
		})
	}
}

// The reservation and name conflicts share the 409 status, so forwardApplyStatus
// must disambiguate them by message and never cross them.
func TestApplyVerdictDoesNotCrossConflictSentinels(t *testing.T) {
	resv := forwardApplyStatus(http.StatusConflict,
		fmt.Errorf("%w: sb-x already placed by node2", ErrReservationConflict).Error())
	if !errors.Is(resv, ErrReservationConflict) || errors.Is(resv, ErrNameConflict) {
		t.Fatalf("reservation-conflict message resolved to the wrong sentinel: %v", resv)
	}
	name := forwardApplyStatus(http.StatusConflict,
		fmt.Errorf("%w: %q is held by node2", ErrNameConflict, "demo").Error())
	if !errors.Is(name, ErrNameConflict) || errors.Is(name, ErrReservationConflict) {
		t.Fatalf("name-conflict message resolved to the wrong sentinel: %v", name)
	}
	inc := forwardApplyStatus(http.StatusConflict,
		fmt.Errorf("%w: reservation retry changed its incarnation", ErrIncarnationConflict).Error())
	if !errors.Is(inc, ErrIncarnationConflict) || errors.Is(inc, ErrReservationConflict) || errors.Is(inc, ErrNameConflict) {
		t.Fatalf("incarnation-conflict message resolved to the wrong sentinel: %v", inc)
	}
}

// A leader whose gossip view does not list the forwarder yet answers 403
// PeerNotInMembershipMessage. During a leader change that is a moment's lag
// (TestClusterFaultLeaderChangeDuringConcurrentReserves/kill hit it under
// -race on main), so the forward must come back as ErrMembershipPending,
// which callers retry like an election; it used to be unclassified, and the
// public API answered 400. Every other 403 stays final.
func TestLeaderForwardMembershipRefusalIsRetryable(t *testing.T) {
	cases := []struct {
		name      string
		write     func(w http.ResponseWriter)
		retryable bool
	}{
		{
			name:      "internal listener (plain text)",
			write:     func(w http.ResponseWriter) { http.Error(w, PeerNotInMembershipMessage, http.StatusForbidden) },
			retryable: true,
		},
		{
			name: "v1 apply route (JSON error body)",
			write: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"` + PeerNotInMembershipMessage + `"}`))
			},
			retryable: true,
		},
		{
			name:      "unauthenticated peer stays final",
			write:     func(w http.ResponseWriter) { http.Error(w, "cluster peer identity required", http.StatusForbidden) },
			retryable: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tc.write(w) }))
			defer srv.Close()
			c := &Cluster{nodeID: "forwarder-1"}
			err := c.doLeaderApply(context.Background(), srv.Client(), srv.URL+"/internal/apply", []byte("cmd"))
			if err == nil {
				t.Fatal("a 403 from the leader returned no error")
			}
			if got := errors.Is(err, ErrMembershipPending); got != tc.retryable {
				t.Fatalf("errors.Is(%v, ErrMembershipPending) = %v, want %v", err, got, tc.retryable)
			}
			if got := IsControlPlaneUnavailable(err); got != tc.retryable {
				t.Fatalf("IsControlPlaneUnavailable(%v) = %v, want %v", err, got, tc.retryable)
			}
			if !strings.Contains(err.Error(), "leader-forward apply") {
				t.Fatalf("error %q does not say it came from the leader forward", err)
			}
		})
	}
}

// A team quota or placement refusal rebuilt on this side of a hop names its
// sentinel once: the API sends both whole now, and the leader's text
// already names it. Before, the client read the sentinel twice. A text
// without the sentinel's words keeps them all.
func TestForwardedRefusalsNameTheirSentinelOnce(t *testing.T) {
	// The quota refusal as the leader's admission writes it (the check's own
	// text), and a placement refusal as a leader on an older build still
	// writes it, with the worker in front: this build's leader names no
	// worker (reservation_refusal.go), and the cut drops what an older one
	// puts before the sentinel. Rebuilt, each must read exactly as its check
	// wrote it.
	quotaCheck := models.CheckTeamQuota("risk", models.TeamQuotaRequest{MaxSandboxes: 1}, models.TeamQuotaUsage{Sandboxes: 1}, models.TeamQuotaUsage{Sandboxes: 1})
	placementCheck := models.PlacementUnsatisfiableError(map[string]string{"zone": "z1"})
	quota := quotaCheck
	placement := fmt.Errorf("worker w1: %w", placementCheck)
	for _, tc := range []struct {
		name     string
		status   int
		leader   error
		sentinel error
		detail   string
		whole    string
	}{
		{"team quota", http.StatusTooManyRequests, quota, ErrTeamQuotaExceeded, `team "risk" holds 1 of its 1 sandboxes`, quotaCheck.Error()},
		{"placement rule", http.StatusConflict, placement, ErrPlacementUnsatisfiable, "no node has the labels", placementCheck.Error()},
	} {
		back := forwardApplyStatus(tc.status, tc.leader.Error())
		if !errors.Is(back, tc.sentinel) || strings.Count(back.Error(), tc.sentinel.Error()) != 1 ||
			!strings.HasPrefix(back.Error(), tc.sentinel.Error()+": ") || !strings.Contains(back.Error(), tc.detail) {
			t.Errorf("%s: forwarded = %q, want %v once, then %q", tc.name, back, tc.sentinel, tc.detail)
		}
		// The whole text: a cut that kept the ": " after the sentinel's words
		// would read "team_quota_exceeded: : team ..." and pass the checks
		// above.
		if back.Error() != tc.whole {
			t.Errorf("%s: forwarded = %q, want exactly %q", tc.name, back, tc.whole)
		}
	}
	if got := afterSentinel("worker busy", ErrTeamQuotaExceeded); got != "worker busy" {
		t.Errorf("a text without the sentinel = %q, want it whole", got)
	}
}

// A team quota refusal reads the same whichever node takes the write: the
// leader itself, or a follower that forwards it one hop. The leader decides
// a quota before it proposes the entry (admitHold), so its text is the
// check's own, with no "cluster: fsm apply:" in front, and the hop rebuilds
// exactly that text (afterSentinel). One case per way a team grows: a
// reservation, the promote of a create that had none, and a spec write that
// asks for more CPU.
func TestQuotaRefusalReadsTheSameOnEveryPath(t *testing.T) {
	if testing.Short() {
		t.Skip("starts two raft nodes")
	}
	first, cleanupFirst := newTestCluster(t, "same-text-a", true, nil)
	defer cleanupFirst()
	waitForLeader(t, first, 10*time.Second)
	second, cleanupSecond := newTestCluster(t, "same-text-b", false, []string{first.gossip.ml.LocalNode().Address()})
	defer cleanupSecond()
	waitForVoter(t, first, second.nodeID, 20*time.Second)
	admitters := map[*Cluster]*capacity.Admitter{first: giveFreshCapacity(first), second: giveFreshCapacity(second)}
	// The v1 internal routes the cases need, answering as the daemon's do,
	// on both nodes, since either one may lead: the quota write a follower
	// forwards (pkg/api/v1/team_quotas.go), and /v1/capacity, which a leader
	// with no lease for a reservation's owner fetches from the owner first
	// (capacity_lease_ondemand.go). Without the second, a leader other than
	// first refused a reservation onto first as "no fresh capacity
	// heartbeat" before it ever reached the quota.
	for _, c := range []*Cluster{first, second} {
		mux := http.NewServeMux()
		serveCapacity(mux, admitters[c])
		mux.HandleFunc("POST "+PublicInternalTeamQuotaWritePath, func(w http.ResponseWriter, r *http.Request) {
			var req TeamQuotaWriteRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			resp, err := c.WriteTeamQuota(r.Context(), req)
			if err != nil {
				if out := TeamQuotaWriteOutcome(err); out.Code != "" {
					_ = json.NewEncoder(w).Encode(out)
					return
				}
				http.Error(w, "cluster: team quota write failed: "+err.Error(), http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(resp)
		})
		c.AttachInternalHandler(mux)
	}
	ctx := context.Background()
	limits := models.TeamQuotaRequest{MaxSandboxes: 1, MaxCPU: 0.5}
	if err := writeAfterVoterJoins(t, second, func() error {
		return first.WriteTeamQuotaLimits(ctx, "risk", limits.MaxSandboxes, limits.MaxCPU)
	}); err != nil {
		t.Fatalf("WriteTeamQuota: %v", err)
	}
	target := PlacementTarget{NodeID: first.nodeID, APIURL: first.apiURL}
	owner := PlacementSecrets{OwnerRef: "team:risk"}
	// One incarnation for every try, so a retry after a lost answer is the
	// same reservation (recordPlacementAfterVoterJoins says why).
	incarnationID, err := MintIncarnationID()
	if err != nil {
		t.Fatal(err)
	}
	held := owner
	held.IncarnationID = incarnationID
	if err := whileLeaderUnavailable(t, func() error {
		return first.ReserveOnTarget(ctx, "sb-same-held", target, teamSpec(0.25, 128), held, time.Minute)
	}); err != nil {
		t.Fatalf("the team's one reservation: %v", err)
	}
	// A spec write reads its row on the node it enters first, and either
	// node may be the one that forwards, so both must have applied the
	// reservation.
	for _, c := range []*Cluster{first, second} {
		deadline := time.Now().Add(10 * time.Second)
		for usageOf(c.fsm, "risk").Sandboxes != 1 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if u := usageOf(c.fsm, "risk"); u.Sandboxes != 1 {
			t.Fatalf("%s's usage = %+v, want the one reservation", c.nodeID, u)
		}
	}
	// What the quota check itself writes for each case.
	usage := models.TeamQuotaUsage{Sandboxes: 1, CPU: 0.25, MemoryMB: 128}
	oneMore := models.CheckTeamQuota("risk", limits, usage, models.TeamQuotaUsage{Sandboxes: 1, CPU: 0.25, MemoryMB: 128}).Error()
	moreCPU := models.CheckTeamQuota("risk", limits, usage, models.TeamQuotaUsage{CPU: 3.75}).Error()
	admit := WithTeamQuotaAdmission(ctx)
	cases := []struct {
		name  string
		want  string
		write func(c *Cluster, id string) error
	}{
		{"reservation", oneMore, func(c *Cluster, id string) error {
			return c.ReserveOnTarget(ctx, id, target, teamSpec(0.25, 128), owner, time.Minute)
		}},
		{"promote without a reservation", oneMore, func(c *Cluster, id string) error {
			return c.RecordPlacement(admit, id, teamSpec(0.25, 128), owner)
		}},
		{"growing spec write", moreCPU, func(c *Cluster, _ string) error {
			return c.UpsertSpec(admit, "sb-same-held", teamSpec(4, 128), PlacementSecrets{})
		}},
	}
	// Each case runs once with first leading and once with second leading,
	// so both nodes take the leader's part: the reservation onto first is
	// then admitted by a leader that must fetch first's capacity.
	for _, phase := range []struct{ leader, other *Cluster }{{first, second}, {second, first}} {
		moveLeadership(t, phase.other, phase.leader)
		for i, tc := range cases {
			t.Run(phase.leader.nodeID+" leads/"+tc.name, func(t *testing.T) {
				local, hop := onLeaderAndFollower(t, first, second, func(c *Cluster, path string) error {
					return tc.write(c, fmt.Sprintf("sb-same-%d-%s", i, path))
				})
				checkQuotaRefusals(t, local, hop, tc.want)
			})
		}
	}
}

// checkQuotaRefusals checks the leader-local and forwarded answers to one
// quota-refused write.
func checkQuotaRefusals(t *testing.T, local, hop error, want string) {
	t.Helper()
	for _, got := range []struct {
		path string
		err  error
	}{{"leader-local", local}, {"forwarded", hop}} {
		if got.err == nil {
			t.Fatalf("%s: admitted, want a quota refusal", got.path)
		}
		if !errors.Is(got.err, ErrTeamQuotaExceeded) || !errors.Is(got.err, models.ErrTeamQuotaExceeded) {
			t.Errorf("%s = %v, want it to match ErrTeamQuotaExceeded", got.path, got.err)
		}
		if s := ApplyErrorStatus(got.err); s != http.StatusTooManyRequests {
			t.Errorf("%s: apply status %d, want 429", got.path, s)
		}
		if got.err.Error() != want {
			t.Errorf("%s = %q, want the check's own text %q", got.path, got.err, want)
		}
	}
}

// serveCapacity answers GET /v1/capacity on mux from admitter, as a node's
// API does. Attached to a test node's internal listener
// (AttachInternalHandler), it is what a leader's on-demand lease fetch
// reaches (capacity_lease_ondemand.go).
func serveCapacity(mux *http.ServeMux, admitter *capacity.Admitter) {
	mux.HandleFunc("GET /v1/capacity", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(admitter.Snapshot())
	})
}

// moveLeadership makes to the leader of a two-node pair and waits until from
// knows it, can reach it, and has caught up, so the next write from either
// node is taken by to. It retries the transfer while the pair settles.
func moveLeadership(t *testing.T, from, to *Cluster) {
	t.Helper()
	deadline := time.Now().Add(writeAfterVoterJoinsWait)
	for {
		if leading, _ := to.leaderTerm(); leading {
			break
		}
		if leading, _ := from.leaderTerm(); leading {
			_ = from.raft.raft.LeadershipTransferToServer(raft.ServerID(to.nodeID), to.raft.transport.LocalAddr()).Error()
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("%s did not take the leadership within %s (leader %q)", to.nodeID, writeAfterVoterJoinsWait, from.Leader())
		}
		time.Sleep(100 * time.Millisecond)
	}
	waitForFollowerToReachLeader(t, from, to.nodeID, writeAfterVoterJoinsWait)
	waitForLeader(t, from, writeAfterVoterJoinsWait)
}

// onLeaderAndFollower runs write once on whichever of a and b leads now
// ("local") and once on the other one, which forwards it ("hop"), and
// returns both errors. A two-node leader can step down between any two
// steps on a slow runner (TestMain's 250 ms lease), so the pair runs again,
// on whichever node leads then, until one node led the same term through
// both writes and neither met "no leader". With two voters no other node
// can lead in that term, so the "hop" write really was forwarded.
func onLeaderAndFollower(t *testing.T, a, b *Cluster, write func(c *Cluster, path string) error) (local, hop error) {
	t.Helper()
	deadline := time.Now().Add(writeAfterVoterJoinsWait)
	for {
		leader, follower := a, b
		leading, term := a.leaderTerm()
		if !leading {
			leader, follower = b, a
			leading, term = b.leaderTerm()
		}
		if leading {
			local = write(leader, "local")
			hop = write(follower, "hop")
			if still, now := leader.leaderTerm(); still && now == term && !IsLeaderUnavailable(local) && !IsLeaderUnavailable(hop) {
				return local, hop
			}
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("no node led one term through both writes in %s (last: local %v, hop %v)", writeAfterVoterJoinsWait, local, hop)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// The other half of the rule: an error the FSM itself returns, which no
// caller can act on, keeps the "cluster: fsm apply:" prefix, and the apply
// listener answers it 500, so a hop rebuilds no product refusal from it. A
// verdict the FSM returns (a reservation conflict) still matches its
// sentinel through the prefix.
func TestUnknownFSMErrorKeepsItsPrefixAndStaysInternal(t *testing.T) {
	fsmAnswer := func(response error) error {
		f := newHeldFuture()
		f.response = response
		f.answerWith(nil)
		return applyAnswerOf(f).err
	}
	unknown := fsmAnswer(errors.New("placement row sb-x: unreadable incarnation"))
	if unknown == nil || !strings.HasPrefix(unknown.Error(), "cluster: fsm apply: ") {
		t.Fatalf("unknown FSM error = %v, want the cluster: fsm apply: prefix", unknown)
	}
	if s, r := ApplyErrorStatus(unknown), ApplyErrorRetryAfterSeconds(unknown); s != http.StatusInternalServerError || r != 0 {
		t.Fatalf("apply listener answers %d (retry %d), want 500 and no Retry-After", s, r)
	}
	back := forwardApplyStatus(http.StatusInternalServerError, unknown.Error())
	for _, sentinel := range []error{ErrTeamQuotaExceeded, ErrPlacementUnsatisfiable, ErrCreateBackpressure, ErrCapacityExceeded, ErrNotLeader, ErrReservationConflict, ErrNameConflict} {
		if errors.Is(back, sentinel) {
			t.Errorf("after a hop the unknown error matches %v; it must stay internal", sentinel)
		}
	}
	if want := "cluster: leader-forward apply: status 500: " + unknown.Error(); back.Error() != want {
		t.Fatalf("after a hop = %q, want %q", back, want)
	}
	conflict := fsmAnswer(fmt.Errorf("%w: sb-x already placed by node2", ErrReservationConflict))
	if !errors.Is(conflict, ErrReservationConflict) {
		t.Fatalf("FSM verdict = %v, want it to match ErrReservationConflict", conflict)
	}
}

// Route-wall review round 5 R5-1: the leader's answer to a gateway's
// abandoned delete that its state said no to crosses both hops as its own
// sentinel, a 403 as before, and is not taken for a role refusal there.
func TestAbandonedDeleteNotTakenCrossesTheHops(t *testing.T) {
	err := fmt.Errorf("%w: gateway \"gw-1\", sandbox \"sb\": the leader holds no placement for it (placement_gone)", ErrAbandonedDeleteNotTaken)
	status := ApplyErrorStatus(err)
	if status != http.StatusForbidden {
		t.Fatalf("ApplyErrorStatus = %d, want 403", status)
	}
	round := forwardApplyStatus(status, err.Error())
	if !errors.Is(round, ErrAbandonedDeleteNotTaken) || errors.Is(round, ErrPeerProposalRefused) {
		t.Fatalf("leader-forward = %v, want ErrAbandonedDeleteNotTaken only", round)
	}
	relayed := statusError{status: http.StatusForbidden, message: err.Error()}
	if !errors.Is(relayed, ErrAbandonedDeleteNotTaken) || errors.Is(relayed, ErrPeerProposalRefused) {
		t.Fatalf("agent hop = %v, want ErrAbandonedDeleteNotTaken only", relayed)
	}
	if errors.Is(statusError{status: http.StatusInternalServerError, message: err.Error()}, ErrAbandonedDeleteNotTaken) {
		t.Fatal("a 500 matched the 403 sentinel")
	}
}
