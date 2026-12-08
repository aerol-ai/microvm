package cluster

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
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
// already names it ("cluster: fsm apply: team_quota_exceeded: team ...").
// Before, the client read "team_quota_exceeded: cluster: fsm apply:
// team_quota_exceeded: team ...". A text without the sentinel's words keeps
// them all.
func TestForwardedRefusalsNameTheirSentinelOnce(t *testing.T) {
	// The refusals as the leader's checks write them, then as its apply
	// wraps them. Rebuilt, each must read exactly as its check wrote it.
	quotaCheck := models.CheckTeamQuota("risk", models.TeamQuotaRequest{MaxSandboxes: 1}, models.TeamQuotaUsage{Sandboxes: 1}, models.TeamQuotaUsage{Sandboxes: 1})
	placementCheck := models.PlacementUnsatisfiableError(map[string]string{"zone": "z1"})
	quota := fmt.Errorf("cluster: fsm apply: %w", quotaCheck)
	placement := fmt.Errorf("cluster: fsm apply: %w", placementCheck)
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
