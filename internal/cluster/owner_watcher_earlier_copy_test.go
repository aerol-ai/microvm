package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// A recreate that must wait for the sandbox's earlier copy to stop (pod
// mode's lease fence, plans/security-gaps-m1-m4.md D17) is not a failure:
// however many ticks it waits, the placement stays here and is never
// reassigned, nothing is counted, and a real failure after the wait counts
// from one.
func TestOwnerWatcherWaitsForTheEarlierCopy(t *testing.T) {
	waiting := fmt.Errorf("kubepod: create: %w", models.ErrEarlierCopyPresent)
	cases := []struct {
		name          string
		outcomes      []error
		wantEscalates int
		wantCount     int
	}{
		{"only waits, far past the reassign threshold", repeat(waiting, 3*maxRecreateFailuresBeforeReassign), 0, 0},
		{"failures around waits are still consecutive failures", append(append(repeat(errors.New("boom"), maxRecreateFailuresBeforeReassign-1), waiting), errors.New("boom")), 1, maxRecreateFailuresBeforeReassign},
		{"a success after a wait clears the count", []error{errors.New("boom"), waiting, nil}, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := newRecordingRecreator()
			failures := &recreateFailureTracker{counts: map[string]int{}, permanent: map[string]struct{}{}}
			escalates := 0
			deps := ownerRecreateDeps{
				recreator: rec,
				failures:  failures,
				logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
				escalate:  func(context.Context, string, Placement, error) { escalates++ },
			}
			p := Placement{
				SandboxID: "sb-fenced", OwnerNodeID: "worker-b", State: PlacementStatePlaced,
				Spec: &models.CreateSandboxRequest{Image: "alpine", Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}},
			}
			before := clusterFailoverRecreateTotal.Value()
			waitsBefore := clusterFailoverRecreateWaits.Value()
			waits := 0
			for _, err := range tc.outcomes {
				if errors.Is(err, models.ErrEarlierCopyPresent) {
					waits++
				}
				rec.setOutcome(true, err)
				recreateOwnedPlacement(context.Background(), deps, "sb-fenced", p)
			}
			if escalates != tc.wantEscalates {
				t.Fatalf("escalations = %d, want %d", escalates, tc.wantEscalates)
			}
			failures.mu.Lock()
			count := failures.counts["sb-fenced"]
			failures.mu.Unlock()
			if count != tc.wantCount {
				t.Fatalf("consecutive failures = %d, want %d", count, tc.wantCount)
			}
			if got := clusterFailoverRecreateTotal.Value() - before; got != int64(len(tc.outcomes)-waits) {
				t.Fatalf("recreate attempts counted = %d, want %d (waits are not attempts)", got, len(tc.outcomes)-waits)
			}
			if failures.isPermanent("sb-fenced") {
				t.Fatal("a wait marked the placement permanently failed")
			}
			if got := clusterFailoverRecreateWaits.Value() - waitsBefore; got != int64(waits) {
				t.Fatalf("waits counted = %d, want %d", got, waits)
			}
		})
	}
}

func repeat(err error, n int) []error {
	out := make([]error, n)
	for i := range out {
		out[i] = err
	}
	return out
}

// The waits are logged once at the start and then every
// recreateWaitLogEvery ticks, and a success clears the run.
func TestRecreateWaitsAreLoggedSparingly(t *testing.T) {
	var buf strings.Builder
	rec := newRecordingRecreator()
	failures := &recreateFailureTracker{counts: map[string]int{}, permanent: map[string]struct{}{}}
	deps := ownerRecreateDeps{recreator: rec, failures: failures, logger: slog.New(slog.NewTextHandler(&buf, nil))}
	p := Placement{SandboxID: "sb-w", OwnerNodeID: "worker-b", State: PlacementStatePlaced,
		Spec: &models.CreateSandboxRequest{Image: "alpine", Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}}}
	rec.setOutcome(true, models.ErrEarlierCopyPresent)
	for i := 0; i < 2*recreateWaitLogEvery; i++ {
		recreateOwnedPlacement(context.Background(), deps, "sb-w", p)
	}
	if got := strings.Count(buf.String(), "recreate waits"); got != 3 {
		t.Fatalf("wait log lines over %d ticks = %d, want 3", 2*recreateWaitLogEvery, got)
	}
	rec.setOutcome(true, nil)
	recreateOwnedPlacement(context.Background(), deps, "sb-w", p)
	if failures.waited("sb-w") != 1 {
		t.Fatal("a success did not clear the run of waits")
	}
}
