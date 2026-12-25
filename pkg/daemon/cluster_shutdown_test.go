package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

type fakeShutdownPreparer struct {
	calls    int
	deadline time.Time
}

func (f *fakeShutdownPreparer) PrepareShutdown(ctx context.Context) {
	f.calls++
	f.deadline, _ = ctx.Deadline()
}

func TestPrepareClusterShutdown(t *testing.T) {
	// Outside cluster mode there is no client: nothing to do.
	prepareClusterShutdown(nil)

	f := &fakeShutdownPreparer{}
	start := time.Now()
	prepareClusterShutdown(f)
	if f.calls != 1 {
		t.Fatalf("calls = %d, want 1", f.calls)
	}
	// Bounded, so a stuck hand-off cannot eat the whole termination grace.
	if f.deadline.IsZero() || f.deadline.Sub(start) > clusterShutdownBudget+time.Second {
		t.Fatalf("deadline %v, want within %s", f.deadline, clusterShutdownBudget)
	}
}

// A gateway's cut-off share return waits for its ack inside the cluster
// shutdown step, so the pod's termination grace (45 s; this budget plus
// the drain) covers it. A longer wait must raise this budget, and the
// grace with it, or the return is cut off before its ack lands.
func TestCutoffReturnFitsClusterShutdownBudget(t *testing.T) {
	if cluster.CutoffShutdownReturnWait+2*time.Second > clusterShutdownBudget {
		t.Fatalf("the cut-off return waits %s; the cluster shutdown budget is %s", cluster.CutoffShutdownReturnWait, clusterShutdownBudget)
	}
}
