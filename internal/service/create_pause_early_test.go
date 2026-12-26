package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// pausedHintCluster is a node that can tell, with no network call, whether
// creates are paused (cluster.CreatesPausedHinter).
type pausedHintCluster struct {
	*cluster.Noop
	paused bool
}

func (c *pausedHintCluster) CreatesPausedHint() bool { return c.paused }

// TestRefuseLocalOnlyCreateWhilePaused: a create with no reservation is
// refused before it boots only when the node can tell creates are paused,
// and never when it would replay a local sandbox: a keyed retry of a create
// that landed still gets its sandbox.
func TestRefuseLocalOnlyCreateWhilePaused(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	seedReplayRow(t, st, "sb-landed", "inc-landed", time.Now().UTC())

	if err := svc.RefuseLocalOnlyCreateWhilePaused(ctx, ""); err != nil {
		t.Fatalf("no cluster = %v", err)
	}
	c := &pausedHintCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	svc.AttachCluster(c)
	if err := svc.RefuseLocalOnlyCreateWhilePaused(ctx, ""); err != nil {
		t.Fatalf("nothing paused = %v", err)
	}

	c.paused = true
	before := createsPausedEarly.Value()
	for _, tc := range []struct {
		name string
		id   string
		want error
	}{
		{"a generated id", "", cluster.ErrCreatesPaused},
		{"a keyed create with no row", "sb-new", cluster.ErrCreatesPaused},
		{"a keyed retry of a create that landed", "sb-landed", nil},
	} {
		if err := svc.RefuseLocalOnlyCreateWhilePaused(ctx, tc.id); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Fatalf("%s = %v, want %v", tc.name, err, tc.want)
		}
	}
	if got := createsPausedEarly.Value() - before; got != 2 {
		t.Fatalf("aerolvm_cluster_creates_paused_early_total grew by %d, want 2", got)
	}

	// A store that cannot answer: the create decides, not this read.
	svc2, st2, _ := newServiceRuntimeHarnessAllowStoreClose(t, &recordingRuntime{})
	svc2.AttachCluster(c)
	_ = st2.Close()
	if err := svc2.RefuseLocalOnlyCreateWhilePaused(ctx, "sb-any"); err != nil {
		t.Fatalf("an unreadable store = %v, want the create to decide", err)
	}
}
