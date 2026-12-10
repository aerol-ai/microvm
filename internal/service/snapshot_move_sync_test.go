package service

import (
	"context"
	"sync"
	"testing"
)

// pushCountingGvisor is the gVisor moving fake that records each allow-list
// push.
type pushCountingGvisor struct {
	*fakeGvisorMoveRuntime
	mu     sync.Mutex
	pushes [][]int
}

func (r *pushCountingGvisor) PushAllowedPorts(_ context.Context, _, _ string, ports []int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pushes = append(r.pushes, append([]int{}, ports...))
	return nil
}

// A gVisor move's restore brings back the source's toolboxd, list and all,
// and a recreate with no ports to replay sends no list: the moved start
// syncs once itself, so a port the store no longer lists is not served
// until the next reconcile pass (review of #1714).
func TestCheckpointMoveSyncsTheAllowListOnce(t *testing.T) {
	ctx := context.Background()
	src, dst, _, dstRT, dstC := gvisorMovePair(t)
	rt := &pushCountingGvisor{fakeGvisorMoveRuntime: dstRT}
	dst.docker = rt
	if got := src.ReleaseForSnapshotMove(ctx, "sb-g", "worker-b", "", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := dst.ImportMove(ctx, "sb-g", "worker-a", nil); err != nil {
		t.Fatalf("import: %v", err)
	}
	dstC.owner = "worker-b"
	if err := dst.StartMoved(ctx, "sb-g", "", gvisorRecreate(dstC)); err != nil {
		t.Fatalf("start after the swap: %v", err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.pushes) == 0 {
		t.Fatal("the moved start sent no allow list; the restored toolboxd keeps the source's until a reconcile pass")
	}
	if last := rt.pushes[len(rt.pushes)-1]; len(last) != 0 {
		t.Fatalf("last list = %v, want [] (no ports here)", last)
	}
}
