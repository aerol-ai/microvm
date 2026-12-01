package service

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// PodLeaseEnd grants a pod-mode sandbox's pod only what the worker's last
// authoritative read proved: never the start's free lease, never a fenced
// sandbox, never outside cluster mode (plans/security-gaps-m1-m4.md D17).
func TestPodLeaseEnd(t *testing.T) {
	ctx := context.Background()
	t0 := time.Unix(10_000, 0)
	const lease = 15 * time.Second // newLeaseService: a 30s grace
	cases := []struct {
		name    string
		prepare func(t *testing.T, svc *Service, lc *leaseCluster)
		id      string
		want    time.Time
		wantOK  bool
	}{
		{"single node: no lease to give", func(t *testing.T, svc *Service, _ *leaseCluster) {
			svc.cfg.EnableCluster = false
		}, "sb-ha", time.Time{}, false},
		{"started, no read yet: the start's lease is not granted", func(t *testing.T, svc *Service, _ *leaseCluster) {
			svc.beginOwnershipLease(t0)
		}, "sb-ha", time.Time{}, false},
		{"a read that failed proves nothing", func(t *testing.T, svc *Service, lc *leaseCluster) {
			svc.beginOwnershipLease(t0)
			lc.down()
			if err := svc.confirmOwnership(ctx, t0); err == nil {
				t.Fatal("confirm with the control plane down succeeded")
			}
		}, "sb-ha", time.Time{}, false},
		{"a read: its send time plus one lease", func(t *testing.T, svc *Service, _ *leaseCluster) {
			svc.beginOwnershipLease(t0)
			if err := svc.confirmOwnership(ctx, t0.Add(2*time.Second)); err != nil {
				t.Fatal(err)
			}
		}, "sb-ha", t0.Add(2*time.Second + lease), true},
		{"the end never moves for a read that failed after", func(t *testing.T, svc *Service, lc *leaseCluster) {
			if err := svc.confirmOwnership(ctx, t0); err != nil {
				t.Fatal(err)
			}
			lc.down()
			_ = svc.confirmOwnership(ctx, t0.Add(5*time.Second))
		}, "sb-ha", t0.Add(lease), true},
		{"a fenced sandbox gets nothing", func(t *testing.T, svc *Service, _ *leaseCluster) {
			if err := svc.confirmOwnership(ctx, t0); err != nil {
				t.Fatal(err)
			}
			svc.FenceOwnershipForTest("sb-ha")
		}, "sb-ha", time.Time{}, false},
		{"another sandbox on the same node still gets its grant", func(t *testing.T, svc *Service, _ *leaseCluster) {
			if err := svc.confirmOwnership(ctx, t0); err != nil {
				t.Fatal(err)
			}
			svc.FenceOwnershipForTest("sb-ha")
		}, "sb-new", t0.Add(lease), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, lc := newLeaseService(t, newFreezeRuntime())
			seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
			lc.up(selfPlacement("sb-ha"))
			tc.prepare(t, svc, lc)
			got, ok := svc.PodLeaseEnd(tc.id)
			if ok != tc.wantOK || !got.Equal(tc.want) {
				t.Fatalf("PodLeaseEnd(%s) = %v, %v; want %v, %v", tc.id, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// Review of #1530, blocker 1: the pods' renewal follows each read that
// proved the lease (OnOwnershipRead), not a timer of its own, and a
// pod-mode worker reads at once on start, so a restart does not wait a
// third of a lease before its pods get a grant.
func TestOnOwnershipReadRunsAfterEachProvenRead(t *testing.T) {
	ctx := context.Background()
	t0 := time.Unix(10_000, 0)
	svc, st, lc := newLeaseService(t, newFreezeRuntime())
	var calls atomic.Int32
	svc.OnOwnershipRead(func() { calls.Add(1) })
	// No recreate-policy sandbox: nothing to read, nothing proven.
	if err := svc.confirmOwnership(ctx, t0); err != nil || calls.Load() != 0 {
		t.Fatalf("idle node: %v, hook calls %d; want no read and no call", err, calls.Load())
	}
	seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
	lc.up(selfPlacement("sb-ha"))
	if err := svc.confirmOwnership(ctx, t0.Add(time.Second)); err != nil || calls.Load() != 1 {
		t.Fatalf("proven read: %v, hook calls %d; want 1", err, calls.Load())
	}
	lc.down()
	if err := svc.confirmOwnership(ctx, t0.Add(2*time.Second)); err == nil || calls.Load() != 1 {
		t.Fatalf("failed read: %v, hook calls %d; want an error and no call", err, calls.Load())
	}
}

func TestStartOwnershipLeaseReadsAtOnceInPodMode(t *testing.T) {
	for _, podMode := range []bool{false, true} {
		t.Run(map[bool]string{false: "default install: first read a third of a lease in", true: "pod mode: first read at once"}[podMode], func(t *testing.T) {
			svc, st, lc := newLeaseService(t, newFreezeRuntime())
			seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
			lc.up(selfPlacement("sb-ha"))
			var calls atomic.Int32
			if podMode {
				svc.OnOwnershipRead(func() { calls.Add(1) })
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			svc.StartOwnershipLease(ctx)
			// The lease is 15 s, so the timer's first read is 5 s in.
			deadline := time.Now().Add(2 * time.Second)
			for lc.readCount() == 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if got := lc.readCount() > 0; got != podMode {
				t.Fatalf("read within 2 s of start = %v, want %v", got, podMode)
			}
			if podMode {
				for calls.Load() == 0 && time.Now().Before(deadline) {
					time.Sleep(5 * time.Millisecond)
				}
				if end, ok := svc.PodLeaseEnd("sb-ha"); calls.Load() == 0 || !ok || time.Until(end) < 10*time.Second {
					t.Fatalf("after the first read: hook calls %d, grant %v %v; want a grant of about a lease at once", calls.Load(), end, ok)
				}
			}
		})
	}
}
