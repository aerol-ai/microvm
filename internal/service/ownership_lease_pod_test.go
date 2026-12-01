package service

import (
	"context"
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
