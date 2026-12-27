package controller

import (
	"context"
	"testing"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// Issue #2356: status.rollout names the rollout's scope. A client that
// reads it (the fleet manager, before each data-plane apply) tells a
// servers-only rollout from the data plane's to the same target. A
// rollout of every node says "all", so a status with no scope can only be
// one an operator from before the field wrote.
func TestRolloutStatusNamesTheScope(t *testing.T) {
	cases := []struct {
		name  string
		cell  func() *v1.AerolCluster
		scope string
		want  string
	}{
		// The literal: the fleet manager reads "all", whatever the
		// constant says.
		{name: "every node", cell: testCluster, scope: upgradewire.ScopeAll, want: "all"},
		{name: "the servers only, on Aerol's side", cell: controlOnlyCluster, scope: upgradewire.ScopeServers, want: upgradewire.ScopeServers},
		{name: "the data plane, on the customer's side", cell: remoteCluster, scope: upgradewire.ScopeDataPlane, want: upgradewire.ScopeDataPlane},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(tc.cell())
			c.Spec.Version, c.Status.Version = "v0.8.0", "v0.8.0"
			r, api, _ := clusterRig(t, c)
			api.rollout = &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, Direction: upgradewire.DirectionUpgrade,
				PreviousVersion: "v0.7.9", TargetVersion: "v0.8.0", Scope: tc.scope}
			if err := r.reconcileUpgrade(context.Background(), c, api, nil); err != nil {
				t.Fatal(err)
			}
			want := v1.RolloutStatus{ID: "r1", State: upgradewire.StateFinalized, Target: "v0.8.0", Scope: tc.want}
			if c.Status.Rollout == nil || *c.Status.Rollout != want || len(api.applied) != 0 {
				t.Fatalf("status.rollout = %+v, want %+v (applied %v)", c.Status.Rollout, want, api.applied)
			}
		})
	}
}
