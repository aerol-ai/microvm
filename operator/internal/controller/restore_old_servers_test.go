package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// The old servers' records when the cell cannot be read, or a delete
// fails: nothing is listed from a members list that was not read, no
// record is deleted on a guess, and a failed delete is said and tried
// again on the next pass.
func TestRestoreOldServersErrors(t *testing.T) {
	down := errors.New("members down")
	gone := []aerolapi.Node{{NodeID: "prod-server-0", Role: "server", Alive: true}, {NodeID: "prod-server-1", Role: "server"}}
	for _, tc := range []struct {
		name      string
		phase     string
		old       []string // status.restore.oldServers
		members   []aerolapi.Node
		merr      error
		deleteErr error
		// What the pass leaves.
		phaseAfter string
		oldAfter   string
		calls      string // DeleteNode calls
		deleted    string // status.restore.deleted
		reason     string // CondRestore's reason; "" is none set
		msg        string
	}{
		{name: "members not read when server 0 first leads", phase: v1.RestorePhaseRestored, merr: down,
			phaseAfter: v1.RestorePhaseRestored},
		{name: "members not read while the cell grows", phase: v1.RestorePhaseGrowing, old: []string{"prod-server-1"}, merr: down,
			phaseAfter: v1.RestorePhaseGrowing, oldAfter: "prod-server-1"},
		{name: "a delete that fails", phase: v1.RestorePhaseGrowing, old: []string{"prod-server-1"}, members: gone, deleteErr: errors.New("api 500"),
			phaseAfter: v1.RestorePhaseGrowing, oldAfter: "prod-server-1", calls: "prod-server-1",
			reason: ReasonOldServerNotDeleted, msg: "deleting old server prod-server-1's record: api 500"},
		{name: "a delete that works", phase: v1.RestorePhaseGrowing, old: []string{"prod-server-1"}, members: gone,
			phaseAfter: v1.RestorePhaseGrowing, oldAfter: "prod-server-1", calls: "prod-server-1", deleted: "prod-server-1",
			reason: ReasonRestoring, msg: "0 of 3 servers serve"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := restoreCluster()
			c.Status.Restore = &v1.RestoreStatus{ID: "r1", Phase: tc.phase, OldServers: tc.old}
			r, api, _ := clusterRig(t, c)
			api.deleteErr = tc.deleteErr
			r.restoreOldServers(context.Background(), c, api, nil, tc.members, tc.merr)
			st := c.Status.Restore
			if st.Phase != tc.phaseAfter || strings.Join(st.OldServers, ",") != tc.oldAfter ||
				strings.Join(api.deleted, ",") != tc.calls || strings.Join(st.Deleted, ",") != tc.deleted {
				t.Fatalf("restore %+v, delete calls %v", st, api.deleted)
			}
			cond := meta.FindStatusCondition(c.Status.Conditions, CondRestore)
			switch {
			case tc.reason == "" && cond != nil:
				t.Fatalf("condition set: %+v", cond)
			case tc.reason != "" && (cond == nil || cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.msg)):
				t.Fatalf("condition = %+v, want %s saying %q", cond, tc.reason, tc.msg)
			}
			events := drain(r)
			if wantEvent := tc.deleted != ""; wantEvent != (len(events) == 1) {
				t.Fatalf("events = %q", events)
			}
		})
	}
}
