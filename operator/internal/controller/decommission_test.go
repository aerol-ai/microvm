package controller

import (
	"errors"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// A worker's audit records live on its pod's disk until the export ships
// them. Once the moves are done, the decommission waits for the export to
// catch up before the node leaves and the pod goes, and stops waiting at
// its bound. Each case starts a decommission whose one pass is done, then
// reconciles with the export answering as the case says.
func TestDecommissionWaitsForTheAuditExport(t *testing.T) {
	behind := aerolapi.AuditExport{Configured: true, Backend: "s3", LagBytes: 4096}
	caughtUp := aerolapi.AuditExport{Configured: true, Backend: "s3", CaughtUp: true}
	for _, tc := range []struct {
		name string
		// export is the node's answer; err answers when export is unset
		// (neither: a 404, as a server from before the route answers).
		export *aerolapi.AuditExport
		err    error
		// waits: the first reconcile after the pass keeps the pod.
		waits bool
	}{
		{name: "caught up: no wait", export: &caughtUp},
		{name: "no export configured: the disk is the only copy, no wait", export: &aerolapi.AuditExport{}},
		{name: "a server or worker from before the route (404): no wait"},
		{name: "behind: waits", export: &behind, waits: true},
		{name: "the status cannot be read: waits", err: &aerolapi.Error{Status: 502, Reason: "peer unreachable"}, waits: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := node("prod-general-audit", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
			decommissioning(t, g, n.Name)
			g.api.mu.Lock()
			if tc.export != nil {
				g.api.auditExport = map[string]aerolapi.AuditExport{n.Name: *tc.export}
			}
			g.api.auditExportErr = tc.err
			g.api.mu.Unlock()
			res := g.reconcile(n.Name)
			got := g.node(n.Name)
			if !tc.waits {
				if g.pod(testWorkerNS, n.Name) != nil || len(g.api.deleted) != 1 || got.Status.State != v1.StateRemoved {
					t.Fatalf("pod kept %v, deleted %v, state %s (%s)", g.pod(testWorkerNS, n.Name) != nil, g.api.deleted, got.Status.State, got.Status.Reason)
				}
				return
			}
			if g.pod(testWorkerNS, n.Name) == nil || len(g.api.deleted) != 0 {
				t.Fatalf("did not wait: pod gone or node deleted %v", g.api.deleted)
			}
			if got.Status.State != v1.StateDecommissioning || !strings.Contains(got.Status.Reason, "audit export") {
				t.Fatalf("state %s (%s)", got.Status.State, got.Status.Reason)
			}
			d := got.Status.Decommission
			if d.AuditExportWaitUntil.Sub(g.now) != auditExportWait {
				t.Fatalf("wait until %s, want now + %s", d.AuditExportWaitUntil, auditExportWait)
			}
			if res.RequeueAfter != auditExportPoll {
				t.Fatalf("requeue %s, want %s", res.RequeueAfter, auditExportPoll)
			}
			// While it waits, no second pass and no second cordon.
			cordons := len(g.api.cordoned)
			g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
				t.Error("an evacuate pass ran while only the audit export was left")
				return aerolapi.EvacuateResult{Done: true}, nil
			}
			g.now = g.now.Add(time.Minute)
			g.reconcile(n.Name)
			if len(g.api.deleted) != 0 || len(g.api.cordoned) != cordons {
				t.Fatalf("deleted %v, cordons %d -> %d", g.api.deleted, cordons, len(g.api.cordoned))
			}
			// It catches up: the node leaves and the pod goes.
			g.api.mu.Lock()
			g.api.auditExport = map[string]aerolapi.AuditExport{n.Name: caughtUp}
			g.api.mu.Unlock()
			g.reconcile(n.Name)
			if g.pod(testWorkerNS, n.Name) != nil || len(g.api.deleted) != 1 || g.node(n.Name).Status.State != v1.StateRemoved {
				t.Fatalf("after catching up: deleted %v, state %s", g.api.deleted, g.node(n.Name).Status.State)
			}
		})
	}
}

// A broken export backend must not hold a decommission: past the bound the
// pod goes anyway, with a Warning Event that says how far behind it was.
func TestDecommissionStopsWaitingForABrokenAuditExport(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   aerolapi.AuditExport
		err  error
		want string
	}{
		{name: "still behind", st: aerolapi.AuditExport{Configured: true, LagBytes: 512}, want: "still 512 bytes behind"},
		{name: "unreadable", err: errors.New("boom"), want: "could not be read: boom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := node("prod-general-stuck", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
			decommissioning(t, g, n.Name)
			g.api.mu.Lock()
			if tc.err == nil {
				g.api.auditExport = map[string]aerolapi.AuditExport{n.Name: tc.st}
			}
			g.api.auditExportErr = tc.err
			g.api.mu.Unlock()
			g.reconcile(n.Name)
			if len(g.api.deleted) != 0 {
				t.Fatal("did not wait")
			}
			g.now = g.now.Add(auditExportWait)
			g.reconcile(n.Name)
			if g.pod(testWorkerNS, n.Name) != nil || len(g.api.deleted) != 1 || g.node(n.Name).Status.State != v1.StateRemoved {
				t.Fatalf("still waiting past the bound: deleted %v", g.api.deleted)
			}
			if !recorded(g, "Warning AuditExportBehind", tc.want) {
				t.Fatalf("no Warning event saying %q", tc.want)
			}
		})
	}
}

// On an eks-managed pool the managed node group gives up evicting after 15
// minutes, so the wait ends inside the decommission's own 14-minute cap;
// elsewhere it gets its full bound.
func TestAuditExportWaitFitsTheEKSEvictionWindow(t *testing.T) {
	start := time.Unix(2_000_000_000, 0)
	d := &v1.DecommissionStatus{StartedAt: metav1.NewTime(start)}
	eks := &v1.WorkerPoolSpec{Provisioner: "eks-managed"}
	for _, tc := range []struct {
		name string
		pool *v1.WorkerPoolSpec
		now  time.Time
		want time.Time
	}{
		{"no pool: the full bound", nil, start.Add(time.Minute), start.Add(time.Minute + auditExportWait)},
		{"karpenter: the full bound", &v1.WorkerPoolSpec{Provisioner: "karpenter"}, start.Add(13 * time.Minute), start.Add(13*time.Minute + auditExportWait)},
		{"eks-managed, room left: the full bound", eks, start.Add(time.Minute), start.Add(time.Minute + auditExportWait)},
		{"eks-managed, near the cap: ends at the cap", eks, start.Add(12 * time.Minute), start.Add(eksManagedDecomCap)},
		{"eks-managed, past the cap: no wait", eks, start.Add(15 * time.Minute), start.Add(eksManagedDecomCap)},
	} {
		if got := auditExportWaitEnd(tc.pool, d, tc.now); !got.Equal(tc.want) {
			t.Errorf("%s: wait ends %s, want %s", tc.name, got, tc.want)
		}
	}

	// A decommission past the cap does not wait at all, even when behind.
	c := bootstrapped(testCluster())
	c.Spec.WorkerPools[0].Provisioner = "eks-managed"
	n := node("prod-general-eks02", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	decommissioning(t, g, n.Name)
	g.now = g.now.Add(eksManagedDecomCap)
	g.api.mu.Lock()
	g.api.auditExport = map[string]aerolapi.AuditExport{n.Name: {Configured: true, LagBytes: 1}}
	g.api.mu.Unlock()
	g.reconcile(n.Name)
	if len(g.api.deleted) != 1 || g.pod(testWorkerNS, n.Name) != nil {
		t.Fatalf("waited past the EKS eviction window: deleted %v", g.api.deleted)
	}
}

// recorded reports whether the rig's recorder holds an event starting with
// prefix and containing text.
func recorded(g *nodeRig, prefix, text string) bool {
	events := g.r.Recorder.(*record.FakeRecorder).Events
	for {
		select {
		case e := <-events:
			if strings.HasPrefix(e, prefix) && strings.Contains(e, text) {
				return true
			}
		default:
			return false
		}
	}
}
