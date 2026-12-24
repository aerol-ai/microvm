package controller

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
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
// minutes, so the wait ends inside the decommission's own 14-minute cap.
// Everywhere it ends by the deadline plus auditExportWait at the latest;
// elsewhere it gets its full bound.
func TestAuditExportWaitFitsTheEKSEvictionWindow(t *testing.T) {
	start := time.Unix(2_000_000_000, 0)
	d := &v1.DecommissionStatus{StartedAt: metav1.NewTime(start), Deadline: metav1.NewTime(start.Add(defaultDecomDeadline))}
	eks := &v1.WorkerPoolSpec{Provisioner: "eks-managed"}
	eksD := &v1.DecommissionStatus{StartedAt: metav1.NewTime(start), Deadline: metav1.NewTime(start.Add(eksManagedDecomCap))}
	for _, tc := range []struct {
		name string
		pool *v1.WorkerPoolSpec
		d    *v1.DecommissionStatus
		now  time.Time
		want time.Time
	}{
		{"no pool: the full bound", nil, d, start.Add(time.Minute), start.Add(time.Minute + auditExportWait)},
		{"karpenter: the full bound", &v1.WorkerPoolSpec{Provisioner: "karpenter"}, d, start.Add(13 * time.Minute), start.Add(13*time.Minute + auditExportWait)},
		{"moves ended 6 minutes after the deadline: the full wait", nil, d, start.Add(defaultDecomDeadline + 6*time.Minute), start.Add(defaultDecomDeadline + 11*time.Minute)},
		{"the last pass ran its whole evacuateRunTimeout past the deadline: the full wait", nil, d, start.Add(defaultDecomDeadline + evacuateRunTimeout), start.Add(defaultDecomDeadline + evacuateRunTimeout + auditExportWait)},
		{"long past the deadline (an old CRD and an operator restart): capped", nil, d, start.Add(2 * defaultDecomDeadline), start.Add(defaultDecomDeadline + evacuateRunTimeout + auditExportWait)},
		{"eks-managed, room left: the full bound", eks, eksD, start.Add(time.Minute), start.Add(time.Minute + auditExportWait)},
		{"eks-managed, near the cap: ends at the cap", eks, eksD, start.Add(12 * time.Minute), start.Add(eksManagedDecomCap)},
		{"eks-managed, past the cap: no wait", eks, eksD, start.Add(15 * time.Minute), start.Add(eksManagedDecomCap)},
	} {
		if got := auditExportWaitEnd(tc.pool, tc.d, tc.now); !got.Equal(tc.want) {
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

// An AerolNode CRD from before auditExportWaitUntil (upgradeCRDs off, the
// CRDs not applied by hand) drops the field on every status write. The wait
// must still end, and must not start the moves over at each reconcile. Each
// case clears the field between reconciles, 30 seconds apart, with the
// export behind for good.
func TestDecommissionAuditExportWaitEndsWhenTheCRDDropsTheField(t *testing.T) {
	for _, tc := range []struct {
		name string
		// restart starts each reconcile with a fresh operator process: its
		// own note of the wait is gone too.
		restart bool
	}{
		{name: "the same operator: its own note keeps the wait"},
		{name: "an operator restart at every reconcile: the deadline bounds it", restart: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := node("prod-general-prune", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
			decommissioning(t, g, n.Name)
			g.api.mu.Lock()
			g.api.auditExport = map[string]aerolapi.AuditExport{n.Name: {Configured: true, LagBytes: 10}}
			g.api.mu.Unlock()
			passes := 0
			g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
				passes++
				return aerolapi.EvacuateResult{Done: true}, nil
			}
			cordons := len(g.api.cordoned)
			start := g.now
			deadline := g.node(n.Name).Status.Decommission.Deadline.Time
			for i := 0; len(g.api.deleted) == 0; i++ {
				if i == 200 {
					t.Fatalf("still waiting after %s: %d evacuate passes, %d cordons", g.now.Sub(start), passes, len(g.api.cordoned)-cordons)
				}
				if tc.restart {
					g.r.evacOnce, g.r.evacs = sync.Once{}, nil
					g.r.auditWaitOnce, g.r.waits = sync.Once{}, nil
				}
				g.reconcile(n.Name)
				cur := g.node(n.Name)
				cur.Status.Decommission.AuditExportWaitUntil = metav1.Time{}
				if err := g.cl.Status().Update(context.Background(), cur); err != nil {
					t.Fatal(err)
				}
				g.now = g.now.Add(30 * time.Second)
			}
			took := g.now.Sub(start)
			if tc.restart {
				if bound := deadline.Add(evacuateRunTimeout + auditExportWait + time.Minute); g.now.After(bound) {
					t.Fatalf("node deleted at %s, past the deadline plus the wait (%s)", g.now, bound)
				}
				return
			}
			if took > auditExportWait+time.Minute || passes != 1 || len(g.api.cordoned) != cordons+1 {
				t.Fatalf("took %s, %d evacuate passes, %d more cordons: want one pass, one cordon, within %s", took, passes, len(g.api.cordoned)-cordons, auditExportWait)
			}
		})
	}
}

// Once the wait gave up, a node delete that keeps failing retries every 15
// seconds: the Warning Event goes out once, not at each retry.
func TestAuditExportBehindIsWrittenOnce(t *testing.T) {
	n := node("prod-general-once", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
	decommissioning(t, g, n.Name)
	g.api.mu.Lock()
	g.api.auditExport = map[string]aerolapi.AuditExport{n.Name: {Configured: true, LagBytes: 7}}
	g.api.deleteErr = errors.New("leader moving")
	g.api.mu.Unlock()
	g.reconcile(n.Name) // the moves end; the wait starts
	g.now = g.now.Add(auditExportWait)
	for range 4 {
		g.reconcile(n.Name)
		g.now = g.now.Add(15 * time.Second)
	}
	if len(g.api.deleted) != 4 {
		t.Fatalf("node delete tried %d times, want 4", len(g.api.deleted))
	}
	events, reads := 0, g.api.auditExportReads
	for _, e := range drained(g) {
		if strings.Contains(e, "AuditExportBehind") {
			events++
		}
	}
	if events != 1 {
		t.Fatalf("%d AuditExportBehind events, want 1", events)
	}
	g.reconcile(n.Name)
	if g.api.auditExportReads != reads {
		t.Fatal("read the export status again after the wait gave up")
	}
	g.api.mu.Lock()
	g.api.deleteErr = nil
	g.api.mu.Unlock()
	g.reconcile(n.Name)
	if g.pod(testWorkerNS, n.Name) != nil || g.node(n.Name).Status.State != v1.StateRemoved {
		t.Fatal("the decommission did not end once the delete worked")
	}
	if _, ok := g.r.auditWaits().get(evacKey(g.node(n.Name))); ok {
		t.Fatal("the operator kept its note of a finished wait")
	}
}

// drained is every event the rig's recorder holds now.
func drained(g *nodeRig) []string {
	var out []string
	events := g.r.Recorder.(*record.FakeRecorder).Events
	for {
		select {
		case e := <-events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// The operator's notes of its waits: a wait this process did not start (the
// status kept it across a restart) still gets its single event, and a note
// whose AerolNode went away mid-wait is dropped later rather than kept.
func TestAuditWaitNotes(t *testing.T) {
	a := (&NodeReconciler{}).auditWaits()
	// The operator's clock, as in the tests' rig: far from the wall clock,
	// so a prune that read the wall clock would keep or drop the wrong notes.
	now := time.Unix(2_000_000_000, 0)
	until := now.Add(time.Minute)
	a.warn("restarted/uid", until)
	if w, ok := a.get("restarted/uid"); !ok || !w.warned || !w.until.Equal(until) {
		t.Fatalf("a wait from before a restart: %+v %v", w, ok)
	}
	a.set("gone/uid", now.Add(-evacuateKeep-time.Minute), now)
	if _, ok := a.get("gone/uid"); !ok {
		t.Fatal("a note was dropped as it was set")
	}
	a.set("live/uid", until, now)
	if _, ok := a.get("gone/uid"); ok {
		t.Fatal("a note long past its end was kept")
	}
	if _, ok := a.get("live/uid"); !ok {
		t.Fatal("a live note was dropped")
	}
	a.forget("live/uid")
	if a.warned("live/uid") {
		t.Fatal("a forgotten note still reads as warned")
	}
}

// A last evacuate pass that ends well after the deadline still gets the
// whole wait: the bound for an old CRD is past one full pass after the
// deadline.
func TestALatePassStillGetsTheWholeWait(t *testing.T) {
	n := node("prod-general-late", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
	decommissioning(t, g, n.Name)
	g.api.mu.Lock()
	g.api.auditExport = map[string]aerolapi.AuditExport{n.Name: {Configured: true, LagBytes: 3}}
	g.api.mu.Unlock()
	deadline := g.node(n.Name).Status.Decommission.Deadline.Time
	g.now = deadline.Add(6 * time.Minute)
	g.reconcile(n.Name)
	d := g.node(n.Name).Status.Decommission
	if got := d.AuditExportWaitUntil.Sub(g.now); got != auditExportWait {
		t.Fatalf("a pass that ended 6m after the deadline waits %s, want %s", got, auditExportWait)
	}
	if len(g.api.deleted) != 0 || g.pod(testWorkerNS, n.Name) == nil {
		t.Fatal("did not wait")
	}
}

// A refused evacuate whose node read fails (a server that cannot be reached,
// a leader change) never ends a decommission, deadline or not: a failed read
// is no answer. It changes nothing a person reads either; the next pass
// tries again.
func TestDecommissionWaitsWhenARefusedWorkerCannotBeRead(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-nnnnn", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	decommissioning(t, g, n.Name)
	g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
	}
	g.api.mu.Lock()
	g.api.nodeErr = &aerolapi.Error{Status: http.StatusServiceUnavailable, Reason: "cluster: not leader"}
	g.api.mu.Unlock()
	g.now = g.now.Add(defaultDecomDeadline)
	for range 2 {
		g.reconcile(n.Name)
	}
	got := g.node(n.Name)
	if len(g.api.deleted) != 0 || g.pod(testWorkerNS, n.Name) == nil || got == nil || got.Status.State == v1.StateRemoved {
		t.Fatalf("a failed read ended the decommission: deleted %v, pod kept %v", g.api.deleted, g.pod(testWorkerNS, n.Name) != nil)
	}
	if meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused) != nil {
		t.Fatal("a failed read set a reason it does not know")
	}
}

// The node read's 503 (#1990: a server that does not know the node and
// could not check it with the leader) is no answer, for a worker the
// operator never saw join too. A 404 there ends the moves at once, and the
// pod goes with whatever the worker owns: so a 503 keeps the drain window,
// and after the leader refuses the evacuate as not alive it does not end
// the moves. Only the 404 that follows, the leader's own "unknown", does.
func TestDecommissionOfAnUnseenWorkerWaitsOnA503(t *testing.T) {
	c := bootstrapped(testCluster())
	window := metav1.Duration{Duration: time.Minute}
	c.Spec.WorkerPools[0].Decommission = v1.DecommissionSpec{DrainWindow: &window}
	n := node("prod-general-uuuuu", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.api.evacuateLikeTheServer()
	g.reconcile(n.Name)
	got := g.node(n.Name)
	got.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
	if err := g.cl.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	g.running(g.pod(testWorkerNS, n.Name), "m1", false)
	g.api.mu.Lock()
	g.api.nodeErr = &aerolapi.Error{Status: http.StatusServiceUnavailable, Reason: "this server does not see the node yet, or could not check it with the cluster leader; retry shortly"}
	g.api.mu.Unlock()
	held := func(when, state string) {
		t.Helper()
		got := g.node(n.Name)
		if len(g.api.deleted) != 0 || g.pod(testWorkerNS, n.Name) == nil || got.Status.State != state || !got.Status.LastUpdated.IsZero() {
			t.Fatalf("%s: deleted %v, pod kept %v, state %s (%s)", when, g.api.deleted, g.pod(testWorkerNS, n.Name) != nil, got.Status.State, got.Status.Reason)
		}
	}
	g.reconcile(n.Name)
	held("in the drain window", v1.StateDraining)
	g.now = g.now.Add(2 * time.Minute)
	for range 2 {
		g.reconcile(n.Name)
	}
	held("after a refused evacuate", v1.StateDecommissioning)

	g.api.mu.Lock()
	g.api.nodeErr = nil
	g.api.mu.Unlock()
	g.reconcile(n.Name)
	if got := g.node(n.Name); got.Status.State != v1.StateRemoved || g.pod(testWorkerNS, n.Name) != nil {
		t.Fatalf("the 404 that followed: state %s (%s), pod kept %v", got.Status.State, got.Status.Reason, g.pod(testWorkerNS, n.Name) != nil)
	}
}

// A decommissioning worker whose pod goes while the leader refuses its
// evacuate is lost(): the dead-owner failover has it. The refusal's
// condition goes with it; lost() says what it waits for now (#1887 review).
func TestDecommissionOfARefusedWorkerWhosePodWent(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-ppppp", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	decommissioning(t, g, n.Name)
	g.api.mu.Lock()
	g.api.nodes[n.Name] = aerolapi.Node{SandboxesOwned: 2}
	g.api.mu.Unlock()
	g.api.evacuateLikeTheServer()
	g.reconcile(n.Name)
	if cond := meta.FindStatusCondition(g.node(n.Name).Status.Conditions, CondEvacuateRefused); cond == nil || cond.Reason != refusedNotAlive {
		t.Fatalf("condition %+v, want reason %s", cond, refusedNotAlive)
	}
	if err := g.cl.Delete(context.Background(), g.pod(testWorkerNS, n.Name)); err != nil {
		t.Fatal(err)
	}
	g.reconcile(n.Name)
	got := g.node(n.Name)
	if got == nil || got.Status.State != v1.StateDead || len(g.api.deleted) != 0 {
		t.Fatalf("after the pod went: deleted %v, AerolNode %+v", g.api.deleted, got)
	}
	if meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused) != nil || meta.FindStatusCondition(got.Status.Conditions, CondAwaitingFailover) == nil {
		t.Fatalf("conditions %+v, want only %s", got.Status.Conditions, CondAwaitingFailover)
	}
}

// A worker deleted from the cluster (`aerolvm delete node`) while its
// decommission waits on a refused evacuate. The delete wrote its deny
// record and handed what it owned to the rest of the cluster, and its key
// is a tombstone: it can never come back, and nothing is left for the
// decommission to move. Live, EKS, run fu2 (2026-12-18): two such workers
// waited for their 45-minute deadline as "it may come back", until their
// pods were deleted by hand. Now a server's 404 with the node_deleted code
// ends the moves at once, whatever the wait was; a server from before the
// code answers a plain 404, which still waits for the deadline.
func TestDecommissionOfAWorkerTheClusterDeleted(t *testing.T) {
	for _, tc := range []struct {
		name string
		// before is the node read while the wait runs, before the delete;
		// waiting is the EvacuateRefused reason that wait shows.
		before  aerolapi.Node
		waiting string
		// oldServer: the server that answers after the delete is from
		// before the code, so the delete reads as a plain 404.
		oldServer bool
	}{
		{name: "dead, owning nothing (live run fu2)", waiting: refusedNotAlive},
		{name: "dead, owning sandboxes", before: aerolapi.Node{SandboxesOwned: 2}, waiting: refusedNotAlive},
		{name: "a server saw it alive with sandboxes", before: aerolapi.Node{Alive: true, SandboxesOwned: 2}, waiting: refusedViewsDisagree},
		{name: "a server from before the code still waits", waiting: refusedNotAlive, oldServer: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			n := node("prod-general-qqqqq", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, c, n, machine("m1"))
			decommissioning(t, g, n.Name)
			g.api.mu.Lock()
			g.api.nodes[n.Name] = tc.before
			g.api.mu.Unlock()
			// The leader refuses a node its gossip does not see alive, and a
			// deleted node is never alive to it.
			g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
				return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
			}
			deleted := func() int {
				g.api.mu.Lock()
				defer g.api.mu.Unlock()
				return len(g.api.deleted)
			}
			g.reconcile(n.Name)
			if cond := meta.FindStatusCondition(g.node(n.Name).Status.Conditions, CondEvacuateRefused); cond == nil || cond.Reason != tc.waiting {
				t.Fatalf("before the delete: condition %+v, want reason %s", cond, tc.waiting)
			}
			// `aerolvm delete node`: gossip and the FSM drop it.
			g.api.mu.Lock()
			delete(g.api.nodes, n.Name)
			if !tc.oldServer {
				g.api.denied = map[string]bool{n.Name: true}
			}
			g.api.mu.Unlock()
			g.now = g.now.Add(15 * time.Second)
			g.reconcile(n.Name)
			got := g.node(n.Name)
			if !g.now.Before(got.Status.Decommission.Deadline.Time) {
				t.Fatal("the test ran past the deadline")
			}
			if tc.oldServer {
				if deleted() != 0 || g.pod(testWorkerNS, n.Name) == nil || got.Status.State == v1.StateRemoved {
					t.Fatalf("a plain 404 ended the moves before the deadline: deleted %d, state %s", deleted(), got.Status.State)
				}
				if cond := meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused); cond == nil || !strings.Contains(cond.Message, "it may come back") {
					t.Fatalf("condition %+v, want today's wait", cond)
				}
				return
			}
			if g.pod(testWorkerNS, n.Name) != nil || got.Status.State != v1.StateRemoved {
				t.Fatalf("pod kept %v, state %s (%s): the decommission still waits on a deleted worker", g.pod(testWorkerNS, n.Name) != nil, got.Status.State, got.Status.Reason)
			}
			if deleted() != 1 || !g.api.deleteForced[0] {
				t.Fatalf("node deletes %v (forced %v), want one", g.api.deleted, g.api.deleteForced)
			}
			if d := got.Status.Decommission; !d.NodeDeleted || d.Remaining != 0 {
				t.Fatalf("decommission %+v, want the node deleted with nothing left on it", d)
			}
			if meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused) != nil {
				t.Fatal("the condition outlived the wait")
			}
		})
	}
}

// Each cordon is a Raft entry. After the drain window a decommission
// cordoned the node again before every evacuate pass, so a worker the
// leader refuses as not alive, passed every 15 s until its deadline, wrote
// one each time for nothing (live, EKS, run fu2: 40 in 7 minutes for one
// worker). The leader checks the drain mark before gossip, so a refusal as
// not alive shows the mark stood, and the next pass does not cordon again.
// A refusal as not drained (someone uncordoned it) has the next pass
// cordon again, as every other answer does.
func TestDecommissionWaitDoesNotCordonAgain(t *testing.T) {
	notAlive := &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
	notDrained := &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: cordon the node before evacuating it"}
	for _, tc := range []struct {
		name string
		// read is the node read while it waits; refusals are the leader's
		// answers to the passes in turn, and cordons the cordons each pass
		// wrote before its evacuate.
		read     aerolapi.Node
		refusals []error
		cordons  []int
	}{
		{name: "dead: refused as not alive", read: aerolapi.Node{SandboxesOwned: 2}, refusals: []error{notAlive, notAlive, notAlive, notAlive}, cordons: []int{1, 0, 0, 0}},
		{name: "gossip views disagree", read: aerolapi.Node{Alive: true, SandboxesOwned: 2}, refusals: []error{notAlive, notAlive, notAlive}, cordons: []int{1, 0, 0}},
		{name: "uncordoned by hand while it waits", read: aerolapi.Node{Alive: true, SandboxesOwned: 2}, refusals: []error{notAlive, notDrained, notDrained}, cordons: []int{1, 0, 1}},
		{name: "refused as not drained", read: aerolapi.Node{Alive: true, SandboxesOwned: 2}, refusals: []error{notDrained, notDrained, notDrained}, cordons: []int{1, 1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			n := node("prod-general-cccce", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, c, n, machine("m1"))
			decommissioning(t, g, n.Name)
			g.api.mu.Lock()
			g.api.nodes[n.Name] = tc.read
			g.api.mu.Unlock()
			for i, refusal := range tc.refusals {
				g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
					return aerolapi.EvacuateResult{}, refusal
				}
				g.api.mu.Lock()
				before := len(g.api.cordoned)
				g.api.mu.Unlock()
				g.reconcile(n.Name)
				g.api.mu.Lock()
				got := len(g.api.cordoned) - before
				g.api.mu.Unlock()
				if got != tc.cordons[i] {
					t.Fatalf("pass %d (refused: %v): %d cordons, want %d", i+1, refusal, got, tc.cordons[i])
				}
				if s := g.node(n.Name).Status.State; s != v1.StateDecommissioning {
					t.Fatalf("pass %d: state %s, want the decommission waiting", i+1, s)
				}
				g.now = g.now.Add(15 * time.Second)
			}
		})
	}
}

// A decommission that ends through lost() (its pod went while the leader
// refused it as not alive) takes its drain note with it: no pass follows.
func TestDecommissionEndingInLostDropsItsDrainNote(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-cccc7", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	decommissioning(t, g, n.Name)
	g.api.mu.Lock()
	g.api.nodes[n.Name] = aerolapi.Node{SandboxesOwned: 2}
	g.api.mu.Unlock()
	g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
	}
	g.reconcile(n.Name)
	key := evacKey(g.node(n.Name))
	if !g.r.evacuations().drainSeen(key) {
		t.Fatal("no drain note after a refusal as not alive")
	}
	// Its pod goes, and the failover has moved what it owned.
	if err := g.cl.Delete(context.Background(), g.pod(testWorkerNS, n.Name)); err != nil {
		t.Fatal(err)
	}
	g.api.mu.Lock()
	g.api.nodes[n.Name] = aerolapi.Node{}
	g.api.mu.Unlock()
	g.now = g.now.Add(15 * time.Second)
	g.reconcile(n.Name)
	if got := g.node(n.Name); got != nil && got.Status.State != v1.StateRemoved {
		t.Fatalf("state %s (%s), want removed through lost()", got.Status.State, got.Status.Reason)
	}
	if g.r.evacuations().drainSeen(key) {
		t.Fatal("the drain note outlived the decommission")
	}
}

// What a decommission reports as left on a worker the cluster answers 404
// for, which carries no count (#1880): the last owned count it read in this
// decommission, else the running count the worker last reported.
func TestLastOwned(t *testing.T) {
	n := &v1.AerolNode{Status: v1.AerolNodeStatus{Sandboxes: 5}}
	for _, tc := range []struct {
		name string
		d    v1.DecommissionStatus
		want int
	}{
		{name: "no read in this decommission: the running count", want: 5},
		{name: "the drain window's or a pass's owned count", d: v1.DecommissionStatus{Remaining: 3}, want: 3},
		{name: "a pass moved what it owned", d: v1.DecommissionStatus{Moved: 2}, want: 0},
	} {
		if got := lastOwned(n, &tc.d); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

// A worker that owns nothing yet, with creates on their way to it, is not
// taken for an empty one. Live run fu1 (EKS, 2026-12-18): the scaler
// removed three new workers seconds after they served, with "0 moved",
// while creates were reserved on them, and five creates got a 502. The
// drain window holds while a create is on its way, as for a sandbox the
// worker owns, and a pass the leader does not call Done because of a
// create keeps the pod too.
func TestDecommissionWaitsForCreatesOnTheirWay(t *testing.T) {
	n := node("prod-general-iiiii", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, bootstrapped(testCluster()), n, machine("m1"))
	g.reconcile(n.Name)
	g.running(g.pod(testWorkerNS, n.Name), "m1", true)
	set := func(node aerolapi.Node) {
		g.api.mu.Lock()
		g.api.nodes[n.Name] = node
		g.api.mu.Unlock()
	}
	set(aerolapi.Node{Alive: true})
	g.reconcile(n.Name)
	if got := g.node(n.Name); got.Status.State != v1.StateServing {
		t.Fatalf("not serving: %s (%s)", got.Status.State, got.Status.Reason)
	}
	passes := 0
	g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		passes++
		if passes == 1 {
			// Admitted before the cordon, applied after the drain
			// window's read: the leader's pass still counts it.
			return aerolapi.EvacuateResult{CreatesInFlight: 1}, nil
		}
		return aerolapi.EvacuateResult{Done: true}, nil
	}
	kept := func(step string) {
		t.Helper()
		if g.pod(testWorkerNS, n.Name) == nil || len(g.api.deleted) != 0 {
			t.Fatalf("%s: removed under creates on their way (deleted %v)", step, g.api.deleted)
		}
	}

	// The scaler picks it: it owns nothing, but two creates are on their way.
	set(aerolapi.Node{Alive: true, CreatesInFlight: 2})
	cur := g.node(n.Name)
	cur.Annotations = map[string]string{v1.AnnotationDecommission: "true"}
	if err := g.cl.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	res := g.reconcile(n.Name)
	kept("creates on their way")
	if got := g.node(n.Name); got.Status.State != v1.StateDraining || !strings.Contains(got.Status.Reason, "2 creates on their way") || passes != 0 {
		t.Fatalf("state %s (%s), %d passes: want draining, no pass yet", got.Status.State, got.Status.Reason, passes)
	}
	if res.RequeueAfter != createsInFlightPoll {
		t.Fatalf("requeue %s, want %s", res.RequeueAfter, createsInFlightPoll)
	}
	g.api.mu.Lock()
	cordons := len(g.api.cordoned)
	g.api.mu.Unlock()
	if cordons != 1 {
		t.Fatalf("%d cordons, want the one that started the window", cordons)
	}

	// Looked at again 5 s later: it reads as cordoned now, so it is not
	// cordoned again (each cordon is a Raft entry), and it still waits.
	set(aerolapi.Node{Alive: true, Drained: true, CreatesInFlight: 1})
	g.now = g.now.Add(createsInFlightPoll)
	g.reconcile(n.Name)
	kept("a create still on its way")
	g.api.mu.Lock()
	cordons = len(g.api.cordoned)
	g.api.mu.Unlock()
	if got := g.node(n.Name); cordons != 1 || passes != 0 || got.Status.State != v1.StateDraining || !strings.Contains(got.Status.Reason, "1 create on its way to it") {
		t.Fatalf("second look: %d cordons, %d passes, %s (%s); want no new cordon, still draining", cordons, passes, got.Status.State, got.Status.Reason)
	}

	// Both failed: it is empty again, and the moves start at once. The
	// leader still counts one create in its pass.
	set(aerolapi.Node{Alive: true, Drained: true})
	g.now = g.now.Add(createsInFlightPoll)
	g.reconcile(n.Name)
	kept("a pass with a create on its way")
	if got := g.node(n.Name); passes != 1 || got.Status.State != v1.StateDecommissioning || !strings.Contains(got.Status.Reason, "1 create on its way to it; it leaves once none is left") {
		t.Fatalf("after pass %d: %s (%s)", passes, got.Status.State, got.Status.Reason)
	}

	// The next pass is Done: it leaves.
	g.now = g.now.Add(10 * time.Second)
	g.reconcile(n.Name)
	if got := g.node(n.Name); passes != 2 || g.pod(testWorkerNS, n.Name) != nil || len(g.api.deleted) != 1 || got.Status.State != v1.StateRemoved {
		t.Fatalf("after the creates finished: %d passes, deleted %v, state %s", passes, g.api.deleted, got.Status.State)
	}
}

// A gossip disagreement's hold (viewsDisagreed) runs lostFailoverBound from
// the refusal that began this disagreement, when that came after the
// deadline. The EvacuateRefused condition stays True across reason
// changes, so its LastTransitionTime was the first refusal of any kind. A
// disagreement that began more than lostFailoverBound past the deadline,
// after an earlier refusal, got no hold at all: the next answer that had
// the worker dead ended the moves, while a server had seen it alive moments
// before (#1889). Each case runs its earlier passes, then a new
// disagreement 30 minutes past the deadline, then dead answers. The moves
// must end only lostFailoverBound after the new disagreement began, as read
// on the clock of the pass that ends them.
func TestDisagreementHoldStartsAtItsOwnRefusal(t *testing.T) {
	notAlive := &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
	notDrained := &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: cordon the node before evacuating it"}
	alive := aerolapi.Node{Alive: true, SandboxesOwned: 2}
	dead := aerolapi.Node{SandboxesOwned: 2}
	// answer is one evacuate pass, at its time from the deadline: the
	// leader's refusal (nil: the pass answers), the node read, and the
	// EvacuateRefused reason it leaves ("": none).
	type answer struct {
		at      time.Duration
		refusal *aerolapi.Error
		node    aerolapi.Node
		reason  string
	}
	notDrainedPastDeadline := []answer{
		{at: -time.Minute, refusal: notDrained, node: alive, reason: refusedNotDrained},
		{at: time.Minute, refusal: notDrained, node: alive, reason: refusedNotDrainedPastDeadline},
	}
	for _, tc := range []struct {
		name   string
		before []answer
		// restart starts each pass after the new disagreement began with a
		// fresh operator process (as on another machine): only status is
		// left.
		restart bool
		// after are the dead answers once the disagreement began, each at
		// its time from the start as that pass's clock reads it: all but
		// the last are held, the last ends the moves. Nil: on a correct
		// clock, ending lostFailoverBound after the start.
		after []time.Duration
	}{
		{name: "a not-drained wait past the deadline (#1889)", before: notDrainedPastDeadline},
		// The leader checks the drain mark before gossip, so a not-drained
		// refusal (someone uncordoned it) says nothing about the views.
		{name: "an earlier disagreement, then a not-drained refusal", before: []answer{
			{at: -time.Minute, refusal: notAlive, node: alive, reason: refusedViewsDisagree},
			{at: time.Minute, refusal: notAlive, node: dead, reason: refusedViewsDisagreePastDeadline},
			{at: 2 * time.Minute, refusal: notDrained, node: alive, reason: refusedNotDrainedPastDeadline},
		}},
		{name: "an earlier disagreement, then a pass answers", before: []answer{
			{at: -time.Minute, refusal: notAlive, node: alive, reason: refusedViewsDisagree},
			{at: 2 * time.Minute, node: alive},
		}},
		// A slow clock keeps the start a correct one wrote. Rewritten to
		// its own now, the start was 4 minutes early, and back on a
		// correct clock the moves ended 6 minutes in (#1939 review).
		{name: "a restart onto a clock 4 minutes behind, then back: the start stays", before: notDrainedPastDeadline, restart: true,
			after: []time.Duration{-4 * time.Minute, 2 * time.Minute, 6 * time.Minute, lostFailoverBound - time.Second, lostFailoverBound}},
		// A start more than lostFailoverBound ahead becomes the first
		// pass's now: the hold is not stretched by the whole skew.
		{name: "a clock 15 minutes behind: held lostFailoverBound from its first pass", before: notDrainedPastDeadline,
			after: []time.Duration{-15 * time.Minute, -14 * time.Minute, -5*time.Minute - time.Second, -5 * time.Minute}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			n := node("prod-general-hold1", v1.RoleWorker, "general", "z-a")
			g := newNodeRig(t, c, n, machine("m1"))
			decommissioning(t, g, n.Name)
			var refusal atomic.Pointer[aerolapi.Error]
			g.api.evacuate = func(string, aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
				if e := refusal.Load(); e != nil {
					return aerolapi.EvacuateResult{}, e
				}
				return aerolapi.EvacuateResult{RemainingMovable: 2}, nil
			}
			deleted := func() int {
				g.api.mu.Lock()
				defer g.api.mu.Unlock()
				return len(g.api.deleted)
			}
			deadline := g.node(n.Name).Status.Decommission.Deadline.Time
			pass := func(at time.Time, a answer) *metav1.Condition {
				t.Helper()
				g.now = at
				refusal.Store(a.refusal)
				g.api.mu.Lock()
				g.api.nodes[n.Name] = a.node
				g.api.mu.Unlock()
				g.reconcile(n.Name)
				got := g.node(n.Name)
				if got == nil || deleted() != 0 || got.Status.State == v1.StateRemoved {
					t.Fatalf("pass %s past the deadline (%+v): the moves ended, deleted %d", at.Sub(deadline), a.node, deleted())
				}
				cond := meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused)
				if (a.reason == "" && cond != nil) || (a.reason != "" && (cond == nil || cond.Reason != a.reason)) {
					t.Fatalf("pass %s past the deadline: condition %+v, want reason %q", at.Sub(deadline), cond, a.reason)
				}
				return cond
			}
			for _, a := range tc.before {
				pass(deadline.Add(a.at), a)
			}
			began := deadline.Add(30 * time.Minute)
			cond := pass(began, answer{refusal: notAlive, node: alive, reason: refusedViewsDisagreePastDeadline})
			if !cond.LastTransitionTime.Time.Equal(began) {
				t.Fatalf("the disagreement's start is %s past the deadline, want its own refusal's, %s", cond.LastTransitionTime.Sub(deadline), began.Sub(deadline))
			}
			after := tc.after
			if after == nil {
				after = []time.Duration{0, time.Minute, lostFailoverBound - time.Second, lostFailoverBound}
			}
			for i, at := range after {
				if tc.restart {
					g.r.evacOnce, g.r.evacs = sync.Once{}, nil
					g.r.auditWaitOnce, g.r.waits = sync.Once{}, nil
				}
				if i < len(after)-1 {
					pass(began.Add(at), answer{refusal: notAlive, node: dead, reason: refusedViewsDisagreePastDeadline})
					continue
				}
				// The hold is over: a dead answer ends the moves, with what
				// the worker still owns left on it.
				g.now = began.Add(at)
				g.reconcile(n.Name)
			}
			got := g.node(n.Name)
			if got == nil || deleted() != 1 || got.Status.State != v1.StateRemoved || got.Status.Decommission.Remaining != 2 {
				t.Fatalf("at %s from the disagreement's start, its hold should be over: deleted %d, AerolNode %+v", after[len(after)-1], deleted(), got)
			}
			if meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused) != nil {
				t.Fatal("the condition outlived the wait")
			}
		})
	}
}
