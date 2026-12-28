package controller

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// A not-drained refusal inside a gossip disagreement does not end the
// disagreement's hold (#1943). The leader checks the drain mark before
// gossip, so that refusal (someone ran `aerolvm uncordon` on the worker)
// says nothing about the views. When the hold read only the current
// EvacuateRefused reason, the next dead answer, 30 seconds after a server
// saw the worker alive, ended the moves and deleted it.
func TestNotDrainedInsideADisagreementKeepsTheHold(t *testing.T) {
	notAlive := &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
	notDrained := &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: cordon the node before evacuating it"}
	alive := aerolapi.Node{Alive: true, SandboxesOwned: 2}
	dead := aerolapi.Node{SandboxesOwned: 2}

	c := bootstrapped(testCluster())
	n := node("prod-general-hold2", v1.RoleWorker, "general", "z-a")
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
	pass := func(at time.Time, e *aerolapi.Error, answer aerolapi.Node) *v1.AerolNode {
		t.Helper()
		g.now = at
		refusal.Store(e)
		g.api.mu.Lock()
		g.api.nodes[n.Name] = answer
		g.api.mu.Unlock()
		g.reconcile(n.Name)
		return g.node(n.Name)
	}
	held := func(got *v1.AerolNode, at time.Time, wantReason string) {
		t.Helper()
		if got == nil || deleted() != 0 || got.Status.State == v1.StateRemoved {
			t.Fatalf("%s past the deadline: the moves ended while the hold runs, deleted %d", at.Sub(deadline), deleted())
		}
		if cond := meta.FindStatusCondition(got.Status.Conditions, CondEvacuateRefused); cond == nil || cond.Reason != wantReason {
			t.Fatalf("%s past the deadline: EvacuateRefused %+v, want reason %s", at.Sub(deadline), cond, wantReason)
		}
	}

	// 30 minutes past the deadline the views disagree: the hold starts.
	began := deadline.Add(30 * time.Minute)
	got := pass(began, notAlive, alive)
	held(got, began, refusedViewsDisagreePastDeadline)
	if v := meta.FindStatusCondition(got.Status.Conditions, CondViewsDisagreed); v == nil || !v.LastTransitionTime.Time.Equal(began) {
		t.Fatalf("%s: %+v, want its start %s", CondViewsDisagreed, v, began)
	}

	// Someone uncordons the worker: the next refusal is not drained.
	uncordoned := began.Add(15 * time.Second)
	got = pass(uncordoned, notDrained, alive)
	held(got, uncordoned, refusedNotDrainedPastDeadline)
	if meta.FindStatusCondition(got.Status.Conditions, CondViewsDisagreed) == nil {
		t.Fatalf("the not-drained refusal dropped %s", CondViewsDisagreed)
	}

	// The next answer has the worker dead, 30 seconds after a server saw it
	// alive. Still the same disagreement: held.
	again := began.Add(30 * time.Second)
	held(pass(again, notAlive, dead), again, refusedViewsDisagreePastDeadline)

	// The disagreement came back after another reason, so it starts again
	// there, and the hold runs lostFailoverBound from it.
	last := again.Add(lostFailoverBound - time.Second)
	held(pass(last, notAlive, dead), last, refusedViewsDisagreePastDeadline)

	got = pass(again.Add(lostFailoverBound), notAlive, dead)
	if got == nil || deleted() != 1 || got.Status.State != v1.StateRemoved || got.Status.Decommission.Remaining != 2 {
		t.Fatalf("at the bound from the disagreement's start: deleted %d, AerolNode %+v", deleted(), got)
	}
	for _, cond := range []string{CondEvacuateRefused, CondViewsDisagreed} {
		if meta.FindStatusCondition(got.Status.Conditions, cond) != nil {
			t.Fatalf("%s outlived the moves", cond)
		}
	}
}

// viewsDisagreed reads the disagreement's start from CondViewsDisagreed,
// whatever the current EvacuateRefused reason is. A decommission an
// operator from before #1943 began has the start only on EvacuateRefused,
// while that reason is a disagreement: it keeps that hold.
func TestViewsDisagreedReadsTheKeptStart(t *testing.T) {
	deadline := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	began := deadline.Add(30 * time.Minute)
	refused := func(reason string) metav1.Condition {
		return metav1.Condition{Type: CondEvacuateRefused, Status: metav1.ConditionTrue, Reason: reason, LastTransitionTime: metav1.NewTime(began)}
	}
	disagreed := metav1.Condition{Type: CondViewsDisagreed, Status: metav1.ConditionTrue, Reason: "ServerSawItAlive", LastTransitionTime: metav1.NewTime(began)}
	for _, tc := range []struct {
		name  string
		conds []metav1.Condition
		at    time.Duration // from began
		want  bool
	}{
		{name: "no refusal", at: time.Minute},
		{name: "a not-drained refusal alone", conds: []metav1.Condition{refused(refusedNotDrainedPastDeadline)}, at: time.Minute},
		{name: "a not-drained refusal after a disagreement", conds: []metav1.Condition{refused(refusedNotDrainedPastDeadline), disagreed}, at: time.Minute, want: true},
		{name: "a not-alive refusal after a disagreement", conds: []metav1.Condition{refused(refusedNotAlive), disagreed}, at: time.Minute, want: true},
		{name: "the kept start, at its bound", conds: []metav1.Condition{refused(refusedNotDrainedPastDeadline), disagreed}, at: lostFailoverBound},
		{name: "an older operator's disagreement", conds: []metav1.Condition{refused(refusedViewsDisagreePastDeadline)}, at: time.Minute, want: true},
		{name: "an older operator's disagreement, at its bound", conds: []metav1.Condition{refused(refusedViewsDisagreePastDeadline)}, at: lostFailoverBound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &v1.AerolNode{Status: v1.AerolNodeStatus{Conditions: tc.conds}}
			d := &v1.DecommissionStatus{Deadline: metav1.NewTime(deadline)}
			if got := (&NodeReconciler{}).viewsDisagreed(n, d, began.Add(tc.at)); got != tc.want {
				t.Fatalf("viewsDisagreed = %v, want %v", got, tc.want)
			}
		})
	}
}
