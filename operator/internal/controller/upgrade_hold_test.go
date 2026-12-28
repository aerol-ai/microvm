package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// Issue #2385: on Kubernetes a person's `aerolvm upgrade stop` lasted
// until the operator's next pass, which sent its apply again, and the
// leader restaged the stopped rollout. These tests run the upgrade step
// against fakeLeader, which answers as the leader's command table does,
// on both sides of #2356: a v0.8.0 leader that takes start_only and
// retry_of, and a v0.7.14 one that ignores them.

// fakeLeader answers applies and rollbacks on fakeAPI.rollout as the
// leader does (rolloutCommandTable in internal/cluster/rollout_state.go,
// refuseEndedRollout in rollout_start_only.go). v0714 is a leader from
// before start_only: it restages and starts over for every apply.
type fakeLeader struct {
	v0714 bool
	// racing, when set, becomes the rollout just before the next apply
	// is answered: a person's stop between the pass's read and its apply.
	racing *upgradewire.Rollout
	ids    int
}

func (l *fakeLeader) apply(f *fakeAPI, v string, req upgradewire.ApplyRequest) (*upgradewire.Rollout, error) {
	if l.racing != nil {
		f.rollout, l.racing = l.racing, nil
	}
	cur := f.rollout
	guarded := !l.v0714 && (req.StartOnly || req.RetryOf != "")
	conflict := &aerolapi.Error{Status: http.StatusConflict, Code: upgradewire.ErrCodeRolloutConflict, Reason: "another rollout holds the cluster"}
	switch {
	case cur == nil, cur.State == upgradewire.StateFinalized, cur.State == upgradewire.StateRolledBack && cur.TargetVersion != v:
	case cur.State == upgradewire.StateRolledBack:
		if guarded && req.RetryOf != cur.ID {
			return nil, &aerolapi.Error{Status: http.StatusConflict, Code: upgradewire.ErrCodeRolloutEnded, Reason: "rollout " + cur.ID + " rolled back"}
		}
	case cur.TargetVersion != v, cur.Scope != req.Scope, cur.State == upgradewire.StateRollingBack:
		return nil, conflict
	case cur.State == upgradewire.StateStopped, cur.State == upgradewire.StateFailed:
		if guarded {
			return nil, &aerolapi.Error{Status: http.StatusConflict, Code: upgradewire.ErrCodeRolloutEnded, Reason: "rollout " + cur.ID + " is " + cur.State}
		}
		// The restage keeps the id; a failed rollback turns forward.
		cur.State, cur.Direction, cur.Error = upgradewire.StateStaging, upgradewire.DirectionUpgrade, ""
		return cur, nil
	default:
		return cur, nil
	}
	l.ids++
	prev := "v0.7.9"
	if cur != nil {
		prev = rolloutVersion(cur)
		if cur.State == upgradewire.StateFinalized {
			prev = cur.TargetVersion
		}
	}
	f.rollout = &upgradewire.Rollout{ID: fmt.Sprintf("n%d", l.ids), State: upgradewire.StateStaging, Direction: upgradewire.DirectionUpgrade,
		TargetVersion: v, PreviousVersion: prev, Scope: req.Scope}
	return f.rollout, nil
}

func (l *fakeLeader) rollback(f *fakeAPI) error {
	cur := f.rollout
	if cur == nil {
		return &aerolapi.Error{Status: http.StatusConflict, Code: upgradewire.ErrCodeRolloutConflict, Reason: "no rollout"}
	}
	switch cur.State {
	case upgradewire.StateDone, upgradewire.StateFailed, upgradewire.StateStopped, upgradewire.StatePaused:
		cur.State, cur.Direction, cur.Error = upgradewire.StateRollingBack, upgradewire.DirectionRollback, ""
	case upgradewire.StateRollingBack, upgradewire.StateRolledBack:
	default:
		return &aerolapi.Error{Status: http.StatusConflict, Code: upgradewire.ErrCodeRolloutConflict, Reason: "rollout " + cur.ID + " is " + cur.State}
	}
	return nil
}

// leaders are the two leaders an operator of this release meets.
var leaders = []struct {
	name  string
	v0714 bool
}{{"v0.8.0 leader", false}, {"v0.7.14 leader", true}}

// cells are the two cells whose operator starts rollouts, with the scope
// it starts.
var cells = []struct {
	name  string
	cell  func() *v1.AerolCluster
	scope string
}{{"every node", testCluster, upgradewire.ScopeAll}, {"servers only", controlOnlyCluster, upgradewire.ScopeServers}}

// holdRig is a cluster whose nodes all ran v0.7.9 and whose spec.version
// is v0.8.0, the leader, and a clock the test moves.
type holdRig struct {
	t      *testing.T
	r      *ClusterReconciler
	api    *fakeAPI
	cl     client.Client
	c      *v1.AerolCluster
	now    time.Time
	events []string
}

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func newHoldRig(t *testing.T, cell func() *v1.AerolCluster, leader *fakeLeader, ro *upgradewire.Rollout, edits ...func(*v1.AerolCluster)) *holdRig {
	t.Helper()
	c := bootstrapped(cell())
	c.Spec.Version, c.Status.Version = "v0.8.0", "v0.7.9"
	for _, e := range edits {
		e(c)
	}
	r, api, cl := clusterRig(t, c)
	return startHoldRig(t, r, api, cl, leader, ro)
}

func startHoldRig(t *testing.T, r *ClusterReconciler, api *fakeAPI, cl client.Client, leader *fakeLeader, ro *upgradewire.Rollout) *holdRig {
	t.Helper()
	h := &holdRig{t: t, r: r, api: api, cl: cl, now: t0}
	r.Now = func() time.Time { return h.now }
	api.leader = leader
	api.rollout = ro
	h.c = h.read()
	forgetRolloutRetries(prodName)
	t.Cleanup(func() { forgetRolloutRetries(prodName) })
	return h
}

func (h *holdRig) read() *v1.AerolCluster {
	h.t.Helper()
	var c v1.AerolCluster
	if err := h.cl.Get(context.Background(), prodName, &c); err != nil {
		h.t.Fatal(err)
	}
	return &c
}

// pass runs the upgrade step, writes the status as a reconcile does, and
// moves the clock to the next pass (RequeueAfter, 30 seconds). A write
// that conflicts is lost, as it is when the next reconcile starts over.
func (h *holdRig) pass() error {
	h.t.Helper()
	err := h.r.reconcileUpgrade(context.Background(), h.c, h.api, nil)
	if uerr := h.r.Status().Update(context.Background(), h.c); apierrors.IsConflict(uerr) {
		h.c = h.read()
	} else if uerr != nil {
		h.t.Fatalf("status write: %v", uerr)
	}
	if e := drainEvents(h.r.Recorder); e != "" {
		h.events = append(h.events, strings.Split(e, "\n")...)
	}
	h.now = h.now.Add(30 * time.Second)
	return err
}

func (h *holdRig) passes(n int) {
	h.t.Helper()
	for range n {
		if err := h.pass(); err != nil {
			h.t.Fatalf("pass at %s: %v", h.now, err)
		}
	}
}

// edit changes the stored AerolCluster, as kubectl edit does.
func (h *holdRig) edit(change func(*v1.AerolCluster)) {
	h.t.Helper()
	c := h.read()
	change(c)
	if err := h.cl.Update(context.Background(), c); err != nil {
		h.t.Fatal(err)
	}
	h.c = h.read()
}

// annotate sets the restart annotation, as kubectl annotate does.
func (h *holdRig) annotate(id string) {
	h.edit(func(c *v1.AerolCluster) {
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		c.Annotations[AnnotationRestartRollout] = id
	})
}

func (h *holdRig) held() *metav1.Condition {
	return meta.FindStatusCondition(h.c.Status.Conditions, CondRolloutHeld)
}

// count is how many events carry reason.
func (h *holdRig) count(reason string) int {
	n := 0
	for _, e := range h.events {
		if strings.Contains(e, " "+reason+" ") {
			n++
		}
	}
	return n
}

// last is the last event with reason, or "".
func (h *holdRig) last(reason string) string {
	for i := len(h.events) - 1; i >= 0; i-- {
		if strings.Contains(h.events[i], " "+reason+" ") {
			return h.events[i]
		}
	}
	return ""
}

// plainApplies counts the applies sent without start_only: the ones a
// leader restages a stopped or failed rollout for.
func (h *holdRig) plainApplies() int {
	n := 0
	for _, req := range h.api.reqs {
		if !req.StartOnly && req.RetryOf == "" {
			n++
		}
	}
	return n
}

func rolloutRetriesValue(t *testing.T) (float64, bool) {
	t.Helper()
	ch := make(chan prometheus.Metric, 64)
	rolloutRetries.Collect(ch)
	close(ch)
	for m := range ch {
		var d dto.Metric
		if err := m.Write(&d); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, l := range d.GetLabel() {
			got[l.GetName()] = l.GetValue()
		}
		if got["aerolcluster_namespace"] == testNS && got["aerolcluster"] == "prod" {
			return d.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

func upgradeTo(id, state, scope string) *upgradewire.Rollout {
	return &upgradewire.Rollout{ID: id, State: state, Direction: upgradewire.DirectionUpgrade, PreviousVersion: "v0.7.9", TargetVersion: "v0.8.0", Scope: scope}
}

// rollbackOf is the rollback of a rollout to v0.8.0, back to v0.7.9.
func rollbackOf(id, state, scope string) *upgradewire.Rollout {
	ro := upgradeTo(id, state, scope)
	ro.Direction = upgradewire.DirectionRollback
	return ro
}

func retryFailedIs(v *bool) func(*v1.AerolCluster) {
	return func(c *v1.AerolCluster) { c.Spec.Upgrade.RetryFailed = v }
}

func specVersion(v string) func(*v1.AerolCluster) {
	return func(c *v1.AerolCluster) { c.Spec.Version = v }
}

// A person's stop holds, whatever spec.upgrade.retryFailed says, on
// either leader: two hours of passes send nothing, and the stop is said
// once, in a Normal event and the RolloutHeld condition, which names the
// command that goes on. Before #2385 the first pass after the stop sent
// the apply, and the leader restaged the rollout.
func TestPersonsStopHoldsAcrossReconciles(t *testing.T) {
	for _, l := range leaders {
		for _, cl := range cells {
			for _, retry := range []*bool{nil, ptrTo(true), ptrTo(false)} {
				name := fmt.Sprintf("%s/%s/retryFailed=%v", l.name, cl.name, retry)
				if retry != nil {
					name = fmt.Sprintf("%s/%s/retryFailed=%v", l.name, cl.name, *retry)
				}
				t.Run(name, func(t *testing.T) {
					h := newHoldRig(t, cl.cell, &fakeLeader{v0714: l.v0714}, upgradeTo("r1", upgradewire.StateRunning, cl.scope), retryFailedIs(retry))
					h.passes(3)
					if h.held() != nil || len(h.api.reqs) != 0 {
						t.Fatalf("a running rollout: condition %+v, applies %+v", h.held(), h.api.reqs)
					}
					h.api.rollout.State = upgradewire.StateStopped // aerolvm upgrade stop
					h.passes(240)
					if len(h.api.reqs) != 0 || h.api.rolledBack != 0 || h.api.rollout.State != upgradewire.StateStopped || h.api.rollout.ID != "r1" {
						t.Fatalf("the stop did not hold: applies %+v, rollbacks %d, rollout %+v", h.api.reqs, h.api.rolledBack, h.api.rollout)
					}
					cond := h.held()
					if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != heldStopped ||
						!strings.Contains(cond.Message, "rollout r1 to v0.8.0 is stopped") ||
						!strings.Contains(cond.Message, "kubectl -n aerolvm-system annotate aerolcluster prod aerolvm.io/restart-rollout=r1") {
						t.Fatalf("condition %+v", cond)
					}
					if n := h.count("RolloutStopped"); n != 1 || !strings.HasPrefix(h.last("RolloutStopped"), "Normal ") {
						t.Fatalf("%d RolloutStopped events, want 1 Normal: %q", n, h.events)
					}
					if h.c.Status.RolloutRetry != nil {
						t.Fatalf("a stop has no retries: %+v", h.c.Status.RolloutRetry)
					}
					if _, ok := rolloutRetriesValue(t); ok {
						t.Fatal("aerolvm_operator_rollout_retries set for a stopped rollout")
					}
				})
			}
		}
	}
}

// A failed rollout is retried after 1, 2, 4, 8, 16 and then 30 minutes,
// with no cap on the count; each retry is an apply without start_only (a
// rollback again for a failed rollback), a Normal event and the
// RolloutHeld condition, which names the rollout, the attempt and when
// the next one is due. status.rolloutRetry and
// aerolvm_operator_rollout_retries count them.
func TestFailedRolloutRetriesWithGrowingBackoff(t *testing.T) {
	waits := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30}
	for _, l := range leaders {
		for _, cl := range cells {
			for _, back := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/rollback=%v", l.name, cl.name, back), func(t *testing.T) {
					ro, edit := upgradeTo("r1", upgradewire.StateFailed, cl.scope), specVersion("v0.8.0")
					what := "rollout r1 to v0.8.0"
					if back {
						ro, edit, what = rollbackOf("r1", upgradewire.StateFailed, cl.scope), specVersion("v0.7.9"), "the rollback of rollout r1 to v0.7.9"
					}
					ro.Error = "node w-1: health check failed"
					h := newHoldRig(t, cl.cell, &fakeLeader{v0714: l.v0714}, ro, edit)
					for i, w := range waits {
						n := int32(i + 1)
						failedAt := h.now
						sent := len(h.api.reqs) + h.api.rolledBack
						for len(h.api.reqs)+h.api.rolledBack == sent {
							if h.now.Sub(failedAt) > time.Hour {
								t.Fatalf("retry %d not sent within an hour", n)
							}
							if h.now.Before(failedAt.Add(w * time.Minute)) {
								// Before it is due: held, and the condition says when.
								if err := h.pass(); err != nil {
									t.Fatal(err)
								}
								cond, rt := h.held(), h.c.Status.RolloutRetry
								due := failedAt.Add(w * time.Minute)
								if len(h.api.reqs)+h.api.rolledBack == sent && (cond == nil || cond.Reason != heldRetryScheduled ||
									!strings.Contains(cond.Message, what+" failed: node w-1: health check failed") ||
									!strings.Contains(cond.Message, fmt.Sprintf("Retry %d runs %s after the failure; status.rolloutRetry.nextTry says when", n, minutes(w*time.Minute))) ||
									rt == nil || rt.NextTry == nil || !rt.NextTry.Time.Equal(due)) {
									t.Fatalf("retry %d: condition %+v, status.rolloutRetry %+v, want it due at %s", n, cond, rt, due)
								}
								continue
							}
							if err := h.pass(); err != nil {
								t.Fatal(err)
							}
						}
						if got := h.now.Add(-30 * time.Second).Sub(failedAt); got != w*time.Minute {
							t.Fatalf("retry %d sent %s after the failure, want %s", n, got, w*time.Minute)
						}
						if back {
							if len(h.api.reqs) != 0 || h.api.rolledBack != int(n) {
								t.Fatalf("a failed rollback is retried by Rollback: applies %+v, rollbacks %d", h.api.reqs, h.api.rolledBack)
							}
						} else if req := h.api.reqs[len(h.api.reqs)-1]; req.StartOnly || req.RetryOf != "" || req.Scope != cl.scope || len(h.api.reqs) != int(n) {
							t.Fatalf("retry %d sent %+v (%d applies), want an apply without start_only", n, req, len(h.api.reqs))
						}
						rt := h.c.Status.RolloutRetry
						if rt == nil || rt.RolloutID != "r1" || rt.Attempts != n || rt.NextTry != nil {
							t.Fatalf("status.rolloutRetry %+v after retry %d", rt, n)
						}
						if v, ok := rolloutRetriesValue(t); !ok || v != float64(n) {
							t.Fatalf("aerolvm_operator_rollout_retries = %v (%v), want %d", v, ok, n)
						}
						ev := h.last("RolloutRetry")
						if h.count("RolloutRetry") != int(n) || !strings.HasPrefix(ev, "Normal ") || !strings.Contains(ev, fmt.Sprintf("retry %d of %s", n, what)) {
							t.Fatalf("retry %d: %d RolloutRetry events, last %q", n, h.count("RolloutRetry"), ev)
						}
						if cond := h.held(); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != heldRetried {
							t.Fatalf("after retry %d: condition %+v", n, cond)
						}
						if h.count("RolloutRetryScheduled") != int(n) {
							t.Fatalf("%d RolloutRetryScheduled events, want one per failure (%d)", h.count("RolloutRetryScheduled"), n)
						}
						if h.api.rollout.ID != "r1" {
							t.Fatalf("the retry made a new rollout %+v", h.api.rollout)
						}
						// It runs, then fails again.
						h.passes(2)
						h.api.rollout.State, h.api.rollout.Error = upgradewire.StateFailed, "node w-1: health check failed"
						if back {
							h.api.rollout.Direction = upgradewire.DirectionRollback
						}
					}
					// It passes at last: the count goes, and the series with it.
					h.api.rollout.State = upgradewire.StateDone
					if back {
						h.api.rollout.State = upgradewire.StateRolledBack
					}
					h.passes(1)
					if h.c.Status.RolloutRetry != nil {
						t.Fatalf("status.rolloutRetry %+v once the rollout ended", h.c.Status.RolloutRetry)
					}
					if _, ok := rolloutRetriesValue(t); ok {
						t.Fatal("aerolvm_operator_rollout_retries left behind")
					}
				})
			}
		}
	}
}

// The waits are kept in status.rolloutRetry: an operator restart (a new
// reconciler, nothing in memory) neither retries early nor starts the
// count again, and says nothing new.
func TestRolloutRetrySurvivesAnOperatorRestart(t *testing.T) {
	h := newHoldRig(t, testCluster, &fakeLeader{}, upgradeTo("r1", upgradewire.StateFailed, upgradewire.ScopeAll))
	h.passes(3) // retry 1 at 1m
	if len(h.api.reqs) != 1 {
		t.Fatalf("applies %+v", h.api.reqs)
	}
	h.passes(1)
	h.api.rollout.State = upgradewire.StateFailed
	h.passes(1) // retry 2 due 2 minutes after this pass
	due := h.c.Status.RolloutRetry.NextTry
	if due == nil || h.c.Status.RolloutRetry.Attempts != 1 {
		t.Fatalf("status.rolloutRetry %+v", h.c.Status.RolloutRetry)
	}
	before := len(h.events)

	// The operator pod restarts.
	r := &ClusterReconciler{Client: h.cl, Scheme: h.cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: h.api.factory}
	r.Now = func() time.Time { return h.now }
	h.r, h.c = r, h.read()
	h.passes(2)
	if len(h.api.reqs) != 1 || h.c.Status.RolloutRetry.Attempts != 1 || !h.c.Status.RolloutRetry.NextTry.Equal(due) || len(h.events) != before {
		t.Fatalf("after a restart: applies %d, status %+v, events %q", len(h.api.reqs), h.c.Status.RolloutRetry, h.events[before:])
	}
	h.passes(2)
	if len(h.api.reqs) != 2 || h.c.Status.RolloutRetry.Attempts != 2 {
		t.Fatalf("retry 2: applies %d, status %+v", len(h.api.reqs), h.c.Status.RolloutRetry)
	}
}

// spec.upgrade.retryFailed false holds a failed rollout, and a failed
// rollback, until a person acts: nothing is sent, and the failure is said
// once, in a Warning. Set back to true, the retries start, the first one
// a minute later.
func TestRetryFailedFalseHoldsAFailure(t *testing.T) {
	for _, l := range leaders {
		for _, back := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/rollback=%v", l.name, back), func(t *testing.T) {
				ro, edits := upgradeTo("r1", upgradewire.StateFailed, upgradewire.ScopeAll), []func(*v1.AerolCluster){retryFailedIs(ptrTo(false))}
				if back {
					ro, edits = rollbackOf("r1", upgradewire.StateFailed, upgradewire.ScopeAll), append(edits, specVersion("v0.7.9"))
				}
				h := newHoldRig(t, testCluster, &fakeLeader{v0714: l.v0714}, ro, edits...)
				h.passes(360) // three hours
				if len(h.api.reqs) != 0 || h.api.rolledBack != 0 {
					t.Fatalf("retryFailed=false sent applies %+v, rollbacks %d", h.api.reqs, h.api.rolledBack)
				}
				cond := h.held()
				if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != heldFailed || !strings.Contains(cond.Message, "spec.upgrade.retryFailed is false") ||
					!strings.Contains(cond.Message, "aerolvm.io/restart-rollout=r1") || strings.Contains(cond.Message, "set spec.version to") == back {
					t.Fatalf("condition %+v", cond)
				}
				if h.count("RolloutFailed") != 1 || !strings.HasPrefix(h.last("RolloutFailed"), "Warning ") {
					t.Fatalf("events %q", h.events)
				}
				if h.c.Status.RolloutRetry != nil {
					t.Fatalf("status.rolloutRetry %+v", h.c.Status.RolloutRetry)
				}

				h.edit(retryFailedIs(ptrTo(true)))
				h.passes(2)
				if len(h.api.reqs)+h.api.rolledBack != 0 || h.held().Reason != heldRetryScheduled {
					t.Fatalf("retried at once: applies %+v, rollbacks %d, condition %+v", h.api.reqs, h.api.rolledBack, h.held())
				}
				h.passes(1)
				if back && (h.api.rolledBack != 1 || len(h.api.reqs) != 0) || !back && h.plainApplies() != 1 {
					t.Fatalf("no retry a minute later: applies %+v, rollbacks %d", h.api.reqs, h.api.rolledBack)
				}
			})
		}
	}
}

// The restart annotation restarts the named rollout once and is removed:
// a stopped rollout, a failed one that is held or waits for its retry,
// and a failed rollback (by Rollback). A later stop of the same rollout,
// which keeps its id, holds again.
func TestRestartAnnotationRestartsOnce(t *testing.T) {
	cases := []struct {
		name  string
		ro    func() *upgradewire.Rollout
		edits []func(*v1.AerolCluster)
		back  bool
	}{
		{name: "stopped", ro: func() *upgradewire.Rollout { return upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeAll) }},
		{name: "failed, held", ro: func() *upgradewire.Rollout { return upgradeTo("r1", upgradewire.StateFailed, upgradewire.ScopeAll) },
			edits: []func(*v1.AerolCluster){retryFailedIs(ptrTo(false))}},
		{name: "failed, its retry not due", ro: func() *upgradewire.Rollout { return upgradeTo("r1", upgradewire.StateFailed, upgradewire.ScopeAll) }},
		{name: "failed rollback", ro: func() *upgradewire.Rollout { return rollbackOf("r1", upgradewire.StateFailed, upgradewire.ScopeAll) },
			edits: []func(*v1.AerolCluster){retryFailedIs(ptrTo(false)), specVersion("v0.7.9")}, back: true},
	}
	for _, l := range leaders {
		for _, tc := range cases {
			t.Run(l.name+"/"+tc.name, func(t *testing.T) {
				h := newHoldRig(t, testCluster, &fakeLeader{v0714: l.v0714}, tc.ro(), tc.edits...)
				h.passes(1)
				if h.held() == nil || h.held().Status != metav1.ConditionTrue {
					t.Fatalf("not held: %+v", h.held())
				}
				h.annotate("r1")
				h.passes(1)
				if _, ok := h.read().Annotations[AnnotationRestartRollout]; ok {
					t.Fatal("the annotation is still on the AerolCluster")
				}
				if _, ok := h.c.Annotations[AnnotationRestartRollout]; ok {
					t.Fatal("the pass's copy still has the annotation")
				}
				if tc.back && (h.api.rolledBack != 1 || len(h.api.reqs) != 0) || !tc.back && (h.plainApplies() != 1 || len(h.api.reqs) != 1) {
					t.Fatalf("restart sent applies %+v, rollbacks %d", h.api.reqs, h.api.rolledBack)
				}
				if h.count("RolloutRestarted") != 1 || h.held().Status != metav1.ConditionFalse || h.held().Reason != heldRestarted || h.c.Status.RolloutRetry != nil {
					t.Fatalf("events %q, condition %+v, retries %+v", h.events, h.held(), h.c.Status.RolloutRetry)
				}
				h.passes(2)
				// The same rollout ends again: a stop (a rollback cannot be
				// stopped, so it fails, and retryFailed holds it).
				h.api.rollout.State = upgradewire.StateStopped
				if tc.back {
					h.api.rollout.State, h.api.rollout.Direction = upgradewire.StateFailed, upgradewire.DirectionRollback
					h.edit(retryFailedIs(ptrTo(false)))
				}
				h.passes(120)
				if tc.back && h.api.rolledBack != 1 || !tc.back && len(h.api.reqs) != 1 {
					t.Fatalf("restarted again: applies %+v, rollbacks %d", h.api.reqs, h.api.rolledBack)
				}
				if h.held() == nil || h.held().Status != metav1.ConditionTrue {
					t.Fatalf("not held again: %+v", h.held())
				}
			})
		}
	}
}

// The annotation is removed before the restart is sent, so a restart
// happens at most once. When the apply then fails, a Warning says to set
// it again, and the stop still holds: nothing is restarted later from an
// annotation left behind. When the removal fails, or a person changed the
// annotation since the pass read it, nothing is sent.
func TestRestartAnnotationIsRemovedBeforeTheApply(t *testing.T) {
	t.Run("the apply fails", func(t *testing.T) {
		h := newHoldRig(t, testCluster, &fakeLeader{}, upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeAll))
		h.passes(1)
		h.annotate("r1")
		h.api.applyErr = errors.New("the leader is unreachable")
		if err := h.pass(); err == nil {
			t.Fatal("a failed restart is not an error")
		}
		if _, ok := h.read().Annotations[AnnotationRestartRollout]; ok {
			t.Fatal("the annotation stayed")
		}
		ev := h.last("RolloutRestartFailed")
		if !strings.HasPrefix(ev, "Warning ") || !strings.Contains(ev, "the leader is unreachable") ||
			!strings.Contains(ev, "kubectl -n aerolvm-system annotate aerolcluster prod aerolvm.io/restart-rollout=r1") {
			t.Fatalf("event %q", ev)
		}
		h.api.applyErr = nil
		h.passes(120)
		if len(h.api.reqs) != 1 || h.api.rollout.State != upgradewire.StateStopped || h.held().Reason != heldStopped {
			t.Fatalf("restarted later: applies %+v, rollout %+v, condition %+v", h.api.reqs, h.api.rollout, h.held())
		}
	})
	// The removal fails: nothing is sent, for a restart, a rollback's
	// restart or a refusal, and the annotation stays for the next pass.
	for _, tc := range []struct {
		name, id, spec string
		ro             *upgradewire.Rollout
		sent           func(*fakeAPI) bool
	}{
		{"a restart", "r1", "v0.8.0", upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeAll), func(a *fakeAPI) bool { return len(a.reqs) == 1 && !a.reqs[0].StartOnly }},
		{"a rollback's restart", "r1", "v0.7.9", rollbackOf("r1", upgradewire.StateFailed, upgradewire.ScopeAll), func(a *fakeAPI) bool { return a.rolledBack == 1 }},
		{"a refusal", "r0", "v0.8.0", upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeAll), func(a *fakeAPI) bool { return len(a.reqs) == 0 }},
	} {
		t.Run("the removal fails/"+tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			c.Spec.Version, c.Status.Version = tc.spec, "v0.7.9"
			c.Spec.Upgrade.RetryFailed = ptrTo(false)
			c.Annotations = map[string]string{AnnotationRestartRollout: tc.id}
			refuse := true
			cl := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(c).WithStatusSubresource(&v1.AerolCluster{}).
				WithInterceptorFuncs(interceptor.Funcs{Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
					if _, ok := obj.(*v1.AerolCluster); ok && refuse {
						return errors.New("the API server is down")
					}
					return cl.Patch(ctx, obj, p, opts...)
				}}).Build()
			api := newFakeAPI()
			r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(100), API: api.factory}
			h := startHoldRig(t, r, api, cl, &fakeLeader{}, tc.ro)
			if err := h.pass(); err == nil || !strings.Contains(err.Error(), "the API server is down") {
				t.Fatalf("err %v", err)
			}
			if len(api.reqs) != 0 || api.rolledBack != 0 || h.read().Annotations[AnnotationRestartRollout] != tc.id {
				t.Fatalf("applies %+v, rollbacks %d, annotations %v", api.reqs, api.rolledBack, h.read().Annotations)
			}
			refuse = false
			h.passes(1)
			if !tc.sent(api) || h.read().Annotations[AnnotationRestartRollout] != "" {
				t.Fatalf("applies %+v, rollbacks %d, annotations %v", api.reqs, api.rolledBack, h.read().Annotations)
			}
		})
	}
	t.Run("a person changed it since the read", func(t *testing.T) {
		h := newHoldRig(t, testCluster, &fakeLeader{}, upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeAll))
		h.passes(1)
		h.annotate("r1")
		stale := h.c
		h.annotate("r9")
		h.c = stale
		if err := h.pass(); err == nil || !apierrors.IsConflict(errors.Unwrap(err)) {
			t.Fatalf("err %v, want a conflict", err)
		}
		if len(h.api.reqs) != 0 || h.read().Annotations[AnnotationRestartRollout] != "r9" {
			t.Fatalf("applies %+v, annotations %v", h.api.reqs, h.read().Annotations)
		}
		h.passes(1)
		if len(h.api.reqs) != 0 || h.count("RolloutRestartRefused") != 1 {
			t.Fatalf("the new value: applies %+v, events %q", h.api.reqs, h.events)
		}
	})
}

// An annotation that names no rollout the operator can restart is removed
// with a Warning that says why, and restarts nothing.
func TestInvalidRestartAnnotationIsRemoved(t *testing.T) {
	cases := []struct {
		name, id, why string
		cell          func() *v1.AerolCluster
		ro            *upgradewire.Rollout
	}{
		{name: "another id", id: "r0", why: `it names rollout "r0", but the current rollout is r1, which is stopped`, cell: testCluster,
			ro: upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeAll)},
		{name: "a running rollout", id: "r1", why: "rollout r1 is running, not stopped or failed", cell: testCluster,
			ro: upgradeTo("r1", upgradewire.StateRunning, upgradewire.ScopeAll)},
		{name: "a finalized rollout", id: "r1", why: "rollout r1 is finalized, not stopped or failed", cell: testCluster,
			ro: upgradeTo("r1", upgradewire.StateFinalized, upgradewire.ScopeAll)},
		{name: "no rollout", id: "r1", why: "there is no rollout", cell: testCluster},
		{name: "another scope", id: "r1", why: "rollout r1 moves servers, and this operator starts no rollout of that scope", cell: testCluster,
			ro: upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeServers)},
		{name: "another target", id: "r1", why: "rollout r1 to v0.8.1 does not go to spec.version v0.8.0", cell: testCluster,
			ro: &upgradewire.Rollout{ID: "r1", State: upgradewire.StateStopped, Direction: upgradewire.DirectionUpgrade, PreviousVersion: "v0.7.9", TargetVersion: "v0.8.1"}},
		{name: "a remote cell", id: "r1", why: "this cell's rollouts are started on the orchestrator's side", cell: remoteCluster,
			ro: upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeDataPlane)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHoldRig(t, tc.cell, &fakeLeader{}, tc.ro)
			h.annotate(tc.id)
			_ = h.pass() // a refused apply is the leader's answer, not the test's
			if _, ok := h.read().Annotations[AnnotationRestartRollout]; ok {
				t.Fatal("the annotation stayed")
			}
			ev := h.last("RolloutRestartRefused")
			if !strings.HasPrefix(ev, "Warning ") || !strings.Contains(ev, tc.why) {
				t.Fatalf("event %q, want %q", ev, tc.why)
			}
			if h.plainApplies() != 0 || h.api.rolledBack != 0 {
				t.Fatalf("restarted: applies %+v, rollbacks %d", h.api.reqs, h.api.rolledBack)
			}
		})
	}
}

// spec.version set back on a stopped or failed rollout rolls it back,
// on either leader and whatever retryFailed says: the leader takes a
// rollback in both states and refuses an apply to another target, and
// aerolvm upgrade rollback is refused on a cluster the operator upgrades.
// status.version still says v0.7.9 (some nodes run v0.8.0, so the last
// version every node ran stays), which must not read as "nothing to do".
func TestLoweringVersionRollsBackAHeldRollout(t *testing.T) {
	for _, l := range leaders {
		for _, state := range []string{upgradewire.StateStopped, upgradewire.StateFailed} {
			for _, retry := range []*bool{nil, ptrTo(false)} {
				t.Run(fmt.Sprintf("%s/%s/retryFailed=%v", l.name, state, retry != nil), func(t *testing.T) {
					h := newHoldRig(t, testCluster, &fakeLeader{v0714: l.v0714}, upgradeTo("r1", state, upgradewire.ScopeAll), retryFailedIs(retry))
					h.passes(1)
					if h.held() == nil || h.held().Status != metav1.ConditionTrue {
						t.Fatalf("not held: %+v", h.held())
					}
					h.edit(specVersion("v0.7.9"))
					h.passes(1)
					if h.api.rolledBack != 1 || len(h.api.reqs) != 0 || h.api.rollout.State != upgradewire.StateRollingBack {
						t.Fatalf("rollbacks %d, applies %+v, rollout %+v", h.api.rolledBack, h.api.reqs, h.api.rollout)
					}
					if ev := h.last("Rollback"); !strings.Contains(ev, "spec.version is back to v0.7.9: rolling back rollout r1 to v0.8.0, which is "+state) {
						t.Fatalf("event %q", ev)
					}
					if h.held().Status != metav1.ConditionFalse || h.c.Status.RolloutRetry != nil {
						t.Fatalf("condition %+v, retries %+v", h.held(), h.c.Status.RolloutRetry)
					}
					h.passes(3)
					h.api.rollout.State = upgradewire.StateRolledBack
					h.passes(3)
					if h.api.rolledBack != 1 || len(h.api.reqs) != 0 {
						t.Fatalf("after the rollback: rollbacks %d, applies %+v", h.api.rolledBack, h.api.reqs)
					}
				})
			}
		}
	}
}

// After spec.version went back and the rollback ended, spec.version set
// up again is the person's retry: the apply names the rolled-back
// rollout in retry_of, which a v0.8.0 leader takes and a v0.7.14 leader
// ignores, starting the new rollout as it always did. A rollback that
// failed, with spec.version set up again, turns forward by a plain apply.
func TestRaisingVersionAgainAfterARollback(t *testing.T) {
	for _, l := range leaders {
		t.Run(l.name+"/rolled back", func(t *testing.T) {
			h := newHoldRig(t, testCluster, &fakeLeader{v0714: l.v0714}, rollbackOf("r1", upgradewire.StateRolledBack, upgradewire.ScopeAll))
			h.passes(1)
			if len(h.api.reqs) != 1 || h.api.reqs[0].RetryOf != "r1" || !h.api.reqs[0].StartOnly {
				t.Fatalf("applies %+v, want one with retry_of r1", h.api.reqs)
			}
			if h.api.rollout.ID != "n1" || h.api.rollout.State != upgradewire.StateStaging || h.count("Upgrade") != 1 {
				t.Fatalf("rollout %+v, events %q", h.api.rollout, h.events)
			}
		})
		t.Run(l.name+"/failed rollback", func(t *testing.T) {
			h := newHoldRig(t, testCluster, &fakeLeader{v0714: l.v0714}, rollbackOf("r1", upgradewire.StateFailed, upgradewire.ScopeAll))
			h.passes(1)
			if h.plainApplies() != 1 || len(h.api.reqs) != 1 || h.api.rolledBack != 0 {
				t.Fatalf("applies %+v, rollbacks %d", h.api.reqs, h.api.rolledBack)
			}
			if h.api.rollout.ID != "r1" || h.api.rollout.Direction != upgradewire.DirectionUpgrade || h.api.rollout.State != upgradewire.StateStaging {
				t.Fatalf("rollout %+v", h.api.rollout)
			}
		})
	}
}

// Every other apply sets start_only. A person's stop that lands between
// the pass's read and its apply holds on a v0.8.0 leader: it answers
// rollout_ended, which is not a failed step, and the next pass holds the
// rollout. A v0.7.14 leader ignores start_only and restages it: the one
// gap left with an old leader, one pass wide.
func TestStartOnlyKeepsARacingStop(t *testing.T) {
	for _, l := range leaders {
		t.Run(l.name, func(t *testing.T) {
			old := &upgradewire.Rollout{ID: "r0", State: upgradewire.StateFinalized, Direction: upgradewire.DirectionUpgrade, PreviousVersion: "v0.7.8", TargetVersion: "v0.7.9"}
			leader := &fakeLeader{v0714: l.v0714, racing: upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeAll)}
			h := newHoldRig(t, testCluster, leader, old)
			err := h.pass()
			if len(h.api.reqs) != 1 || !h.api.reqs[0].StartOnly {
				t.Fatalf("applies %+v, want one with start_only", h.api.reqs)
			}
			if l.v0714 {
				if err != nil || h.api.rollout.State != upgradewire.StateStaging {
					t.Fatalf("err %v, rollout %+v", err, h.api.rollout)
				}
				return
			}
			if err != nil || h.api.rollout.State != upgradewire.StateStopped || !strings.Contains(h.last("UpgradeNotStarted"), "ended after the operator read it") {
				t.Fatalf("err %v, rollout %+v, events %q", err, h.api.rollout, h.events)
			}
			h.passes(60)
			if len(h.api.reqs) != 1 || h.held().Reason != heldStopped {
				t.Fatalf("applies %+v, condition %+v", h.api.reqs, h.held())
			}
		})
	}
}

// A rollout this operator did not start is not its to hold or retry: a
// remote cell's (the orchestrator's), the fleet manager's data-plane
// rollout on a control-only cell, and a servers-only rollout on a cell
// whose operator moves every node. None gets the condition, a retry or a
// restart; an apply the pass sends keeps start_only, and the leader
// answers it as before.
func TestOtherRolloutsAreNeitherHeldNorRetried(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cell  func() *v1.AerolCluster
		scope string
	}{
		{"a remote cell", remoteCluster, upgradewire.ScopeDataPlane},
		{"the data plane on a control-only cell", controlOnlyCluster, upgradewire.ScopeDataPlane},
		{"servers only on a cell of every node", testCluster, upgradewire.ScopeServers},
	} {
		for _, state := range []string{upgradewire.StateStopped, upgradewire.StateFailed} {
			t.Run(tc.name+"/"+state, func(t *testing.T) {
				h := newHoldRig(t, tc.cell, &fakeLeader{}, upgradeTo("r1", state, tc.scope))
				for range 10 {
					_ = h.pass() // the leader refuses the other scope's apply, as before
				}
				if h.plainApplies() != 0 || h.api.rolledBack != 0 || h.held() != nil || h.c.Status.RolloutRetry != nil || h.api.rollout.State != state {
					t.Fatalf("applies %+v, rollbacks %d, condition %+v, retries %+v, rollout %+v", h.api.reqs, h.api.rolledBack, h.held(), h.c.Status.RolloutRetry, h.api.rollout)
				}
			})
		}
	}
}

// A rollback that cannot be sent says so, and a restart by Rollback that
// fails says to set the annotation again.
func TestHeldRollbackNotSent(t *testing.T) {
	h := newHoldRig(t, testCluster, &fakeLeader{}, rollbackOf("r1", upgradewire.StateFailed, upgradewire.ScopeAll), specVersion("v0.7.9"), retryFailedIs(ptrTo(false)))
	h.passes(1)
	h.annotate("r1")
	h.api.rollbackErr = errors.New("no leader")
	if err := h.pass(); err == nil {
		t.Fatal("no error")
	}
	if !strings.Contains(h.last("RollbackNotStarted"), "no leader") || !strings.Contains(h.last("RolloutRestartFailed"), "aerolvm.io/restart-rollout=r1") {
		t.Fatalf("events %q", h.events)
	}
	if _, ok := h.read().Annotations[AnnotationRestartRollout]; ok {
		t.Fatal("the annotation stayed")
	}
}

// A hold with no retry to come ends SandboxdRolloutRetrying: a person's
// stop during the third retry, or retryFailed set to false after it
// failed. The series goes, so the alert resolves, and status.rolloutRetry
// keeps the count. With retryFailed true again, the series is back at 3
// and the next retry is the fourth, 8 minutes after.
func TestHeldRetriesDropTheSeries(t *testing.T) {
	for _, l := range leaders {
		for _, hold := range []string{"stop", "retryFailed=false"} {
			t.Run(l.name+"/"+hold, func(t *testing.T) {
				h := newHoldRig(t, testCluster, &fakeLeader{v0714: l.v0714}, upgradeTo("r1", upgradewire.StateFailed, upgradewire.ScopeAll))
				for n := 1; n <= 3; n++ {
					for i := 0; len(h.api.reqs) < n; i++ {
						if i > 20 {
							t.Fatalf("retry %d not sent: applies %+v", n, h.api.reqs)
						}
						h.passes(1)
					}
					h.passes(1) // the retry runs
					if n < 3 {
						h.api.rollout.State = upgradewire.StateFailed
					}
				}
				if v, ok := rolloutRetriesValue(t); !ok || v != 3 {
					t.Fatalf("aerolvm_operator_rollout_retries = %v (%v) during retry 3, want 3", v, ok)
				}
				want := heldStopped
				if hold == "stop" {
					h.api.rollout.State = upgradewire.StateStopped // aerolvm upgrade stop
				} else {
					want = heldFailed
					h.api.rollout.State = upgradewire.StateFailed
					h.edit(retryFailedIs(ptrTo(false)))
				}
				h.passes(240)
				if _, ok := rolloutRetriesValue(t); ok {
					t.Fatal("aerolvm_operator_rollout_retries kept while no retry is to come: SandboxdRolloutRetrying would page on")
				}
				if rt := h.c.Status.RolloutRetry; rt == nil || rt.Attempts != 3 {
					t.Fatalf("status.rolloutRetry %+v, want the count kept", rt)
				}
				if cond := h.held(); cond == nil || cond.Reason != want || len(h.api.reqs) != 3 {
					t.Fatalf("condition %+v, applies %d", cond, len(h.api.reqs))
				}
				if hold == "stop" {
					return
				}
				h.edit(retryFailedIs(ptrTo(true)))
				h.passes(1)
				if v, ok := rolloutRetriesValue(t); !ok || v != 3 {
					t.Fatalf("aerolvm_operator_rollout_retries = %v (%v) with retries on again, want 3", v, ok)
				}
				if cond := h.held(); cond == nil || cond.Reason != heldRetryScheduled || !strings.Contains(cond.Message, "Retry 4 runs 8 minutes after the failure") {
					t.Fatalf("condition %+v", cond)
				}
				h.passes(16)
				if len(h.api.reqs) != 4 || h.c.Status.RolloutRetry.Attempts != 4 {
					t.Fatalf("retry 4: applies %d, status %+v", len(h.api.reqs), h.c.Status.RolloutRetry)
				}
			})
		}
	}
}

// A failed rollout to spec.version is retried, and a stopped one held and
// restarted by the annotation, whatever status.version says: it can read
// spec.version already (every node runs it, and the rollout failed after
// that) or nothing yet. Before #2385 the operator sent nothing then, and
// the failed rollout stayed failed.
func TestEndedRolloutWhateverStatusVersionSays(t *testing.T) {
	statusVersion := func(v string) func(*v1.AerolCluster) { return func(c *v1.AerolCluster) { c.Status.Version = v } }
	for _, l := range leaders {
		for _, running := range []string{"v0.8.0", ""} {
			t.Run(fmt.Sprintf("%s/status.version=%q", l.name, running), func(t *testing.T) {
				h := newHoldRig(t, testCluster, &fakeLeader{v0714: l.v0714}, upgradeTo("r1", upgradewire.StateFailed, upgradewire.ScopeAll), statusVersion(running))
				h.passes(3)
				if len(h.api.reqs) != 1 || h.plainApplies() != 1 || h.c.Status.RolloutRetry == nil || h.c.Status.RolloutRetry.Attempts != 1 {
					t.Fatalf("failed: applies %+v, status.rolloutRetry %+v, want one retry", h.api.reqs, h.c.Status.RolloutRetry)
				}

				h = newHoldRig(t, testCluster, &fakeLeader{v0714: l.v0714}, upgradeTo("r1", upgradewire.StateStopped, upgradewire.ScopeAll), statusVersion(running))
				h.passes(10)
				if len(h.api.reqs) != 0 || h.held() == nil || h.held().Reason != heldStopped {
					t.Fatalf("stopped: applies %+v, condition %+v", h.api.reqs, h.held())
				}
				h.annotate("r1")
				h.passes(1)
				if len(h.api.reqs) != 1 || h.plainApplies() != 1 || h.count("RolloutRestarted") != 1 {
					t.Fatalf("restart: applies %+v, events %q", h.api.reqs, h.events)
				}
			})
		}
	}
}

// With a CRD from before status.rolloutRetry, the API server drops the
// record at each status write. Each pass then starts the wait again, so
// the retry never comes due, and the failure stays held until the CRD is
// updated (AerolVMCRDsBehind says so). The condition names the wait and
// not a time, so it does not change from pass to pass: ten minutes of
// passes say the failure once, not in a Warning at every pass.
func TestRetryHeldWithTheCRDBehindSaysItOnce(t *testing.T) {
	h := newHoldRig(t, testCluster, &fakeLeader{}, upgradeTo("r1", upgradewire.StateFailed, upgradewire.ScopeAll))
	for range 20 {
		h.passes(1)
		c := h.read()
		c.Status.RolloutRetry = nil // what the CRD behind keeps of it
		if err := h.cl.Status().Update(context.Background(), c); err != nil {
			t.Fatal(err)
		}
		h.c = h.read()
	}
	if n := h.count("RolloutRetryScheduled"); n != 1 {
		t.Fatalf("%d RolloutRetryScheduled events in 10 minutes, want 1: %q", n, h.events)
	}
	if cond := h.held(); cond == nil || cond.Reason != heldRetryScheduled || !strings.Contains(cond.Message, "Retry 1 runs 1 minute after the failure") || len(h.api.reqs) != 0 {
		t.Fatalf("condition %+v, applies %+v", cond, h.api.reqs)
	}
}

func TestRolloutRetryWait(t *testing.T) {
	for n, want := range map[int32]time.Duration{1: time.Minute, 2: 2 * time.Minute, 3: 4 * time.Minute, 5: 16 * time.Minute, 6: 30 * time.Minute, 7: 30 * time.Minute, 1000: 30 * time.Minute} {
		if got := rolloutRetryWait(n); got != want {
			t.Errorf("rolloutRetryWait(%d) = %s, want %s", n, got, want)
		}
	}
}

// A deleted cluster's retry count goes: left at 3 or more, it would page
// for a cluster that is gone.
func TestDeletedClusterDropsItsRetryCount(t *testing.T) {
	r, _, cl := clusterRig(t, bootstrapped(testCluster()))
	rolloutRetries.WithLabelValues(testNS, "prod").Set(4)
	if err := cl.Delete(context.Background(), &v1.AerolCluster{ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: testNS}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := rolloutRetriesValue(t); ok {
		t.Fatal("aerolvm_operator_rollout_retries left behind")
	}
}

// status.rolloutRetry is about one rollout heading one way: it goes when
// the rollout is replaced or gone, or rolls back, and a retry that runs
// again starts the next wait when it fails, not from the old due time.
func TestRolloutRetryFollowsItsRollout(t *testing.T) {
	failed := func() *upgradewire.Rollout { return upgradeTo("r1", upgradewire.StateFailed, upgradewire.ScopeAll) }
	for _, tc := range []struct {
		name string
		next *upgradewire.Rollout
		kept bool
	}{
		{"replaced", upgradeTo("r2", upgradewire.StateFailed, upgradewire.ScopeAll), false},
		{"gone", nil, false},
		{"rolling back", rollbackOf("r1", upgradewire.StateRollingBack, upgradewire.ScopeAll), false},
		{"finalizing", upgradeTo("r1", upgradewire.StateFinalizing, upgradewire.ScopeAll), false},
		{"running again", upgradeTo("r1", upgradewire.StateRunning, upgradewire.ScopeAll), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			due := metav1.NewTime(t0)
			c.Status.RolloutRetry = &v1.RolloutRetryStatus{RolloutID: "r1", Target: "v0.8.0", Attempts: 2, NextTry: &due}
			settleRolloutRetry(c, failed())
			if rt := c.Status.RolloutRetry; rt == nil || rt.NextTry == nil {
				t.Fatalf("a failed rollout lost its wait: %+v", rt)
			}
			settleRolloutRetry(c, tc.next)
			rt := c.Status.RolloutRetry
			if (rt != nil) != tc.kept || rt != nil && (rt.Attempts != 2 || rt.NextTry != nil) {
				t.Fatalf("status.rolloutRetry %+v, want kept %v with no due time", rt, tc.kept)
			}
		})
	}
}
