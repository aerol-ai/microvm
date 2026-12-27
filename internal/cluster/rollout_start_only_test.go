package cluster

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// Issue #2356: a start_only apply starts a rollout or is answered with the
// live one; it never restarts a stopped, failed or rolled-back rollout of
// its target. retry_of lets a person's retry of a rolled-back one through.
// A plain apply keeps the table's answer.
func TestStartOnlyApplyNeverRestartsAnEndedRollout(t *testing.T) {
	const target, other = "v99.0.0", "v98.0.0"
	rec := func(state, to, scope string) *RolloutRecord {
		return &RolloutRecord{ID: "ro-a", State: state, TargetVersion: to, Scope: scope}
	}
	cases := []struct {
		name      string
		cur       *RolloutRecord
		scope     string
		startOnly bool
		retryOf   string
		// reqTarget is the apply's target as sent; "" is target.
		reqTarget string
		outcome   string
		// refused is a piece of the refusal's reason; "" means the apply
		// goes on with the table's verdict.
		refused string
		// hint is a piece of the refusal's hint, which tells the caller
		// what a person does next.
		hint string
	}{
		{name: "plain apply restages a stopped rollout", cur: rec(upgradewire.StateStopped, target, ""), outcome: outcomeRestage},
		{name: "plain apply restages a failed rollout", cur: rec(upgradewire.StateFailed, target, ""), outcome: outcomeRestage},
		{name: "plain apply starts over after a rollback", cur: rec(upgradewire.StateRolledBack, target, ""), outcome: outcomeNew},
		{name: "start_only on a stopped rollout", cur: rec(upgradewire.StateStopped, target, ""), startOnly: true, outcome: outcomeRestage, refused: "rollout ro-a to " + target + " is stopped", hint: "an apply without start_only restarts it"},
		{name: "start_only on a failed rollout", cur: rec(upgradewire.StateFailed, target, ""), startOnly: true, outcome: outcomeRestage, refused: "is failed", hint: "an apply without start_only restarts it"},
		{name: "start_only on a rolled-back rollout", cur: rec(upgradewire.StateRolledBack, target, ""), startOnly: true, outcome: outcomeNew, refused: "rollout ro-a to " + target + " rolled back", hint: "an apply with retry_of=ro-a"},
		{name: "start_only with spaces around the target, after a rollback", cur: rec(upgradewire.StateRolledBack, target, ""), reqTarget: "  " + target + " ", startOnly: true, outcome: outcomeNew, refused: "rolled back"},
		{name: "start_only on a rolled-back data-plane rollout", cur: rec(upgradewire.StateRolledBack, target, upgradewire.ScopeDataPlane), scope: upgradewire.ScopeDataPlane, startOnly: true, outcome: outcomeNew, refused: "rolled back"},
		{name: "start_only on a rolled-back servers rollout, data-plane apply", cur: rec(upgradewire.StateRolledBack, target, upgradewire.ScopeServers), scope: upgradewire.ScopeDataPlane, startOnly: true, outcome: outcomeNew, refused: "rolled back"},
		{name: "retry_of the rolled-back rollout", cur: rec(upgradewire.StateRolledBack, target, ""), retryOf: "ro-a", outcome: outcomeNew},
		{name: "retry_of with start_only", cur: rec(upgradewire.StateRolledBack, target, ""), startOnly: true, retryOf: " ro-a ", outcome: outcomeNew},
		{name: "retry_of another rollout", cur: rec(upgradewire.StateRolledBack, target, ""), retryOf: "ro-b", outcome: outcomeNew, refused: "retry_of names another rollout, not ro-a", hint: "an apply with retry_of=ro-a"},
		// The reason and hint never repeat what the caller sent as retry_of
		// (the loop checks every row).
		{name: "retry_of another rollout is not echoed back", cur: rec(upgradewire.StateRolledBack, target, ""), retryOf: "ro-zz", outcome: outcomeNew, refused: "retry_of names another rollout"},
		{name: "retry_of a stopped rollout", cur: rec(upgradewire.StateStopped, target, ""), retryOf: "ro-a", outcome: outcomeRestage, refused: "retry_of takes a rolled-back rollout only", hint: "an apply without start_only restarts it"},
		{name: "retry_of alone on a failed rollout", cur: rec(upgradewire.StateFailed, target, ""), retryOf: "ro-b", outcome: outcomeRestage, refused: "is failed"},
		{name: "start_only answered with a running rollout", cur: rec(upgradewire.StateRunning, target, ""), startOnly: true, outcome: outcomeExisting},
		{name: "start_only answered with a done rollout", cur: rec(upgradewire.StateDone, target, ""), startOnly: true, outcome: outcomeExisting},
		{name: "start_only on a finalized rollout of its target", cur: rec(upgradewire.StateFinalized, target, ""), startOnly: true, outcome: outcomeNoop},
		{name: "start_only with no rollout", startOnly: true, outcome: outcomeNew},
		{name: "start_only after another target rolled back", cur: rec(upgradewire.StateRolledBack, other, ""), startOnly: true, outcome: outcomeNew},
		{name: "start_only after the servers' rollout finalized", cur: rec(upgradewire.StateFinalized, target, upgradewire.ScopeServers), scope: upgradewire.ScopeDataPlane, startOnly: true, outcome: outcomeNew},
		{name: "start_only meets a rollback in flight: the table's refusal", cur: rec(upgradewire.StateRollingBack, target, ""), startOnly: true, outcome: outcomeRefused},
		{name: "start_only meets another target stopped: the table's refusal", cur: rec(upgradewire.StateStopped, other, ""), startOnly: true, outcome: outcomeRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reqTarget := target
			if tc.reqTarget != "" {
				reqTarget = tc.reqTarget
			}
			v := decideRollout(tc.cur, rolloutEvent{Kind: evApply, Target: reqTarget, Scope: tc.scope})
			if v.Outcome != tc.outcome {
				t.Fatalf("table verdict = %+v, want %s", v, tc.outcome)
			}
			err := refuseEndedRollout(tc.cur, v, reqTarget, upgradewire.ApplyRequest{Version: reqTarget, StartOnly: tc.startOnly, RetryOf: tc.retryOf})
			if tc.refused == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			status, code := rolloutErrCode(err)
			if status != http.StatusConflict || code != upgradewire.ErrCodeRolloutEnded || !strings.Contains(err.Error(), tc.refused) {
				t.Fatalf("= %d %s %v, want a 409 %s with %q", status, code, err, upgradewire.ErrCodeRolloutEnded, tc.refused)
			}
			var re *RolloutError
			if !errors.As(err, &re) {
				t.Fatalf("%v is not a *RolloutError", err)
			}
			if !strings.Contains(re.Body.Hint, tc.hint) {
				t.Fatalf("hint of %v = %q, want %q in it", err, re.Body.Hint, tc.hint)
			}
			if r := strings.TrimSpace(tc.retryOf); r != "" && r != tc.cur.ID && strings.Contains(re.Body.Reason+re.Body.Hint, r) {
				t.Fatalf("the refusal repeats retry_of %q: %+v", r, re.Body)
			}
		})
	}
}

// The same through ApplyRollout on a one-node cluster: the refusal writes
// nothing, a person's own apply still restarts a stopped rollout, and a
// retry of a rolled-back one starts one new rollout, answered again on a
// repeat (a lost answer) and refused once a person stops it.
func TestStartOnlyApplyLeavesAPersonsStopInPlace(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	ctx := context.Background()
	auto := goodApply()
	auto.StartOnly = true
	first, created, err := c.ApplyRollout(ctx, "fleet", auto)
	if err != nil || !created {
		t.Fatalf("start_only apply with no rollout = %+v %v %v", first, created, err)
	}
	if again, created, err := c.ApplyRollout(ctx, "fleet", auto); err != nil || created || again.ID != first.ID {
		t.Fatalf("start_only repeat = %+v %v %v", again, created, err)
	}
	if _, err := c.RolloutCommand(ctx, "pat:person", RolloutStop); err != nil {
		t.Fatal(err)
	}
	before, _ := c.fsm.rolloutView()
	ended := func(t *testing.T, req upgradewire.ApplyRequest, want string) {
		t.Helper()
		_, _, err := c.ApplyRollout(ctx, "fleet", req)
		if _, code := rolloutErrCode(err); code != upgradewire.ErrCodeRolloutEnded || !strings.Contains(err.Error(), want) {
			t.Fatalf("apply = %v, want %s with %q", err, upgradewire.ErrCodeRolloutEnded, want)
		}
	}
	ended(t, auto, "is stopped")
	if after, _ := c.fsm.rolloutView(); after.State != upgradewire.StateStopped || after.Attempt != before.Attempt || after.UpdatedUnixNano != before.UpdatedUnixNano {
		t.Fatalf("the refusal moved the rollout: %+v, was %+v", after, before)
	}
	// A person's own apply again restarts it, as the docs say.
	restarted, created, err := c.ApplyRollout(ctx, "pat:person", goodApply())
	if err != nil || created || restarted.ID != first.ID || restarted.State != upgradewire.StateStaging {
		t.Fatalf("a person's apply again = %+v %v %v", restarted, created, err)
	}
	if _, err := c.RolloutCommand(ctx, "pat:person", RolloutStop); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RolloutCommand(ctx, "operator", RolloutRollback); err != nil {
		t.Fatal(err)
	}
	RolloutToForTest(t, c, upgradewire.StateRolledBack)
	ended(t, auto, "rolled back")
	other := auto
	other.RetryOf = "ro-other"
	ended(t, other, "retry_of names another rollout")
	retry := goodApply()
	retry.RetryOf = first.ID
	next, created, err := c.ApplyRollout(ctx, "fleet", retry)
	if err != nil || !created || next.ID == first.ID || next.State != upgradewire.StateStaging {
		t.Fatalf("retry_of the rolled-back rollout = %+v %v %v", next, created, err)
	}
	if again, created, err := c.ApplyRollout(ctx, "fleet", retry); err != nil || created || again.ID != next.ID {
		t.Fatalf("retry_of repeat = %+v %v %v", again, created, err)
	}
	if _, err := c.RolloutCommand(ctx, "pat:person", RolloutStop); err != nil {
		t.Fatal(err)
	}
	ended(t, retry, "rollout "+next.ID+" to v99.0.0 is stopped")
}
