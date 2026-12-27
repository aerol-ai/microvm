package cluster

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// An apply from automation sets start_only (issue #2356). The fleet
// manager's data-plane start is one. Such an apply may start a rollout, or
// be answered with the live one of its target. It never restages a
// rollout a person stopped or one that failed, and never starts over
// after a rollback. The fleet reads the rollout from the operator's
// status before each apply, and that status lags the leader: by up to 30
// seconds, or for as long as the operator cannot read the leader. An
// apply sent on a status read before a person's stop would undo the stop.
//
// A plain apply keeps the table's answer. "Apply again" is how a person
// goes on after a stop or a failed node (the CLI docs say so), so the
// default stays.
//
// The check runs on the leader, on the record it read, before the entry.
// The FSM decides again when the entry applies (applyRolloutCommandLocked)
// and does not know the field. So one gap stays: two other commits land
// between this read and the entry, another caller's apply that starts a
// rollout to the same target and a person's stop of it. That needs both
// inside one Raft round trip; sameRolloutFiles has the same gap. Closing
// it needs a RolloutCommand field and a cluster version (issue #2384).

// refuseEndedRollout is the refusal for a start_only or retry_of apply to
// target whose verdict v, on cur, would restage a stopped or failed
// rollout of the target, or start a new one after a rolled-back one. It is
// nil when the apply may go on, and for every other verdict: a refusal
// stays the table's.
func refuseEndedRollout(cur *RolloutRecord, v rolloutVerdict, target string, req upgradewire.ApplyRequest) error {
	retryOf := strings.TrimSpace(req.RetryOf)
	if cur == nil || (!req.StartOnly && retryOf == "") {
		return nil
	}
	var reason, hint string
	switch {
	case v.Outcome == outcomeRestage:
		// rolloutCommandTable restages only a failed or stopped rollout
		// of the same target.
		reason = fmt.Sprintf("rollout %s to %s is %s, and this apply only starts a rollout: it would restart it", cur.ID, cur.TargetVersion, cur.State)
		hint = "a person decides what next: an apply without start_only restarts it"
		if retryOf == cur.ID {
			reason += "; retry_of takes a rolled-back rollout only"
		}
	case v.Outcome == outcomeNew && cur.State == upgradewire.StateRolledBack && cur.TargetVersion == strings.TrimSpace(target):
		if retryOf == cur.ID {
			// The person's retry: the new rollout replaces this one.
			return nil
		}
		reason = fmt.Sprintf("rollout %s to %s rolled back, and this apply only starts a rollout: a new one to the same target is a person's call", cur.ID, cur.TargetVersion)
		if retryOf != "" {
			reason = fmt.Sprintf("retry_of names another rollout, not %s, which rolled back from %s", cur.ID, cur.TargetVersion)
		}
		hint = "a person retries it: an apply with retry_of=" + cur.ID
	default:
		return nil
	}
	return rolloutErr(http.StatusConflict, upgradewire.ErrCodeRolloutEnded, reason, hint)
}
