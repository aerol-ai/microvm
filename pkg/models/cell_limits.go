package models

import (
	"errors"
	"fmt"
)

// Cell limits (plans/managed-sandbox-plane.md Phase 6 items 6 and 7): caps
// an operator sets on a whole cluster, such as a trial cell. The leader
// checks them before it proposes a create, so they hold whichever node took
// the call.

// ErrorCodeCellSandboxLimit is the API code of a create the cell's sandbox
// cap refuses (HTTP 429, no Retry-After, like a team quota: only a delete
// or a raised cap frees the room).
const ErrorCodeCellSandboxLimit = "cell_sandbox_limit"

var (
	// ErrCellSandboxLimit is a create that would take the cell past its
	// sandbox cap. The message names the cap and the count.
	ErrCellSandboxLimit = errors.New("cell_sandbox_limit")
	// ErrTrialRecreateUnavailable is a failover.policy=recreate create a
	// trial cell refuses on a pod-mode worker. The API answers it 400 with
	// ErrorCodeFailoverRecreateUnavailable, the code clients already know.
	ErrTrialRecreateUnavailable = errors.New("failover.policy=recreate is not available on this trial cell")
)

// CellSandboxLimitError is the cap's refusal: the cell holds held sandboxes
// (rows of every state, and creates in flight) of its limit, and the call
// asked for ask more.
func CellSandboxLimitError(held, ask, limit int) error {
	more := ""
	if ask > 1 {
		more = fmt.Sprintf(" and this call asks for %d more", ask)
	}
	return fmt.Errorf("%w: this cell holds %d of its %d sandboxes%s (stopped ones and creates in progress count); delete one to make room", ErrCellSandboxLimit, held, limit, more)
}

// TrialRecreateError is the trial cell's refusal of a recreate create on a
// pod-mode worker, with the reason and the fix.
func TrialRecreateError() error {
	return fmt.Errorf("%w: the cell has one orchestrator, and a restart of it can outlast the ownership lease of a sandbox on a pod-mode worker; the sandbox then ends and starts again with its state lost. Use failover.policy=none", ErrTrialRecreateUnavailable)
}
