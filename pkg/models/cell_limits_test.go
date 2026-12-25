package models

import (
	"errors"
	"strings"
	"testing"
)

func TestCellLimitErrors(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		sentinel error
		want     string
	}{
		{"one create at the cap", CellSandboxLimitError(10, 1, 10), ErrCellSandboxLimit,
			"cell_sandbox_limit: this cell holds 10 of its 10 sandboxes (stopped ones and creates in progress count); delete one to make room"},
		{"a batch past the cap names its size", CellSandboxLimitError(8, 5, 10), ErrCellSandboxLimit,
			"cell_sandbox_limit: this cell holds 8 of its 10 sandboxes and this call asks for 5 more (stopped ones and creates in progress count); delete one to make room"},
		{"trial recreate names the reason and the fix", TrialRecreateError(), ErrTrialRecreateUnavailable,
			"failover.policy=recreate is not available on this trial cell: the cell has one orchestrator, and a restart of it can outlast the ownership lease of a sandbox on a pod-mode worker; the sandbox then ends and starts again with its state lost. Use failover.policy=none"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(tc.err, tc.sentinel) {
				t.Fatalf("%v does not match its sentinel", tc.err)
			}
			if tc.err.Error() != tc.want {
				t.Fatalf("text = %q\nwant   %q", tc.err, tc.want)
			}
			// The sentinel's words appear once: a hop rebuilds the error
			// from them (internal/cluster afterSentinel).
			if strings.Count(tc.err.Error(), tc.sentinel.Error()) != 1 {
				t.Fatalf("sentinel named %d times in %q", strings.Count(tc.err.Error(), tc.sentinel.Error()), tc.err)
			}
		})
	}
	if errors.Is(ErrCellSandboxLimit, ErrTeamQuotaExceeded) || errors.Is(ErrTrialRecreateUnavailable, ErrCellSandboxLimit) {
		t.Fatal("the cell limit sentinels must be their own")
	}
}
