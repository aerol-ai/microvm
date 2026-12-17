//go:build !linux

package taphost

import "testing"

// checkDefaultRPFilter: off Linux the default is a no-op that succeeds, so
// Ensure still finishes the neighbor step.
func checkDefaultRPFilter(t *testing.T, ensureErr, setErr error) {
	t.Helper()
	if ensureErr != nil {
		t.Fatal(ensureErr)
	}
	if setErr != nil {
		t.Fatal(setErr)
	}
}
