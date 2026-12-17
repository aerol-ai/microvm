package taphost

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
)

// checkDefaultRPFilter: on Linux the default writes
// /proc/sys/net/ipv4/conf/<tap>/rp_filter. noSuchTap has no entry there,
// so the write fails and Ensure stops at that step with the device named.
func checkDefaultRPFilter(t *testing.T, ensureErr, setErr error) {
	t.Helper()
	if !errors.Is(setErr, fs.ErrNotExist) {
		t.Fatalf("setStrictRPFilter(%s) = %v, want not exist", noSuchTap, setErr)
	}
	if !errors.Is(ensureErr, fs.ErrNotExist) || !strings.Contains(ensureErr.Error(), "rp_filter on "+noSuchTap) {
		t.Fatalf("Ensure = %v, want the rp_filter write's error", ensureErr)
	}
}
