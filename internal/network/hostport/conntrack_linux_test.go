//go:build linux

package hostport

import (
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
)

// A host with no conntrack to ask has nothing to flush, so the flush is
// done; a denied flush (no CAP_NET_ADMIN) and every other error stay
// errors, and an owed flush stays owed.
func TestConntrackUnavailable(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{unix.EPROTONOSUPPORT, true},
		{unix.EINVAL, true},
		{unix.EOPNOTSUPP, true},
		{fmt.Errorf("dump: %w", unix.EINVAL), true},
		{nil, false},
		{unix.EPERM, false},
		{unix.EACCES, false},
		{unix.ENOBUFS, false},
		{errors.New("failed to delete 2 conntrack flows with 1 filters"), false},
	} {
		if got := conntrackUnavailable(tc.err); got != tc.want {
			t.Errorf("conntrackUnavailable(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
