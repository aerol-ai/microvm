package hostport

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
)

// A dump that says the kernel has no conntrack netlink is "nothing to
// flush" only when conntrack itself is off in this namespace (no
// nf_conntrack_count). With conntrack on, or when that cannot be told, the
// flush did not happen: the error stays, names the module to load, and the
// port stays owed. Every other error stays as it is.
func TestConntrackFlushResult(t *testing.T) {
	notLoaded := func() error { return fs.ErrNotExist }
	loaded := func() error { return nil }
	unknown := func() error { return fs.ErrPermission }
	for _, tc := range []struct {
		name  string
		err   error
		stat  func() error
		done  bool   // nil: nothing to flush
		names string // in the error
	}{
		{"no error", nil, loaded, true, ""},
		{"EPROTONOSUPPORT, conntrack off", syscall.EPROTONOSUPPORT, notLoaded, true, ""},
		{"EINVAL, conntrack off", syscall.EINVAL, notLoaded, true, ""},
		{"EOPNOTSUPP, conntrack off", syscall.EOPNOTSUPP, notLoaded, true, ""},
		{"EINVAL wrapped, conntrack off", fmt.Errorf("dump: %w", syscall.EINVAL), notLoaded, true, ""},
		{"EINVAL, conntrack on", syscall.EINVAL, loaded, false, "modprobe nf_conntrack_netlink"},
		{"EPROTONOSUPPORT, conntrack on", syscall.EPROTONOSUPPORT, loaded, false, "/etc/modules-load.d"},
		{"EOPNOTSUPP, conntrack on", syscall.EOPNOTSUPP, loaded, false, "modprobe nf_conntrack_netlink"},
		{"EINVAL, cannot tell", syscall.EINVAL, unknown, false, "nf_conntrack_count"},
		{"EPERM", syscall.EPERM, notLoaded, false, "operation not permitted"},
		{"ENOBUFS", syscall.ENOBUFS, notLoaded, false, ""},
		{"a failed delete", errors.New("failed to delete 2 conntrack flows with 1 filters"), notLoaded, false, "failed to delete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := statConntrackCount
			statConntrackCount = tc.stat
			t.Cleanup(func() { statConntrackCount = prev })
			got := conntrackFlushResult(tc.err)
			if (got == nil) != tc.done {
				t.Fatalf("conntrackFlushResult(%v) = %v, want done=%v", tc.err, got, tc.done)
			}
			if got != nil && !errors.Is(got, tc.err) {
				t.Fatalf("%v does not wrap %v", got, tc.err)
			}
			if got != nil && !strings.Contains(got.Error(), tc.names) {
				t.Fatalf("%v does not name %q", got, tc.names)
			}
		})
	}
}

// The real probe is the file conntrack makes: not-exist where conntrack is
// off (or on macOS), nil where it is on.
func TestStatConntrackCount(t *testing.T) {
	_, want := os.Stat(conntrackCountFile)
	if got := statConntrackCount(); (got == nil) != (want == nil) || errors.Is(got, fs.ErrNotExist) != errors.Is(want, fs.ErrNotExist) {
		t.Fatalf("statConntrackCount() = %v, os.Stat says %v", got, want)
	}
}
