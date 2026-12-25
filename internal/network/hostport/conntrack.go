package hostport

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// conntrackCountFile exists in a network namespace while nf_conntrack
// tracks connections in it.
const conntrackCountFile = "/proc/sys/net/netfilter/nf_conntrack_count"

// statConntrackCount is os.Stat of conntrackCountFile; tests replace it.
var statConntrackCount = func() error {
	_, err := os.Stat(conntrackCountFile)
	return err
}

// conntrackFlushResult is what a conntrack flush's error means. The table
// dump fails with EPROTONOSUPPORT (no netfilter netlink), or EINVAL or
// EOPNOTSUPP (no conntrack subsystem in it), when nf_conntrack_netlink is
// not loaded and cannot be. That is "nothing to flush" only when conntrack
// itself is off in this namespace too (no conntrackCountFile: after a
// reboot, before anything loaded it, the table is empty). Otherwise flows
// are tracked (our DNAT rules need conntrack) and only the netlink side is
// missing, often because the host locks module loading: the flush did not
// happen, so the error stays and the port stays owed. A failed delete
// comes back from netlink wrapped in a count, never as one of these bare
// errnos, and a denied flush (EPERM) is always an error.
func conntrackFlushResult(err error) error {
	if !errors.Is(err, syscall.EPROTONOSUPPORT) && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.EOPNOTSUPP) {
		return err
	}
	serr := statConntrackCount()
	if errors.Is(serr, fs.ErrNotExist) {
		return nil
	}
	if serr != nil {
		err = fmt.Errorf("%w (and %s: %v)", err, conntrackCountFile, serr)
	}
	return fmt.Errorf("conntrack is on but its netlink interface is not; load it with modprobe nf_conntrack_netlink "+
		"(on a host that locks module loading, list nf_conntrack_netlink in /etc/modules-load.d): %w", err)
}
