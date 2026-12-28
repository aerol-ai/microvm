package hostport

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"syscall"
)

// conntrackCountFile exists in a network namespace while nf_conntrack
// tracks connections in it.
const conntrackCountFile = "/proc/sys/net/netfilter/nf_conntrack_count"

// conntrackModuleDir exists while nf_conntrack is in the kernel, loaded or
// built in (it has parameters, so a built-in one has the directory too).
// sysfs is the same in every network namespace.
const conntrackModuleDir = "/sys/module/nf_conntrack"

// statConntrackCount is os.Stat of conntrackCountFile; tests replace it.
var statConntrackCount = func() error {
	_, err := os.Stat(conntrackCountFile)
	return err
}

// statConntrackModule is os.Stat of conntrackModuleDir; tests replace it.
var statConntrackModule = func() error {
	_, err := os.Stat(conntrackModuleDir)
	return err
}

// conntrackFlushResult is what a conntrack flush's error means. The table
// dump fails with EPROTONOSUPPORT (no netfilter netlink), or EINVAL or
// EOPNOTSUPP (no conntrack subsystem in it), when nf_conntrack_netlink is
// not loaded and cannot be. That is "nothing to flush" only when conntrack
// itself is off in this namespace too (no conntrackCountFile: after a
// reboot, before anything loaded it, the table is empty), and in the
// kernel (no conntrackModuleDir). The second check is for a network
// namespace owned by a non-init user namespace: older kernels hide the
// conntrack sysctls there, so the count file is missing while conntrack
// is on (#2137). Otherwise flows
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
		merr := statConntrackModule()
		if errors.Is(merr, fs.ErrNotExist) {
			return nil
		}
		if merr == nil {
			err = fmt.Errorf("%w (%s is missing but %s is there: conntrack sysctls hidden in this namespace)", err, conntrackCountFile, conntrackModuleDir)
		} else {
			err = fmt.Errorf("%w (and %s: %v)", err, conntrackModuleDir, merr)
		}
	} else if serr != nil {
		err = fmt.Errorf("%w (and %s: %v)", err, conntrackCountFile, serr)
	}
	return fmt.Errorf("conntrack is on but its netlink interface is not; load it with modprobe nf_conntrack_netlink "+
		"(on a host that locks module loading, list nf_conntrack_netlink in /etc/modules-load.d): %w", err)
}

// repliesFrom reports whether a tracked flow whose reply comes from src
// was sent to t. A DNAT'd flow replies from t's address. A redirected flow
// replies from the redirect port on the address it came in on, one of
// this node's, so only the port is compared: an old DNAT target on that
// same port is kept too, which is what every owed port got before #2137.
func (t Target) repliesFrom(src netip.AddrPort) bool {
	switch t.Kind {
	case DNAT:
		return src.Addr().Unmap() == t.Addr.Addr().Unmap() && src.Port() == t.Addr.Port()
	case Redirect:
		return int(src.Port()) == t.RedirectPort
	}
	return false
}

// staleFlow reports whether a tracked TCP flow, by its original
// destination port and its reply source, is one a narrowed owed flush
// cuts: a flow to hostPort that reaches none of keep.
func staleFlow(hostPort int, origDstPort uint16, replySrc netip.AddrPort, keep []Target) bool {
	if int(origDstPort) != hostPort {
		return false
	}
	for _, t := range keep {
		if t.repliesFrom(replySrc) {
			return false
		}
	}
	return true
}
