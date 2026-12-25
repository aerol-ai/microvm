//go:build linux

package hostport

import (
	"errors"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// FlushConntrack drops tracked TCP connections whose ORIGINAL destination
// port is hostPort. Without this, DNAT'd sessions outlive their rule and an
// unexpose would not cut access.
func FlushConntrack(hostPort int) error {
	filter := &netlink.ConntrackFilter{}
	if err := filter.AddProtocol(unix.IPPROTO_TCP); err != nil {
		return err
	}
	if err := filter.AddPort(netlink.ConntrackOrigDstPort, uint16(hostPort)); err != nil {
		return err
	}
	_, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, filter)
	if conntrackUnavailable(err) {
		return nil
	}
	return err
}

// conntrackUnavailable reports an error that says this kernel offers no
// conntrack to ask: no netfilter netlink at all (EPROTONOSUPPORT), or no
// conntrack subsystem in it, which the kernel answers with EINVAL or
// EOPNOTSUPP when nf_conntrack_netlink is missing and cannot be loaded.
// Only the table dump returns these bare; a failed delete comes back
// wrapped in a count. Such a host can flush nothing, now or on any later
// boot, so the flush counts as done: an owed flush (owed.go) would
// otherwise keep the node refusing routing for good. A denied flush
// (EPERM) is not this: it stays an error.
func conntrackUnavailable(err error) bool {
	return errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP)
}
