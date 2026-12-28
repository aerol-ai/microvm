//go:build linux

package hostport

import (
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// FlushConntrack drops tracked TCP connections whose ORIGINAL destination
// port is hostPort. Without this, DNAT'd sessions outlive their rule and an
// unexpose would not cut access. A host with no conntrack at all has
// nothing to flush (conntrackFlushResult).
func FlushConntrack(hostPort int) error {
	filter := &netlink.ConntrackFilter{}
	if err := filter.AddProtocol(unix.IPPROTO_TCP); err != nil {
		return err
	}
	if err := filter.AddPort(netlink.ConntrackOrigDstPort, uint16(hostPort)); err != nil {
		return err
	}
	_, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, filter)
	return conntrackFlushResult(err)
}

// FlushConntrackStale drops tracked TCP connections whose original
// destination port is hostPort and that reach none of keep, told by their
// reply source. It is the owed flush of a host port that has a target
// again (owed.go): the flows its old target still holds go, and keep's
// stay.
func FlushConntrackStale(hostPort int, keep []Target) error {
	_, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, staleFlows{hostPort, keep})
	return conntrackFlushResult(err)
}

// staleFlows is FlushConntrackStale's filter.
type staleFlows struct {
	hostPort int
	keep     []Target
}

func (s staleFlows) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	if flow.Forward.Protocol != unix.IPPROTO_TCP {
		return false
	}
	// A reply source that does not parse reaches none of keep: cut.
	ip, _ := netip.AddrFromSlice(flow.Reverse.SrcIP)
	return staleFlow(s.hostPort, flow.Forward.DstPort, netip.AddrPortFrom(ip.Unmap(), flow.Reverse.SrcPort), s.keep)
}
