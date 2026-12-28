//go:build linux

package hostport

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// FlushConntrackStale's filter reads a kernel flow: TCP only, by its
// original destination port and its reply source. No netlink call: the
// filter is matched against flows built here.
func TestStaleFlowsFilter(t *testing.T) {
	keep := []Target{dnat("10.0.0.9:5432", true), {Kind: Redirect, RedirectPort: 21215}}
	flow := func(proto uint8, dport uint16, replyIP net.IP, replyPort uint16) *netlink.ConntrackFlow {
		return &netlink.ConntrackFlow{
			Forward: netlink.IPTuple{Protocol: proto, DstPort: dport},
			Reverse: netlink.IPTuple{Protocol: proto, SrcIP: replyIP, SrcPort: replyPort},
		}
	}
	for _, tc := range []struct {
		name string
		flow *netlink.ConntrackFlow
		cut  bool
	}{
		{"the old target", flow(unix.IPPROTO_TCP, 22000, net.ParseIP("10.0.0.5"), 5432), true},
		{"the new target", flow(unix.IPPROTO_TCP, 22000, net.ParseIP("10.0.0.9"), 5432), false},
		{"the new target, 4-byte address", flow(unix.IPPROTO_TCP, 22000, net.ParseIP("10.0.0.9").To4(), 5432), false},
		{"redirected here", flow(unix.IPPROTO_TCP, 22000, net.ParseIP("192.0.2.10"), 21215), false},
		{"another host port", flow(unix.IPPROTO_TCP, 22001, net.ParseIP("10.0.0.5"), 5432), false},
		{"UDP", flow(unix.IPPROTO_UDP, 22000, net.ParseIP("10.0.0.5"), 5432), false},
		{"no reply source", flow(unix.IPPROTO_TCP, 22000, nil, 5432), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (staleFlows{22000, keep}).MatchConntrackFlow(tc.flow); got != tc.cut {
				t.Fatalf("match = %v, want %v", got, tc.cut)
			}
		})
	}
}
