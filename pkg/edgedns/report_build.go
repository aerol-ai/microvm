package edgedns

import (
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"
)

// NewDNSState is a report's DNS part made from a Kubernetes condition (the
// operator's EdgeDNS), in the form Check takes: a status other than True,
// False or Unknown becomes Unknown; the reason keeps only its letters and
// digits, at most maxReportReason of them; the message has each control or
// format character as a space and is cut, at a rune, to maxReportMessage
// bytes.
func NewDNSState(status, reason, message string) DNSState {
	switch status {
	case DNSStatusTrue, DNSStatusFalse, DNSStatusUnknown:
	default:
		status = DNSStatusUnknown
	}
	reason = strings.Map(func(r rune) rune {
		if notReasonRune(r) {
			return -1
		}
		return r
	}, reason)
	if len(reason) > maxReportReason {
		reason = reason[:maxReportReason] // letters and digits only: one byte each
	}
	message = strings.Map(func(r rune) rune {
		if notMessageRune(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(message, ""))
	if len(message) > maxReportMessage {
		message = message[:maxReportMessage]
		for !utf8.ValidString(message) {
			message = message[:len(message)-1]
		}
	}
	return DNSState{Status: status, Reason: reason, Message: message}
}

// SortAddresses puts a report's addresses in the order the operator cuts
// them to MaxReportAddresses (#2234): IP addresses first, IPv4 before IPv6,
// each in address order (netip.Addr.Compare), then host names in string
// order. In string order "2600:..." comes before "3.x" to "9.x", so a
// dual-stack NLB in 5 or more zones would keep all its IPv6 addresses and
// lose IPv4 ones, and IPv4-only clients would reach fewer zones.
//
// An IPv4-mapped IPv6 address sorts as its IPv4 address. Two strings that
// name the same address (3.4.5.6 and ::ffff:3.4.5.6) are then ordered by
// their text, so the order is total: the same list always sorts the same
// way, and the cut does not change from one pass to the next.
func SortAddresses(list []string) {
	slices.SortFunc(list, compareReportAddress)
}

func compareReportAddress(a, b string) int {
	ia, errA := netip.ParseAddr(a)
	ib, errB := netip.ParseAddr(b)
	switch {
	case errA == nil && errB == nil:
		if c := ia.Unmap().Compare(ib.Unmap()); c != 0 {
			return c
		}
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	}
	return strings.Compare(a, b)
}
