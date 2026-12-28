package harness

import "sort"

// A connect scan from the runner (UC-328) reads "open" for every port the
// runner's own network answers. Some networks answer a TCP connect for any
// address: a mobile carrier did for port 21, so a scan of a node that never
// listened on 21 found it open, and a port the node really opened there
// would look the same. The scan finds such ports by dialing them on
// addresses that route nowhere first.

// NowhereAddrs route nowhere: TEST-NET-1 and TEST-NET-2 (RFC 5737) are
// for documentation only, so no host on the internet answers there. A
// connect that succeeds to one was answered by the runner's network.
var NowhereAddrs = []string{"192.0.2.1", "198.51.100.1"}

// ScanFunc is a connect scan of host's ports: the ports that answered, and
// whether the scanner ran short of file descriptors (which reads as closed).
type ScanFunc func(host string, ports []int) (open []int, exhausted bool)

// NetworkAnswered dials ports on each of NowhereAddrs with scan and returns
// the ports any of them answered, sorted: on those ports this network
// answers for every address, so a scan from here proves nothing. exhausted
// is any scan's.
func NetworkAnswered(ports []int, scan ScanFunc) (answered []int, exhausted bool) {
	if len(ports) == 0 {
		return nil, false
	}
	seen := map[int]bool{}
	for _, addr := range NowhereAddrs {
		open, ex := scan(addr, ports)
		exhausted = exhausted || ex
		for _, p := range open {
			if !seen[p] {
				seen[p] = true
				answered = append(answered, p)
			}
		}
	}
	sort.Ints(answered)
	return answered, exhausted
}

// PortScanVerdict is what one node's scan shows.
type PortScanVerdict struct {
	// Unexpected are open ports no rule allows, on which the network does
	// not answer for every address: the node listens there. A finding.
	Unexpected []int
	// Unproven are open ports no rule allows, on which the network answers
	// for every address (NetworkAnswered): the scan cannot tell whether the
	// node listens there.
	Unproven []int
}

// JudgePortScan sorts a node's open ports: allowed(p) ports are fine; of
// the rest, those in networkAnswered are Unproven and the others are
// Unexpected. Both lists keep open's order.
func JudgePortScan(open []int, allowed func(int) bool, networkAnswered []int) PortScanVerdict {
	byNetwork := map[int]bool{}
	for _, p := range networkAnswered {
		byNetwork[p] = true
	}
	var v PortScanVerdict
	for _, p := range open {
		switch {
		case allowed(p):
		case byNetwork[p]:
			v.Unproven = append(v.Unproven, p)
		default:
			v.Unexpected = append(v.Unexpected, p)
		}
	}
	return v
}
