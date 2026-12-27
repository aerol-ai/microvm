package cluster

import (
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/internal/routetable"
)

// A node calls a few of the customer's API routes as itself, with its own
// certificate and no forward marker (routetable selfCall: membership, the
// leader, an owner's capacity, and leaving or reading itself). A peer
// refuses such a call on any other customer route (pkg/api/apihttp
// node_self_calls.go, #2015). This is the sending side of that rule: DoPeer
// counts and logs a call the peer will refuse, and sends it all the same.
//
// It does not refuse, on purpose. The peer's refusal is the fence; a node
// that means harm skips its own checks, so one here adds no safety. What it
// could add is an outage: a call no test reaches that this check got wrong
// would fail on every node, where the peer can be put in observe
// (SB_NODE_SELF_CALLS) while a fix ships. And a peer on an older release
// still serves the call. So it only counts: the counter and the line say
// which call a release must fix, and every test run in the packages that
// reach DoPeer fails on any count (their TestMain reads
// UnlistedNodeCalls), so a new self-call is caught where it is written.

// ErrUnlistedNodeCall is a call this node sends a peer as itself (no
// forward marker) on a customer route whose row does not name Peer.
var ErrUnlistedNodeCall = errors.New("cluster: a node's own call to a customer route that no node calls as itself; the peer refuses it")

// unlistedNodeCalls counts the calls checkNodeSelfCall flagged, by route.
var unlistedNodeCalls = expvar.NewMap("aerolvm_cluster_node_unlisted_calls_total")

// unlistedNodeCallLog spaces out the lines: one route in a loop leaves one
// line per gap; the counter keeps the exact number. They go to slog's
// default handler, as DoPeer has no logger of its own (tests swap it).
var (
	unlistedNodeCallLog    loglimit.Limiter
	unlistedNodeCallLogger = slog.Default
)

// checkNodeSelfCall returns ErrUnlistedNodeCall, naming the route, for a
// request a peer would refuse when this node sends it as itself. A
// forward, a peer route, a listed customer route and a path with no route
// (the peer answers 404) are nil.
func checkNodeSelfCall(req *http.Request) (route string, err error) {
	if req == nil || req.Header.Get(HeaderForwarded) == "1" {
		return "", nil
	}
	_, pattern, row, ok := routetable.PeerReaches(req)
	if !ok || row.Allows(routetable.Peer) {
		return "", nil
	}
	return pattern, fmt.Errorf("%w (%s)", ErrUnlistedNodeCall, pattern)
}

// noteNodeSelfCall is DoPeer's sender check: it counts and logs what
// checkNodeSelfCall flags, and never stops the call.
func noteNodeSelfCall(req *http.Request) {
	route, err := checkNodeSelfCall(req)
	if err == nil {
		return
	}
	unlistedNodeCalls.Add(route, 1)
	unlistedNodeCallLog.Warn(unlistedNodeCallLogger(), route, "sending a peer a call it refuses", "route", route, "path", req.URL.Path, "error", err)
}

// UnlistedNodeCalls is the count checkNodeSelfCall flagged, by route, in
// this process. The TestMain of each package that reaches DoPeer fails the
// run when it is not empty.
func UnlistedNodeCalls() map[string]int64 {
	out := map[string]int64{}
	unlistedNodeCalls.Do(func(kv expvar.KeyValue) {
		if v, ok := kv.Value.(*expvar.Int); ok && v.Value() > 0 {
			out[kv.Key] = v.Value()
		}
	})
	return out
}
