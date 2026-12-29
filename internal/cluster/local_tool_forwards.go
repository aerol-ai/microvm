package cluster

import (
	"bytes"
	"encoding/json"
	"expvar"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A node's own token works on that node only (#2406).
//
// A node joined without the admin token holds a token of its own
// (internal/nodejoin pat.go). The tools on its machine use it: the aerolvm
// CLI, the SSH gateway, sandboxd's own commands. pkg/api marks a call made
// with it (ContextWithLocalCaller). No other node knows that token, so a
// forward of such a call drops it, and the node speaks for the call as
// itself (stampCaller, X-Cluster-Caller: node). A node's role can hold
// every permission (a server's does), so such a forward goes only where a
// tool on the node needs it to:
//
//	calls a node makes as itself anyway   rows that name Peer: membership,
//	                                      the leader, a node reading or
//	                                      removing itself (sandboxd's
//	                                      commands, sandboxd-node-
//	                                      lifecycle.sh)
//	the SSH gateway's calls               rows that name LocalTool, with
//	                                      what localToolCalls asks of each:
//	                                      its key check, GET
//	                                      /v1/sandboxes/{id} with no env,
//	                                      and the session it bridges for a
//	                                      sandbox it attested
//
// Every other such call stays on this node. It is refused before a byte
// leaves (refuseLocalToolForward), with a 403 that names the node the call
// would have gone to: the operator runs the command there, or uses the
// admin token or a login. That covers each way a caller's call leaves this
// node: an owner forward (ForwardHTTP), a worker's operator call sent to a
// server (ForwardToServer, pkg/api/v1 viaServers), and a call DoPeer sends
// with StampForward (a list fan-out, an image build, a template's owner).
// The peer refuses it too (pkg/api/apihttp node_forwards.go): the fence for
// a node on an older release, and for anything else that sends the header
// with a node's certificate.
//
// A forward to a node behind the link is not one of these, though it also
// speaks for itself (forwardsPATToLink, which stampCaller checks first). It
// goes as before: the 4 d wall keeps it to the command rows, which all name
// Peer.
//
// Unlike the self-call counter (node_self_calls.go), this refuses on the
// sending node. A self-call is sandboxd's own code, which a peer on an
// older release still serves; this is the operator's own call, and the
// answer must say where to run it. SB_NODE_SELF_CALLS=observe (pkg/api
// sets SetLocalToolForwardsObserve with it) counts and logs such a call
// and lets it go, for a release whose tool needs a call the list lacks.

var (
	// localToolForwardRefused counts the calls refused here, by route.
	localToolForwardRefused = expvar.NewMap("aerolvm_cluster_local_tool_forward_refused_total")
	// localToolForwardObserved counts the calls observe let go, by route.
	localToolForwardObserved = expvar.NewMap("aerolvm_cluster_local_tool_forward_observed_total")

	localToolForwardsObserve atomic.Bool
	// localToolForwardLog spaces out the lines, one route at a time; the
	// counters keep the exact numbers. They go to slog's default handler:
	// the forward paths have no logger of their own (tests swap it).
	localToolForwardLog    loglimit.Limiter
	localToolForwardLogger = slog.Default
)

// SetLocalToolForwardsObserve sets SB_NODE_SELF_CALLS=observe for the
// sending side: true lets a local tool's call go to another node on any
// route, counted and logged. pkg/api/apihttp SetNodeSelfCalls calls it.
func SetLocalToolForwardsObserve(observe bool) { localToolForwardsObserve.Store(observe) }

// localToolCalls is what a LocalTool row asks of a call, by the row's
// pattern. TestLocalToolCallsMatchTheRows keeps the keys to the rows.
var localToolCalls = map[string]func(*http.Request) bool{
	"GET /v1/sandboxes/{id}":                withoutEnv,
	"/v1/sandboxes/{id}/sessions":           sshGatewayBridged,
	"/v1/sandboxes/{id}/sessions/{path...}": sshGatewayBridged,
}

// NodeForwardAllowed reports whether a forward a node speaks for itself
// may carry r to pattern, a route whose API row is row: a row that names
// Peer (the node reaches it as itself anyway) or Anyone (a public route,
// such as the catch-all's 404: no caller to speak for), or a row that
// names LocalTool, when r is the call that row is for.
func NodeForwardAllowed(pattern string, row routetable.Row, r *http.Request) bool {
	if row.Allows(routetable.Peer | routetable.Anyone) {
		return true
	}
	need, ok := localToolCalls[pattern]
	return ok && row.Allows(routetable.LocalTool) && need(r)
}

// withoutEnv reports a sandbox read that asks for no env. It reads
// include_env as pkg/api/apihttp IncludeEnvRequested does; that package's
// test holds the two together.
func withoutEnv(r *http.Request) bool {
	switch strings.TrimSpace(strings.ToLower(r.URL.Query().Get("include_env"))) {
	case "true", "1", "yes":
		return false
	}
	return true
}

// sshGatewayBridged reports a call the SSH gateway bridged for a sandbox's
// key holder. pkg/api puts the call on the context only on a sessions
// route and only for that route's sandbox, once it checked the gateway's
// MAC (on this node) or the edge's marker from a verified peer (on the
// owner).
func sshGatewayBridged(r *http.Request) bool {
	_, ok := auditlog.SSHGatewayCallFromContext(r.Context())
	return ok
}

// refuseLocalToolForward reports whether r, on its way to target, must
// stay on this node: a call a local tool made with this node's own token,
// that this node would speak for, on a route no such forward may reach.
// It counts and logs each one it finds; under observe it lets it go. A
// path that matches no row goes: the peer answers 404 or 405, and no route
// runs (the API's public catch-all is a row that takes it too).
func refuseLocalToolForward(r *http.Request, target *url.URL) bool {
	if r == nil || !LocalCallerFromContext(r.Context()) || isLinkURL(target) {
		return false
	}
	// stampCaller's own order: a Kubernetes caller's forward is its own.
	if access, _ := controlplane.AccessFromContext(r.Context()); access.Principal.Kind == controlplane.PrincipalKubernetes {
		return false
	}
	_, pattern, row, ok := routetable.PeerReaches(r)
	if !ok || NodeForwardAllowed(pattern, row, r) {
		return false
	}
	observe := localToolForwardsObserve.Load()
	msg := "kept a local tool's call on this node: its token works on this node only"
	if observe {
		localToolForwardObserved.Add(pattern, 1)
		msg = "a local tool's call went to another node; SB_NODE_SELF_CALLS=observe let it through"
	} else {
		localToolForwardRefused.Add(pattern, 1)
	}
	localToolForwardLog.Warn(localToolForwardLogger(), pattern, msg, "route", pattern, "path", r.URL.Path)
	return !observe
}

// localToolForwardMessage is the answer to a refused call. where names the
// node it would have gone to.
func localToolForwardMessage(where string) string {
	return "this node's own token works on this node only, and this call goes to " + where +
		": run the command there, or use the admin token or a login (aerolvm login)"
}

// refuseLocalToolForwardTo is refuseLocalToolForward for a forward to
// target, and writes the 403 when it refuses.
func refuseLocalToolForwardTo(w http.ResponseWriter, r *http.Request, target Endpoint) bool {
	u, _ := url.Parse(strings.TrimSpace(target.InternalURL))
	if !refuseLocalToolForward(r, u) {
		return false
	}
	where := "another node"
	if id := strings.TrimSpace(target.NodeID); id != "" {
		where = "node " + id
	}
	writeLocalToolForwardRefused(w, where)
	return true
}

// writeLocalToolForwardRefused writes the 403 for a refused call.
func writeLocalToolForwardRefused(w http.ResponseWriter, where string) {
	writeJSON(w, http.StatusForbidden, models.ErrorResponse{Error: localToolForwardMessage(where)})
}

// serversNamed names the servers a worker's call to a server would have
// gone to (ForwardToServer tries them in turn). They are few: the Raft
// voters.
func (a *Agent) serversNamed() string {
	var ids []string
	for _, m := range a.controlPlaneMembers() {
		if id := strings.TrimSpace(m.NodeID); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return "a server"
	}
	slices.Sort(ids)
	return "a server (" + strings.Join(slices.Compact(ids), ", ") + ")"
}

// localToolRefusal is DoPeer's answer to a refused call: the 403 a peer on
// this release would give, made here so the call never leaves this node.
// DoPeer's callers already read a peer's 403: a list counts the peer as
// missing, a build or a template call passes the answer on.
func localToolRefusal(req *http.Request) *http.Response {
	body, _ := json.Marshal(models.ErrorResponse{Error: localToolForwardMessage("another node")})
	return &http.Response{
		Status:        "403 Forbidden",
		StatusCode:    http.StatusForbidden,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
