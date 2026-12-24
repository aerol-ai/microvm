package clusterroute

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// The routing refusals below answer tenants, and tenants never see node
// names. Two of them used to show one. A failed cluster lookup passed its
// error on: on a worker or a gateway node the lookup is a call to a server,
// and its error can hold that server's internal URL. And a sandbox whose
// owner has no address yet named the owner node. Both now answer in fixed
// words, with the same status as before. The error or the node goes to
// this node's log, spaced out (apihttp.LogLimiter) with one limiter per
// kind of line, so a caller that repeats a failing call cannot fill the
// log, and a burst of one kind never hides a line of another.
var (
	ownerAddressLog        apihttp.LogLimiter
	snapshotUnavailableLog apihttp.LogLimiter
	snapshotLeftLog        apihttp.LogLimiter
)

// A LookupKind is one kind of cluster lookup an API call makes. Its name is
// in the answer and the log line; its limiter spaces out only its own
// lines, so a burst of failed owner lookups cannot hide a snapshot-home
// lookup that failed for another reason.
type LookupKind struct {
	name string
	log  apihttp.LogLimiter
}

// The lookups whose failures WriteLookupFailed answers. A snapshot-home
// lookup is the same kind whether WrapSnapshot or a create from a snapshot
// tag (clustercreate) makes it.
var (
	OwnerLookup        = &LookupKind{name: "owner lookup"}
	SandboxNameLookup  = &LookupKind{name: "sandbox name lookup"}
	SnapshotHomeLookup = &LookupKind{name: "snapshot home lookup"}
)

// OwnerAddressUnknownMessage answers a call for a sandbox whose owner node
// has no forwarding address yet.
const OwnerAddressUnknownMessage = "cluster: the sandbox's node has no address yet; retry shortly"

// WriteLookupFailed answers a cluster lookup of kind that failed with a 503
// in fixed words, and logs the lookup's key (the sandbox id, name or
// snapshot asked for) and error. The caller sets any Retry-After first.
// A lookup that failed because this remote-mode node cannot reach its
// control cell gets the orchestrator_unreachable answer instead
// (WriteLookupFailedCode), without its code in this envelope.
func WriteLookupFailed(w http.ResponseWriter, write ErrorWriter, logger *slog.Logger, kind *LookupKind, key string, err error) {
	WriteLookupFailedCode(w, write, nil, logger, kind, key, err)
}

// WriteLookupFailedCode is WriteLookupFailed for a caller whose envelope
// carries an error code (v1's models.ErrorResponse): coded, when set,
// writes the orchestrator_unreachable answer with its code. The cut answer
// sets its own Retry-After over any the caller set.
func WriteLookupFailedCode(w http.ResponseWriter, write ErrorWriter, coded CodeErrorWriter, logger *slog.Logger, kind *LookupKind, key string, err error) {
	if errors.Is(err, cluster.ErrOrchestratorUnreachable) {
		kind.log.Warn(logger, key, "cluster: a lookup for an API call needs the control cell, which cannot be reached", "lookup", kind.name, "key", key, "error", err)
		cls := apihttp.Classify(err)
		cls.SetRetryAfter(w)
		if coded != nil {
			coded(w, cls.Status, cls.Code, cls.Message)
			return
		}
		write(w, cls.Status, cls.Message)
		return
	}
	kind.log.Warn(logger, key, "cluster: a lookup for an API call failed", "lookup", kind.name, "key", key, "error", err)
	write(w, http.StatusServiceUnavailable, "cluster: "+kind.name+" failed; retry shortly")
}

// WriteOwnerAddressUnknown answers a call for a sandbox whose owner node has
// no forwarding address yet (gossip lag, a node mid-boot): it counts the
// route miss, logs the node with key (the sandbox id or name asked for)
// and answers a 503 in fixed words. The line after a gap names the other
// nodes it held back.
func WriteOwnerAddressUnknown(w http.ResponseWriter, write ErrorWriter, logger *slog.Logger, key, nodeID string) {
	service.RecordRouteMiss()
	ownerAddressLog.Warn(logger, nodeID, "cluster: the sandbox's owner node has no address yet", "key", key, "node", nodeID)
	write(w, http.StatusServiceUnavailable, OwnerAddressUnknownMessage)
}

// ResetLogLimits lets the next refusal line of each kind through at once.
// Tests in the packages that wrap routes (v1 and the facades) call it, so
// one test's line does not hold back the next test's.
func ResetLogLimits() {
	for _, kind := range []*LookupKind{OwnerLookup, SandboxNameLookup, SnapshotHomeLookup} {
		kind.log.Reset()
	}
	ownerAddressLog.Reset()
	snapshotUnavailableLog.Reset()
	snapshotLeftLog.Reset()
}
