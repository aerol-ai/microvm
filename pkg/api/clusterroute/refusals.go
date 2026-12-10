package clusterroute

import (
	"log/slog"
	"net/http"

	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// The routing refusals below answer tenants, and tenants never see node
// names. Two of them used to show one. A failed cluster lookup passed its
// error on: on a worker or a gateway node the lookup is a call to a server,
// and its error can hold that server's internal URL. And a sandbox whose
// owner has no address yet named the owner node. Both now answer in fixed
// words, with the same status as before. The error or the node goes to
// this node's log, spaced out per kind (apihttp.LogLimiter), so a caller
// that repeats a failing call cannot fill the log.
var (
	lookupFailedLog apihttp.LogLimiter
	ownerAddressLog apihttp.LogLimiter
	snapshotNodeLog apihttp.LogLimiter
)

// OwnerAddressUnknownMessage answers a call for a sandbox whose owner node
// has no forwarding address yet.
const OwnerAddressUnknownMessage = "cluster: the sandbox's node has no address yet; retry shortly"

// WriteLookupFailed answers a cluster lookup that failed with a 503 in fixed
// words, and logs the lookup's key and error. what names the lookup ("owner
// lookup", "sandbox name lookup", "snapshot home lookup"); the caller sets
// any Retry-After first.
func WriteLookupFailed(w http.ResponseWriter, write ErrorWriter, logger *slog.Logger, what, key string, err error) {
	lookupFailedLog.Warn(logger, "cluster: a lookup for an API call failed", "lookup", what, "key", key, "error", err)
	write(w, http.StatusServiceUnavailable, "cluster: "+what+" failed; retry shortly")
}

// WriteOwnerAddressUnknown answers a call for a sandbox whose owner node has
// no forwarding address yet (gossip lag, a node mid-boot): it counts the
// route miss, logs the node with key (the sandbox id or name asked for)
// and answers a 503 in fixed words.
func WriteOwnerAddressUnknown(w http.ResponseWriter, write ErrorWriter, logger *slog.Logger, key, nodeID string) {
	service.RecordRouteMiss()
	ownerAddressLog.Warn(logger, "cluster: the sandbox's owner node has no address yet", "key", key, "node", nodeID)
	write(w, http.StatusServiceUnavailable, OwnerAddressUnknownMessage)
}

// ResetLogLimits lets the next refusal line of each kind through at once.
// Tests in the packages that wrap routes (v1 and the facades) call it, so
// one test's line does not hold back the next test's.
func ResetLogLimits() {
	lookupFailedLog.Reset()
	ownerAddressLog.Reset()
	snapshotNodeLog.Reset()
}
