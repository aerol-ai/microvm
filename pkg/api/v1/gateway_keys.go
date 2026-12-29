package v1

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// The routes of a remote cell's gateways' signed key entries
// (internal/cluster fsm_gateway_keys.go). A gateway publishes them after it
// writes its signing Secret; every node reads them. Both answer on the
// cell's servers, and the read on a signer gateway too, from its own
// signer (internal/service gateway_signing.go).

// gatewayKeysCell is what the routes need of this node's cluster: a
// server's (*cluster.Cluster).
type gatewayKeysCell interface {
	GatewayKeys() (cluster.GatewayKeys, bool)
	WriteGatewayKeys(context.Context, cluster.GatewayKeys) (cluster.GatewayKeys, error)
}

// clusterInternalGatewayKeys is the feed: the entries this server holds,
// generation 0 while no gateway has published. A server cut off from the
// leader answers 503, so the node reads the next. A worker checks every
// entry itself, so this route trusts nothing it serves. A read that names
// the tag of the entries it holds (cluster.GatewayKeysTagParam) gets them
// as "not modified" when they are this node's (#2104): a server's 304,
// a signer gateway's answer with no entries.
func (h *handlers) clusterInternalGatewayKeys(w http.ResponseWriter, r *http.Request) {
	// A signer gateway answers with its own entries: during a link cut it
	// is a worker's only source (condition 5). 503 while it holds no state,
	// so the worker reads the next gateway.
	after, err := revokedAfter(r)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	signInAbove, err := signInVersion(r)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	held := r.URL.Query().Get(cluster.GatewayKeysTagParam)
	if rec, signer, err := h.deps.Service.GatewayKeysFromSigner(after, signInAbove); signer {
		if err != nil {
			apihttp.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		// Only the entries: the revoked list and the identity file have
		// their own versions (above).
		if held != "" && held == cluster.GatewayKeysTag(rec.GatewayKeys) {
			rec.Entries, rec.EntriesUnchanged = nil, true
		}
		apihttp.WriteJSON(w, http.StatusOK, rec)
		return
	}
	cell, ok := h.deps.Service.Cluster().(gatewayKeysCell)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	if !cluster.PlacementViewFresh(h.deps.Service.Cluster()) {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this server lost contact with the leader")
		return
	}
	rec, _ := cell.GatewayKeys()
	if held != "" && held == cluster.GatewayKeysTag(rec) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, rec)
}

// clusterInternalGatewayKeysWrite takes a gateway's entries. Only a
// gateway (an ingress certificate) may publish, never a worker or a
// server (condition 1 of the plan's 4b decision): a server writes the
// FSM anyway, but this keeps the route from being the way it does. On
// the leader only; another server answers 503 and the gateway tries the
// next (doServerJSON).
func (h *handlers) clusterInternalGatewayKeysWrite(w http.ResponseWriter, r *http.Request) {
	cell, ok := h.deps.Service.Cluster().(gatewayKeysCell)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	peerID, leaf := internalPeer(r)
	if role := cluster.PeerRole(h.deps.Service.Cluster(), peerID, leaf); role != cluster.JoinRoleIngress {
		apihttp.WriteError(w, http.StatusForbidden, "only a gateway publishes gateway key entries")
		return
	}
	// A flat cluster's gateways hold no signing keys. WriteGatewayKeys
	// refuses too; this keeps the write from reaching it at all.
	if !h.servesLink() {
		apihttp.WriteError(w, http.StatusNotFound, cluster.ErrGatewayKeysOff.Error())
		return
	}
	var req cluster.GatewayKeys
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	rec, err := cell.WriteGatewayKeys(r.Context(), req)
	if err != nil {
		apihttp.WriteError(w, gatewayKeysWriteStatus(err), err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, rec)
}

// gatewayKeysWriteStatus maps a refused write: 404 on a cell with no
// link, 400 for entries of the wrong shape, 409 when a newer generation
// stands (the gateway reads its Secret again), and 503 for what a retry,
// here or on another server, may fix.
func gatewayKeysWriteStatus(err error) int {
	switch {
	case errors.Is(err, cluster.ErrGatewayKeysOff):
		return http.StatusNotFound
	case errors.Is(err, cluster.ErrGatewayKeysInvalid):
		return http.StatusBadRequest
	case errors.Is(err, cluster.ErrGatewayKeysStale):
		return http.StatusConflict
	}
	return http.StatusServiceUnavailable
}

// signInVersion reads cluster.SignInVersionParam: the approved identity
// file's version the reader uses, nil from a reader that does not ask.
func signInVersion(r *http.Request) (*uint64, error) {
	q := r.URL.Query()
	if !q.Has(cluster.SignInVersionParam) {
		return nil, nil
	}
	v, err := strconv.ParseUint(q.Get(cluster.SignInVersionParam), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%s must be a version number", cluster.SignInVersionParam)
	}
	return &v, nil
}

// revokedAfter reads cluster.RevokedMarkParam: the revoked list's
// version the reader holds, nil when it holds none.
func revokedAfter(r *http.Request) (*gatewaysigner.RevokedMark, error) {
	q := r.URL.Query()
	if !q.Has(cluster.RevokedMarkParam) {
		return nil, nil
	}
	m, err := gatewaysigner.ParseRevokedMark(q.Get(cluster.RevokedMarkParam))
	if err != nil {
		return nil, fmt.Errorf("%s must be <version>.<tag>", cluster.RevokedMarkParam)
	}
	return &m, nil
}
