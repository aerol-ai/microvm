package v1

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The upgrade pre-step's routes (plans/firecracker-v1.18-kvm.md §4.3).
// The work is the service's (internal/service/upgrade_prepare.go): one run
// per node, in the background; a POST answers at once and the caller polls
// GET. Every answer is the run's status or an upgradewire.ErrorResponse,
// as the node upgrade routes answer.

// maxUpgradePrepareBody bounds a POST body: a budget and an op.
const maxUpgradePrepareBody = 4 << 10

// decodeUpgradePrepare reads a POST body. An empty body is the default
// request. A field it does not know is refused: the call names no
// sandboxes (a node acts on all of its own), so a body that tries is
// answered 400, not quietly run on every sandbox.
func decodeUpgradePrepare(w http.ResponseWriter, r *http.Request) (upgradewire.UpgradePrepareRequest, bool) {
	var req upgradewire.UpgradePrepareRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxUpgradePrepareBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeNodeUpgradeError(w, http.StatusBadRequest, upgradewire.ErrorResponse{Error: "invalid_request",
			Reason: "decode body: " + err.Error() + "; the body takes only budget and op, never sandbox IDs"})
		return req, false
	}
	if _, err := req.Check(); err != nil {
		writeNodeUpgradeError(w, http.StatusBadRequest, upgradewire.ErrorResponse{Error: "invalid_request", Reason: err.Error()})
		return req, false
	}
	return req, true
}

// nodeUpgradePrepareStart is POST /v1/node/upgrade-prepare: 202 with a new
// run, 200 with the run there is (one running, or the latest when the
// request names its op and that run was not Unfinished).
func (h *handlers) nodeUpgradePrepareStart(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeUpgradePrepare(w, r)
	if !ok {
		return
	}
	h.startLocalUpgradePrepare(w, r, req)
}

func (h *handlers) startLocalUpgradePrepare(w http.ResponseWriter, r *http.Request, req upgradewire.UpgradePrepareRequest) {
	st, started, err := h.deps.Service.StartUpgradePrepare(r.Context(), req)
	if err != nil {
		code, ans := upgradePrepareRefusal(err)
		writeNodeUpgradeError(w, code, ans)
		return
	}
	auditlog.NoteTarget(r.Context(), st.Op)
	code := http.StatusOK
	if started {
		code = http.StatusAccepted
	}
	apihttp.WriteJSON(w, code, st)
}

// upgradePrepareRefusal is the answer to a run the service did not start:
// 400 for a request it cannot take, 503 while sandboxd stops, 500 else.
func upgradePrepareRefusal(err error) (int, upgradewire.ErrorResponse) {
	switch {
	case errors.Is(err, upgradewire.ErrBadUpgradePrepareRequest):
		return http.StatusBadRequest, upgradewire.ErrorResponse{Error: "invalid_request", Reason: err.Error()}
	case errors.Is(err, service.ErrUpgradePrepareStopping):
		return http.StatusServiceUnavailable, upgradewire.ErrorResponse{Error: "stopping", Reason: err.Error()}
	}
	return http.StatusInternalServerError, upgradewire.ErrorResponse{Error: "internal", Reason: err.Error()}
}

// nodeUpgradePrepareStatus is GET /v1/node/upgrade-prepare: the latest run,
// 404 not_found when none has run since sandboxd started.
func (h *handlers) nodeUpgradePrepareStatus(w http.ResponseWriter, _ *http.Request) {
	st, ok := h.deps.Service.UpgradePrepareStatus()
	if !ok {
		writeNodeUpgradeError(w, http.StatusNotFound, upgradewire.ErrorResponse{Error: "not_found",
			Reason: "no upgrade pre-step has run on this node since sandboxd started"})
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, st)
}

// localUpgradePrepare answers a POST or a GET for this node.
func (h *handlers) localUpgradePrepare(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		h.nodeUpgradePrepareStatus(w, r)
		return
	}
	h.nodeUpgradePrepareStart(w, r)
}

// clusterNodeUpgradePrepare is POST and GET
// /v1/cluster/nodes/{id}/upgrade-prepare: the same as the local route, on
// node {id}. A server sends it to the node over mTLS; the node acts on its
// own sandboxes only. A node that is not running, or a build from before
// the route, is a 404, which the operator reads as nothing to wait for.
// Single-node mode answers 503 like the other node routes.
func (h *handlers) clusterNodeUpgradePrepare(w http.ResponseWriter, r *http.Request) {
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	if _, single := c.(*cluster.Noop); c == nil || single {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "node id required")
		return
	}
	// The body is read here first, so a body the node would refuse is
	// refused before it goes anywhere.
	var req *upgradewire.UpgradePrepareRequest
	if r.Method == http.MethodPost {
		decoded, ok := decodeUpgradePrepare(w, r)
		if !ok {
			return
		}
		req = &decoded
	}
	if id == c.SelfNodeID() {
		if req == nil {
			h.nodeUpgradePrepareStatus(w, r)
		} else {
			h.startLocalUpgradePrepare(w, r, *req)
		}
		return
	}
	fwd, ok := c.(cluster.UpgradePrepareForwarder)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: only a server asks another node; send this to a server")
		return
	}
	ans, err := fwd.UpgradePrepareOnPeer(r.Context(), id, req)
	switch {
	case errors.Is(err, cluster.ErrUnknownMember) && nodeMissNeedsRetry(r, c, id):
		// Not "not running": this server's gossip may not have the node yet
		// (#1990). Nothing was sent to the node, so a POST is safe to send
		// again.
		setNodeReadRetryAfter(w)
		writeNodeUpgradeError(w, http.StatusServiceUnavailable, upgradewire.ErrorResponse{Error: "unavailable", Reason: nodeReadRetryText})
	case errors.Is(err, cluster.ErrUnknownMember), errors.Is(err, cluster.ErrUpgradePrepareUnsupported):
		writeNodeUpgradeError(w, http.StatusNotFound, upgradewire.ErrorResponse{Error: "not_found", Reason: err.Error()})
	case err != nil:
		writeNodeUpgradeError(w, http.StatusBadGateway, upgradewire.ErrorResponse{Error: "bad_gateway", Reason: err.Error()})
	case ans.Code >= 200 && ans.Code < 300:
		if req != nil {
			auditlog.NoteTarget(r.Context(), ans.Status.Op)
		}
		apihttp.WriteJSON(w, ans.Code, ans.Status)
	default:
		writeNodeUpgradeError(w, ans.Code, ans.Refusal)
	}
}

// clusterInternalUpgradePrepare is a node's half of
// clusterNodeUpgradePrepare. Only a server sends an operator's call on, so
// only a server's certificate gets it: a worker or gateway may not start
// another node's sandboxes.
func (h *handlers) clusterInternalUpgradePrepare(w http.ResponseWriter, r *http.Request) {
	peerID, leaf := internalPeer(r)
	if cluster.PeerRole(h.deps.Service.Cluster(), peerID, leaf) != cluster.JoinRoleServer {
		apihttp.WriteError(w, http.StatusForbidden, "cluster: only a server runs a node's upgrade pre-step")
		return
	}
	h.localUpgradePrepare(w, r)
}
