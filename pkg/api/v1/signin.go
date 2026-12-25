package v1

import (
	"context"
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// The routes of a split cell's sign-in state (internal/cluster
// fsm_signin.go), on the cell's servers. Both are a gateway's: it reads
// the feed to show proposals to the customer's admin and to fetch the
// current file, and it sends the approvals it signed. Workers take the
// file from a gateway, never from the cell, so the cell cannot roll a
// worker back on its own (plan Phase 4i).

// signInCell is what the routes need of this node's cluster: a server's
// (*cluster.Cluster).
type signInCell interface {
	SignIn() cluster.SignInState
	ApproveSignIn(context.Context, cluster.SignInApproveWrite) (*cluster.SignInFile, error)
}

// signInApproveMaxBody bounds an approval's body: a Helm file of up to
// identity.MaxFileBytes, base64 in the JSON, and room for the rest.
const signInApproveMaxBody = identity.MaxFileBytes*4/3 + 64<<10

// refuseSignInPeer answers a sign-in call this node does not take, and
// reports whether it did: 503 on a node with no placement state, 404 on a
// cell that serves no link, 403 from a peer whose role may not make it.
// The role comes from the verified certificate and the admitted record
// (cluster.PeerRole), never from the request.
func (h *handlers) refuseSignInPeer(w http.ResponseWriter, r *http.Request, roles ...string) (signInCell, bool) {
	cell, ok := h.deps.Service.Cluster().(signInCell)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return nil, true
	}
	if !h.servesLink() {
		apihttp.WriteError(w, http.StatusNotFound, cluster.ErrSignInOff.Error())
		return nil, true
	}
	peerID, leaf := internalPeer(r)
	role := cluster.PeerRole(h.deps.Service.Cluster(), peerID, leaf)
	for _, want := range roles {
		if role == want {
			return cell, false
		}
	}
	// No honest node calls a route its role may not, so each refusal is
	// logged for the operator.
	if h.deps.Logger != nil {
		h.deps.Logger.Warn("cluster: refused a sign-in call from a node whose role may not make it", "peer", peerID, "role", role, "path", r.URL.Path)
	}
	apihttp.WriteError(w, http.StatusForbidden, "cluster: only a gateway reads and approves sign-in changes")
	return nil, true
}

// clusterInternalSignIn is the feed: the current file and the proposals
// this server holds. A server cut off from the leader answers 503, so the
// gateway reads the next. The gateway checks the file's approval itself,
// so this route trusts nothing it serves. A server may read it too, for
// an operator's look.
func (h *handlers) clusterInternalSignIn(w http.ResponseWriter, r *http.Request) {
	cell, refused := h.refuseSignInPeer(w, r, cluster.JoinRoleIngress, cluster.JoinRoleServer)
	if refused {
		return
	}
	if !cluster.PlacementViewFresh(h.deps.Service.Cluster()) {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this server lost contact with the leader")
		return
	}
	st := cell.SignIn()
	if r.URL.Query().Get(cluster.SignInCurrentParam) == "1" {
		st.Proposals = []cluster.SignInProposal{}
	}
	apihttp.WriteJSON(w, http.StatusOK, st)
}

// clusterInternalSignInApprove takes an approval a gateway signed. Only a
// gateway sends one, never a worker or a server. On the leader only;
// another server answers 503 and the gateway tries the next
// (doServerJSON). Each refusal has its own status, and its message keeps
// the sentinel's text, so the gateway gets ErrSignInStale and the rest
// back (cluster.SignInWriteStatus).
func (h *handlers) clusterInternalSignInApprove(w http.ResponseWriter, r *http.Request) {
	cell, refused := h.refuseSignInPeer(w, r, cluster.JoinRoleIngress)
	if refused {
		return
	}
	var req cluster.SignInApproveWrite
	if err := apihttp.DecodeJSONLimit(w, r, &req, signInApproveMaxBody); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	cur, err := cell.ApproveSignIn(r.Context(), req)
	if err != nil {
		apihttp.WriteError(w, cluster.SignInWriteStatus(err), err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cur)
}
