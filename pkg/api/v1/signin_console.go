package v1

import (
	"context"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The console's routes of a split cell's sign-in state (internal/cluster
// fsm_signin.go, #2168 part 1), on the cell's servers:
//
//	GET    /v1/cluster/signin/proposals       the proposals, each with its status, and the file
//	POST   /v1/cluster/signin/proposals       {"id", "base_version", "content"}: propose a file
//	DELETE /v1/cluster/signin/proposals/{id}  withdraw one (204, also when none is there)
//	GET    /v1/cluster/signin/file            the version the cell holds, with no content
//
// On a remote cell each is Aerol's (internal/routetable aerol and
// aerolRead): a fleet ticket, the cell's PAT or its operator token. The
// customer reads and approves the proposals at their own gateways
// (signin.go is the cell's side of that). The leader answers all four, so
// a read never shows a copy that lags its own write; any other server
// forwards the call to it once, and the call keeps its caller. A node that
// serves no link answers 404 (cluster.ErrSignInOff): a flat cluster and a
// single node take no sign-in changes.

const clusterSignInLeaderHeader = "X-Cluster-Signin-Leader"

// signInConsoleCell is what the routes need of the leader: a server's
// (*cluster.Cluster).
type signInConsoleCell interface {
	ServesLink() bool
	SignIn() cluster.SignInState
	ProposeSignIn(context.Context, cluster.SignInProposalWrite) (*cluster.SignInProposal, error)
	ProposeSignInFile(context.Context, cluster.SignInProposalWrite) (*cluster.SignInProposal, error)
}

// signInProposeMaxBody bounds a proposal's body: a file of up to
// identity.MaxFileBytes as a JSON string, and room for the rest. An
// encoder may write one byte as six ("\u003c": Go's does for <, > and &),
// so the bound is six times the file; the cell, not the decoder, judges
// the file's size. A fleet ticket hashes at most 1 MiB of body (pkg/api
// maxTicketBody), so through a ticket a file near the limit is refused
// first; real identity files are a few KiB.
const signInProposeMaxBody = 6*identity.MaxFileBytes + 64<<10

// onSignInLeader runs serve on the leader of a cell that serves the link.
func (h *handlers) onSignInLeader(w http.ResponseWriter, r *http.Request, serve func(signInConsoleCell)) {
	// A single node holds the standalone Noop, which is no server: without
	// this it would answer 503, as though a retry could help.
	if h.deps.Service == nil || !h.deps.Service.ClusterEnabled() || h.deps.Service.Cluster() == nil {
		apihttp.WriteError(w, http.StatusNotFound, cluster.ErrSignInOff.Error())
		return
	}
	onClusterLeader(h, w, r, clusterSignInLeaderHeader, func(cell signInConsoleCell) {
		if !cell.ServesLink() {
			apihttp.WriteError(w, http.StatusNotFound, cluster.ErrSignInOff.Error())
			return
		}
		serve(cell)
	})
}

func (h *handlers) clusterSignInProposals(w http.ResponseWriter, r *http.Request) {
	h.onSignInLeader(w, r, func(cell signInConsoleCell) {
		st, now := cell.SignIn(), time.Now()
		file := signInCellFile(st.Current)
		out := models.SignInCellProposalList{Proposals: make([]models.SignInProposalView, 0, len(st.Proposals)), File: file}
		for _, p := range st.Proposals {
			out.Proposals = append(out.Proposals, signInCellProposal(p, file.Version, now))
		}
		apihttp.WriteJSON(w, http.StatusOK, out)
	})
}

func (h *handlers) clusterSignInFile(w http.ResponseWriter, r *http.Request) {
	h.onSignInLeader(w, r, func(cell signInConsoleCell) {
		apihttp.WriteJSON(w, http.StatusOK, signInCellFile(cell.SignIn().Current))
	})
}

// clusterSignInPropose puts a proposal and answers it as it stands: the
// new one, or the one a retry names. The proposer is the caller, as the
// credential names them; the customer's admin sees it at their gateway
// as Aerol's word.
func (h *handlers) clusterSignInPropose(w http.ResponseWriter, r *http.Request) {
	h.onSignInLeader(w, r, func(cell signInConsoleCell) {
		var req models.SignInProposeRequest
		if err := apihttp.DecodeJSONLimit(w, r, &req, signInProposeMaxBody); err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, `invalid JSON body: want {"id": "...", "base_version": N, "content": "..."}`)
			return
		}
		proposer, ok := signInProposer(r)
		if !ok {
			apihttp.WriteError(w, http.StatusForbidden, "a proposal needs a caller with a name: a fleet ticket that names its person, the cell's PAT or an API token")
			return
		}
		p, err := cell.ProposeSignInFile(r.Context(), cluster.SignInProposalWrite{
			ID: req.ID, BaseVersion: req.BaseVersion, Content: []byte(req.Content), Proposer: proposer,
		})
		if err != nil {
			writeSignInRefusal(w, err)
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, signInCellProposal(*p, signInCellFile(cell.SignIn().Current).Version, time.Now()))
	})
}

// clusterSignInWithdraw withdraws a proposal. One already gone is no
// change, so a retry answers 204 too.
func (h *handlers) clusterSignInWithdraw(w http.ResponseWriter, r *http.Request) {
	h.onSignInLeader(w, r, func(cell signInConsoleCell) {
		if _, err := cell.ProposeSignIn(r.Context(), cluster.SignInProposalWrite{ID: r.PathValue("id"), Withdraw: true}); err != nil {
			writeSignInRefusal(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// writeSignInRefusal answers a refused write with its status
// (cluster.SignInWriteStatus). What a retry may fix (a lost lead, an
// older server in the cell) is 503 with Retry-After.
func writeSignInRefusal(w http.ResponseWriter, err error) {
	status := cluster.SignInWriteStatus(err)
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	apihttp.WriteError(w, status, err.Error())
}

// signInProposer is the caller as a proposal names it. A retry must name
// the same proposer, or the cell refuses it as another proposal under the
// id (cluster sameSignInProposal compares it). A fleet ticket serves one
// call, so the console retries with a new ticket: its proposer is the
// person at Aerol the tickets name ("alice@aerol.ai (fleet ticket)"),
// never the ticket, whose id the action log and the API record keep. A
// ticket whose name is only white space (the ticket check allows it) is
// refused: falling back to its id would make each retry another proposer.
// Any other caller is its credential's ID, with its name when it has one
// ("operator" for the PAT).
func signInProposer(r *http.Request) (string, bool) {
	access, ok := controlplane.AccessFromContext(r.Context())
	if !ok {
		return "", false
	}
	name := strings.TrimSpace(controlplane.SanitizeDisplayName(access.Principal.Name))
	if access.Principal.Kind == controlplane.PrincipalFleetTicket {
		if name == "" {
			return "", false
		}
		return name + " (fleet ticket)", true
	}
	id := strings.TrimSpace(access.Principal.ID)
	if id == "" {
		return "", false
	}
	if name == "" || name == id {
		return id, true
	}
	return name + " (" + id + ")", true
}

// signInCellFile is the file's view, with no content.
func signInCellFile(cur *cluster.SignInFile) models.SignInCellFileView {
	if cur == nil {
		return models.SignInCellFileView{Source: models.SignInCellSourceInstall}
	}
	taken := time.Unix(0, cur.AppliedUnixNano).UTC()
	out := models.SignInCellFileView{
		Version: cur.Version, ContentSHA256: hex.EncodeToString(cur.ContentSHA256),
		Source: models.SignInCellSourceGateway, ProposalID: cur.ProposalID, TakenAt: &taken,
	}
	if cur.ProposalID != "" {
		out.Source = models.SignInCellSourceConsole
	}
	return out
}

// signInCellProposal is a proposal as the cell judges it: expired past its
// expiry by this server's clock, stale when made against a version the
// cell has passed (it can never be approved; propose it again on the
// current one), and pending otherwise.
func signInCellProposal(p cluster.SignInProposal, current uint64, now time.Time) models.SignInProposalView {
	out := models.SignInProposalView{
		ID: p.ID, BaseVersion: p.BaseVersion, ContentSHA256: hex.EncodeToString(p.ContentSHA256), Proposer: p.Proposer,
		CreatedAt: time.Unix(0, p.CreatedUnixNano).UTC(), ExpiresAt: time.Unix(0, p.ExpiresUnixNano).UTC(),
		Status: models.SignInProposalPending,
	}
	switch {
	case p.ExpiresUnixNano <= now.UnixNano():
		out.Status = models.SignInProposalExpired
	case p.BaseVersion < current:
		out.Status = models.SignInProposalStale
	}
	return out
}
