package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// API tokens over the cluster (plans/identity-and-access.md §5.4).
//
//	create/revoke on any node ─► server tier ─► leader: fv gate ─► opPutAPIToken / opDeleteAPIToken
//	worker or ingress node ────► TokenMirror polls GET tokens?since=N (304 | delta | resnapshot)
//	                             └► page walk: GET tokens/page?after=…
//	server node ───────────────► reads its own FSM (always current)
//
// Writes use a dedicated internal endpoint, like egress profiles, for two
// reasons: the caller needs the stored record back, and only a leader that
// has checked every Raft server's build may apply a token op, so an older
// leader can never commit an op its followers would apply and it wouldn't
// (or the reverse).
const (
	PublicInternalAPITokenWritePath   = "/v1/cluster/internal/tokens/write"
	PublicInternalAPITokenChangesPath = "/v1/cluster/internal/tokens"
	PublicInternalAPITokenPagePath    = "/v1/cluster/internal/tokens/page"
)

// Outcome codes of a token write, carried in a 200 body so the sentinel
// survives any number of forwarding hops.
const (
	apiTokenCodeNameTaken      = "name_taken"
	apiTokenCodeIDTaken        = "id_taken"
	apiTokenCodeClusterVersion = "cluster_version"
	apiTokenCodeTTL            = "ttl"
	apiTokenCodeWriterRefused  = "writer_refused"
	apiTokenCodeCellOwn        = "cell_own"
	apiTokenCodeSignedLimit    = "signed_limit"
	// The uncarry (fsm_token_uncarry.go): no current generation, or a
	// record that names no ids or too many.
	apiTokenCodeUncarryGeneration = "uncarry_generation"
	apiTokenCodeUncarryInvalid    = "uncarry_invalid"
	// A token's first use and renewal (fsm_token_first_use.go): the token
	// a successor renews is gone, the successor is not its renewal, or a
	// write that names a first use is not one.
	apiTokenCodeRenewedGone   = "renewed_gone"
	apiTokenCodeRenewal       = "renewal_invalid"
	apiTokenCodeFirstUseShape = "first_use_shape"
)

// MaxLiveSignedTokens is the leader's cap on the live API token records a
// remote cell's gateways signed (#2099 review P3-19). The gateways count
// their own creates in their signer Secret and stop at 20,000 made and
// revoked (gatewaysigner MaxRevoked). But a Secret put back from a backup
// forgets the tokens made since, so after the operator acknowledges that
// reset the gateways could make up to that many again. The cell checks
// what it holds, so its token store stays bounded either way. It is a
// soft cap: the leader counts what it has applied, so creates in flight
// across a leader change can pass it by a few.
const MaxLiveSignedTokens = 20_000

var (
	// ErrAPITokenTTL is a token create the leader refused because the token
	// would outlive the leader's SB_TOKEN_MAX_TTL (400 on the public path,
	// which refuses the same request before it gets here).
	ErrAPITokenTTL = errors.New("cluster: API token lifetime is longer than the leader's SB_TOKEN_MAX_TTL")
	// ErrAPITokenWriterRefused is a token write sent by a node that may not
	// send one: anything but a server.
	ErrAPITokenWriterRefused = errors.New("cluster: only servers write API tokens")
	// ErrAPITokenSignedLimit is a signed token create the leader refused:
	// the cell holds MaxLiveSignedTokens live records its gateways signed.
	ErrAPITokenSignedLimit = errors.New("cluster: the cell holds the most live API token records its gateways may sign")
	// ErrAPITokenCellOwn is a revoke a gateway sent as itself of a record
	// with no customer signature: one of the cell's own tokens, which the
	// customer's gateway does not remove (signedOnlyDelete).
	ErrAPITokenCellOwn = errors.New("cluster: the token record has no customer signature: it is one of the cell's own, which a gateway does not revoke")
)

// apiTokenTTLSkew is how far the leader's clock may lag the node that took
// the create: that node sets ExpiresAt from its own clock, so a token made
// at the full SB_TOKEN_MAX_TTL there must still pass here.
const apiTokenTTLSkew = 5 * time.Minute

// APITokenWriteRequest creates a token (Delete false, Token set) or revokes
// one (Delete true, ID set). A create carries the secret's hash only.
// SignedOnly marks a revoke a remote cell's gateway sent as itself: it may
// remove only a record with the customer's signature (signedOnlyDelete).
// The server that takes the call from the gateway sets it, never the
// gateway (pkg/api/v1 clusterInternalAPITokenWrite), and a server that
// forwards the call keeps it. With Uncarry set it is neither a create nor
// a revoke: it lifts the carry of the current cell generation from the
// ids named, or from all (fsm_token_uncarry.go).
type APITokenWriteRequest struct {
	Delete     bool                 `json:"delete,omitempty"`
	Token      identity.TokenRecord `json:"token"`
	ID         string               `json:"id,omitempty"`
	SignedOnly bool                 `json:"signed_only,omitempty"`
	Uncarry    *TokenUncarryRequest `json:"uncarry,omitempty"`
	// ProposedBy, on a revoke, is who proposed it, for the token feed
	// (action_log_proposer.go): NodeProposer of the gateway that sent a
	// customer's revoke, which the internal write route sets from the
	// mTLS peer and never takes from a gateway's body; or ServerProposer
	// of the server the call reached, set there before it forwards. A
	// server peer's value is kept, so a follower's hop keeps it. A first
	// use carries it too: a successor's mark deletes its old token.
	ProposedBy string `json:"proposed_by,omitempty"`
	// ReplaceHash, on a renewal's successor (Token.RenewedFrom), is the
	// secret hash of the stored successor it may replace while unused
	// (fsm_token_first_use.go). FirstUse, with nothing else set, writes a
	// token's first use.
	ReplaceHash []byte            `json:"replace_hash,omitempty"`
	FirstUse    *APITokenFirstUse `json:"first_use,omitempty"`
	// expired marks the leader's expiry sweep: its delete leaves the
	// token's pending renewal (opDeleteAPIToken APITokenExpired).
	// Unexported, so it never crosses the wire: a forwarded or decoded
	// delete is a revoke, and ends the renewal.
	expired bool
}

// TokenUncarryRequest names the tokens to lift from the carry, or all. The
// leader adds the cell generation.
type TokenUncarryRequest struct {
	IDs []string `json:"ids,omitempty"`
	All bool     `json:"all,omitempty"`
}

// APITokenWriteResponse is the outcome. Code is set, and Token empty, when
// the FSM or the upgrade gate refused the write.
type APITokenWriteResponse struct {
	Token   identity.TokenRecord `json:"token"`
	Code    string               `json:"code,omitempty"`
	Message string               `json:"message,omitempty"`
	// EndedRenewals, on a revoke, is the chain of unused successors it
	// ended with the token, in order, for the revoking node's audit
	// records.
	EndedRenewals []string `json:"ended_renewals,omitempty"`
	// Uncarry is the stored record after an uncarry: the generation's ids
	// so far, all of them, or all.
	Uncarry *identity.TokenUncarry `json:"uncarry,omitempty"`
}

// APITokenWriteOutcome turns a write error into the body a peer gets, and
// err back into the same error, so sentinels survive forwarding.
func APITokenWriteOutcome(err error) APITokenWriteResponse {
	switch {
	case errors.Is(err, ErrAPITokenNameTaken):
		return APITokenWriteResponse{Code: apiTokenCodeNameTaken, Message: err.Error()}
	case errors.Is(err, ErrAPITokenIDTaken):
		return APITokenWriteResponse{Code: apiTokenCodeIDTaken, Message: err.Error()}
	case errors.Is(err, ErrClusterVersion):
		return APITokenWriteResponse{Code: apiTokenCodeClusterVersion, Message: err.Error()}
	case errors.Is(err, ErrAPITokenTTL):
		return APITokenWriteResponse{Code: apiTokenCodeTTL, Message: err.Error()}
	case errors.Is(err, ErrAPITokenWriterRefused):
		return APITokenWriteResponse{Code: apiTokenCodeWriterRefused, Message: err.Error()}
	case errors.Is(err, ErrAPITokenCellOwn):
		return APITokenWriteResponse{Code: apiTokenCodeCellOwn, Message: err.Error()}
	case errors.Is(err, ErrAPITokenSignedLimit):
		return APITokenWriteResponse{Code: apiTokenCodeSignedLimit, Message: err.Error()}
	case errors.Is(err, ErrTokenUncarryGeneration):
		return APITokenWriteResponse{Code: apiTokenCodeUncarryGeneration, Message: err.Error()}
	case errors.Is(err, identity.ErrTokenUncarryInvalid):
		return APITokenWriteResponse{Code: apiTokenCodeUncarryInvalid, Message: err.Error()}
	case errors.Is(err, identity.ErrRenewedTokenGone):
		return APITokenWriteResponse{Code: apiTokenCodeRenewedGone, Message: err.Error()}
	case errors.Is(err, identity.ErrTokenRenewal):
		return APITokenWriteResponse{Code: apiTokenCodeRenewal, Message: err.Error()}
	case errors.Is(err, ErrAPITokenFirstUseShape):
		return APITokenWriteResponse{Code: apiTokenCodeFirstUseShape, Message: err.Error()}
	}
	return APITokenWriteResponse{}
}

func (r APITokenWriteResponse) err() error {
	var sentinel error
	switch r.Code {
	case "":
		return nil
	case apiTokenCodeNameTaken:
		sentinel = ErrAPITokenNameTaken
	case apiTokenCodeIDTaken:
		sentinel = ErrAPITokenIDTaken
	case apiTokenCodeClusterVersion:
		sentinel = ErrClusterVersion
	case apiTokenCodeTTL:
		sentinel = ErrAPITokenTTL
	case apiTokenCodeWriterRefused:
		sentinel = ErrAPITokenWriterRefused
	case apiTokenCodeCellOwn:
		sentinel = ErrAPITokenCellOwn
	case apiTokenCodeSignedLimit:
		sentinel = ErrAPITokenSignedLimit
	case apiTokenCodeUncarryGeneration:
		sentinel = ErrTokenUncarryGeneration
	case apiTokenCodeUncarryInvalid:
		sentinel = identity.ErrTokenUncarryInvalid
	case apiTokenCodeRenewedGone:
		sentinel = identity.ErrRenewedTokenGone
	case apiTokenCodeRenewal:
		sentinel = identity.ErrTokenRenewal
	case apiTokenCodeFirstUseShape:
		sentinel = ErrAPITokenFirstUseShape
	default:
		return fmt.Errorf("cluster: API token write: %s: %s", r.Code, r.Message)
	}
	return fmt.Errorf("%w (%s)", sentinel, r.Message)
}

// WriteAPIToken creates or revokes a token. The leader checks the upgrade
// gate and applies; a follower forwards one hop to the leader. The
// enrollment gate runs first, on both. The proposer stamps the time into
// the entry, so every replica applies the same one.
func (c *Cluster) WriteAPIToken(ctx context.Context, req APITokenWriteRequest) (APITokenWriteResponse, error) {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return APITokenWriteResponse{}, fmt.Errorf("cluster: node holds no placement state")
	}
	// Before the forward, on every server: an older leader has no such
	// check, and would propose an enrollment token its own build refuses.
	if err := c.enrollmentTokenWriteAllowed(req); err != nil {
		return APITokenWriteResponse{}, err
	}
	if err := c.signedTokenWriteAllowed(req); err != nil {
		return APITokenWriteResponse{}, err
	}
	// Before the forward too: an older leader would drop a first use or a
	// successor's renewal without a word (apiTokenFirstUseFSMOpsVersion).
	if err := firstUseShape(req); err != nil {
		return APITokenWriteResponse{}, err
	}
	if err := c.apiTokenFirstUseWriteAllowed(req); err != nil {
		return APITokenWriteResponse{}, err
	}
	if req.Uncarry != nil {
		if err := uncarryShape(req); err != nil {
			return APITokenWriteResponse{}, err
		}
		// Before the forward too: an older leader would read the request
		// as a create with no token.
		if err := c.raftServersSupport(tokenUncarryFSMOpsVersion, "the token uncarry"); err != nil {
			return APITokenWriteResponse{}, err
		}
	}
	absent, err := c.signedOnlyDelete(req)
	if err != nil {
		return APITokenWriteResponse{}, err
	}
	if c.raft.raft.State() != raft.Leader {
		if req.expired {
			// The sweep lost the lead mid-run. Forwarded, its delete
			// would be a revoke and end the pending renewal; the next
			// leader's sweep deletes the token instead.
			return APITokenWriteResponse{}, ErrNotLeader
		}
		if req.Delete && req.SignedOnly {
			// A leader on a build before signed tokens drops the mark (an
			// unknown JSON field) and would remove whatever it holds, one
			// of the cell's own records too, which this server may not
			// have applied yet. Send a gateway's revoke on only while
			// every server reads the mark. signed_only ships with gate 35
			// (#2061 and part 3b-3 land in one release), so a server that
			// reports it checks the mark.
			if err := c.raftServersSupport(signedTokensFSMOpsVersion, "a gateway's API token revoke"); err != nil {
				return APITokenWriteResponse{}, err
			}
		}
		if (req.Delete || req.FirstUse != nil) && req.ProposedBy == "" {
			// This server's own revoke, or a first use that may revoke a
			// successor's old token: the leader names this server.
			req.ProposedBy = ServerProposer(c.nodeID)
		}
		var out APITokenWriteResponse
		if err := c.forwardToLeaderJSON(ctx, "API token write", PublicInternalAPITokenWritePath, req, &out); err != nil {
			return APITokenWriteResponse{}, err
		}
		return out, out.err()
	}
	if err := c.raftServersSupport(apiTokenFSMOpsVersion, "API tokens"); err != nil {
		return APITokenWriteResponse{}, err
	}
	if req.Uncarry != nil {
		return c.writeTokenUncarry(ctx, *req.Uncarry)
	}
	if req.FirstUse != nil {
		return c.markAPITokenFirstUse(ctx, req, time.Now())
	}
	if absent {
		// Absent counts only on an FSM that applied every committed entry:
		// a record committed but not yet applied here would stay on the
		// cell. Only a retry or an id never made comes here, and callers
		// share barriers, so a revoke of a live token pays nothing.
		if err := c.awaitAuthoritativeFSM(ctx); err != nil {
			return APITokenWriteResponse{}, err
		}
		if absent, err = c.signedOnlyDelete(req); err != nil || absent {
			return APITokenWriteResponse{}, err
		}
	}
	now := time.Now()
	if !req.Delete {
		if err := c.checkAPITokenTTL(req.Token, now); err != nil {
			return APITokenWriteResponse{}, err
		}
		if err := c.checkSignedTokenCap(req.Token, now); err != nil {
			return APITokenWriteResponse{}, err
		}
	}
	cmd := command{Op: opPutAPIToken, StampUnixNano: now.UnixNano()}
	if req.Delete {
		cmd.Op, cmd.APITokenID, cmd.APITokenExpired = opDeleteAPIToken, req.ID, req.expired
		// The gateway or server the write names, or this leader
		// (action_log_proposer.go).
		cmd.Proposer = c.tokenDeleteProposer(cmd, req.ProposedBy)
	} else {
		token := req.Token
		cmd.APIToken = &token
		cmd.APITokenReplaceHash = req.ReplaceHash
	}
	payload, err := encodeCommand(cmd)
	if err != nil {
		return APITokenWriteResponse{}, fmt.Errorf("cluster: encode command: %w", err)
	}
	result, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return APITokenWriteResponse{}, err
	}
	if applied, ok := result.(apiTokenApplyResult); ok {
		return APITokenWriteResponse{Token: applied.Token, EndedRenewals: applied.Ended}, nil
	}
	return APITokenWriteResponse{}, nil
}

// uncarryShape refuses an uncarry that also carries a create or a revoke.
// The uncarry runs before either would, so a write that names both would
// be read as the admin's uncarry whatever else it says; and the checks a
// gateway's writes pass (pkg/api/v1 tokenWriteRefusal) are a create's and
// a revoke's, not an uncarry's.
func uncarryShape(req APITokenWriteRequest) error {
	if req.Delete || req.SignedOnly || req.ID != "" || !reflect.ValueOf(req.Token).IsZero() || len(req.ReplaceHash) > 0 {
		return fmt.Errorf("%w: an uncarry carries no token create or revoke", identity.ErrTokenUncarryInvalid)
	}
	return nil
}

// signedTokenWriteAllowed holds back a signed token create until the
// active cluster version takes it (signedTokensFSMOpsVersion). It reads the
// active version itself, not raftServersSupport: that one also passes a
// cell whose active version was never written once every server runs the
// build, and the apply would then refuse the record after it took a log
// entry. Every server runs it, a follower before it forwards, for the
// reason enrollmentTokenWriteAllowed gives: an older leader has no gate.
func (c *Cluster) signedTokenWriteAllowed(req APITokenWriteRequest) error {
	if req.Delete || len(req.Token.Signed) == 0 {
		return nil
	}
	if active := c.fsm.activeFVValue(); active < signedTokensFSMOpsVersion {
		return fmt.Errorf("%w: the active cluster version is %d and signed API tokens need %d; finish the upgrade of every server first",
			ErrClusterVersion, active, signedTokensFSMOpsVersion)
	}
	return nil
}

// signedOnlyDelete is the rule for a revoke a remote cell's gateway sent as
// itself (SignedOnly): it removes only a record with the customer's
// signature. A record with none is one of the cell's own (an enrollment
// token, the Kubernetes operator's), which the customer's gateway must not
// remove: ErrAPITokenCellOwn. Every server checks its own FSM, so the one
// that took the call refuses before it forwards, and the leader checks
// again before it proposes. absent reports that this FSM holds no record
// with the id: the leader then writes nothing and answers OK, so a revoke
// sent twice takes one log entry.
//
// The check runs before the proposal, never in the apply, so the log
// replays the same on every build and needs no version gate: the leader
// proposes an ordinary opDeleteAPIToken, and only for a record it holds
// signed. A put of a taken id is refused and a new id is random, so the
// record the leader checked is the one the apply removes. The one id made
// again is a renewal's successor (fsm_token_first_use.go), never signed,
// and only after its unused record was revoked; a gateway that gave a
// record of its own that id could at worst revoke the unused successors
// after it, which the operator's next renewal makes again. An absent id is read again after a barrier on the leader
// (WriteAPIToken): raft applies on its own, so a leader just elected, or
// one a put reached a moment ago, may not hold a record the log already
// commits, and the revoke must not leave it on the cell.
func (c *Cluster) signedOnlyDelete(req APITokenWriteRequest) (absent bool, err error) {
	if !req.Delete || !req.SignedOnly {
		return false, nil
	}
	if c.fsm == nil {
		return false, fmt.Errorf("cluster: node holds no placement state")
	}
	rec, ok := c.fsm.apiTokens().lookup(req.ID)
	if !ok {
		return true, nil
	}
	if len(rec.Signed) == 0 {
		return false, fmt.Errorf("%w: token %s", ErrAPITokenCellOwn, req.ID)
	}
	return false, nil
}

// checkAPITokenTTL is the leader's cap on a new token's lifetime: its own
// SB_TOKEN_MAX_TTL (90 days in enterprise mode), whatever the node that took
// the create runs. That node already refused a longer expires_in, but a
// record that reaches the leader from a peer is otherwise taken as written,
// so a node with a looser setting, or a forged write, could store a token
// for centuries. Only new writes are checked, here before the proposal and
// never in the FSM's apply: replaying the log or a snapshot after a leader
// change or restart applies every stored token as it was, and a token
// already stored with a longer lifetime keeps working until it expires.
func (c *Cluster) checkAPITokenTTL(rec identity.TokenRecord, now time.Time) error {
	limit := c.cfg.TokenMaxTTL
	if limit <= 0 {
		limit = 365 * 24 * time.Hour
	}
	if life := rec.ExpiresAt.Sub(rec.CreatedAt); life > limit {
		return fmt.Errorf("%w: it lasts %s, more than %s", ErrAPITokenTTL, life, limit)
	}
	if latest := now.Add(limit + apiTokenTTLSkew); rec.ExpiresAt.After(latest) {
		return fmt.Errorf("%w: it expires %s, after %s", ErrAPITokenTTL, rec.ExpiresAt.UTC().Format(time.RFC3339), latest.UTC().Format(time.RFC3339))
	}
	return nil
}

// checkSignedTokenCap refuses a new signed record while the cell holds
// MaxLiveSignedTokens live ones. Like checkAPITokenTTL it runs on the
// leader before the proposal, never in the apply: the log replays the same
// on every build, and needs no version gate. A retry of a create that
// landed is not refused: the apply answers it with the stored record.
func (c *Cluster) checkSignedTokenCap(rec identity.TokenRecord, now time.Time) error {
	if len(rec.Signed) == 0 {
		return nil
	}
	tokens := c.fsm.apiTokens()
	if _, ok := tokens.lookup(rec.ID); ok {
		return nil
	}
	if n, full := tokens.liveSignedAtCap(now, MaxLiveSignedTokens); full {
		return fmt.Errorf("%w: %d live, the cap is %d", ErrAPITokenSignedLimit, n, MaxLiveSignedTokens)
	}
	return nil
}

// IsTokenWritePeer reports whether peerID may write API tokens: a server
// (peerIsServer: its admitted role, and Raft membership). Node
// certificates get only what their role needs, and a token record carries
// its own role and team, so only a server's certificate may store one; a
// worker or gateway sends its callers' token writes on to a server with
// their own credentials (Agent.ForwardToServer).
func (c *Cluster) IsTokenWritePeer(peerID string) bool {
	if c == nil || c.fsm == nil {
		return false
	}
	return c.peerIsServer(peerID)
}

// LookupToken answers the request path on a server node from its own
// FSM. A server is always current (§5.4: revocation is immediate there), so
// fresh is always true. It satisfies identity.TokenLookup.
func (c *Cluster) LookupToken(id string) (identity.TokenRecord, bool, bool) {
	if c == nil || c.fsm == nil {
		return identity.TokenRecord{}, false, false
	}
	rec, ok := c.fsm.apiTokens().lookup(id)
	return rec, ok, true
}

// LookupTokenAuthoritative is LookupToken read after awaitAuthoritativeFSM:
// this server is still the leader, and every entry committed before the
// call is applied. LookupToken alone can miss a token whose create is
// committed but not yet applied here, as on a leader just after an
// election. A check that lets a write through because a token is absent
// (a fleet ticket's revoke, pkg/api/v1) reads here. A barrier that does
// not complete is an error, never "absent".
func (c *Cluster) LookupTokenAuthoritative(ctx context.Context, id string) (identity.TokenRecord, bool, error) {
	if c == nil || c.fsm == nil {
		return identity.TokenRecord{}, false, fmt.Errorf("cluster: node holds no placement state")
	}
	if err := c.awaitAuthoritativeFSM(ctx); err != nil {
		return identity.TokenRecord{}, false, err
	}
	rec, ok := c.fsm.apiTokens().lookup(id)
	return rec, ok, nil
}

// CountAPITokens counts this server's unexpired tokens by role, for the
// aerolvm_api_tokens gauge. Every server holds the whole FSM, so each
// reports the fleet's count.
func (c *Cluster) CountAPITokens(now time.Time) map[controlplane.Role]int {
	if c == nil || c.fsm == nil {
		return nil
	}
	return c.fsm.apiTokens().countLive(now)
}

// ListAPITokens returns every stored token, sorted by team and name.
func (c *Cluster) ListAPITokens(context.Context) ([]identity.TokenRecord, error) {
	if c == nil || c.fsm == nil {
		return nil, fmt.Errorf("cluster: node holds no placement state")
	}
	return c.fsm.apiTokens().all(), nil
}

// APITokenChanges serves a mirror's poll. changed is false when the cursor
// is current: the handler answers 304 with no body.
func (c *Cluster) APITokenChanges(since uint64) (identity.TokenChanges, bool) {
	if c == nil || c.fsm == nil {
		return identity.TokenChanges{Changes: []identity.TokenChange{}, Resnapshot: true}, true
	}
	return c.fsm.apiTokens().changesSince(since)
}

// apiTokenPageReadsMax bounds the token page reads one server serves at
// once (plans/cell-generation-id.md, section 10 item 2). After a restore
// every worker walks the whole token list; past the bound a read gets 503
// with Retry-After, and the agent asks the next server, or the mirror tries
// again inside its spread. It counts page reads, not walks: a walk is many
// reads with nothing tying them together on the server, and what costs the
// server is the pages it encodes at once (at most 2,000 tokens, about
// 820 KB, each). A var for tests.
var apiTokenPageReadsMax int64 = 32

// apiTokenPageBusy counts the page reads a server refused at the bound.
var apiTokenPageBusy = expvar.NewInt("aerolvm_cluster_token_page_busy_total")

// BeginAPITokenPageRead takes one of this server's page-read slots. ok
// false: the server is at apiTokenPageReadsMax and the caller answers 503.
// done gives the slot back; a second call does nothing.
func (c *Cluster) BeginAPITokenPageRead() (done func(), ok bool) {
	return c.beginWalkRead(apiTokenPageBusy)
}

// beginWalkRead takes one of the slots the reads of a reset share: token
// pages and restore release reads (restore_holds.go). busy counts a
// refusal, by kind.
func (c *Cluster) beginWalkRead(busy *expvar.Int) (done func(), ok bool) {
	if c == nil {
		return func() {}, true
	}
	if c.tokenPageReads.Add(1) > apiTokenPageReadsMax {
		c.tokenPageReads.Add(-1)
		busy.Add(1)
		return func() {}, false
	}
	var once sync.Once
	return func() { once.Do(func() { c.tokenPageReads.Add(-1) }) }, true
}

// APITokenPage serves one page of a mirror's page walk.
func (c *Cluster) APITokenPage(after string, limit int) identity.TokenPage {
	if c == nil || c.fsm == nil {
		return identity.TokenPage{Tokens: []identity.TokenRecord{}}
	}
	return c.fsm.apiTokens().page(after, limit)
}

// SweepExpiredAPITokens deletes tokens that expired before cutoff. Only the
// leader sweeps (every delete goes through Raft anyway); on any other node
// it does nothing. A delete is idempotent, so a sweep cut short by a leader
// change is finished by the next leader's sweep.
func (c *Cluster) SweepExpiredAPITokens(ctx context.Context, cutoff time.Time) (int, error) {
	if c == nil || c.raft == nil || c.raft.raft == nil || c.raft.raft.State() != raft.Leader {
		return 0, nil
	}
	swept := 0
	for _, id := range c.fsm.apiTokens().expiredBefore(cutoff) {
		// No admin call deletes it: the sweep's own call logs the change.
		sctx := c.systemActionLogCall(ctx, ActionLogTokenExpired, id, "the token expired")
		// expired: the token's pending renewal stays, as a successor
		// is meant to outlive the token it renews.
		if _, err := c.WriteAPIToken(sctx, APITokenWriteRequest{Delete: true, ID: id, expired: true}); err != nil {
			return swept, err
		}
		swept++
	}
	return swept, nil
}

// raftServersSupport, the rolling-upgrade gate, lives in active_version.go.

// forwardToLeaderJSON posts in to the leader's internal endpoint path and
// decodes its 200 body into out: one hop, with this node's PAT over mTLS
// (a node: principal on the leader). A 503 means the leader moved. what
// names the write in errors ("egress profile write").
func (c *Cluster) forwardToLeaderJSON(ctx context.Context, what, path string, in, out any) error {
	leader := c.Leader()
	if leader == "" {
		return ErrNotLeader
	}
	if c.currentInternalClient() == nil || c.gossip == nil {
		return ErrPeerInternalURLRequired
	}
	peerInternal := c.gossip.peerInternalURL(leader)
	if peerInternal == "" {
		return ErrPeerInternalURLRequired
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, strings.TrimRight(peerInternal, "/")+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("cluster: build %s: %w", what, err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	SetPeerNodeIDHeader(httpReq, c.nodeID)
	if c.patToken != "" {
		setPeerPAT(httpReq, c.patToken)
	}
	// The admin call this write is part of: the leader stamps the write with
	// it, under this call's id (HeaderActionLogCall).
	setActionLogCallHeader(ctx, httpReq.Header)
	resp, err := DoPeer(c.ClientForPeer(leader), httpReq)
	if err != nil {
		return fmt.Errorf("cluster: %s: %w", what, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if resp.StatusCode == http.StatusServiceUnavailable {
			return ErrNotLeader
		}
		return fmt.Errorf("cluster: %s: status %d: %s", what, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if err := decodeControlPlaneJSON(resp.Body, out); err != nil {
		return fmt.Errorf("cluster: decode %s: %w", what, err)
	}
	return nil
}

// WriteAPIToken sends a token write to the server tier; any server takes it
// and forwards it to the leader.
func (a *Agent) WriteAPIToken(ctx context.Context, req APITokenWriteRequest) (APITokenWriteResponse, error) {
	if a == nil {
		return APITokenWriteResponse{}, fmt.Errorf("cluster: agent is not configured")
	}
	reqCtx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	var out APITokenWriteResponse
	if err := a.doControlPlaneJSON(reqCtx, http.MethodPost, PublicInternalAPITokenWritePath, PublicInternalAPITokenWritePath, req, &out); err != nil {
		return APITokenWriteResponse{}, fmt.Errorf("cluster: API token write: %w", err)
	}
	return out, out.err()
}

// ListAPITokens page-walks the server tier, so a list right after a create
// on this node shows it (the local mirror may be one poll behind).
func (a *Agent) ListAPITokens(ctx context.Context) ([]identity.TokenRecord, error) {
	if a == nil {
		return nil, fmt.Errorf("cluster: agent is not configured")
	}
	var out []identity.TokenRecord
	after := ""
	for {
		body, err := a.FetchTokenPage(ctx, after, 0)
		if err != nil {
			return nil, err
		}
		var page identity.TokenPage
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("cluster: decode API token page: %w", err)
		}
		out = append(out, page.Tokens...)
		if page.Next == "" || page.Next <= after {
			break
		}
		after = page.Next
	}
	identity.SortTokenRecords(out)
	return out, nil
}

// FetchTokenChanges is the mirror's poll (identity.TokenFeed), on the
// existing control-plane client: any live server, retried on the next one
// if a server answers 503. A 304 is identity.ErrTokensUnchanged.
func (a *Agent) FetchTokenChanges(ctx context.Context, since uint64) ([]byte, error) {
	path := PublicInternalAPITokenChangesPath + "?since=" + strconv.FormatUint(since, 10)
	body, err := a.fetchControlPlaneRaw(ctx, path)
	if isStatus(err, http.StatusNotModified) {
		return nil, identity.ErrTokensUnchanged
	}
	return body, err
}

// FetchTokenPage is one page of the mirror's page walk (identity.TokenFeed).
func (a *Agent) FetchTokenPage(ctx context.Context, after string, limit int) ([]byte, error) {
	q := url.Values{}
	if after != "" {
		q.Set("after", after)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := PublicInternalAPITokenPagePath
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	return a.fetchControlPlaneRaw(ctx, path)
}

// fetchControlPlaneRaw GETs path from the server tier and returns the body
// undecoded, so the mirror can refuse an oversized page before decoding it
// (the transport's own ceiling, 16 MiB, still applies).
func (a *Agent) fetchControlPlaneRaw(ctx context.Context, path string) ([]byte, error) {
	if a == nil {
		return nil, fmt.Errorf("cluster: agent is not configured")
	}
	reqCtx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	var raw json.RawMessage
	if err := a.doControlPlaneJSON(reqCtx, http.MethodGet, path, path, nil, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}
