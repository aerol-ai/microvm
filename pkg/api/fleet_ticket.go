package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Fleet tickets on a remote cell (plans/managed-sandbox-plane.md Phase 5
// item 6). Aerol's fleet manager keeps no standing token for any cell: each
// call carries a ticket that names one cell, one action and the exact
// request (method, path with query, SHA-256 of the body), lives at most
// five minutes, and is signed by the region's Ed25519 KMS key
// (pkg/fleetticket). A server of a remote cell with SB_FLEET_TICKET_KEY
// takes one only where all of this holds, in this order:
//
//	where      sent to a server of the cell directly, or forwarded to the
//	           leader by another server of the cell. Never over the link,
//	           from a gateway or a worker, or as a peer's own call.
//	signature  one of the cell's region keys (current and next) signed it as
//	           a fleet ticket
//	time       issued no more than a minute ahead, not expired, and made to
//	           live five minutes at most
//	cell       the ticket's cell is this cell's SB_FLEET_CELL_ID
//	route      the route's row in internal/routetable takes a ticket, for
//	           the action the ticket names
//	request    the method, path and query are the ticket's, and so is the
//	           body's hash (on an upload named by its {sha256}, the path's
//	           hash, which the handler holds the bytes to)
//	leader     the leader serves every ticket call: a server that is not
//	           the leader forwards a good ticket there, without taking it
//	term       signed after the leader began to lead: from its term start
//	           plus MaxSkew plus termFenceSlack
//	replay     the leader has not taken the ticket before
//
// The first four are 401s: the ticket is no good here. The route and the
// request are 403s naming the ticket's caller: the ticket is good, for
// another call. A body over 1 MiB is a 413. No leader, a forward that
// reached a server that no longer leads, and a ticket signed before the
// term fence are 503s with Retry-After, and nothing is spent. Every
// refusal is counted in aerolvm_auth_failures_total under kind
// fleet_ticket with its reason.
//
// Replays. Only the leader takes a ticket, and it keeps the ids it took
// until they expire. A follower checks a ticket in full, so it forwards no
// junk, but takes nothing: the forward is the one call the leader takes,
// never a replay of a take on the follower. So the same ticket sent to two
// servers, or twice to one, reaches the one leader twice, and the leader
// refuses the second copy. The record is the leader's memory, so a new
// leader, or the same server after a restart, knows nothing of what was
// taken before; the term fence covers that. A new leader takes no ticket
// signed before its term start plus MaxSkew plus termFenceSlack, so no
// ticket an old leader took can run again, and none that a deposed
// leader (out within Raft's 500 ms lease) could still take. That holds
// while the cell's servers' clocks agree within maxServerClockOffset;
// the fleet manager's clock plays no part in it. The cost: no ticket for
// about 72 s after each election; the fleet manager signs a new one
// after Retry-After.
//
// A second run is not harmless, so the fence must hold across leaders. The
// routes come in pairs that undo each other: an old uncordon copy, run
// after a later cordon, undoes the cordon, and an old resume undoes a
// later stop. A leader-transfer copy is worse without the fence: each new
// leader's record is empty, so one copy could move the leader from server
// to server until it reached one that had taken it.
//
// Why not record ticket ids in Raft: every ticket call would wait for a
// Raft write before it runs, the FSM and its snapshots would carry a
// table of short-lived ids with its own expiry sweep, and a new FSM
// command is a change every server's log replay must understand forever.
// The fence needs no new state, and elections are rare.
//
// Serving every ticket call on the leader moves no work: the rollout
// routes, evacuate and leader transfer run there anyway, and drain,
// cordon and upgrade-prepare are a Raft write or a call to the node from
// any server.
//
// The caller is controlplane.FleetTicketAccess: fleet.admin and nothing
// else, never host power. Its api record carries the ticket's id, the
// person, the route and target, and the action and reason (service
// RecordAPICall). It is written even with SB_AUDIT_API_RECORDS=off, the
// customer's switch for their own calls: it is their record of what
// Aerol did (service.APIAuditPolicyFor). A log line names each ticket
// taken. Aerol's action log (Phase 4 g, not built) plugs in with
// WithFleetTicketActionLog.

// maxTicketBody is the largest body a ticket's hash is checked on. The
// routes a ticket opens take small JSON; the one large body, a release
// file, is named by its hash in the path instead.
const maxTicketBody = 1 << 20

// maxReplayEntries caps each server's replay cache. Only Aerol's key makes
// a ticket this cache takes, and the fleet manager makes a few calls a
// minute on a cell, so a full cache means a flood from Aerol's side: new
// tickets get a 503 until the old ones expire.
const maxReplayEntries = 100_000

// replayHold is how long past its expiry a taken ticket is held: a cell
// clock stepped back by less than this cannot make an expired, taken
// ticket new again.
const replayHold = time.Minute

// maxServerClockOffset is how far apart the cell's servers' clocks may be
// for the term fence to hold. An old leader takes a ticket signed up to
// MaxSkew past its own clock; the new leader's fence is MaxSkew plus
// termFenceSlack past its term start, on its own clock. So a copy the
// old leader took is refused while the old leader's clock is less than
// this ahead of the new one's. The servers run NTP, which keeps them far
// under a second apart, so 10 s still holds for a server that lost its
// time source for days, or that boots with its clock a few seconds off
// until NTP steps it.
//
// Why a wider slack and not a clock alert alone: an alert fires after a
// copy could already have run twice, and needs a clock metric from every
// server, which the shipped Prometheus setup does not scrape. The wider
// slack stops the copy, and costs 10 s more of 503 new_leader after an
// election, which is rare. (Review of #1979, round 2, F2-1.)
const maxServerClockOffset = 10 * time.Second

// termFenceSlack is added to the term fence past fleetticket.MaxSkew:
// maxServerClockOffset, plus 2 s because the old leader may take a
// ticket until Raft's leader lease (500 ms) runs out after the election,
// and the term start is read in whole seconds.
const termFenceSlack = maxServerClockOffset + 2*time.Second

// termStartUnknownRetry is the Retry-After while a new leader's term start
// is not recorded yet: one 5 s dead-owner tick, then the fence.
const termStartUnknownRetry = 5*time.Second + fleetticket.MaxSkew + termFenceSlack

// fleetTicketRefusal is one refused ticket: its status, its metric reason,
// and, past the signature, the ticket's caller, so a 403 is an api record
// that names them.
type fleetTicketRefusal struct {
	status int
	reason string
	caller *controlplane.Access
	// ticket is the refused ticket once its signature verified (Aerol's
	// call, for the action log), whether or not the refusal names a caller.
	ticket *controlplane.Access
	// retryAfter, when set, is the refusal's own Retry-After in seconds.
	retryAfter int
}

func (e *fleetTicketRefusal) Error() string { return "fleet ticket refused: " + e.reason }

// message is the refusal's text: what is wrong, never what was expected.
func (e *fleetTicketRefusal) message() string {
	switch e.reason {
	case "not_direct":
		return "fleet ticket refused: send it to a server of the cell directly, not through another node"
	case "malformed":
		return "fleet ticket refused: not a fleet ticket"
	case "unknown_key", "bad_signature":
		return "fleet ticket refused: not signed by a region key this cell holds"
	case "expired", "not_yet_valid", "too_long":
		return "fleet ticket refused: outside its time (it lives five minutes at most, and the clocks may differ by a minute)"
	case "wrong_cell":
		return "fleet ticket refused: it is for another cell"
	case "replay":
		return "fleet ticket refused: already used on this cell; sign a new ticket for each call"
	case "wrong_route":
		return "fleet ticket refused: this route does not take a fleet ticket"
	case "wrong_action":
		return "fleet ticket refused: the ticket's action is not this route's"
	case "wrong_request":
		return "fleet ticket refused: the ticket names another method, path or query"
	case "wrong_body":
		return "fleet ticket refused: the body is not the one the ticket names"
	case "body_too_large":
		return "fleet ticket refused: the body is over 1 MiB"
	case "body_unreadable":
		return "fleet ticket refused: the body could not be read"
	case "replay_cache_full":
		return "fleet ticket refused: this server holds too many live tickets; retry in a minute"
	case "no_leader":
		return "fleet ticket refused: the cell has no leader right now; retry with the same ticket"
	case "not_leader":
		return "fleet ticket refused: the leader changed while the call was forwarded; retry with the same ticket"
	case "new_leader":
		return "fleet ticket refused: the cell has a new leader, which takes only tickets signed after it took over; sign a new ticket after Retry-After"
	case "not_server":
		return "fleet ticket refused: on this route a ticket acts on one of the cell's servers only, and this node is not one"
	case "role_unavailable":
		return "fleet ticket refused: the leader could not read whether this node is one of the cell's servers; retry with the same ticket"
	}
	return "fleet ticket refused"
}

func refuseTicket(status int, reason string, caller *controlplane.Access) error {
	return &fleetTicketRefusal{status: status, reason: reason, caller: caller}
}

// wholeSecondUp is t rounded up to a whole second.
func wholeSecondUp(t time.Time) time.Time {
	if down := t.Truncate(time.Second); down.Before(t) {
		return down.Add(time.Second)
	}
	return t
}

// refuseTicketAfter is a 503 that says when to send a new ticket: wait,
// rounded up to whole seconds, at least one.
func refuseTicketAfter(reason string, caller *controlplane.Access, wait time.Duration) error {
	secs := int((wait + time.Second - 1) / time.Second)
	return &fleetTicketRefusal{status: http.StatusServiceUnavailable, reason: reason, caller: caller, retryAfter: max(secs, 1)}
}

// mapTicketRefusal maps a refusal into the edge's authFailure.
func mapTicketRefusal(linkKind string, e *fleetTicketRefusal) *authFailure {
	f := &authFailure{status: e.status, kind: linkKind, reason: e.reason, message: e.message()}
	switch {
	case e.retryAfter > 0:
		f.retryAfter = e.retryAfter
	case e.reason == "replay_cache_full":
		f.retryAfter = 60
	case e.reason == "no_leader" || e.reason == "not_leader" || e.reason == "role_unavailable":
		// About one election.
		f.retryAfter = 1
	}
	if e.caller != nil {
		f.caller, f.hasCaller = *e.caller, true
	}
	f.ticket = e.ticket
	return f
}

// fleetTicketAuthenticator checks a fleet ticket. NewServer adds it to the
// chain only on a server of a remote cell with a region key
// (config.FleetTicketsOn), so a bearer with the ticket prefix anywhere else
// goes down the chain as it always did.
type fleetTicketAuthenticator struct {
	keys signing.KeySet
	cell string
	now  func() time.Time
	seen *ticketReplayCache
	// fromServer reports whether a forward came from a server of the
	// cluster, by its verified certificate and admitted role.
	fromServer func(r *http.Request) bool
	// leader reports whether this server leads the cell, and whether the
	// cell has a leader at all.
	leader func() (self, known bool)
	// termStart is when this server, the leader, started leading in its
	// current term; ok is false while that is not recorded yet.
	termStart func() (start time.Time, ok bool)
	// serverNode reports, on the leader, whether a node is one of the
	// cell's servers (Server.serverNodeAtLeader): a ticket on an
	// AerolOnServerNode row acts on a server only.
	serverNode func(ctx context.Context, id string) (bool, error)
	logger     *slog.Logger
}

// errTicketToLeader: a good ticket on a server that does not lead the
// cell. withAuth sends the call to the leader, which takes the ticket.
var errTicketToLeader = errors.New("fleet ticket: served by the leader")

func (f fleetTicketAuthenticator) Authenticate(r *http.Request, bearer string) (controlplane.Access, bool, error) {
	if !strings.HasPrefix(bearer, fleetticket.Prefix) {
		return controlplane.Access{}, false, nil
	}
	if _, viaPeer := mtlsPeer(r); viaPeer || isForwarded(r) || r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		// A peer's call. Only a server's forward of a call it took itself
		// is a ticket's: the link's calls carry a gateway's or a worker's
		// certificate, and the peer routes are the cluster's.
		if !isForwarded(r) || !f.fromServer(r) {
			return controlplane.Access{}, true, refuseTicket(http.StatusUnauthorized, "not_direct", nil)
		}
	}
	t, keyID, err := fleetticket.Parse(f.keys, bearer)
	switch {
	case errors.Is(err, signing.ErrUnknownKey):
		return controlplane.Access{}, true, refuseTicket(http.StatusUnauthorized, "unknown_key", nil)
	case errors.Is(err, signing.ErrBadSignature):
		return controlplane.Access{}, true, refuseTicket(http.StatusUnauthorized, "bad_signature", nil)
	case err != nil:
		// Malformed, or signed as another kind: not a ticket.
		return controlplane.Access{}, true, refuseTicket(http.StatusUnauthorized, "malformed", nil)
	}
	// Signed by a region key this cell holds: whatever refuses it from
	// here refuses a call Aerol made, which the action log writes
	// (logRefusedTicket). A refusal before this one may be anyone's bytes.
	access := controlplane.FleetTicketAccess(controlplane.FleetTicketCall{
		ID: t.IDString(), Action: t.Action, Actor: t.Actor, Reason: t.Reason, KeyID: keyID,
	}, t.ExpiresAt)
	taken, err := f.take(r, t, keyID, access)
	var refusal *fleetTicketRefusal
	if errors.As(err, &refusal) {
		refusal.ticket = &access
	}
	return taken, true, err
}

// take checks a ticket whose signature verified against the call it came
// with, and takes it: Authenticate's second half.
func (f fleetTicketAuthenticator) take(r *http.Request, t fleetticket.Ticket, keyID string, access controlplane.Access) (controlplane.Access, error) {
	now := f.now()
	switch err := t.CheckTime(now); {
	case errors.Is(err, fleetticket.ErrExpired):
		return controlplane.Access{}, refuseTicket(http.StatusUnauthorized, "expired", nil)
	case errors.Is(err, fleetticket.ErrNotYetValid):
		return controlplane.Access{}, refuseTicket(http.StatusUnauthorized, "not_yet_valid", nil)
	case err != nil:
		return controlplane.Access{}, refuseTicket(http.StatusUnauthorized, "too_long", nil)
	}
	if t.Cell != f.cell {
		return controlplane.Access{}, refuseTicket(http.StatusUnauthorized, "wrong_cell", nil)
	}
	row, ok := routetable.Lookup(routetable.API, r.Pattern)
	if !ok || !row.Allows(routetable.FleetTicket) {
		return controlplane.Access{}, refuseTicket(http.StatusForbidden, "wrong_route", &access)
	}
	if row.Ticket != t.Action {
		return controlplane.Access{}, refuseTicket(http.StatusForbidden, "wrong_action", &access)
	}
	if t.Method != r.Method || t.Path != fleetticket.RequestPath(r.URL) {
		return controlplane.Access{}, refuseTicket(http.StatusForbidden, "wrong_request", &access)
	}
	if err := checkTicketBody(r, row, t.BodySHA256); err != nil {
		var refusal *fleetTicketRefusal
		if errors.As(err, &refusal) {
			refusal.caller = &access
		}
		return controlplane.Access{}, err
	}
	// Only the leader takes a ticket, so two copies on two servers meet in
	// one record. Read once here, so the decision to forward and the
	// decision to take cannot disagree.
	switch self, known := f.leader(); {
	case !known:
		return controlplane.Access{}, refuseTicket(http.StatusServiceUnavailable, "no_leader", &access)
	case !self && isForwarded(r):
		// The leader changed while a server forwarded the call: one hop
		// only, so no call can circle between servers.
		return controlplane.Access{}, refuseTicket(http.StatusServiceUnavailable, "not_leader", &access)
	case !self:
		return access, errTicketToLeader
	}
	// The term fence. The replay record is this leader's memory, so it
	// knows nothing of what an old leader, or itself before a restart,
	// took. So it takes only tickets signed after it began to lead: from
	// its term start, plus MaxSkew (an old leader took tickets signed up to
	// a minute past its own clock), plus termFenceSlack. Any ticket an old
	// leader took was signed before that, as the old leader stopped leading
	// within Raft's 500 ms lease, while the servers' clocks agree within
	// maxServerClockOffset. The wait is to the fence rounded up to a whole
	// second: a ticket's time is whole seconds, so a ticket signed after a
	// shorter wait would still be under the fence.
	if start, ok := f.termStart(); !ok {
		return controlplane.Access{}, refuseTicketAfter("new_leader", &access, termStartUnknownRetry)
	} else if fence := start.Add(fleetticket.MaxSkew + termFenceSlack); t.IssuedAt.Before(fence) {
		return controlplane.Access{}, refuseTicketAfter("new_leader", &access, wholeSecondUp(fence).Sub(now))
	}
	// A ticket on a server-node row acts on a server only: the customer's
	// admin keeps those routes for their gateways and workers. Asked at
	// the leader, after the fence, from the cell's records.
	if row.AerolOnServerNode {
		switch server, err := f.serverNode(r.Context(), r.PathValue("id")); {
		case errors.Is(err, cluster.ErrNotLeader):
			return controlplane.Access{}, refuseTicket(http.StatusServiceUnavailable, "not_leader", &access)
		case err != nil:
			return controlplane.Access{}, refuseTicket(http.StatusServiceUnavailable, "role_unavailable", &access)
		case !server:
			return controlplane.Access{}, refuseTicket(http.StatusForbidden, "not_server", &access)
		}
	}
	// Last, so a ticket refused above is not spent: the fleet manager may
	// fix the call and send the same ticket again.
	switch f.seen.take(t.ID, t.ExpiresAt, now) {
	case replaySeen:
		return controlplane.Access{}, refuseTicket(http.StatusUnauthorized, "replay", nil)
	case replayFull:
		return controlplane.Access{}, refuseTicket(http.StatusServiceUnavailable, "replay_cache_full", &access)
	}
	if f.logger != nil {
		f.logger.Info("fleet ticket taken", "ticket_id", t.IDString(), "action", t.Action, "actor", access.Principal.Name,
			"method", r.Method, "route", r.Pattern, "key_id", keyID, "expires_at", t.ExpiresAt, "via", forwardedBy(r))
	}
	return access, nil
}

// forwardedBy names the server that forwarded r, or "" for a direct call.
func forwardedBy(r *http.Request) string {
	if !isForwarded(r) {
		return ""
	}
	peer, _ := mtlsPeer(r)
	return peer
}

// checkTicketBody holds r's body to the ticket's hash. On a row whose path
// names its body's hash the path's hash is compared and the body streams
// on, held to it by the handler; otherwise the body is read (up to
// maxTicketBody), hashed and put back for the handler.
func checkTicketBody(r *http.Request, row routetable.Row, want [sha256.Size]byte) error {
	if row.BodyInPath {
		got, err := hex.DecodeString(r.PathValue("sha256"))
		if err != nil || !bytes.Equal(got, want[:]) {
			return refuseTicket(http.StatusForbidden, "wrong_body", nil)
		}
		return nil
	}
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, maxTicketBody+1))
		_ = r.Body.Close()
		if err != nil {
			return refuseTicket(http.StatusBadRequest, "body_unreadable", nil)
		}
		if len(body) > maxTicketBody {
			return refuseTicket(http.StatusRequestEntityTooLarge, "body_too_large", nil)
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if sha256.Sum256(body) != want {
		return refuseTicket(http.StatusForbidden, "wrong_body", nil)
	}
	return nil
}

// ticketReplayCache is one server's taken tickets, by id, until they
// expire (plus replayHold).
type ticketReplayCache = heldTickets[[fleetticket.IDSize]byte]

// heldTickets holds keys of live tickets until the ticket expires (plus
// replayHold), up to max at once: the replay record, and the record of
// refusals already written (ticket_denials.go).
type heldTickets[K comparable] struct {
	mu   sync.Mutex
	held map[K]time.Time
	max  int
}

func newTicketReplayCache(max int) *ticketReplayCache {
	return newHeldTickets[[fleetticket.IDSize]byte](max)
}

func newHeldTickets[K comparable](max int) *heldTickets[K] {
	return &heldTickets[K]{held: map[K]time.Time{}, max: max}
}

type replayResult int

const (
	replayNew replayResult = iota
	replaySeen
	replayFull
)

// take records id, live until expires, unless it is held already. When
// the cache is full it first lets go of the ids past their hold; it stays
// full only while that many tickets are live.
func (c *heldTickets[K]) take(id K, expires, now time.Time) replayResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if until, ok := c.held[id]; ok && now.Before(until) {
		return replaySeen
	}
	if len(c.held) >= c.max {
		for held, until := range c.held {
			if !now.Before(until) {
				delete(c.held, held)
			}
		}
		if len(c.held) >= c.max {
			return replayFull
		}
	}
	c.held[id] = expires.Add(replayHold)
	return replayNew
}

// errAerolOnly refuses a route that, on a remote cell, is Aerol's.
var errAerolOnly = errors.New("on this cell, this route is for Aerol's fleet manager (a fleet ticket) or the cell's operator token")

// aerolOnly reports whether a, an authenticated caller, is refused on r
// because r's route is Aerol's on a remote cell (routetable
// AerolOnRemoteCell): the servers there are Aerol's, so rollouts and the
// leader are too. Taken: a fleet ticket; the cell's PAT, kept for
// break-glass; a server of the cell acting as itself; and the Kubernetes
// operator's own token, which works only on a server and lives next to
// the servers, in Aerol's cluster (operator_token.go): it is a per-cell
// credential of Aerol's, not a fleet manager's standing token, and
// refusing it would stop driver=operator rollouts. Anywhere but a remote
// cell, and on every other route, nothing changes.
//
// A row with AerolOnServerNode is Aerol's only when its {id} names one of
// the cell's servers, which the leader decides (server_node.go).
func (s *Server) aerolOnly(r *http.Request, a controlplane.Access) error {
	if !s.remoteCell {
		return nil
	}
	row, ok := routetable.Lookup(routetable.API, r.Pattern)
	if !ok || !row.AerolOnRemoteCell && !row.AerolOnServerNode {
		return nil
	}
	switch a.Principal.Kind {
	case controlplane.PrincipalFleetTicket, controlplane.PrincipalOperator:
		return nil
	case controlplane.PrincipalNode:
		if a.NodeRole == controlplane.NodeRoleServer {
			return nil
		}
	case controlplane.PrincipalToken:
		if identitywire.IsOperatorTokenName(a.Principal.Name) {
			return nil
		}
	}
	if !row.AerolOnRemoteCell {
		return s.serverNodeRule(r, a)
	}
	return errAerolOnly
}

// FleetTicketAction is one fleet ticket call as Aerol's action log (Phase
// 4 g) takes it: the ticket, the route, and the answer.
type FleetTicketAction struct {
	Ticket controlplane.FleetTicketCall
	Method string
	Route  string
	// Path is the request's path and query, as the ticket signed it.
	Path   string
	Status int
}

// WithFleetTicketActionLog sets the hook Aerol's action log (Phase 4 g)
// plugs into: called once for each fleet ticket call this server serves,
// after the handler, with its status. It runs only where tickets are on;
// nil (the default) calls nothing.
func WithFleetTicketActionLog(log func(context.Context, FleetTicketAction)) ServerOption {
	return func(o *serverOptions) { o.ticketActions = log }
}

// withTicketActionLog wraps the audit seam so each served ticket call
// reaches the action log hook, whatever the api record policy.
func (s *Server) withTicketActionLog(base apihttp.AuditHook, log func(context.Context, FleetTicketAction)) apihttp.AuditHook {
	return func(w http.ResponseWriter, r *http.Request, call apihttp.RouteCall, next http.Handler) {
		a, ok := controlplane.AccessFromContext(r.Context())
		if next == nil || !ok || a.FleetTicket == nil {
			serveAudit(base, w, r, call, next)
			return
		}
		rec := &statusRecorder{ResponseWriter: w}
		serveAudit(base, rec, r, call, next)
		log(r.Context(), FleetTicketAction{
			Ticket: *a.FleetTicket, Method: r.Method, Route: r.Pattern,
			Path: fleetticket.RequestPath(r.URL), Status: rec.statusCode(),
		})
	}
}

// serveAudit is what Route does with an audit hook, or without one.
func serveAudit(hook apihttp.AuditHook, w http.ResponseWriter, r *http.Request, call apihttp.RouteCall, next http.Handler) {
	if hook != nil {
		hook(w, r, call, next)
		return
	}
	if next != nil {
		next.ServeHTTP(w, r)
	}
}

// withFleetTickets adds the ticket check to chain on a server of a remote
// cell with a region key, right after the PAT and the sandbox tokens: the
// prefix is its own, and nothing after it (the managed provider claims
// any bearer) may see a ticket. Anywhere else chain is returned as it is.
func (s *Server) withFleetTickets(cfg config.Config, chain []authLink) []authLink {
	if !cfg.FleetTicketsOn() {
		return chain
	}
	pubs := make([]crypto.PublicKey, 0, len(cfg.FleetTicketKeys))
	for _, k := range cfg.FleetTicketKeys {
		pubs = append(pubs, k)
	}
	keys, err := signing.NewKeySet(pubs...)
	if err != nil {
		// Config checked each key; refuse every ticket rather than boot
		// half-configured.
		if s.logger != nil {
			s.logger.Error("fleet tickets off: the region keys are not usable", "error", err)
		}
		keys = signing.KeySet{}
	}
	link := authLink{kind: string(controlplane.PrincipalFleetTicket), auth: fleetTicketAuthenticator{
		keys: keys, cell: cfg.FleetCellID, now: time.Now, seen: newTicketReplayCache(maxReplayEntries),
		fromServer: func(r *http.Request) bool {
			peer, ok := mtlsPeer(r)
			return ok && s.nodeRole(r, peer) == controlplane.NodeRoleServer
		},
		leader: s.leadsCell, termStart: s.leaderTermStart, serverNode: s.serverNodeAtLeader,
		logger: s.logger,
	}}
	s.ticketToLeader, s.ticketsSince, s.ticketDenials = s.forwardTicketToLeader, time.Now(), newTicketDenials()
	at := 1
	for at < len(chain) && chain[at].kind == string(controlplane.PrincipalSandboxToken) {
		at++
	}
	return slices.Insert(slices.Clone(chain), at, link)
}

// cell is the server's cluster client, or nil.
func (s *Server) cell() cluster.Client {
	if s.service == nil {
		return nil
	}
	return s.service.Cluster()
}

// leadsCell reports whether this server leads the cell, and whether the
// cell has a leader. A server with no cluster (never a remote cell; only
// tests) is its own leader.
func (s *Server) leadsCell() (self, known bool) {
	c := s.cell()
	if c == nil {
		return true, true
	}
	leader := strings.TrimSpace(c.Leader())
	return leader != "" && leader == c.SelfNodeID(), leader != ""
}

// leaderTermStart is when this server started leading in its current term
// (cluster.Cluster.LeaderTermStart). A server with no cluster (never a
// remote cell; only tests) has no term to fence on. A client that cannot
// say, as the Noop a cluster-mode service holds before the real client is
// attached, fences on this server's own start: a restart is a new term.
func (s *Server) leaderTermStart() (time.Time, bool) {
	c := s.cell()
	if c == nil {
		return time.Time{}, true
	}
	if terms, ok := c.(interface{ LeaderTermStart() (time.Time, bool) }); ok {
		return terms.LeaderTermStart()
	}
	return s.ticketsSince, true
}

// forwardTicketToLeader sends a ticket call this follower checked to the
// leader over the cluster's node-pinned mTLS, as onLeader does for a
// rollout step: Authorization and the body go as they came (the check put
// the read body back), so the leader checks the ticket again and takes it.
// This server writes no record and counts nothing for it: the leader does,
// once.
func (s *Server) forwardTicketToLeader(w http.ResponseWriter, r *http.Request) {
	s.forwardToLeader(w, r, writeTicketNoLeader)
}

// forwardToLeader sends r to the leader over the cluster's node-pinned
// mTLS, or answers with noLeader when it cannot.
func (s *Server) forwardToLeader(w http.ResponseWriter, r *http.Request, noLeader func(http.ResponseWriter)) {
	c := s.cell()
	if c == nil {
		noLeader(w)
		return
	}
	leaderID := strings.TrimSpace(c.Leader())
	member, ok := memberByID(c, leaderID)
	if leaderID == "" || !ok || !member.Alive || strings.TrimSpace(member.InternalURL) == "" {
		noLeader(w)
		return
	}
	c.ForwardHTTP(cluster.Endpoint{NodeID: member.NodeID, InternalURL: member.InternalURL, APIURL: member.APIURL}, w, r)
}

// writeTicketNoLeader is the follower's answer when it cannot reach the
// leader: nothing was taken, so the same ticket may be sent again.
func writeTicketNoLeader(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeError(w, http.StatusServiceUnavailable, "fleet ticket: the cell's leader cannot be reached from this server right now; retry with the same ticket")
}

// memberByID finds a member by the gossip index when the client has one.
func memberByID(c cluster.Client, id string) (cluster.Member, bool) {
	if lookup, ok := c.(interface {
		LookupMember(string) (cluster.Member, bool)
	}); ok {
		return lookup.LookupMember(id)
	}
	for _, m := range c.Members() {
		if m.NodeID == id {
			return m, true
		}
	}
	return cluster.Member{}, false
}
