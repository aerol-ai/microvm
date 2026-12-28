// Package clusterroute holds the one cluster owner-forwarding wrapper every
// API surface shares. Each facade used to carry its own near-identical copy
// (plan D2): the copies disagreed on the lookup-error status (v1 500, the
// facades 503) and on whether to check the forwarding-loop header, and only
// Daytona resolved a per-owner name. One wrapper ends the drift; a facade
// supplies only its own error envelope and, when its routes are keyed by
// something other than "id", the key.
package clusterroute

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/models"
	"golang.org/x/time/rate"
)

// ErrorWriter renders one error in the calling facade's envelope.
type ErrorWriter func(w http.ResponseWriter, status int, message string)

// CodeErrorWriter is ErrorWriter with a machine-readable error code.
type CodeErrorWriter func(w http.ResponseWriter, status int, code, message string)

// Options configures Wrap for one facade.
type Options struct {
	// PathKey is the request path value holding the sandbox id. "" means "id".
	PathKey string
	// ResolveName also looks the key up as a per-owner sandbox name when it
	// is not a known id (Daytona's idOrName routes). Names are unique per
	// owner, resolved in the caller's namespace.
	ResolveName bool
	// ID overrides where the sandbox id comes from. Default: the PathKey
	// path value. /e2b/runtime carries it in a header, so it sets this.
	ID func(*http.Request) string
	// WriteError renders an error in the facade's envelope. Required.
	WriteError ErrorWriter
	// WriteErrorCode, when set, renders an error with a machine-readable
	// code (v1's models.ErrorResponse.Code). Only the answers that have a
	// code use it (orchestrator_unreachable); a facade whose SDK reads no
	// AerolVM code leaves it nil and gets the same status and words.
	WriteErrorCode CodeErrorWriter
	// Destroy marks the route that deletes the sandbox. A sandbox left on a
	// node an operator deleted has no owner to take the delete; a server
	// deletes its placement instead (abandoned.go).
	Destroy bool
	// Logger, when set, gets what a refusal leaves out: a failed lookup's
	// error and the node of an owner with no address (refusals.go).
	Logger *slog.Logger
}

// Wrap routes a per-sandbox request to the node that owns the sandbox,
// serving it locally when this node owns it (or when there is no cluster).
// It is the single owner-forward path for v1 and every facade. A nil svc
// (daemon started without one) serves locally.
//
// On a worker or ingress node with SB_CLUSTER_OWNER_CACHE on, a request a
// client sent here first tries the owner cache (owner_cache.go in this
// package). A forward routed that way carries cluster.HeaderRouteHint, and the
// node it reaches serves it only when its own lookup says it owns the
// sandbox. Every other outcome is a 421 "not here", and the edge routes the
// call once more.
//
// A forward routed from a lookup carries a token as well, when its body can
// be sent twice (F7). The lookup may have been answered by a follower that
// has not applied the latest owner change yet, so the node it names may not
// hold the sandbox at all, and that node's own lease and lookup can be as
// stale. So a node never answers a forward that carries a token for a
// sandbox it holds no row for: it says "not here". A call turned down that
// way is routed once more from the raft leader's copy
// (cluster.LeaderReader), and that last forward carries no token: a call is
// forwarded twice at most, and only a "not here" (nothing ran) sends it
// again. A node whose lookup fails answers the 503 of a failed lookup, token
// or not: that says nothing about the route. A node whose lookup names
// another node at an older epoch than the edge's reading asks the leader once
// and serves only if the leader names it: either reading can be the stale
// one. SB_CLUSTER_ROUTE_RECHECK=false turns the lookup token, the leader
// re-route and that owner-side leader read off.
func Wrap(svc *service.Service, opts Options, local http.Handler) http.Handler {
	key := opts.PathKey
	if key == "" {
		key = "id"
	}
	idFrom := opts.ID
	if idFrom == nil {
		idFrom = func(r *http.Request) string { return r.PathValue(key) }
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(idFrom(r))
		if id == "" || svc == nil {
			local.ServeHTTP(w, r)
			return
		}
		c := svc.Cluster()
		if c == nil {
			local.ServeHTTP(w, r)
			return
		}
		// A single node routes nothing: its lookups are the Noop's constant
		// answers, so they are not counted as control-plane reads.
		_, single := c.(*cluster.Noop)
		if single && redirectToCell(svc, id, w, r, opts.WriteError) {
			return
		}
		rt := &router{svc: svc, c: c, opts: opts, local: local, w: w, r: r, id: id, single: single, hop: cluster.RouteHopEdge, recheck: svc.RouteRecheck()}
		if r.Header.Get(cluster.HeaderForwarded) == "1" {
			rt.hop = cluster.RouteHopOwner
			// Take the route-hint token and drop the header before any
			// handler runs, so nothing behind this node (a toolbox proxy
			// into the sandbox) can see the token and forge a "not here".
			rt.hint = r.Header.Get(cluster.HeaderRouteHint)
			r.Header.Del(cluster.HeaderRouteHint)
			rt.forwardEpoch = cluster.ForwardedOwnerEpoch(r.Header)
			r.Header.Del(cluster.HeaderOwnerEpoch)
		} else if !single {
			cluster.RecordRouteRequest()
		}
		rt.cache = cluster.OwnerCacheOf(c) // nil unless worker/ingress with the flag on
		rt.serve()
	})
}

// unknownDeleteLeaderReads is this node's budget for the leader reads that a
// delete of an id its lookup does not know costs (F7): 50 a second, in
// bursts of up to 100. A client deleting ids that do not exist (random ids,
// or retries of deletes that already ran) cannot turn this node's traffic
// into leader load: past the budget such a delete gets its lookup's 404, as
// before F7 (aerolvm_cluster_route_leader_reads_limited_total). The leader
// read after a "not here" is not budgeted: it needs a placement that names a
// node, so made-up ids never reach it, and it costs at most one per call.
var unknownDeleteLeaderReads = rate.NewLimiter(50, 100)

// router carries one call through Wrap.
type router struct {
	svc    *service.Service
	c      cluster.Client
	opts   Options
	local  http.Handler
	w      http.ResponseWriter
	r      *http.Request
	id     string
	single bool
	hop    string
	// hint is the route-hint token of a forward this node received: "" on
	// the edge, and on a forward the edge cannot send again. A "not here"
	// echoes it.
	hint         string
	forwardEpoch uint64
	cache        *cluster.OwnerCache
	// recheck: this node, as the edge, tokens the forwards it routes from a
	// lookup and routes a call once more from the leader's copy
	// (SB_CLUSTER_ROUTE_RECHECK, default on).
	recheck bool
}

// serve routes the call: from the owner cache when it has an entry, else from
// a lookup, and then once more from the leader's copy when the forward came
// back "not here", this node, named as the owner, holds no row, or a delete's
// lookup did not know the id.
func (rt *router) serve() {
	turnedDown := false
	if rt.hop == cluster.RouteHopEdge && rt.cache != nil {
		switch serveFromOwnerCache(rt.c, rt.cache, rt.id, rt.w, rt.r, rt.opts.WriteError) {
		case cacheServed:
			return
		case cacheTurnedDown:
			turnedDown = true
		}
	}
	if !turnedDown && rt.hop == cluster.RouteHopOwner && rt.serveFromLease() {
		return
	}
	if turnedDown && !rt.recheck {
		// SB_CLUSTER_ROUTE_RECHECK off: a cache entry turned down is
		// routed again from a lookup, as before F7. With recheck off that
		// pass never asks for another.
		rt.route(false)
		return
	}
	cause := cluster.RerouteCacheNotHere
	if !turnedDown {
		cause = rt.route(false)
	}
	if cause != "" {
		cluster.RecordRouteLeaderReroute(cause)
		rt.route(true)
	}
}

// cacheRouted reports whether the edge routed this forward from its owner
// cache, rather than from a lookup it had just made.
func (rt *router) cacheRouted() bool {
	return rt.hint != "" && !routeHintFromLookup(rt.hint)
}

// serveFromLease is E3b: a forward carrying the edge's owner epoch, which
// this node's last authoritative read (the ownership lease) proves it owns
// at that same epoch, is served without looking the sandbox up again: the
// leader's recent answer and the edge's route agree. The edge already
// checked the caller's tenant against the placement, and the local handler
// scopes by owner again. A read holding a newer epoch turns a cache-routed
// forward down, as the lookup would. It reports whether it answered; every
// other case takes the lookup path.
//
// The reading says what the leader answered when it was taken, every
// lease/3 (5 s). A sandbox destroyed here since keeps its entry until the
// next reading, and the same id can meanwhile be placed on another node: in
// the fu2 run (2026-12-18) the old owner answered three DELETEs 404 from such
// an entry while the sandbox ran on the new one. So the reading vouches only
// for a sandbox this node still holds a row for.
func (rt *router) serveFromLease() bool {
	if rt.forwardEpoch == 0 {
		return false
	}
	switch rt.svc.OwnerLeaseCheck(rt.id, rt.forwardEpoch, rt.cacheRouted(), time.Now()) {
	case service.OwnerLeaseOwned:
		if !rt.svc.HasLocalSandbox(rt.r.Context(), rt.id) {
			return false
		}
		cluster.RecordOwnerLeaseServe()
		rt.serveLocal(rt.id)
		return true
	case service.OwnerLeaseNewer:
		if rt.cacheRouted() {
			writeNotOwner(rt.w, rt.r, rt.hint, rt.opts.WriteError)
			return true
		}
	}
	return false
}

// cutOwner is the owner by this gateway's placement feed for a call made
// while the cell cannot be reached (cluster.CutOwnerReader), for a sandbox
// the cell does not recreate (see cluster/cut_routing.go for what can be
// stale). A scoped caller gets it only for its own sandbox: one
// of another tenant answers as an id the feed does not hold, with the
// cut's 503, so the cut adds no way to tell the two apart.
func (rt *router) cutOwner() (cluster.OwnerInfo, bool) {
	cr, ok := rt.c.(cluster.CutOwnerReader)
	if !ok {
		return cluster.OwnerInfo{}, false
	}
	p, owner, ok := cr.CutOwnerOf(rt.id)
	if !ok {
		return cluster.OwnerInfo{}, false
	}
	if caller := strings.TrimSpace(service.OwnerRefForCreate(rt.r.Context())); caller != "" && strings.TrimSpace(p.OwnerRef) != caller {
		return cluster.OwnerInfo{}, false
	}
	return owner, true
}

// serveOwnStoreInACut answers a forwarded call from this node's own store
// while the cell cannot be reached. The edge routed it here by a feed row,
// which may trail a delete made just before the cut: then the store holds
// no row and the local handler answers 404, and nothing runs on any other
// sandbox. A held sandbox the cell does not recreate is served
// (serveLocal still applies the ownership fence and the catch-up check).
// A recreate one, a row released for a move, or a store that cannot be
// read, reports false: the cut's 503 answers. This runs only when this
// node's own lookup fails with the cut: when it reaches the cell (only
// the gateway lost its link), a moved sandbox gets the usual "not here".
func (rt *router) serveOwnStoreInACut(localID string) bool {
	held, servable := rt.svc.LocalSandboxInACut(rt.r.Context(), localID)
	if held && !servable {
		return false
	}
	rt.serveLocal(localID)
	return true
}

// serveLocal hands the request to the local handler, whose answer for an id
// with no local row is 404. While this node's placement view is catching up
// after a restart that 404 is a guess: the placement (or the move away from
// this node) may simply not have been applied here yet. Serve a row this
// node holds; for one it does not, answer 503 + Retry-After instead of a
// false "gone".
func (rt *router) serveLocal(localID string) {
	// A sandbox held by the ownership fence may be running on another node
	// by now: this node could not confirm it still owns it, so it must not
	// answer for it (I1).
	if rt.svc.OwnershipFenced(localID) {
		WriteOwnershipFenced(rt.w, rt.opts.WriteError)
		return
	}
	if !cluster.CaughtUp(rt.c) && !rt.svc.HasLocalSandbox(rt.r.Context(), localID) {
		WriteNotCaughtUp(rt.w, rt.opts.WriteError)
		return
	}
	rt.local.ServeHTTP(rt.w, rt.r)
}

// countLookup counts one control-plane read made for this call.
func (rt *router) countLookup() {
	if !rt.single {
		cluster.RecordRouteLookup(rt.hop)
	}
}

// reads is where one routing pass reads the placement.
type reads struct {
	placementOf func() (cluster.Placement, bool)
	ownerOf     func() (cluster.OwnerInfo, error)
	ownerOfName func(ownerRef, name string) (string, cluster.OwnerInfo, error)
}

// readsFor is the first pass's reads, from whichever server answers, or with
// fromLeader the leader's, where one read answers both the tenant check and
// the owner. A client with no leader reads (Noop, a test stub) uses its usual
// ones on both passes.
func (rt *router) readsFor(fromLeader bool) reads {
	lr, ok := rt.c.(cluster.LeaderReader)
	if !fromLeader || !ok {
		return reads{
			placementOf: func() (cluster.Placement, bool) {
				rt.countLookup()
				return rt.c.PlacementOf(rt.id)
			},
			ownerOf: func() (cluster.OwnerInfo, error) {
				rt.countLookup()
				return rt.c.OwnerOf(rt.id)
			},
			ownerOfName: func(ownerRef, name string) (string, cluster.OwnerInfo, error) {
				rt.countLookup()
				return rt.c.OwnerOfName(ownerRef, name)
			},
		}
	}
	ctx := rt.r.Context()
	rt.countLookup()
	p, owner, err := lr.LeaderOwnerOf(ctx, rt.id)
	return reads{
		placementOf: func() (cluster.Placement, bool) {
			return p, err == nil || errors.Is(err, cluster.ErrOrphaned)
		},
		ownerOf: func() (cluster.OwnerInfo, error) { return owner, err },
		ownerOfName: func(ownerRef, name string) (string, cluster.OwnerInfo, error) {
			rt.countLookup()
			return lr.LeaderOwnerOfName(ctx, ownerRef, name)
		},
	}
}

// leaderNamesSelf reads the leader's copy for the call's sandbox, by name
// when the call's key resolved as one, and reports ok only when it names
// this node: then id is the sandbox id and owner the leader's answer. A
// client with no leader reads (Noop, a test stub) never says ok.
func (rt *router) leaderNamesSelf(byName bool) (id string, owner cluster.OwnerInfo, ok bool) {
	lr, isLR := rt.c.(cluster.LeaderReader)
	if !isLR {
		return "", cluster.OwnerInfo{}, false
	}
	ctx := rt.r.Context()
	rt.countLookup()
	cluster.RecordRouteOwnerLeaderRead()
	id = rt.id
	var err error
	if byName {
		id, owner, err = lr.LeaderOwnerOfName(ctx, service.OwnerRefForCreate(ctx), rt.id)
	} else {
		_, owner, err = lr.LeaderOwnerOf(ctx, rt.id)
	}
	if err != nil || !owner.IsSelf || strings.TrimSpace(id) == "" {
		return "", cluster.OwnerInfo{}, false
	}
	return id, owner, true
}

// route routes the call from one reading of the placement: any server's copy
// on the first pass, the leader's with fromLeader. It returns why the call
// must be routed once more from the leader's copy, or "" when it was
// answered: its forward came back "not here" (the target ran nothing and
// nothing was written), this edge, named as the owner, holds no row, or the
// reading does not know the id a delete names. A pass fromLeader never asks
// again.
func (rt *router) route(fromLeader bool) (again cluster.RouteRerouteCause) {
	w, r, c, opts := rt.w, rt.r, rt.c, rt.opts
	write := opts.WriteError
	rd := rt.readsFor(fromLeader)
	// An owner-scoped (validated user-token) caller must not learn that
	// another tenant's sandbox exists through the routing states below — a
	// 410 (owner died) or a 503 naming the owner node, versus a plain 404
	// for an unknown id, is an existence oracle (#15). When the global
	// placement says this id belongs to a different tenant, hand it to the
	// local handler, which answers 404 via owner scoping, exactly as it
	// would for an id that does not exist. Operator/unscoped callers
	// (empty owner) route fleet-wide as before; name-based routes are
	// already resolved in the caller's own namespace (OwnerOfName).
	ownerRef, ownerRefKnown := "", false
	if callerOwner := strings.TrimSpace(service.OwnerRefForCreate(r.Context())); callerOwner != "" {
		p, ok := rd.placementOf()
		if ok && strings.TrimSpace(p.OwnerRef) != callerOwner {
			if rt.hint != "" {
				// The edge's route named the wrong tenant: let the edge's
				// own lookup give the 404.
				writeNotOwner(w, r, rt.hint, write)
				return ""
			}
			rt.local.ServeHTTP(w, r)
			return ""
		}
		ownerRef, ownerRefKnown = callerOwner, ok
	}
	localID := rt.id
	owner, err := rd.ownerOf()
	byName := false
	if errors.Is(err, cluster.ErrUnknownSandbox) && opts.ResolveName {
		// Per-owner name, resolved in the caller's namespace — the same
		// one the owner node's resolver uses.
		byName = true
		var resolved string
		resolved, owner, err = rd.ownerOfName(service.OwnerRefForCreate(r.Context()), rt.id)
		// The id comes back with an orphan's ErrOrphaned too, and the
		// delete of one left on a deleted node needs it: the placement
		// is read by id (destroyAbandoned). Every other error answers
		// below without looking at the id.
		if strings.TrimSpace(resolved) != "" {
			localID = resolved
		}
	}
	if rt.recheck && rt.hop == cluster.RouteHopOwner && err == nil && !owner.IsSelf && owner.Epoch != 0 && rt.forwardEpoch > owner.Epoch {
		// This node's lookup names another node at an older epoch than
		// the reading the edge routed by, which named this node. One of
		// the two is stale, and neither says which is current: the lookup
		// may trail the id's creation again here, and the edge's cache
		// entry (up to 30 s old) may trail a move on to a third node,
		// with this node still holding the row of a move it has not
		// finished. Serving then would answer for a sandbox running
		// elsewhere: a delete here drops only the stale copy and says
		// 204. So the leader's copy decides, with one read paid only when
		// the two disagree. This node is the owner only if the leader
		// names it, and the row check below still applies. Any other
		// leader answer, or none, keeps the lookup's: a forward with a
		// token gets "not here" (the edge asks the leader itself), one
		// without keeps its old answer. A lookup with no epoch (a server
		// on an older build) cannot be compared and keeps its answer.
		if id, leaderOwner, ok := rt.leaderNamesSelf(byName); ok {
			localID, owner = id, leaderOwner
		}
	}
	if errors.Is(err, cluster.ErrOrchestratorUnreachable) {
		// The control cell cannot be reached (cluster/cut_routing.go).
		switch rt.hop {
		case cluster.RouteHopOwner:
			if rt.serveOwnStoreInACut(localID) {
				return ""
			}
		case cluster.RouteHopEdge:
			if cutOwner, ok := rt.cutOwner(); ok {
				owner, err = cutOwner, nil
			}
		}
	}
	lookupFailed := err != nil && !errors.Is(err, cluster.ErrUnknownSandbox) && !errors.Is(err, cluster.ErrOrphaned)
	if rt.hint != "" && !lookupFailed && (err != nil || !owner.IsSelf) {
		// A forward the edge can send again, and this node's lookup says
		// another node owns the sandbox, or none does. Serving it, or
		// answering 404 or 410, would be the edge's stale route answering;
		// the edge routes the call again. A lookup that failed says
		// nothing about the route: it answers the 503 below, as for a
		// forward with no token, so a passing control-plane error never
		// sends the edge to the leader and the call out a second time.
		writeNotOwner(w, r, rt.hint, write)
		return ""
	}
	if rt.cacheRouted() && rt.forwardEpoch != 0 && owner.Epoch > rt.forwardEpoch {
		// The edge's entry predates an owner change: the sandbox moved
		// away and came back to this node since the edge read it. This
		// node does own it, but an older epoch is turned down (I2): the
		// edge drops the entry and routes once more, so its next entry
		// carries the current epoch.
		writeNotOwner(w, r, rt.hint, write)
		return ""
	}
	switch {
	case errors.Is(err, cluster.ErrUnknownSandbox):
		// Not a cluster-known sandbox: let the local handler answer
		// (it decides 404, or serves a local-only row).
		rt.cache.Forget(rt.id)
		if !fromLeader && opts.Destroy && rt.hop == cluster.RouteHopEdge && !rt.single && rt.recheck {
			// A delete's 404 means "already gone" to a client, which
			// then stops tracking the sandbox. The server that answered
			// may have applied the id's delete but not its creation
			// again on another node (F7), so the leader confirms first.
			// Only a delete pays this read: a 404 anywhere else is not
			// read as "gone". And only within the node's budget
			// (unknownDeleteLeaderReads): past it, a client deleting
			// ids that do not exist gets this reading's 404, as before
			// F7, instead of loading the leader.
			if unknownDeleteLeaderReads.Allow() {
				return cluster.RerouteUnknownIDDelete
			}
			cluster.RecordRouteLeaderReadLimited()
		}
		// One minted in another cell is that cell's to answer. Only
		// the edge says so, and only once its placement view has
		// caught up: before that, "unknown" is a guess.
		if rt.hop == cluster.RouteHopEdge && cluster.CaughtUp(c) && redirectToCell(rt.svc, rt.id, w, r, write) {
			return ""
		}
		rt.serveLocal(localID)
		return ""
	case errors.Is(err, cluster.ErrOrphaned):
		// The owner died and was evicted; the placement points nowhere.
		rt.cache.Forget(rt.id)
		if opts.Destroy && destroyAbandoned(c, localID, w, r, write, rt.serveLocal) {
			return ""
		}
		write(w, http.StatusGone, "sandbox owner died; placement orphaned (manual recovery required)")
		return ""
	case err != nil:
		// A transient lookup failure: retryable, so 503 (v1 used to
		// return 500 here). Fixed words: the error can name a server's
		// internal URL.
		WriteLookupFailedCode(w, write, opts.WriteErrorCode, opts.Logger, OwnerLookup, rt.id, err)
		return ""
	}
	if owner.IsSelf {
		rt.cache.Forget(rt.id)
		// Named as the owner, but no row here? The reading that named
		// this node may predate a delete and the id's creation again on
		// another node, and the local handler would answer 404 for a
		// sandbox running there (F7). A forward the edge can send again
		// is turned down, and the edge asks the leader itself. A forward
		// it cannot send again (no token: an older edge, a body too big
		// to hold, the edge's last try) is served as before, with no row
		// read on this path. So is a sandbox whose row is still to come
		// (a create in flight, a recreate after failover): the leader
		// names this node too. The row read is HasLocalSandbox's one
		// indexed SELECT 1.
		checkRow := rt.hint != "" || (rt.hop == cluster.RouteHopEdge && rt.recheck)
		if !fromLeader && !rt.single && checkRow && !rt.svc.HasLocalSandbox(r.Context(), localID) {
			if rt.hint != "" {
				writeNotOwner(w, r, rt.hint, write)
				return ""
			}
			return cluster.RerouteSelfNoRow
		}
		rt.serveLocal(localID)
		return ""
	}
	if cluster.NodeDeleted(c, owner.NodeID) {
		// The placement still names a node an operator deleted: the
		// leader is handing its sandboxes off. Nothing there can serve
		// the call, so it is never forwarded (abandoned.go).
		rt.cache.Forget(rt.id)
		if opts.Destroy && destroyAbandoned(c, localID, w, r, write, rt.serveLocal) {
			return ""
		}
		writeOwnerDeleted(w, write)
		return ""
	}
	if owner.APIURL == "" && owner.InternalURL == "" {
		// Placement says a peer owns it, but no forwarding URL has
		// surfaced yet (gossip lag, peer mid-boot).
		WriteOwnerAddressUnknown(w, write, opts.Logger, rt.id, owner.NodeID)
		return ""
	}
	if r.Header.Get("X-Cluster-Forwarded") == "1" {
		// Already forwarded once and landed here again: a loop, not a
		// second hop.
		cluster.RecordOwnerForwardStale()
		write(w, http.StatusMisdirectedRequest, "cluster: forwarding loop detected")
		return ""
	}
	if !byName {
		// Only id lookups are cached: a name is per tenant and can be
		// reused, and the owner re-checks every entry anyway.
		rt.cache.Put(rt.id, owner, ownerRef, ownerRefKnown)
	}
	if rt.forward(owner, fromLeader) {
		return cluster.RerouteLookupNotHere
	}
	return ""
}

// forward sends the call to owner. A forward that may be sent once more (not
// final, a body this node can hold, SB_CLUSTER_ROUTE_RECHECK on) carries a
// token, and reports again when it comes back "not here" with it: the target
// ran nothing, nothing was written, and r's body is rewound. The last
// forward carries none, so whatever it answers is the answer.
func (rt *router) forward(owner cluster.OwnerInfo, final bool) (again bool) {
	target := cluster.Endpoint{NodeID: owner.NodeID, InternalURL: owner.InternalURL, APIURL: owner.APIURL}
	ctx := cluster.ContextWithOwnerEpoch(rt.r.Context(), owner.Epoch)
	if !final && rt.recheck {
		body, ok, err := replayBody(rt.r)
		if err != nil {
			rt.opts.WriteError(rt.w, http.StatusBadRequest, "read request body: "+err.Error())
			return false
		}
		if ok {
			if caught, _ := sendRerouteable(ctx, rt.c, target, rt.w, rt.r, newLookupRouteHint(), body); !caught {
				return false
			}
			rt.cache.Forget(rt.id)
			rt.r.Body = body()
			return true
		}
		// A body this node cannot hold for a second send (unsized, or over
		// maxReplayBody: an upload) goes out once, untokened, as it always
		// has: the target answers it from its own checks.
	}
	rt.c.ForwardHTTP(target, rt.w, rt.r.WithContext(ctx))
	return false
}

// redirectToCell answers 421 with the address of the cell a sandbox id was
// minted in, when that is another cell (C16, service.OtherCellEndpoint).
// Cells do not forward to each other, since each trusts only its own nodes;
// the SDKs send the request again to the address the header names.
func redirectToCell(svc *service.Service, id string, w http.ResponseWriter, r *http.Request, write ErrorWriter) bool {
	endpoint, ok := svc.OtherCellEndpoint(r.Context(), id)
	if !ok {
		return false
	}
	service.RecordCellRedirect()
	w.Header().Set(models.CellEndpointHeader, endpoint)
	write(w, http.StatusMisdirectedRequest, "this sandbox is in another cell: send the request to the address in "+models.CellEndpointHeader)
	return true
}

// WriteOwnershipFenced answers a request for a sandbox this node has paused
// because it could not confirm with the control plane that it still owns it
// (service.ErrOwnershipFenced). 503 + Retry-After, in the caller's envelope.
func WriteOwnershipFenced(w http.ResponseWriter, write ErrorWriter) {
	cls := apihttp.Classify(service.ErrOwnershipFenced)
	cls.SetRetryAfter(w)
	write(w, cls.Status, cls.Message)
}

// WriteNotCaughtUp answers a request whose truthful answer this node cannot
// give yet: its placement view is catching up after a restart, so "not
// found" would be a guess (cluster.ErrNotCaughtUp). 503 + Retry-After from
// the shared classification, in the caller's error envelope.
func WriteNotCaughtUp(w http.ResponseWriter, write ErrorWriter) {
	cluster.RecordNotCaughtUpReject()
	cls := apihttp.Classify(cluster.ErrNotCaughtUp)
	cls.SetRetryAfter(w)
	write(w, cls.Status, cls.Message)
}
