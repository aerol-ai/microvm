package v1

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/api/clustercreate"
	"github.com/aerol-ai/microvm/pkg/api/clusterlist"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

const (
	clusterCreateTargetHeader = "X-Cluster-Create-Target"
	// clusterCreateIDHeader carries the sandbox ID minted by the router (Node A)
	// before opReserve, so the receiving target (Node T) runs CreateSandboxWithID
	// against the reserved row. Without this, T would mint its own ID and the
	// reservation->placed transition would never match up.
	clusterCreateIDHeader = "X-Cluster-Create-ID"

	// clusterReservationTTL bounds how long a reservation can hold capacity
	// before the leader's GC sweep cancels it. 120s covers slow GPU image
	// pulls; the 5s GC tick makes the worst-case orphan window ~125s.
	clusterReservationTTL = 120 * time.Second

	clusterListMaxFanoutPeers         = 256
	clusterListMaxConcurrentPeerReads = 64
)

// clusterForwardWrap returns a middleware that, for any request carrying a
// {id} path value, looks up the placement and forwards to the owner if the
// owner is not this node. When the owner is this node — or no placement
// exists yet (single-node mode, or unknown sandbox) — the request runs
// locally; the local handler returns 404 if the sandbox truly doesn't exist.
//
// This is the ONLY entry point for cross-node call routing. Once the request
// is forwarded, the receiving node runs the same wrapper, sees IsSelf=true,
// and falls through to the local handler. The X-Cluster-Forwarded header set
// by ForwardHTTP guards against infinite loops if the placement view is stale.
func (h *handlers) clusterForwardWrap(local http.Handler) http.Handler {
	return clusterroute.Wrap(h.deps.Service, clusterroute.Options{WriteError: apihttp.WriteError, WriteErrorCode: apihttp.WriteErrorCode, Logger: h.deps.Logger}, local)
}

// clusterDestroyForwardWrap is clusterForwardWrap for the sandbox DELETE: a
// sandbox left on a deleted node is deleted by a server instead of
// forwarded (clusterroute abandoned.go).
func (h *handlers) clusterDestroyForwardWrap(local http.Handler) http.Handler {
	return clusterroute.Wrap(h.deps.Service, clusterroute.Options{WriteError: apihttp.WriteError, WriteErrorCode: apihttp.WriteErrorCode, Destroy: true, Logger: h.deps.Logger}, local)
}

// clusterCreateWrap is the handler for POST /v1/sandboxes. It implements the
// reservation-first flow that resolves B1+B2:
//
//  1. parse body
//  2. if forwarded (X-Cluster-Create-Target == self): run locally against the
//     reservation the router already wrote. The forwarded path never re-runs
//     SelectPlacement (B1 fix preserved).
//  3. otherwise: select a placement, mint a sandbox ID, redact secrets, and
//     write opReserve to raft (so the cluster has *intent* before any side
//     effect — B2 fix), then create locally or forward using that reservation.
//
// Steps 2 and 3 live in pkg/api/clustercreate, shared with the daytona and e2b
// facades — this handler only adds the v1 body handling and the local create.
// Keep them there: the copy that used to live here is how v1 went on shipping
// the candidate fleet per create after the bounded selector landed everywhere
// else.
//
// On forward we don't roll back the reservation when ForwardHTTP can't reach
// the peer: ForwardHTTP doesn't return a transport error (it streams the proxy
// response straight to w), and the leader's reservation-GC sweep reclaims the
// row 120s later. This is the documented orphan window in plans/release-blockers.
// idempotentCreateID derives the opt-in deterministic sandbox id a v1 create
// reuses across retries. It is empty unless the caller sent an Idempotency-Key
// header, so a plain POST /v1/sandboxes still mints a fresh sandbox on every
// call (the pre-existing, non-idempotent default). The id is namespaced by the
// create owner, so one tenant's key never resolves to another tenant's id.
func (h *handlers) idempotentCreateID(r *http.Request) string {
	return clustercreate.DeterministicSandboxID(h.deps.Service, service.OwnerRefForCreate(r.Context()), r.Header.Get(clustercreate.HeaderIdempotencyKey))
}

// withIdempotencyKey names the request's Idempotency-Key on its context, so a
// refused reuse of the key says which key it was.
func withIdempotencyKey(r *http.Request) *http.Request {
	key := strings.TrimSpace(r.Header.Get(clustercreate.HeaderIdempotencyKey))
	if key == "" {
		return r
	}
	return r.WithContext(service.WithIdempotencyKey(r.Context(), key))
}

// stampCreateRequestDigests sets req.CreateRequestDigests to the keyed
// digests of the request as the client sent it, before any server default,
// when the create carries an Idempotency-Key; otherwise clears it, so a
// client cannot supply its own. encoding/json writes map keys sorted, so a
// retry that orders its env or tags differently digests the same.
func (h *handlers) stampCreateRequestDigests(r *http.Request, req *models.CreateSandboxRequest) error {
	req.CreateRequestDigests = nil
	if strings.TrimSpace(r.Header.Get(clustercreate.HeaderIdempotencyKey)) == "" {
		return nil
	}
	canonical, err := json.Marshal(req)
	if err != nil {
		return err
	}
	digests, err := h.deps.Service.CreateRequestDigests("v1", canonical)
	if err != nil {
		return err
	}
	req.CreateRequestDigests = digests
	return nil
}

func (h *handlers) clusterCreateWrap(w http.ResponseWriter, r *http.Request) {
	// Parse the body up front so an invalid JSON request fails fast with 400
	// without consuming a placement slot — and so the test that passes a nil
	// service still observes the same "bad request → 400" contract as the
	// pre-cluster handler.
	raw, err := apihttp.ReadJSONBody(w, r)
	_ = r.Body.Close()
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	var req models.CreateSandboxRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	// Restore the body so downstream consumers (local handler or forwarder)
	// can read it.
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	if strings.TrimSpace(r.Header.Get(clustercreate.HeaderTarget)) == "" {
		r = h.asEdge(r)
	}
	if h.createGoesToServer(r, req) {
		// A server binds a create's custom hostnames, after the caller's
		// DNS proof (service custom_domain_bind.go). A create with an
		// Idempotency-Key replays on a retry; one without may not run
		// twice, so a server's 5xx is the answer.
		keyed := strings.TrimSpace(r.Header.Get(clustercreate.HeaderIdempotencyKey)) != ""
		h.sendToServerWith(w, r, "a create with custom domains or a cloud identity", !keyed)
		return
	}
	r = withIdempotencyKey(r)
	// A create forwarded by the node that placed it carries the digests that
	// node took of the client's request; its body here already has the
	// router's defaults applied, so digesting it again would not match.
	if strings.TrimSpace(r.Header.Get(clustercreate.HeaderTarget)) == "" {
		if err := h.stampCreateRequestDigests(r, &req); err != nil {
			apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
			return
		}
	}

	if h.deps.Service == nil {
		h.createSandbox(w, r)
		return
	}
	if h.deps.Service.Cluster() == nil {
		h.createSandbox(w, r)
		return
	}
	// destroy_at becomes an age here, after the digests (a retry must match
	// the client's request, not an age that moves with the clock) and before
	// Prepare: a refused time must not hold the name in a reservation, and
	// SyncBody then forwards destroy_at_age, which an owner on an older
	// build reads too, where it would drop destroy_at (L6).
	if err := service.NormalizeCreateLifecycle(&req, time.Now().UTC()); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Placement, reservation and forwarding are the same decision for native
	// v1 as for the daytona/e2b facades, so they run through one
	// implementation. The duplicate that used to live here is what let
	// v1 keep calling SelectPlacementWithCandidates after the bounded
	// selector landed — every create downloading one Member per eligible
	// worker (~1.7 MB at 2k nodes) only to discard the slice.
	decision, ok := clustercreate.Prepare(w, r, h.deps.Service, req, apihttp.WriteErrorCode, clustercreate.PrepareOptions{
		// An Idempotency-Key makes the cluster create retry-stable: the derived
		// id is the reservation id, so a retry lands on ErrReservationConflict
		// and routes to the existing placement instead of placing a second
		// sandbox. Empty leaves Prepare to mint a fresh id (the default).
		PreferredSandboxID: h.idempotentCreateID(r),
		Normalize:          normalizeCreateRuntimeForPlacement,
		OwnerRef:           service.OwnerRefForCreate(r.Context()),
		SyncBody:           true,
		MetricPrefix:       "v1.create",
		OnForwardStale:     cluster.RecordOwnerForwardStale,
		Logger:             h.deps.Logger,
		AfterReserve:       h.bindCreateCustomDomains(req),
	})
	if !ok {
		return
	}
	r = decision.Request(r)
	// The router's steps before create;dur (cluster_place, cluster_reserve)
	// go on the recorder createSandboxOnSelectedNode picks up, so the
	// response's Server-Timing covers them (plan PR #1000 item L1).
	ctx, timing := docker.WithCreateTiming(r.Context())
	decision.RecordReserveStages(timing)
	h.createSandboxOnSelectedNode(w, r.WithContext(ctx), req, decision.ReservationID)
}

// createSandboxOnSelectedNode performs the local side effect once placement has
// already selected this node. Two entry points:
//
//   - reservationID == "": local-only image path. No cluster reservation was
//     written because the image cannot be moved to another worker. Create and
//     promote stay sequential (ID isn't fixed before create the same way).
//   - reservationID != "": normal cluster create. The router already wrote
//     the reservation with our redacted spec. CreateSandboxWithID runs in
//     parallel with SealAndDistribute (the seal); RecordPlacement
//     only fires after BOTH legs succeed, so the row stays Reserved — and
//     charged to pending-create backpressure — for the whole local create.
//     Promote-failure retract uses DeletePlacement (mandatory — the commit
//     may have landed despite the error). See
//     plans/warm-create-latency-tier1.5-seal-promote-overlap.md.
func (h *handlers) createSandboxOnSelectedNode(w http.ResponseWriter, r *http.Request, req models.CreateSandboxRequest, reservationID string) {
	createStart := time.Now()
	if err := h.deps.Service.NormalizeCreateImageDistribution(r.Context(), &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := service.NormalizeCreateFailover(&req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	// destroy_at becomes an age before the spec is promoted, so a failover
	// replays the age (L6).
	if err := service.NormalizeCreateLifecycle(&req, time.Now().UTC()); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	// The operator default and pinned built-ins go into the spec promoted
	// below, so a failover replays them (§5.10 PC-2, CEO D11).
	h.deps.Service.NormalizeCreateEgressDefault(&req)
	service.NormalizeCreateEgressProfiles(&req)
	if err := normalizeCreateRuntimeForPlacement(&req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		h.createSandbox(w, r)
		return
	}

	// Thread a CreateTiming recorder so the docker create path can attribute
	// readiness (socket vs health) on this — the only path where the readiness
	// socket runs, since the feature is gated on EnableCluster. The plain
	// createSandbox handler does the same; without it the cluster create
	// response carries only create;dur= and UC-96 attribution is lost.
	createCtx, createTiming := docker.WithCreateTiming(r.Context())

	if reservationID != "" {
		service.RecordCreateReservationState("promote_local")
		// OverlapCreateAndPromote resolves platform volumes into the spec it
		// promotes (B3) and hands the create the unresolved request, so a
		// volume named for the first time is created by this create instead
		// of failing its lookup.
		resp, err := clustercreate.OverlapCreateAndPromote(createCtx, h.deps.Service, h.deps.Logger, req, reservationID, clustercreate.OverlapOptions{
			PromoteWithSpec: true,
			Timing:          createTiming,
		})
		setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
		if err != nil {
			h.writeOverlapCreateError(w, err)
			return
		}
		apihttp.WriteJSON(w, http.StatusCreated, resp)
		return
	}

	service.RecordCreateReservationState("self_local")
	// Local-only images carry no pre-minted reservation id, so honor the
	// Idempotency-Key here too: a retry replays the existing sandbox instead
	// of building a second one. The key's create lease (service
	// create_lease.go) covers the create and the seal and promote below, so
	// a retry arriving while they run waits for them, then replays; a replay
	// is never sealed, promoted or rolled back again.
	preferredID := h.idempotentCreateID(r)
	createCtx, release, err := h.deps.Service.BeginSandboxCreate(createCtx, preferredID, req.CreateRequestDigests)
	if err != nil {
		setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	defer release()
	// The create stays marked as running through the seal and promote, so
	// the reconcile pass cannot place it unmarked in between (CreateHold).
	createCtx, hold := service.WithCreateHold(createCtx)
	defer hold.Release()
	if err := h.deps.Service.RefuseLocalOnlyCreateWhilePaused(createCtx, preferredID); err != nil {
		setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	var resp *models.CreateSandboxResponse
	if preferredID != "" {
		resp, err = h.deps.Service.CreateSandboxWithID(createCtx, req, preferredID)
	} else {
		resp, err = h.deps.Service.CreateSandbox(createCtx, req)
	}
	if err != nil {
		setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if resp.Replayed {
		setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
		apihttp.WriteJSON(w, http.StatusCreated, resp)
		return
	}

	// Local-only images keep sequential seal+promote because this path has no
	// pre-minted reservation ID.
	commitCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	secrets, sealErr := h.deps.Service.SealAndDistribute(commitCtx, resp.Sandbox.ID, req, h.deps.Service.SecretRecipientsForSeal(resp.Sandbox.ID))
	if sealErr != nil {
		h.deps.Logger.Error("cluster: store secret ref failed; rolling back create",
			"sandbox_id", resp.Sandbox.ID, "err", sealErr)
		clustercreate.RollbackLocalCreate(context.Background(), h.deps.Service, h.deps.Logger, resp.Sandbox.ID)
		setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
		h.writeSealError(w, sealErr)
		return
	}
	if secrets.IncarnationID == "" {
		secrets.IncarnationID = resp.Sandbox.AuditIncarnationID
	}
	secrets.OwnerRef = resp.Sandbox.OwnerRef
	redacted := h.deps.Service.RedactClusterSecretsConfigured(req)
	clustercreate.SetRanRuntime(&redacted, resp)
	// No reservation came first, so the promote is this create's team-quota
	// admission (plan item P2).
	promoteErr := c.RecordPlacement(cluster.WithTeamQuotaAdmission(commitCtx), resp.Sandbox.ID, &redacted, secrets)

	if promoteErr != nil {
		h.deps.Logger.Error("cluster: RecordPlacement failed; rolling back create",
			"sandbox_id", resp.Sandbox.ID, "err", promoteErr)
		clustercreate.RollbackLocalCreate(context.Background(), h.deps.Service, h.deps.Logger, resp.Sandbox.ID)
		if errors.Is(promoteErr, cluster.ErrNameConflict) {
			setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
			apihttp.WriteError(w, http.StatusConflict, "sandbox name already in use cluster-wide")
			return
		}
		if errors.Is(promoteErr, cluster.ErrTeamQuotaExceeded) {
			setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
			apihttp.WriteStoreAwareError(h.deps.Logger, w, promoteErr)
			return
		}
		setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
		h.writePromoteError(w, promoteErr)
		return
	}

	setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
	apihttp.WriteJSON(w, http.StatusCreated, resp)
}

// writeSealError answers a create whose seal (the secret seal and its
// authoritative placement read) failed. An error the API table knows gets
// that table's answer, the one the facades already give for the same
// error: a call between nodes that never reached the other node is a 503
// with Retry-After, one that may have run a 502 or a 504, both in fixed
// words, not a 500 carrying the peer's address. A deadline that ended on
// this node gets WritePeerCallFailure's 503. Any other keeps the
// historical 500.
func (h *handlers) writeSealError(w http.ResponseWriter, err error) {
	if clustercreate.WriteClassifiedError(w, err, apihttp.WriteErrorCode, h.deps.Logger) ||
		clustercreate.WritePeerCallFailure(w, err, "secret seal", apihttp.WriteErrorCode, h.deps.Logger) {
		return
	}
	apihttp.WriteError(w, http.StatusInternalServerError, clustercreate.FormatSealError(err))
}

// writePromoteError answers a create whose placement commit failed. An
// error the API table knows (a leader change, a cluster TLS failure, ...)
// gets that table's answer: its status, Retry-After and fixed words, which
// name no internal address or certificate host; a failed call between
// nodes is one of its cases. A deadline that ended on this node (a Raft
// apply) gets WritePeerCallFailure's fixed words with a short Retry-After.
// Any other keeps the historical 503.
func (h *handlers) writePromoteError(w http.ResponseWriter, err error) {
	if clustercreate.WriteClassifiedError(w, err, apihttp.WriteErrorCode, h.deps.Logger) ||
		clustercreate.WritePeerCallFailure(w, err, "placement commit", apihttp.WriteErrorCode, h.deps.Logger) {
		return
	}
	apihttp.WriteError(w, http.StatusServiceUnavailable, clustercreate.FormatPromoteError(err))
}

func (h *handlers) writeOverlapCreateError(w http.ResponseWriter, err error) {
	if of, ok := clustercreate.AsOverlapFailure(err); ok {
		switch of.Phase {
		case clustercreate.OverlapPhaseSeal:
			if errors.Is(of.Err, service.ErrReservedPlacementGone) {
				// Nothing was created and a retry reserves afresh: 503 with
				// Retry-After, not a seal failure.
				apihttp.WriteStoreAwareError(h.deps.Logger, w, of.Err)
				return
			}
			h.writeSealError(w, of.Err)
			return
		case clustercreate.OverlapPhasePromote:
			if errors.Is(of.Err, cluster.ErrNameConflict) {
				apihttp.WriteError(w, http.StatusConflict, "sandbox name already in use cluster-wide")
				return
			}
			h.writePromoteError(w, of.Err)
			return
		default:
			apihttp.WriteStoreAwareError(h.deps.Logger, w, of.Err)
			return
		}
	}
	apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
}

// clusterListWrap aggregates GET /v1/sandboxes results across the cluster so
// the "any node accepts any request" promise also holds for list — without
// this, list returns only the locally-owned subset and clients have to know
// which node holds which sandbox to enumerate them.
//
// Per-peer requests carry X-Cluster-Forwarded: 1; each peer answers with its
// own local list and never re-fans-out, so a malformed view (e.g. a peer that
// thinks IT is the aggregator) cannot recurse. Per-peer errors degrade to
// "log + skip" rather than failing the whole response — a partial list is
// more useful than 5xx for an enumerate-everything call. The cap on
// degradation is the per-peer 5s timeout: a slow peer can't stall the
// response past that.
//
// At enterprise topology (thousands of workers) peers are selected from
// placement owners (scoped by tenant OwnerRef when present) rather than every
// alive owner role — unbounded all-peer fan-out previously returned 503 above
// 256 peers. Operators still use /v1/cluster/sandbox-index for paginated
// global enumeration.
//
// Single-node mode (Cluster() == nil) and forwarded requests fall through to
// the local handler unchanged so callers and tests see identical behavior to
// the pre-cluster wire format.
func (h *handlers) clusterListWrap(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Cluster-Forwarded") == "1" {
		h.listSandboxes(w, r)
		return
	}
	if h.deps.Service == nil {
		h.listSandboxes(w, r)
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		h.listSandboxes(w, r)
		return
	}
	if name, ok := parseNameFilter(r); ok {
		h.clusterListByName(w, r, c, name)
		return
	}
	// Single-node runs this wrapper with the Noop client, whose list ignores
	// limit. Page locally when the caller asked for pages so ?limit= means the
	// same thing in both modes.
	if !h.deps.Service.ClusterEnabled() && clusterlist.WantsLocalPaging(r.URL) {
		h.listSandboxesLocalPage(w, r)
		return
	}
	// A list that fans out takes one of this node's list slots, or is
	// answered 503 + Retry-After at once when they are all taken.
	release, err := clusterlist.Admit(h.deps.ListGate, c, r)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	defer release()

	ownerRef := clusterlist.OwnerRefFromContext(r.Context())
	limit, pageToken := clusterlist.ParsePageParams(r.URL)
	tagFilter := parseTagFilter(r)
	listOpts := service.GetSandboxOptions{
		IncludeEnv:    parseIncludeEnv(r),
		CorrelationID: correlationIDFromRequest(r),
	}
	local, err := h.deps.Service.ListSandboxesWithOptions(r.Context(), tagFilter, listOpts)
	if err != nil {
		h.deps.Logger.Warn("cluster list: local list failed", "error", err)
		local = nil
	}

	peers, placements, next, viewReady, missingOwners := clusterlist.SelectPeersForPage(c, ownerRef, pageToken, limit)
	if !viewReady {
		// Large fleet with an empty placement index: local-only would look
		// complete. Force clients to retry once the Raft view catches up.
		w.Header().Set("Retry-After", "1")
		clusterlist.WriteCoverageHeaders(w, clusterlist.Coverage{
			Partial:            true,
			PlacementViewReady: false,
			Answered:           []string{"local"},
		}, "")
		apihttp.WriteError(w, http.StatusServiceUnavailable, "placement view is not ready")
		return
	}
	local = clusterlist.FilterLocalToPage(local, placements, pageToken)
	warn := func(msg, peer string, peerErr error) {
		h.deps.Logger.Warn(msg, "peer", peer, "error", peerErr)
	}
	result := clusterlist.Merge(r.Context(), peers, clusterlist.Options{
		OwnerRef:   ownerRef,
		AuthHeader: r.Header.Get("Authorization"),
		RawQuery:   r.URL.RawQuery,
		Path:       PathPrefix + "/sandboxes",
		Local:      local,
		Transport:  clusterlist.TransportFromCluster(c),
		SelfNodeID: c.SelfNodeID(),
		Limit:      limit,
		PageToken:  pageToken,
		WantIDs:    clusterlist.PlacementWantIDs(placements),
		Warn:       warn,
	})
	result.Coverage.PlacementViewReady = viewReady
	if len(missingOwners) > 0 {
		result.Coverage.Missing = append(result.Coverage.Missing, missingOwners...)
		result.Coverage.Partial = true
		clusterlist.WarnMissingOwners(warn, missingOwners)
	}
	result.NextPageToken = next
	clusterlist.WriteCoverageHeaders(w, result.Coverage, result.NextPageToken)
	apihttp.WriteJSON(w, http.StatusOK, result.Sandboxes)
}

// listSandboxesLocalPage serves one single-node list page in sandbox-ID order,
// with the next-page token in the same header the cluster path uses.
func (h *handlers) listSandboxesLocalPage(w http.ResponseWriter, r *http.Request) {
	limit, pageToken := clusterlist.ParsePageParams(r.URL)
	opts := service.GetSandboxOptions{IncludeEnv: parseIncludeEnv(r), CorrelationID: correlationIDFromRequest(r)}
	local, err := h.deps.Service.ListSandboxesWithOptions(r.Context(), parseTagFilter(r), opts)
	if err != nil {
		h.deps.Logger.Warn("list sandboxes failed", "error", err)
		apihttp.WriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	page, next, err := clusterlist.PageLocal(local, limit, pageToken)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if next != "" {
		w.Header().Set(clusterlist.HeaderNextPageToken, next)
	}
	apihttp.WriteJSON(w, http.StatusOK, page)
}

// clusterListByName serves GET /v1/sandboxes?name= in cluster mode without a
// fan-out: the replicated name index (an FSM read on voters, one or two
// control-plane lookups on workers) names the owner, and the request goes to
// that one node, whose local handler answers from its store. A name the index
// doesn't hold is answered locally, which also covers a sandbox whose
// placement the index hasn't caught up on yet.
func (h *handlers) clusterListByName(w http.ResponseWriter, r *http.Request, c cluster.Client, name string) {
	_, owner, err := c.OwnerOfName(service.OwnerRefForCreate(r.Context()), name)
	switch {
	case errors.Is(err, cluster.ErrUnknownSandbox) && !cluster.CaughtUp(c):
		// The index may not have applied this name yet: an empty list would
		// read as "no such sandbox".
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
		return
	case errors.Is(err, cluster.ErrUnknownSandbox):
		h.listSandboxes(w, r)
		return
	case errors.Is(err, cluster.ErrOrphaned):
		// Failover is recreating it; an empty list here would invite the
		// caller to create a duplicate that then hits the held name.
		w.Header().Set("Retry-After", strconv.Itoa(cluster.CapacityRetryAfterSeconds))
		apihttp.WriteError(w, http.StatusServiceUnavailable, "sandbox "+name+" lost its owner node; failover is in progress")
		return
	case err != nil:
		// Fixed words: the error can name a server's internal URL.
		clusterroute.WriteLookupFailedCode(w, apihttp.WriteError, apihttp.WriteErrorCode, h.deps.Logger, clusterroute.SandboxNameLookup, name, err)
		return
	}
	if owner.IsSelf {
		h.listSandboxes(w, r)
		return
	}
	if owner.APIURL == "" && owner.InternalURL == "" {
		clusterroute.WriteOwnerAddressUnknown(w, apihttp.WriteError, h.deps.Logger, name, owner.NodeID)
		return
	}
	c.ForwardHTTP(cluster.Endpoint{NodeID: owner.NodeID, InternalURL: owner.InternalURL, APIURL: owner.APIURL}, w, r)
}

func clusterMemberCanOwnSandbox(role string) bool {
	return cluster.CanOwnSandboxRole(role)
}

func parsePositiveIntQuery(r *http.Request, key string) int {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func parseRepeatedIntQuery(r *http.Request, key string) []int {
	var out []int
	for _, rawValue := range r.URL.Query()[key] {
		for _, rawPart := range strings.Split(rawValue, ",") {
			rawPart = strings.TrimSpace(rawPart)
			if rawPart == "" {
				continue
			}
			n, err := strconv.Atoi(rawPart)
			if err != nil {
				continue
			}
			out = append(out, n)
		}
	}
	return out
}

func (h *handlers) clusterSandboxIndex(w http.ResponseWriter, r *http.Request) {
	h.writeClusterSandboxIndex(w, r)
}

func (h *handlers) clusterIngressRoute(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "sandbox id required")
		return
	}
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	// Same membership view the installers hash (cluster.IngressRingMembers);
	// an Agent's Members() is a control-plane snapshot and hashing it here
	// while reconciliation hashes local gossip creates an ingress vacuum
	// during convergence. RingVersion on the response makes a residual
	// disagreement between ingress nodes observable.
	route := cluster.IngressRouteForSandbox(cluster.IngressRingMembers(c), id)
	if len(route.Owners) == 0 {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: no alive ingress route owners")
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, route)
}

// sandboxIndexPlacement extends the cluster.Placement (FSM/Raft state) with
// the local sandbox row's runtime status. The FSM tracks ownership and
// scheduling intent; runtime status (started/stopped/destroyed) lives in
// the per-node store. The dashboard needs runtime status to render
// Start vs Stop action buttons, so the index handler overlays it here
// rather than forcing the UI to fan out an extra GET per row.
// RuntimeStatus is empty for placements owned by another node (we only
// see this node's store) — the UI treats that as "view-only / remote".
type sandboxIndexPlacement struct {
	cluster.Placement
	RuntimeStatus models.SandboxStatus `json:"runtime_status,omitempty"`
}

type sandboxIndexResponse struct {
	Placements    []sandboxIndexPlacement `json:"placements"`
	NextPageToken string                  `json:"next_page_token,omitempty"`
}

func (h *handlers) writeClusterSandboxIndex(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	req := cluster.PlacementPageRequest{
		Limit:     parsePositiveIntQuery(r, "limit"),
		PageToken: strings.TrimSpace(r.URL.Query().Get("page_token")),
		ShardFilter: cluster.PlacementShardFilter{
			ShardCount: parsePositiveIntQuery(r, "shard_count"),
			Shards:     parseRepeatedIntQuery(r, "shard"),
		},
	}
	if !cluster.CaughtUp(c) {
		// PlacementPage would be an empty non-authoritative page: a fleet
		// scan that silently skips every sandbox.
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
		return
	}
	resp := c.PlacementPage(req)

	// One List call to build the id→status overlay so we don't issue N
	// store.Get calls per page. ListSandboxes already returns local-only
	// rows; placements pointing to another owner stay with empty runtime
	// status and the UI treats them as remote.
	statusByID := map[string]models.SandboxStatus{}
	if locals, err := h.deps.Service.ListSandboxes(r.Context(), nil); err == nil {
		for _, sb := range locals {
			statusByID[sb.ID] = sb.Status
		}
	} else {
		h.deps.Logger.Warn("sandbox-index: local list failed; runtime_status will be empty", "err", err)
	}

	out := sandboxIndexResponse{
		Placements:    make([]sandboxIndexPlacement, len(resp.Placements)),
		NextPageToken: resp.NextPageToken,
	}
	for i := range resp.Placements {
		redactPlacementSecretFields(&resp.Placements[i])
		out.Placements[i] = sandboxIndexPlacement{
			Placement:     resp.Placements[i],
			RuntimeStatus: statusByID[resp.Placements[i].SandboxID],
		}
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

func redactPlacementSecretFields(p *cluster.Placement) {
	if p == nil {
		return
	}
	p.SecretRef = ""
	p.SecretVersion = 0
}

// clusterDestroyWrap runs the local destroy then deletes the placement
// record. clusterForwardWrap forwards to the owner before this fires, so when
// we get here we are the owner.
func (h *handlers) clusterDestroyWrap(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.deps.Service.DestroySandbox(r.Context(), id); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// memberView extends cluster.Member with the FSM-derived drain bit so the
// members endpoint can show drained nodes without a second API call.
type memberView struct {
	cluster.Member
	Drained bool `json:"drained,omitempty"`
	// Zone and Labels lift the node's placement labels out of its capacity
	// heartbeat so an operator can see what a placement rule can target
	// (plans/placement-rules.md P1.7). Empty for a node with no labels, an
	// older build, or no heartbeat yet.
	Zone   string            `json:"zone,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
}

// clusterMembers returns the gossiped member list (observability only).
func (h *handlers) clusterMembers(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteJSON(w, http.StatusOK, map[string]any{"members": []any{}})
		return
	}
	// Voter and leader come from this server's Raft view; on a worker the
	// control plane's answer already carries them.
	members := c.Members()
	denied, _ := c.(cluster.DeniedNodeChecker)
	var voters, servers []string
	if reader, ok := c.(cluster.RaftRoleReader); ok {
		if roles, ok := reader.RaftRoles(); ok {
			members = roles.Annotate(members)
			voters = roles.Voters()
			servers = make([]string, 0, len(roles.Servers))
			for id := range roles.Servers {
				if denied == nil || !denied.IsNodeDenied(id) {
					servers = append(servers, id)
				}
			}
			sort.Strings(servers)
		}
	}
	view := make([]memberView, 0, len(members))
	for _, m := range members {
		// A deleted node may still be running and gossiping until someone
		// stops the machine; it is not a member any more, so it is not listed.
		if denied != nil && denied.IsNodeDenied(m.NodeID) {
			continue
		}
		// A member's recent creates are for the placing server's own
		// count (Snapshot.Admitting), read from its own member index, not
		// from this answer: up to 64 entries a node, which every agent's
		// Members() call would fetch, the create path's included.
		m.Capacity.Admitting = nil
		view = append(view, memberView{Member: m, Drained: c.IsNodeDrained(m.NodeID),
			Zone: m.Capacity.Labels[models.PlacementZoneLabel], Labels: m.Capacity.Labels})
	}
	resp := map[string]any{"members": view}
	// `sandboxd key rotate --stage` reads this (plans/customer-key-custody.md
	// §13): the gossip gate with its boot-window rule, not just the list.
	if gate, ok := c.(cluster.ServerKeyRingGate); ok {
		resp["server_key_ring_ready"] = gate.ServerKeyRingAllowed()
	}
	// raft_voters (a new field, only on a node with a Raft view) is the
	// Raft configuration's voters. The member list is gossip, which drops
	// a server that has been down a while, so `sandboxd upgrade node`
	// counts voters from here when it checks quorum before a stop.
	if voters != nil {
		resp["raft_voters"] = voters
		// raft_servers (a new field, beside raft_voters) is every server
		// in the Raft configuration, voter or not, less deleted nodes:
		// the servers a rollout's leader puts in its server tier, the
		// ones gossip has dropped too (buildRollout). `aerolvm upgrade
		// plan` reads it to print the leader's order, as the members
		// list marks only the voters.
		resp["raft_servers"] = servers
		// active_fsm_ops_version (a new field, beside raft_voters) is the
		// active cluster version in this server's FSM, left out while it
		// was never written. `sandboxd upgrade node` reads it from here to
		// refuse a build below it on this server: that build would replay
		// ops it does not know (issue #1795).
		if reader, ok := c.(interface{ ActiveFSMOpsVersion() int }); ok {
			if fv := reader.ActiveFSMOpsVersion(); fv > 0 {
				resp["active_fsm_ops_version"] = fv
			}
		}
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// clusterRemoveMember explicitly removes a node from the raft configuration.
// It is the operator path for decommissioned control-plane members; worker
// role changes should use /cluster/nodes/{id}/drain before the infrastructure
// replacement, not this endpoint.
func (h *handlers) clusterRemoveMember(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "node id required")
		return
	}
	force := parseBoolQuery(r, "force")
	commitCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := c.RemoveMember(commitCtx, id, force); err != nil {
		switch {
		case errors.Is(err, cluster.ErrNotLeader):
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
		case errors.Is(err, cluster.ErrUnknownMember):
			apihttp.WriteError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, cluster.ErrMemberStillAlive), errors.Is(err, cluster.ErrLastVoter):
			apihttp.WriteError(w, http.StatusConflict, err.Error())
		default:
			apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func parseBoolQuery(r *http.Request, key string) bool {
	raw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get(key)))
	return raw == "1" || raw == "true" || raw == "yes"
}

// clusterLeader returns the current Raft leader's node ID.
func (h *handlers) clusterLeader(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteJSON(w, http.StatusOK, map[string]any{"leader": ""})
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, map[string]any{"leader": c.Leader()})
}

// clusterDrainNode marks {id} as drained so future SelectPlacement decisions
// exclude it. Idempotent — calling against an already-drained node returns 204.
// Existing placements on the drained node continue to serve traffic; drain is
// an admission-only signal, not an eviction.
//
// Single-node mode returns 503 (no cluster to drain). Unknown node IDs are
// accepted so an operator can pre-drain a node that hasn't gossiped yet — the
// FSM stores the mark and any future join with that ID inherits it.
func (h *handlers) clusterDrainNode(w http.ResponseWriter, r *http.Request) {
	h.setNodeDrainState(w, r, true)
}

// clusterUncordonNode clears the drain mark for {id}. Idempotent.
func (h *handlers) clusterUncordonNode(w http.ResponseWriter, r *http.Request) {
	h.setNodeDrainState(w, r, false)
}

// clusterReclaimOrphanLocal is the manual false-positive recovery endpoint:
// it only claims an orphan when this node still has the sandbox in its local
// store, and the FSM records this node as the previous orphaned owner (or the
// row predates that metadata). Operators use this after confirming the node
// was marked dead by mistake.
func (h *handlers) clusterReclaimOrphanLocal(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "sandbox id required")
		return
	}
	p, ok := c.PlacementOf(id)
	if !ok {
		apihttp.WriteError(w, http.StatusNotFound, "no placement record")
		return
	}
	if !p.IsOrphaned() {
		apihttp.WriteError(w, http.StatusConflict, "placement is not orphaned")
		return
	}
	if p.OrphanedOwnerNodeID != "" && p.OrphanedOwnerNodeID != c.SelfNodeID() {
		apihttp.WriteError(w, http.StatusConflict, "orphaned placement belongs to previous owner "+p.OrphanedOwnerNodeID)
		return
	}
	if _, err := h.deps.Service.GetSandbox(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			apihttp.WriteError(w, http.StatusConflict, "local sandbox row is missing; cannot reclaim locally")
			return
		}
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	commitCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := c.ClaimOrphan(commitCtx, id, nil, cluster.PlacementSecrets{}); err != nil {
		if errors.Is(err, cluster.ErrNotLeader) {
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
			return
		}
		if errors.Is(err, cluster.ErrUnknownSandbox) {
			apihttp.WriteError(w, http.StatusNotFound, "no placement record")
			return
		}
		if errors.Is(err, cluster.ErrOrphanClaimConflict) || errors.Is(err, cluster.ErrReservationConflict) {
			apihttp.WriteError(w, http.StatusConflict, err.Error())
			return
		}
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// clusterDeleteOrphan force-deletes only the FSM placement for an orphan. It
// intentionally does not destroy any local sandbox because the owner is, by
// definition, absent from the cluster routing view.
func (h *handlers) clusterDeleteOrphan(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "sandbox id required")
		return
	}
	p, ok := c.PlacementOf(id)
	if !ok {
		apihttp.WriteError(w, http.StatusNotFound, "no placement record")
		return
	}
	if !p.IsOrphaned() {
		apihttp.WriteError(w, http.StatusConflict, "placement is not orphaned")
		return
	}
	commitCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// Compare-delete the exact orphan observed above. A concurrent claim or ID
	// reuse must win instead of being erased by a second broad placement read.
	if err := c.DeletePlacementExact(commitCtx, id, p.OwnerNodeID, p.IncarnationID); err != nil {
		if errors.Is(err, cluster.ErrNotLeader) {
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
			return
		}
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// clusterRetireNodeStorage records an operator's attestation that {id}'s
// storage has been destroyed, which is the ONLY thing besides an authenticated
// DELETE ACK that may discharge a pending secret-deletion obligation to that
// node. Membership disappearance and TTLs are deliberately not accepted: a
// decommissioned node may still hold a disk full of ciphertext.
//
// Operator-only, and refused while gossip still reports the node alive.
// Idempotent: re-attesting moves the fence forward.
func (h *handlers) clusterRetireNodeStorage(w http.ResponseWriter, r *http.Request) {
	if !clusterOperatorAccess(r) {
		apihttp.WriteError(w, http.StatusForbidden, "storage retirement is operator-only")
		return
	}
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "node id required")
		return
	}
	var body struct {
		Reason string `json:"reason,omitempty"`
	}
	if r.ContentLength > 0 {
		if err := apihttp.DecodeJSON(w, r, &body); err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	actor := clusterOperatorActor(r)
	if err := h.deps.Service.RetireNodeStorage(r.Context(), id, actor, body.Reason); err != nil {
		if errors.Is(err, service.ErrNodeStorageRetirementAlive) {
			apihttp.WriteError(w, http.StatusConflict, err.Error())
			return
		}
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// clusterInternalNodeStorageRetirements serves the replicated attestation set
// to obligation owners. A worker holds no FSM, and the outbox rows an
// attestation discharges live on the owner — never on the node the operator's
// request reached — so the set has to be readable from the server tier.
func (h *handlers) clusterInternalNodeStorageRetirements(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	peerID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	if strings.TrimSpace(peerID) == "" {
		apihttp.WriteError(w, http.StatusForbidden, "cluster: peer identity required")
		return
	}
	if r.URL.Query().Get("authoritative") == "true" {
		// Discharging a deletion obligation without an ACK is irreversible, so
		// it goes through the SAME barriered read a server-role node uses:
		// leadership alone does not mean this node's FSM has applied the
		// operator's revoke, and reading the FSM directly here would authorize
		// a removal that was already withdrawn.
		authoritative, ok := c.(interface {
			NodeStorageRetirementsForPeerAuthoritative(context.Context) (cluster.NodeStorageRetirementsResponse, error)
		})
		if !ok {
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
			return
		}
		resp, err := authoritative.NodeStorageRetirementsForPeerAuthoritative(r.Context())
		if err != nil {
			apihttp.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, resp)
		return
	}
	reader, ok := c.(interface {
		NodeStorageRetirementsForPeer() cluster.NodeStorageRetirementsResponse
	})
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, reader.NodeStorageRetirementsForPeer())
}

// clusterInternalArtifactCatalog serves the replicated template / JS-bundle
// metadata to nodes that hold no FSM, and accepts a node's published slice.
// The publisher is the mTLS-authenticated peer identity, never a body field:
// a node may only ever publish its own inventory.
func (h *handlers) clusterInternalArtifactCatalog(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	peerID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	if strings.TrimSpace(peerID) == "" {
		apihttp.WriteError(w, http.StatusForbidden, "cluster: peer identity required")
		return
	}
	var req cluster.ArtifactCatalogRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	reader, ok := c.(interface {
		ArtifactCatalogForPeer(cluster.ArtifactCatalogRequest) cluster.ArtifactCatalogPage
	})
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	// A node may only ever ask for its OWN publisher epoch: the fencing token
	// comes from the authenticated identity, never from the body.
	req.ForNodeID = strings.TrimSpace(peerID)
	apihttp.WriteJSON(w, http.StatusOK, reader.ArtifactCatalogForPeer(req))
}

// clusterInternalArtifactCatalogEpoch issues one publisher its fencing token.
// The node is the mTLS-authenticated peer identity, never a body field: a
// node may only ever be issued its own token, and binding it to the identity
// is what stops one node fencing another's publications.
//
// Allocation is a raft write, so a non-leader answers 503 and the caller
// walks on to the leader.
func (h *handlers) clusterInternalArtifactCatalogEpoch(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	peerID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	if strings.TrimSpace(peerID) == "" {
		apihttp.WriteError(w, http.StatusForbidden, "cluster: peer identity required")
		return
	}
	var req cluster.ArtifactCatalogEpochRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	allocator, ok := c.(interface {
		AllocateArtifactCatalogEpoch(ctx context.Context, kind, nodeID, holder string) (int64, error)
	})
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	epoch, err := allocator.AllocateArtifactCatalogEpoch(r.Context(), req.Kind, strings.TrimSpace(peerID), req.Holder)
	if err != nil {
		if errors.Is(err, cluster.ErrNotLeader) {
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not the leader")
			return
		}
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: artifact catalogue epoch allocation failed: "+err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.ArtifactCatalogEpochResponse{Epoch: epoch})
}

// clusterInternalEgressProfileWrite takes a profile write from a peer (a
// follower forwarding to the leader, or a worker). The leader applies it
// after its upgrade gate; FSM refusals answer 200 with a code so the
// sentinel survives every hop, and 503 means retry elsewhere.
func (h *handlers) clusterInternalEgressProfileWrite(w http.ResponseWriter, r *http.Request) {
	writer, ok := h.deps.Service.Cluster().(interface {
		WriteEgressProfile(context.Context, cluster.EgressProfileWriteRequest) (cluster.EgressProfileWriteResponse, error)
	})
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	if h.refuseSettingsWriter(w, r, "egress profiles", false) {
		return
	}
	var req cluster.EgressProfileWriteRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	resp, err := writer.WriteEgressProfile(r.Context(), req)
	if err != nil {
		if out := cluster.EgressProfileWriteOutcome(err); out.Code != "" {
			apihttp.WriteJSON(w, http.StatusOK, out)
			return
		}
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: egress profile write failed: "+err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// clusterInternalEgressProfileRead answers a worker's profile read from this
// server's FSM.
func (h *handlers) clusterInternalEgressProfileRead(w http.ResponseWriter, r *http.Request) {
	reader, ok := h.deps.Service.Cluster().(interface {
		ReadEgressProfiles(context.Context, cluster.EgressProfileReadRequest) (cluster.EgressProfileReadResponse, error)
	})
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	var req cluster.EgressProfileReadRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	resp, err := reader.ReadEgressProfiles(r.Context(), req)
	if err != nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// clusterRevokeNodeStorageRetirement withdraws an attestation made in error.
// Obligations to that node become pending again. Idempotent.
func (h *handlers) clusterRevokeNodeStorageRetirement(w http.ResponseWriter, r *http.Request) {
	if !clusterOperatorAccess(r) {
		apihttp.WriteError(w, http.StatusForbidden, "storage retirement is operator-only")
		return
	}
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "node id required")
		return
	}
	if _, err := h.deps.Service.RevokeNodeStorageRetirement(r.Context(), id); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// clusterListNodeStorageRetirements lets an operator see which nodes have an
// attestation on file, so "why is this obligation gone?" has an answer.
func (h *handlers) clusterListNodeStorageRetirements(w http.ResponseWriter, r *http.Request) {
	if !clusterOperatorAccess(r) {
		apihttp.WriteError(w, http.StatusForbidden, "storage retirement is operator-only")
		return
	}
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}
	recs, err := h.deps.Service.ListNodeStorageRetirements(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	out := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		out = append(out, map[string]any{
			"node_id":     rec.NodeID,
			"attested_at": rec.AttestedAt.UTC(),
			"actor":       rec.Actor,
			"reason":      rec.Reason,
		})
	}
	// Open decommission jobs (UC-160): one per drained node that still owes
	// a wipe, then one "no_job" entry per node the owners owe deletes to
	// with no job open, read from the local FSM (or one server) — never
	// from the owners. A read failure fails the request: an empty list here
	// would read as "nothing owed", the one answer this view must never fake.
	obligations, err := h.deps.Service.StorageObligations(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if obligations == nil {
		obligations = []cluster.StorageObligationView{}
	}
	apihttp.WriteJSON(w, http.StatusOK, map[string]any{"retirements": out, "obligations": obligations})
}

// clusterInternalStorageObligations serves the job view to agents: an
// ingress or worker entry node has no FSM. Only a node holding the FSM can
// answer.
func (h *handlers) clusterInternalStorageObligations(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	if _, isAgent := c.(*cluster.Agent); isAgent {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: storage obligations are served by control-plane nodes only")
		return
	}
	reader, ok := c.(cluster.StorageObligationsReader)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: storage obligations are served by control-plane nodes only")
		return
	}
	views, err := reader.StorageObligations(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if views == nil {
		views = []cluster.StorageObligationView{}
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.StorageObligationsResponse{Obligations: views})
}

// clusterOperatorAccess gates the storage-retirement endpoints: the caller
// must hold fleet.admin, which the route already required (this is the
// handler's own second check). No Access is an internal call.
func clusterOperatorAccess(r *http.Request) bool {
	return apihttp.CallerCan(r.Context(), controlplane.PermFleetAdmin)
}

func clusterOperatorActor(r *http.Request) string {
	if access, ok := controlplane.AccessFromContext(r.Context()); ok {
		if actor := strings.TrimSpace(access.Identity.ExternalID); actor != "" {
			return actor
		}
		if actor := strings.TrimSpace(access.Identity.OwnerRef); actor != "" {
			return actor
		}
	}
	return "operator"
}

func (h *handlers) setNodeDrainState(w http.ResponseWriter, r *http.Request, drained bool) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "node id required")
		return
	}
	if drained && id == c.SelfNodeID() {
		evacCtx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		if err := h.deps.Service.EvacuateLocalWasmSandboxesForDrain(evacCtx); err != nil {
			h.deps.Logger.Warn("wasm evacuate on drain failed", "node_id", id, "error", err)
		}
		cancel()
	}
	commitCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := c.SetNodeDrainState(commitCtx, id, drained); err != nil {
		if errors.Is(err, cluster.ErrNotLeader) {
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
			return
		}
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// clusterInternalApply receives an encoded raft command from a follower and
// applies it on this node. The handler is gated by node-bound mTLS, live gossip
// membership, and the ordinary API auth layer. We respond 503 (and *not* a
// generic 5xx) when raft says we're not the leader so the forwarder treats it
// as a retry signal rather than a hard failure.
func (h *handlers) clusterInternalApply(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	const maxApplyBody = 1 << 20
	body, err := io.ReadAll(io.LimitReader(r.Body, maxApplyBody+1))
	_ = r.Body.Close()
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	if len(body) > maxApplyBody {
		apihttp.WriteError(w, http.StatusRequestEntityTooLarge, "raft command body exceeds 1 MiB")
		return
	}
	if len(body) == 0 {
		apihttp.WriteError(w, http.StatusBadRequest, "empty raft command body")
		return
	}
	// The leader checks what the sending peer's role may propose
	// (cluster.ContextWithApplyPeer); withInternalMTLS verified both.
	peerID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	var leaf *x509.Certificate
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		leaf = r.TLS.PeerCertificates[0]
	}
	if err := c.ApplyEncoded(cluster.ContextWithApplyPeer(r.Context(), peerID, leaf), body); err != nil {
		if errors.Is(err, cluster.ErrNotLeader) {
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
			return
		}
		// Everything else is classified by the cluster package, so this
		// listener and the node-to-node one answer a given verdict with the
		// same status. It matters for the artifact catalogue: a superseded
		// publication has to reach the publisher AS superseded, or it keeps
		// republishing under a token the authority has moved past.
		if retryAfter := cluster.ApplyErrorRetryAfterSeconds(err); retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		}
		apihttp.WriteError(w, cluster.ApplyErrorStatus(err), err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) clusterInternalPlacement(w http.ResponseWriter, r *http.Request) {
	if c := h.deps.Service.Cluster(); c != nil && refuseLeaderReadOnFollower(w, r, c) {
		return
	}
	h.writeInternalPlacement(w, strings.TrimSpace(r.PathValue("id")))
}

// refuseLeaderReadOnFollower answers 503, and reports true, when the read asks
// for the raft leader's copy (cluster.LeaderReadQuery) and this server is not
// the leader. A router asks for it after the node its forward reached said
// "not here": a follower's copy may still name that node, or no sandbox, for
// an id created again elsewhere a moment ago (cluster.LeaderReader). The
// lifecycle reconciler asks for it to prove a sandbox is gone. The agent
// asks the next server after a 503.
func refuseLeaderReadOnFollower(w http.ResponseWriter, r *http.Request, c cluster.Client) bool {
	if r.URL.Query().Get("authoritative") != "true" {
		return false
	}
	if leader := c.Leader(); leader != "" && leader == c.SelfNodeID() {
		return refuseUnreadyLeaderRead(w, r, c)
	}
	apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
	return true
}

// refuseUnreadyLeaderRead answers 503 with Retry-After, and reports true,
// on a leader whose copy is not yet known to hold everything an earlier
// leader committed (cluster.LeaderReadReady): right after an election it
// can name a sandbox's owner from before a failover, and the reconciler
// that asked destroys the new owner's copy on that answer. Every leader
// read calls it once it knows this server leads. The asker reads the 503
// as "ask again", never as an answer.
func refuseUnreadyLeaderRead(w http.ResponseWriter, r *http.Request, c cluster.Client) bool {
	return refuseLeaderRead(w, cluster.LeaderReadReady(r.Context(), c))
}

// refuseLeaderRead answers a leader read's refusal, err, as a 503 with
// Retry-After, and reports true; a nil err answers nothing.
func refuseLeaderRead(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	cls := apihttp.Classify(err)
	cls.SetRetryAfter(w)
	apihttp.WriteError(w, cls.Status, cls.Message)
	return true
}

func (h *handlers) clusterInternalPlacementByName(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.PathValue("name"))
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid encoded sandbox name")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	if refuseLeaderReadOnFollower(w, r, c) || refuseStalePlacementRead(w, c) {
		return
	}
	// Raw-key contract: the path carries one nameIndex key, and the worker
	// agent applies the per-owner rules itself (cluster.Agent.OwnerOfName).
	id, owner, err := c.OwnerOfNameKey(string(decoded))
	if err != nil {
		if errors.Is(err, cluster.ErrUnknownSandbox) {
			writeInternalNoPlacement(w, c)
			return
		}
		if errors.Is(err, cluster.ErrOrphaned) {
			if p, ok := c.PlacementOf(id); ok {
				redactPlacementSecretFields(&p)
				apihttp.WriteJSON(w, http.StatusOK, cluster.PlacementLookupResponse{SandboxID: id, Placement: p, Orphaned: true})
				return
			}
		}
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, ok := c.PlacementOf(id)
	if !ok {
		writeInternalNoPlacement(w, c)
		return
	}
	redactPlacementSecretFields(&p)
	apihttp.WriteJSON(w, http.StatusOK, cluster.PlacementLookupResponse{SandboxID: id, Placement: p, Owner: owner})
}

// writeInternalNoPlacement answers a worker/ingress agent's lookup for a
// placement this server's FSM does not hold. The agent reads 404 as "no such
// sandbox" and its own local handler then answers 404 to the client; a 503
// makes it ask the next server instead, which is what it must do while this
// server is still catching up after a restart.
func writeInternalNoPlacement(w http.ResponseWriter, c cluster.Client) {
	if !cluster.CaughtUp(c) {
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
		return
	}
	apihttp.WriteError(w, http.StatusNotFound, "no placement record")
}

// refuseStalePlacementRead answers 503 + Retry-After, and reports true, when
// this server is a follower that has lost contact with the raft leader
// (cluster.ErrStalePlacementView). Its FSM stopped moving when the contact
// did, so any answer, a row or an absence, may describe an owner the leader
// has since replaced. The agent asks the next server after a 503. The leader
// is never refused.
func refuseStalePlacementRead(w http.ResponseWriter, c cluster.Client) bool {
	if cluster.PlacementViewFresh(c) {
		return false
	}
	cluster.RecordStalePlacementReadReject()
	w.Header().Set("Retry-After", strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds))
	apihttp.WriteError(w, http.StatusServiceUnavailable, cluster.ErrStalePlacementView.Error())
	return true
}

func (h *handlers) writeInternalPlacement(w http.ResponseWriter, id string) {
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "sandbox id required")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	if refuseStalePlacementRead(w, c) {
		return
	}
	p, ok := c.PlacementOf(id)
	if !ok {
		writeInternalNoPlacement(w, c)
		return
	}
	redactPlacementSecretFields(&p)
	owner, err := c.OwnerOf(id)
	if err != nil {
		if errors.Is(err, cluster.ErrOrphaned) {
			apihttp.WriteJSON(w, http.StatusOK, cluster.PlacementLookupResponse{SandboxID: id, Placement: p, Orphaned: true})
			return
		}
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.PlacementLookupResponse{SandboxID: id, Placement: p, Owner: owner})
}

// clusterInternalVolume answers an agent-role node's volume metadata read from
// this server node's replicated FSM. Kinds: id, name, list, source,
// attachment_count, sandbox, reclaims. Writes never
// hit this path — they flow through the generic apply endpoint.
func (h *handlers) clusterInternalVolume(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	q := r.URL.Query()
	tenant := q.Get("tenant")
	switch q.Get("kind") {
	case "id":
		v, err := c.VolumeByID(r.Context(), tenant, q.Get("id"))
		if err != nil {
			apihttp.WriteError(w, http.StatusNotFound, "no such volume")
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, cluster.VolumeQueryResponse{Volume: &v})
	case "name":
		v, err := c.VolumeByName(r.Context(), tenant, q.Get("name"))
		if err != nil {
			apihttp.WriteError(w, http.StatusNotFound, "no such volume")
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, cluster.VolumeQueryResponse{Volume: &v})
	case "list":
		vols, err := c.VolumesForTenant(r.Context(), tenant)
		if err != nil {
			apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, cluster.VolumeQueryResponse{Volumes: vols})
	case "source":
		exists, err := c.VolumeExistsForSource(r.Context(), q.Get("source"))
		if err != nil {
			apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, cluster.VolumeQueryResponse{Exists: exists})
	case "attachment_count":
		count, err := c.VolumeAttachmentCount(r.Context(), tenant, q.Get("id"))
		if err != nil {
			apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, cluster.VolumeQueryResponse{Count: count})
	case "sandbox":
		attachments, err := c.VolumeAttachmentsForSandbox(r.Context(), q.Get("sandbox_id"))
		if err != nil {
			apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, cluster.VolumeQueryResponse{Attachments: attachments})
	case "reclaims":
		// The delete_with_sandbox volumes the asking worker should drain
		// (cluster/fsm_volume_reclaims.go).
		rc, ok := c.(cluster.VolumeReclaimClient)
		if !ok {
			apihttp.WriteError(w, http.StatusBadRequest, "unknown volume query kind")
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		reclaims, err := rc.VolumeReclaimsFor(r.Context(), q.Get("node_id"), limit)
		if err != nil {
			apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, cluster.VolumeQueryResponse{Reclaims: reclaims})
	default:
		apihttp.WriteError(w, http.StatusBadRequest, "unknown volume query kind")
	}
}

// clusterInternalSnapshotNode answers an agent-role node's snapshot-home read
// from this server node's replicated FSM. Writes never hit this path — they flow
// through the generic apply endpoint.
func (h *handlers) clusterInternalSnapshotNode(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	node, found, err := c.SnapshotHomeNode(r.Context(), r.URL.Query().Get("name"))
	if err != nil {
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found && !cluster.CaughtUp(c) {
		// "No home entry" sends the agent to its local store, which 404s a
		// snapshot held elsewhere; let it ask a server that has caught up.
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.SnapshotNodeQueryResponse{NodeID: node, Found: found})
}

// clusterInternalSnapshotIndex answers an agent's snapshot-index read
// (cluster.Agent.SnapshotIndexPage) from this server's replicated FSM. A
// server still catching up answers 503, so the agent asks another server or
// marks its list partial, never taking a short page as the whole one. The
// limit is capped at the widest window a list page reads.
func (h *handlers) clusterInternalSnapshotIndex(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	q := r.URL.Query()
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit <= 0 {
		apihttp.WriteError(w, http.StatusBadRequest, "limit must be a positive integer")
		return
	}
	limit = min(limit, clusterlist.MaxSnapshotIndexWindow)
	entries, ready, err := c.SnapshotIndexPage(r.Context(), q.Get("owner"), q.Get("all") == "1", q.Get("after"), limit)
	if err != nil {
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ready || !cluster.CaughtUp(c) {
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
		return
	}
	if entries == nil {
		entries = []cluster.SnapshotIndexEntry{}
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.SnapshotIndexQueryResponse{Entries: entries})
}

func (h *handlers) clusterInternalPlacements(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	if refuseStalePlacementRead(w, c) {
		return
	}
	if !cluster.CaughtUp(c) {
		// The whole view, still short of rows: the agent would read every
		// missing row as absent.
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
		return
	}
	placements := c.Placements()
	for i := range placements {
		redactPlacementSecretFields(&placements[i])
	}
	apihttp.WriteJSON(w, http.StatusOK, placements)
}

func (h *handlers) clusterInternalPlacementsQuery(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	var filter cluster.PlacementShardFilter
	if err := apihttp.DecodeJSON(w, r, &filter); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if refuseStalePlacementRead(w, c) {
		return
	}
	placements := c.PlacementsForShards(filter)
	for i := range placements {
		redactPlacementSecretFields(&placements[i])
	}
	apihttp.WriteJSON(w, http.StatusOK, placements)
}

func (h *handlers) clusterInternalPlacementsPage(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	var req cluster.PlacementPageRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if refuseStalePlacementRead(w, c) {
		return
	}
	if !cluster.CaughtUp(c) {
		// The agent marks any 200 page authoritative; a page short of rows
		// would become an empty list or a reconcile that sees nothing placed.
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
		return
	}
	resp := c.PlacementPage(req)
	for i := range resp.Placements {
		redactPlacementSecretFields(&resp.Placements[i])
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// placementChangesServer is implemented by server-role clusters (they hold
// the FSM change log). Asserted rather than added to cluster.Client: agents
// and the single-node Noop have no log to serve.
type placementChangesServer interface {
	PlacementChanges(ctx context.Context, since uint64, wait time.Duration) cluster.PlacementChangesResponse
}

// clusterInternalPlacementChanges serves the placement delta feed
// (plans/ingress-proxy-routing.md §3.4): GET ?since=<raft index>&wait=<dur>.
// It redacts rows exactly like the page walk it replaces.
func (h *handlers) clusterInternalPlacementChanges(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	srv, ok := c.(placementChangesServer)
	if c == nil || !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: placement change feed not served by this node")
		return
	}
	q := r.URL.Query()
	var since uint64
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, "since must be an unsigned integer")
			return
		}
		since = v
	}
	var wait time.Duration
	if raw := strings.TrimSpace(q.Get("wait")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 {
			apihttp.WriteError(w, http.StatusBadRequest, "wait must be a non-negative duration")
			return
		}
		wait = d
	}
	if refuseStalePlacementRead(w, c) {
		return
	}
	resp := srv.PlacementChanges(r.Context(), since, wait)
	// Checked again after the park: a poll can wait up to MaxPlacementChangesWait,
	// and a server that lost its leader meanwhile would answer "nothing
	// changed" from a view that stopped moving when the contact did.
	if refuseStalePlacementRead(w, c) {
		return
	}
	// A restore's new generation id can commit while the poll is parked:
	// what it read may be the new history, under the node's old id. A read
	// answered 503 is read again; it is never a write run twice.
	if cluster.CellGenerationMoved(r.Context(), c) {
		cluster.RefuseCellGenerationMoved(w)
		return
	}
	for i := range resp.Changes {
		if resp.Changes[i].Placement != nil {
			redactPlacementSecretFields(resp.Changes[i].Placement)
		}
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// clusterInternalOwnedRecovery serves a worker its OWN failover-recreate
// placements. A dedicated worker has no FSM, so without this it can never
// learn that the dead-owner reconciler handed it a sandbox — the reassignment
// lands in Raft and nothing materializes it.
//
// The owner is the mTLS-authenticated peer identity, never a request field, so
// a node can only ask for its own work. The response deliberately keeps the
// spec and secret handle that the paged/point placement reads redact: the
// owner is the one party that must be able to rebuild and re-open them, and it
// is the same data a server-role owner reads from its local FSM.
func (h *handlers) clusterInternalOwnedRecovery(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	ownerID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	if strings.TrimSpace(ownerID) == "" {
		apihttp.WriteError(w, http.StatusForbidden, "cluster: peer identity required")
		return
	}
	var req cluster.OwnedRecoveryRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	owned, ok := c.(interface {
		OwnedRecoveryPlacements(string, int, string) cluster.OwnedRecoveryResponse
	})
	if !ok {
		// Only a server-role node holds the FSM this answer comes from.
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	if refuseStalePlacementRead(w, c) {
		return
	}
	// The worker's cell id fences the answer (restored_frozen.go).
	if at, ok := c.(interface {
		OwnedRecoveryPlacementsAt(string, string, int, string) cluster.OwnedRecoveryResponse
	}); ok {
		apihttp.WriteJSON(w, http.StatusOK, at.OwnedRecoveryPlacementsAt(ownerID, req.Generation, req.Limit, req.PageToken))
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, owned.OwnedRecoveryPlacements(ownerID, req.Limit, req.PageToken))
}

// clusterInternalReassignStuck lets the current owner of a placement ask the
// leader to move it after repeated local recreate failures. Target selection
// stays with the FSM, which is the only holder of drain state, pending
// reservations and capacity leases.
func (h *handlers) clusterInternalReassignStuck(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	requesterID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	if strings.TrimSpace(requesterID) == "" {
		apihttp.WriteError(w, http.StatusForbidden, "cluster: peer identity required")
		return
	}
	var req cluster.ReassignStuckRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	reassigner, ok := c.(interface {
		ReassignStuckPlacement(context.Context, string, string, string, bool) error
	})
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	if err := reassigner.ReassignStuckPlacement(r.Context(), requesterID, req.SandboxID, req.IncarnationID, req.CapacityRefused); err != nil {
		switch {
		case errors.Is(err, cluster.ErrUnknownSandbox):
			apihttp.WriteError(w, http.StatusNotFound, "no placement record")
		case errors.Is(err, cluster.ErrStuckReassignNotOwner):
			apihttp.WriteError(w, http.StatusConflict, err.Error())
		default:
			apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *handlers) clusterInternalPlacementsByIDs(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	// Destructive lifecycle reconciliation asks the leader explicitly. A
	// follower's locally valid but lagging FSM cannot prove absence. Normal
	// failover-readiness batches remain distributable across server nodes.
	if refuseLeaderReadOnFollower(w, r, c) {
		return
	}
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.IDs) > cluster.MaxPlacementPageLimit {
		apihttp.WriteError(w, http.StatusBadRequest, "too many placement ids")
		return
	}
	if refuseStalePlacementRead(w, c) {
		return
	}
	if !cluster.CaughtUp(c) {
		// A missing key in this map means "absent" to the caller.
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
		return
	}
	// A restore release pass's read shares the slots of the token walks:
	// after a restore every worker sends both at once (section 10, P3-7).
	if lim, ok := c.(restoreReleaseLimiter); ok && r.URL.Query().Get("restore_release") == "true" {
		done, ok := lim.BeginRestoreReleaseRead()
		if !ok {
			w.Header().Set("Retry-After", apiTokenPageRetryAfter)
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this server is serving too many restore release reads; try again")
			return
		}
		defer done()
	}
	// A strict read is the one a node destroys on: the read's own barrier
	// runs before the copy is read (cluster.StrictLeaderRead).
	strict := r.URL.Query().Get("strict") == "true"
	if strict && refuseLeaderRead(w, cluster.StrictLeaderRead(r.Context(), c)) {
		return
	}
	out := c.PlacementsByIDs(req.IDs)
	for id, p := range out {
		minimizePlacementBatchRecord(&p)
		out[id] = p
	}
	if r.URL.Query().Get("authoritative") == "true" {
		// This answer renews the asking node's ownership lease: the leader
		// keeps its time as that node's last proven contact (C19).
		// withInternalMTLS put the verified peer there.
		if rec, ok := c.(cluster.OwnershipContactRecorder); ok {
			if peer, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string); peer != "" {
				rec.NoteOwnershipContact(peer)
			}
		}
	}
	if strict {
		apihttp.WriteJSON(w, http.StatusOK, cluster.StrictPlacementsResponse{Placements: out, Strict: true})
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// restoreReleaseLimiter is a server's bound on release reads in flight
// (Cluster.BeginRestoreReleaseRead).
type restoreReleaseLimiter interface {
	BeginRestoreReleaseRead() (done func(), ok bool)
}

// clusterNodeGoneLeaderHeader marks a "gone" already forwarded to the
// leader, so a leader change mid-forward answers 503 instead of looping.
const clusterNodeGoneLeaderHeader = "X-Cluster-Node-Gone-Leader"

// clusterNodeGone takes the operator's word that {id}'s machine is gone
// (C19, internal/cluster/node_gone.go). The leader keeps it; any other
// server forwards it there. Idempotent.
func (h *handlers) clusterNodeGone(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "node id required")
		return
	}
	if m, isServer := c.(cluster.NodeGoneMarker); isServer && c.Leader() == c.SelfNodeID() {
		res, err := m.MarkNodeGone(id)
		switch {
		case errors.Is(err, cluster.ErrNodeGoneSelf):
			apihttp.WriteError(w, http.StatusConflict, err.Error())
		case errors.Is(err, cluster.ErrNotLeader):
			w.Header().Set("Retry-After", "1")
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
		case err != nil:
			apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		default:
			apihttp.WriteJSON(w, http.StatusOK, res)
		}
		return
	}
	if r.Header.Get(clusterNodeGoneLeaderHeader) == "1" {
		w.Header().Set("Retry-After", "1")
		apihttp.WriteError(w, http.StatusServiceUnavailable, "the leader changed while this call was forwarded; retry")
		return
	}
	if !h.forwardTemplateToLeader(w, r, c, clusterNodeGoneLeaderHeader) {
		// This node names itself the leader but keeps no Raft state: a
		// single node, where there is no failover to start.
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this node is not a cluster server")
	}
}

// minimizePlacementBatchRecord keeps the 5k-ID internal batch comfortably
// bounded even when each placement carries a maximum-sized recovery spec and
// many routes. Its only consumers are readiness and secret-lifecycle code.
func minimizePlacementBatchRecord(p *cluster.Placement) {
	if p == nil {
		return
	}
	p.OwnerAPIURL = ""
	p.OwnerDataPlaneHost = ""
	p.RecoveryRef = ""
	p.Spec = nil
	p.SecretRef = ""
	p.SecretVersion = 0
	p.OwnerRef = ""
	p.AuditNodeIDs = nil
	p.AuditNodesTruncated = false
	p.AuditHandoffs = nil
	p.ExposedPorts = nil
	p.ExposedPortRoutes = nil
	p.CustomHostnames = nil
}

func (h *handlers) clusterInternalAuditACL(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	// A restore release pass's delete-record read shares the slots of its
	// by-ids read (clusterInternalPlacementsByIDs; C1 review, P3-2).
	if lim, ok := c.(restoreReleaseLimiter); ok && r.URL.Query().Get("restore_release") == "true" {
		done, ok := lim.BeginRestoreReleaseRead()
		if !ok {
			w.Header().Set("Retry-After", apiTokenPageRetryAfter)
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this server is serving too many restore release reads; try again")
			return
		}
		defer done()
	}
	acl, ok, err := c.AuditACLForSandbox(r.Context(), r.PathValue("id"), r.URL.Query().Get("incarnation_id"))
	if err != nil {
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if acl.SandboxID == "" {
		acl.SandboxID = r.PathValue("id")
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.AuditACLResponse{
		ACL:    acl,
		Exists: ok,
	})
}

// clusterRecoveryBlobStore is the read-only surface behind the recovery GET
// endpoint. It exists so a snapshot-joined voter can fetch payloads its
// snapshot references but its local store lacks (fetch-on-miss) — the only
// remaining remote-recovery traffic now that payloads ride inline in raft
// commands. There is deliberately no PUT half: nothing pushes blobs anymore.
type clusterRecoveryBlobStore interface {
	RecoveryBlob(context.Context, string) (cluster.RecoveryBlob, bool, error)
}

func (h *handlers) clusterInternalRecoveryGet(w http.ResponseWriter, r *http.Request) {
	ref := strings.TrimSpace(r.PathValue("ref"))
	if ref == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "recovery ref required")
		return
	}
	c, ok := h.deps.Service.Cluster().(clusterRecoveryBlobStore)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: recovery store unavailable on this node")
		return
	}
	blob, found, err := c.RecoveryBlob(r.Context(), ref)
	if err != nil {
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		apihttp.WriteError(w, http.StatusNotFound, "recovery blob not found")
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, blob)
}

func (h *handlers) clusterInternalSelectPlacement(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	var req cluster.SelectPlacementRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// A request carrying a sandbox id wants the bounded recipient set chosen
	// here, where the membership already lives. Serializing every eligible
	// worker back to the caller so IT can pick two of them made each create's
	// response scale with the fleet; only an agent on the previous build
	// still needs that shape.
	// Every answer below went through the label and confidential filters,
	// so it says so (SelectPlacementAnswer): an agent that sent a rule and
	// hears nothing back is talking to an older server and must not trust
	// its target.
	if sandboxID := strings.TrimSpace(req.SandboxID); sandboxID != "" {
		target, recipients, err := c.SelectPlacementForCreate(req.Request, sandboxID, req.RecipientBackups)
		if err != nil {
			apihttp.WriteJSON(w, http.StatusOK, cluster.SelectPlacementErrorResponse(err))
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, cluster.SelectPlacementAnswer(req.Request, cluster.SelectPlacementResponse{Target: target, Recipients: recipients}))
		return
	}
	// Target-only callers (build, template, JS bundle, local-image routing)
	// get the chosen node and nothing else. Serializing every eligible worker
	// for a one-field answer is the same O(fleet) response shape the
	// sandbox-id path already removed from creates.
	if req.TargetOnly {
		target, err := c.SelectPlacement(req.Request)
		if err != nil {
			apihttp.WriteJSON(w, http.StatusOK, cluster.SelectPlacementErrorResponse(err))
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, cluster.SelectPlacementAnswer(req.Request, cluster.SelectPlacementResponse{Target: target}))
		return
	}
	target, candidates, err := c.SelectPlacementWithCandidates(req.Request)
	if err != nil {
		apihttp.WriteJSON(w, http.StatusOK, cluster.SelectPlacementErrorResponse(err))
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.SelectPlacementAnswer(req.Request, cluster.SelectPlacementResponse{Target: target, Candidates: candidates}))
}

// A public JSON create is capped at 1 MiB. Encrypting its credentials and then
// embedding the envelope's bytes in SecretBlob applies base64 expansion twice,
// so the peer wire representation can legitimately exceed that public cap.
// Four MiB covers the worst-case expansion while retaining a hard memory bound.
const clusterSecretBlobMaxBodyBytes = 4 << 20

// clusterInternalSecretPut upserts a peer-fanout sealed secret blob into the
// local store. Idempotent (store UPSERT). No-op semantics under Noop cluster
// still accept the write so a misrouted POST doesn't 5xx — the row is local.
func (h *handlers) clusterInternalSecretPut(w http.ResponseWriter, r *http.Request) {
	var blob secrets.SecretBlob
	if err := apihttp.DecodeJSONLimit(w, r, &blob, clusterSecretBlobMaxBodyBytes); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(blob.Ref) == "" || strings.TrimSpace(blob.SandboxID) == "" || len(blob.SealedPayload) == 0 {
		apihttp.WriteError(w, http.StatusBadRequest, "ref, sandbox_id, and sealed_payload are required")
		return
	}
	originatorNodeID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	if err := h.deps.Service.UpsertClusterSecretBlob(r.Context(), blob, originatorNodeID); err != nil {
		if errors.Is(err, service.ErrClusterSecretPlacementUnavailable) {
			apihttp.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if errors.Is(err, service.ErrClusterSecretOriginatorDenied) {
			apihttp.WriteError(w, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, service.ErrInvalidClusterSecretBlob) {
			apihttp.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, secrets.ErrRecipientDenied) {
			apihttp.WriteError(w, http.StatusForbidden, err.Error())
			return
		}
		// Stale / conflicting seal must not look like an ACK to the originator.
		if errors.Is(err, store.ErrClusterSecretStaleGeneration) || errors.Is(err, store.ErrClusterSecretPayloadConflict) {
			apihttp.WriteError(w, http.StatusConflict, err.Error())
			return
		}
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) clusterInternalSecretDelete(w http.ResponseWriter, r *http.Request) {
	sandboxID := strings.TrimSpace(r.PathValue("sandboxID"))
	if sandboxID == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "sandbox id required")
		return
	}
	rawGeneration := strings.TrimSpace(r.URL.Query().Get("generation"))
	generation, err := strconv.ParseInt(rawGeneration, 10, 64)
	if rawGeneration == "" || err != nil || generation <= 0 {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid generation")
		return
	}
	incarnationID := strings.TrimSpace(r.URL.Query().Get("incarnation_id"))
	if incarnationID == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "incarnation_id required")
		return
	}
	// Local delete only — this IS the peer delete-fanout receiver. Do not
	// re-fanout from here (would loop).
	originatorNodeID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	if err := h.deps.Service.DeleteClusterSecretsLocal(r.Context(), sandboxID, incarnationID, generation, originatorNodeID); err != nil {
		if errors.Is(err, service.ErrClusterSecretOriginatorDenied) {
			apihttp.WriteError(w, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, service.ErrClusterSecretPlacementUnavailable) {
			apihttp.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if errors.Is(err, store.ErrClusterSecretDeleteGenerationTooNew) {
			apihttp.WriteError(w, http.StatusConflict, err.Error())
			return
		}
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) clusterInternalSecretHead(w http.ResponseWriter, r *http.Request) {
	sandboxID := strings.TrimSpace(r.PathValue("sandboxID"))
	if sandboxID == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "sandbox id required")
		return
	}
	rawGeneration := strings.TrimSpace(r.URL.Query().Get("min_generation"))
	minGen, err := strconv.ParseInt(rawGeneration, 10, 64)
	if rawGeneration == "" || err != nil || minGen <= 0 {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid min_generation")
		return
	}
	incarnationID := strings.TrimSpace(r.URL.Query().Get("incarnation_id"))
	if incarnationID == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "incarnation id required")
		return
	}
	ok, err := h.deps.Service.HasLocalSealedSecretGeneration(r.Context(), sandboxID, incarnationID, minGen)
	if err != nil {
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) clusterInternalDrainState(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.DrainStateResponse{Drained: c.IsNodeDrained(strings.TrimSpace(r.PathValue("id")))})
}

// clusterInternalDrainedNodes serves the whole drained set in one response so
// agents can refresh it once per TTL instead of asking per node. Only a node
// holding the FSM can answer; an agent has no drained set of its own to give.
func (h *handlers) clusterInternalDrainedNodes(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	// An agent also implements DrainedNodesReader, by asking the control
	// plane — serving this route from one would just forward the question.
	if _, isAgent := c.(*cluster.Agent); isAgent {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: drained set is served by control-plane nodes only")
		return
	}
	reader, ok := c.(cluster.DrainedNodesReader)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: drained set is served by control-plane nodes only")
		return
	}
	set := reader.DrainedNodes()
	ids := make([]string, 0, len(set))
	for id, drained := range set {
		if drained {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	apihttp.WriteJSON(w, http.StatusOK, cluster.DrainedNodesResponse{Drained: ids})
}

// clusterInternalActiveVersion serves this server's active cluster version,
// read from its FSM, so a worker or gateway reads the version a server
// reads (cluster.Agent ActiveFSMOpsVersion). As for the drained set, only a
// node holding the FSM answers: an agent would only ask a server again.
func (h *handlers) clusterInternalActiveVersion(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	reader, ok := c.(interface{ ActiveFSMOpsVersion() int })
	if _, isAgent := c.(*cluster.Agent); isAgent || !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: the active version is served by control-plane nodes only")
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.ActiveVersionResponse{FSMOpsVersion: reader.ActiveFSMOpsVersion()})
}

// clusterWasmMigrate orchestrates §4.8.1 checkpoint export from the current
// owner and import on target_node_id.
func (h *handlers) clusterWasmMigrate(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}
	if h.deps.Service.Cluster() == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	var req service.WasmMigrateRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	resp, err := h.deps.Service.MigrateWasmSandboxToNode(r.Context(), req.SandboxID, req.TargetNodeID)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

func (h *handlers) clusterInternalWasmMigrateExport(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "sandbox id required")
		return
	}
	owner, err := c.OwnerOf(id)
	if err != nil {
		if errors.Is(err, cluster.ErrUnknownSandbox) {
			apihttp.WriteError(w, http.StatusNotFound, "no placement record")
			return
		}
		if errors.Is(err, cluster.ErrOrphaned) {
			apihttp.WriteError(w, http.StatusConflict, "placement is orphaned")
			return
		}
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if !owner.IsSelf {
		apihttp.WriteError(w, http.StatusConflict, "sandbox is not owned by this node")
		return
	}
	// The export is a sandbox's whole memory. Node certificates get only
	// what their role needs: a migration a node runs as itself over HTTP is
	// the operator's, which a worker or gateway sends on to a server
	// (server_tier.go), and a draining owner exports its own sandboxes
	// without a call (service MigrateWasmSandboxToNode). So only a server
	// is served one.
	if peerID, leaf := internalPeer(r); !cluster.PeerIsServer(c, peerID, leaf) {
		apihttp.WriteError(w, http.StatusForbidden, fmt.Sprintf("cluster: a WASM migration export goes only to a server: node %q is not one; send the migration to a server", peerID))
		return
	}
	var buf bytes.Buffer
	cloneGen, err := h.deps.Service.ExportWasmMigration(r.Context(), id, &buf)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.Header().Set(cluster.WasmMigrateCloneGenHeader, cloneGen)
	w.Header().Set("Content-Type", cluster.WasmMigrateTarMediaType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (h *handlers) clusterInternalWasmMigrateImport(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "sandbox id required")
		return
	}
	cloneGen := strings.TrimSpace(r.Header.Get(cluster.WasmMigrateCloneGenHeader))
	if err := h.deps.Service.ImportWasmMigration(r.Context(), id, cloneGen, r.Body); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// placementOwner is the snake_case JSON view of cluster.OwnerInfo. We don't
// rely on OwnerInfo's default marshaling here because its struct fields have
// no json tags (PascalCase keys leak), and unifying the response shape lets
// operators script against a single contract.
type placementOwner struct {
	NodeID      string `json:"node_id"`
	APIURL      string `json:"api_url"`
	InternalURL string `json:"internal_url,omitempty"`
	IsSelf      bool   `json:"is_self"`
}

// placementResponse is the enriched /v1/cluster/placements/{id} payload. It
// fuses three FSM reads (owner, exposed routes, placement.Version) with this
// node's ingress reconciler progress so operators can answer "where should
// this sandbox's traffic go, and is the local node ready to serve it?" in
// one request. Converged is the headline signal: false means a TCP client
// dialing the cluster-stable host port via this node may hit "connection
// refused" until the next reconcile tick lands.
type placementResponse struct {
	Owner                placementOwner                      `json:"owner"`
	Orphaned             bool                                `json:"orphaned"`
	OwnerState           cluster.PlacementOwnerState         `json:"owner_state,omitempty"`
	OrphanedOwnerNodeID  string                              `json:"orphaned_owner_node_id,omitempty"`
	OrphanedUnix         int64                               `json:"orphaned_unix,omitempty"`
	ExposedPorts         map[string]cluster.ExposedPortRoute `json:"exposed_ports,omitempty"`
	PlacementVersion     uint64                              `json:"placement_version"`
	NodeInstalledVersion uint64                              `json:"node_installed_version"`
	Converged            bool                                `json:"converged"`
}

// clusterSecretHolders exposes a sandbox's cluster-secret recipient set to an
// OPERATOR over the normal PAT, which is the only way the fan-out, failover
// and reseal behaviours can be observed from outside the cluster: every
// /v1/cluster/internal/* route is mTLS-gated and there is no list verb on the
// peer secret path.
//
// Returns holders, seal generation and outstanding outbox work — never
// ciphertext and never plaintext. An observability read must not become a
// second way to get at the thing the subsystem protects.
func (h *handlers) clusterSecretHolders(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "sandbox id is required")
		return
	}
	holders, err := h.deps.Service.SecretHoldersForSandbox(r.Context(), id)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, holders)
}

// clusterPlacement returns the placement record for one sandbox plus this
// node's per-sandbox convergence status (B6: operators need to spot TCP
// ingress that hasn't propagated to a given node without grepping logs).
// Owner-side requests are trivially converged: exposePort installs the local
// Caddy route synchronously. Non-owner ingress nodes compare the per-
// placement Version against the reconciler's installed-version high-water
// mark — a stale lag flags "client traffic via this node may miss the route".
func (h *handlers) clusterPlacement(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusNotFound, "cluster not enabled")
		return
	}
	id := r.PathValue("id")
	owner, ownerErr := c.OwnerOf(id)
	if ownerErr != nil && !errors.Is(ownerErr, cluster.ErrOrphaned) {
		if errors.Is(ownerErr, cluster.ErrUnknownSandbox) {
			if !cluster.CaughtUp(c) {
				clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
				return
			}
			apihttp.WriteError(w, http.StatusNotFound, "no placement record")
			return
		}
		apihttp.WriteError(w, http.StatusInternalServerError, ownerErr.Error())
		return
	}

	resp := placementResponse{
		NodeInstalledVersion: service.IngressInstalledVersion(),
	}
	if errors.Is(ownerErr, cluster.ErrOrphaned) {
		resp.Orphaned = true
	} else {
		resp.Owner = placementOwner{
			NodeID:      owner.NodeID,
			APIURL:      owner.APIURL,
			InternalURL: owner.InternalURL,
			IsSelf:      owner.IsSelf,
		}
	}

	// PlacementOf returns the full record including per-placement Version and
	// the replicated port routes. Use string keys for the map so operators
	// reading JSON via jq don't trip over numeric-key quirks in some clients.
	if placement, ok := c.PlacementOf(id); ok {
		resp.PlacementVersion = placement.Version
		resp.OwnerState = placement.OwnerState
		resp.OrphanedOwnerNodeID = placement.OrphanedOwnerNodeID
		resp.OrphanedUnix = placement.OrphanedUnix
		if len(placement.ExposedPortRoutes) > 0 {
			resp.ExposedPorts = make(map[string]cluster.ExposedPortRoute, len(placement.ExposedPortRoutes))
			for port, route := range placement.ExposedPortRoutes {
				resp.ExposedPorts[strconv.Itoa(port)] = route
			}
		}
	}

	// Convergence semantics: owner-self is always converged (exposePort
	// installs Caddy synchronously on the owner path). For non-owner nodes,
	// we're converged once the reconciler has installed routes for an FSM
	// version >= this placement's Version. A zero PlacementVersion (no FSM
	// record, e.g. mid-eviction or pre-cluster sandbox) collapses to "owner
	// drives the answer" — there's nothing pending to install.
	resp.Converged = resp.Owner.IsSelf || resp.PlacementVersion == 0 ||
		resp.NodeInstalledVersion >= resp.PlacementVersion

	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// capacityRequestFromCreate builds the placement-scoring request for a create.
// The mapping lives in pkg/api/clustercreate so native v1 and the facades score
// a create identically; this stays as the v1-local name its tests use.
func capacityRequestFromCreate(req models.CreateSandboxRequest) capacity.Request {
	return clustercreate.CapacityRequestFromCreate(req)
}

func diskGBForCapacity(base int, runtimeName string, overlaySizeGB int) int {
	if models.IsFirecracker(runtimeName) && overlaySizeGB > 0 {
		return base + overlaySizeGB
	}
	return base
}

func normalizeCreateRuntimeForPlacement(req *models.CreateSandboxRequest) error {
	if req == nil {
		return nil
	}
	chosenRuntime, err := models.ValidRuntime(strings.TrimSpace(req.Runtime))
	if err != nil {
		return err
	}
	req.TemplateID = strings.TrimSpace(req.TemplateID)
	if req.TemplateID != "" {
		if chosenRuntime != "" && chosenRuntime != models.RuntimeFirecracker {
			return fmt.Errorf("template_id requires runtime %q (got %q)",
				models.RuntimeFirecracker, chosenRuntime)
		}
		chosenRuntime = models.RuntimeFirecracker
	}
	req.Runtime = chosenRuntime
	return nil
}

// destroyAtUpgradeGate refuses a lifecycle update that sets destroy_at while
// some live cluster member runs a build before L6 (cluster.DestroyAtGate):
// forwarded to such an owner, the update would arrive without the field and
// clear every timer the sandbox had. It runs before the forward, on the node
// the caller reached. A single node, and a body without destroy_at, pass
// through untouched.
func (h *handlers) destroyAtUpgradeGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var gate cluster.DestroyAtGate
		if h.deps.Service != nil {
			gate, _ = h.deps.Service.Cluster().(cluster.DestroyAtGate)
		}
		if gate == nil {
			next.ServeHTTP(w, r)
			return
		}
		raw, err := apihttp.ReadJSONBody(w, r)
		_ = r.Body.Close()
		if err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, "read body: "+err.Error())
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		if setsDestroyAt(raw) && !gate.DestroyAtAllowed() {
			apihttp.WriteError(w, http.StatusBadRequest, "destroy_at in a lifecycle update needs every cluster node on this release; finish upgrading the cluster first (a create with destroy_at works now)")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// setsDestroyAt reports whether a lifecycle body sets destroy_at to a value.
// The key is matched without case, as encoding/json matches it when the
// handler decodes the body: "Destroy_At" sets the field too, so an exact
// match let it past the gate.
func setsDestroyAt(raw []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	for k, v := range fields {
		if strings.EqualFold(k, "destroy_at") && string(v) != "null" {
			return true
		}
	}
	return false
}
