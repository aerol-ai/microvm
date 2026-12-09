package e2b

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	svcmetrics "github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/api/clustercreate"
	"github.com/aerol-ai/microvm/pkg/api/clusterlist"
	"github.com/aerol-ai/microvm/pkg/api/facadeutil"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

type handlers struct {
	deps           Deps
	templateMap    map[string]string
	clientID       string
	defaultDomain  *string
	defaultEnvdVer string
	snapshotMu     sync.Mutex
	// legacyFingerprintsUntil ends the window in which a create still looks
	// for a claim under the unkeyed fingerprint (legacyFingerprintWindow).
	legacyFingerprintsUntil time.Time
}

func newHandlers(d Deps) *handlers {
	return &handlers{
		deps:                    d,
		templateMap:             loadTemplateMap(d.TemplateMapJSON, d.Logger),
		clientID:                loadClientID(d.ClientID),
		defaultEnvdVer:          defaultEnvdVersion,
		legacyFingerprintsUntil: time.Now().Add(legacyFingerprintWindow),
	}
}

func (h *handlers) createSandbox(w http.ResponseWriter, r *http.Request) {
	var req createSandboxRequest
	// Buffer the body: clustercreate may forward this request to the
	// placement target, which re-reads the original E2B wire body (B2).
	if _, err := apihttp.DecodeAndBufferJSON(w, r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	serviceReq, meta, err := h.translateCreateSandboxRequest(r.Context(), req)
	if err != nil {
		if !writeKnownError(w, err) {
			writeStoreAwareError(h.deps.Logger, w, err)
		}
		return
	}
	fingerprints, err := createRequestFingerprints(h.deps.Service, svcmetrics.OwnerRefForCreate(r.Context()), req.TemplateID, serviceReq, meta,
		time.Now().Before(h.legacyFingerprintsUntil))
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	fingerprint := fingerprints.current
	deterministicID := sandboxIDFromFingerprint(fingerprint)
	decision, ok := clustercreate.Prepare(w, r, h.deps.Service, serviceReq, writeErrorCode, clustercreate.PrepareOptions{PreferredSandboxID: deterministicID, Logger: h.deps.Logger})
	if !ok {
		return
	}
	cleanupReservation := func() {
		// Detach from the request context: a client that disconnected mid-create
		// is exactly when this runs, and it must still free the idempotency key
		// promptly rather than leave a pending row to age out on its TTL (D5).
		// This mirrors the create rollback, which already uses a detached context.
		if err := h.deps.Service.DeleteIdempotentRequest(context.WithoutCancel(r.Context()), idempotencyScopeCreate, fingerprint); err != nil && !errors.Is(err, store.ErrNotFound) && h.deps.Logger != nil {
			h.deps.Logger.Warn("e2b create reservation cleanup failed", "sandbox_id", deterministicID, "error", err)
		}
	}

	// A retry of a create claimed under an earlier fingerprint (the previous
	// server key, or the unkeyed format before an upgrade) replays that
	// create, or waits for it, as a claim under the current one would.
	for _, earlier := range fingerprints.earlier {
		sandbox, storedMeta, replayed, err := h.waitForCreateReplay(r.Context(), earlier)
		if err != nil {
			if !writeKnownError(w, err) {
				writeStoreAwareError(h.deps.Logger, w, err)
			}
			return
		}
		if replayed {
			svcmetrics.RecordFacadeIdempotencyReplay(idempotencyScopeCreate)
			writeJSON(w, http.StatusCreated, h.toSandboxResponse(r, sandbox, storedMeta))
			return
		}
	}

	for {
		record, acquired, err := h.deps.Service.ClaimIdempotentRequest(r.Context(), idempotencyScopeCreate, fingerprint, time.Now().UTC(), e2bCreatePendingTTL)
		if err != nil {
			writeStoreAwareError(h.deps.Logger, w, err)
			return
		}
		if acquired {
			break
		}

		if record.State == models.RequestStateReady {
			sandbox, storedMeta, replayed, err := h.loadReplayableCreateResult(r.Context(), record)
			if err != nil {
				writeStoreAwareError(h.deps.Logger, w, err)
				return
			}
			if replayed {
				svcmetrics.RecordFacadeIdempotencyReplay(idempotencyScopeCreate)
				writeJSON(w, http.StatusCreated, h.toSandboxResponse(r, sandbox, storedMeta))
				return
			}
			continue
		}

		sandbox, storedMeta, replayed, err := h.waitForCreateReplay(r.Context(), fingerprint)
		if err != nil {
			if !writeKnownError(w, err) {
				writeStoreAwareError(h.deps.Logger, w, err)
			}
			return
		}
		if replayed {
			svcmetrics.RecordFacadeIdempotencyReplay(idempotencyScopeCreate)
			writeJSON(w, http.StatusCreated, h.toSandboxResponse(r, sandbox, storedMeta))
			return
		}
	}

	response, err := clustercreate.CreateOnSelectedNode(r.Context(), h.deps.Service, h.deps.Logger, serviceReq, decision.ReservationID, clustercreate.CreateOptions{PromoteWithSpec: true})
	if err != nil {
		cleanupReservation()
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}

	// A replay (Replayed) answers with the sandbox an earlier create of the
	// id made; a failure below must not roll that sandbox back.
	if err := h.exposeMCPGateway(r.Context(), response.ID, meta); err != nil {
		if !response.Replayed {
			clustercreate.RollbackLocalCreate(context.Background(), h.deps.Service, h.deps.Logger, response.ID)
		}
		cleanupReservation()
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if err := h.persistSandboxMeta(r.Context(), response.ID, meta); err != nil {
		if !response.Replayed {
			clustercreate.RollbackLocalCreate(context.Background(), h.deps.Service, h.deps.Logger, response.ID)
		}
		cleanupReservation()
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}

	if err := h.deps.Service.CompleteIdempotentRequest(r.Context(), idempotencyScopeCreate, fingerprint, response.ID, time.Now().UTC(), e2bCreateReplayWindow); err != nil {
		if !response.Replayed {
			clustercreate.RollbackLocalCreate(context.Background(), h.deps.Service, h.deps.Logger, response.ID)
		}
		cleanupReservation()
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	writeJSON(w, http.StatusCreated, h.toSandboxResponse(r, &response.Sandbox, meta))
}

// sandboxIDFromFingerprint is "sb-" and the first 16 hex digits of a
// fingerprint's digest ("hmac:<key id>:<hex>", or an older "fingerprint:<hex>").
func sandboxIDFromFingerprint(fingerprint string) string {
	fingerprint = strings.TrimSpace(fingerprint)
	hexPart := fingerprint[strings.LastIndex(fingerprint, ":")+1:]
	if len(hexPart) < 16 {
		return ""
	}
	return "sb-" + hexPart[:16]
}

// listFacadeClusterItems merges local E2B list items with peer facade lists so
// remote owners contribute their own compat metadata.
//
// Cluster mode is placement-cursor based (page_token/limit). Callers must 503
// when viewReady is false, matching /v1/sandboxes.
// listFacadeClusterItems delegates to the shared cluster-list glue, forwarding
// the caller's X-API-KEY as well as Authorization so an X-API-KEY-only tenant's
// remote sandboxes are not dropped (B9).
func (h *handlers) listFacadeClusterItems(r *http.Request, local []listedSandboxResponse) ([]listedSandboxResponse, clusterlist.Coverage, string, bool) {
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	return clusterlist.FacadeListPage(r, c, local, func(it listedSandboxResponse) string { return it.SandboxID }, clusterlist.FacadeListOptions{
		Path:         PathPrefix + "/sandboxes",
		AuthHeader:   r.Header.Get("Authorization"),
		APIKeyHeader: r.Header.Get("X-API-KEY"),
		Warn: func(msg, peer string, peerErr error) {
			if h.deps.Logger != nil {
				h.deps.Logger.Warn(msg, "peer", peer, "error", peerErr)
			}
		},
	})
}

func clusterListMode(svc *svcmetrics.Service, r *http.Request) bool {
	if svc == nil {
		return false
	}
	return clusterlist.ListMode(svc.Cluster(), r)
}

func (h *handlers) listSandboxes(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil {
		writeJSON(w, http.StatusOK, []listedSandboxResponse{})
		return
	}
	release, err := clusterlist.Admit(h.deps.ListGate, h.deps.Service.Cluster(), r)
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	defer release()
	sandboxes, err := h.deps.Service.ListSandboxes(r.Context(), nil)
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}

	inCluster := clusterListMode(h.deps.Service, r)
	var limit, offset int
	if inCluster {
		// Placement-cursor API. Non-numeric nextToken is an opaque placement
		// page_token (base64/cursor). Numeric nextToken without page_token is
		// the legacy offset and is rejected in cluster mode.
		nextTok := strings.TrimSpace(r.URL.Query().Get("nextToken"))
		pageTok := strings.TrimSpace(r.URL.Query().Get("page_token"))
		if pageTok == "" && nextTok != "" {
			if _, err := strconv.Atoi(nextTok); err == nil {
				WriteError(w, http.StatusBadRequest, "cluster list requires opaque nextToken/page_token (not integer offset); use x-next-token from prior response")
				return
			}
			q := r.URL.Query()
			q.Set("page_token", nextTok)
			r.URL.RawQuery = q.Encode()
		}
	} else {
		var err error
		limit, offset, err = parsePagination(r, 100)
		if err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	metadataFilter, err := parseMetadataFilter(r.URL.Query().Get("metadata"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	stateFilter, err := parseStateFilter(r.URL.Query().Get("state"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	peerIDs, err := clusterlist.PeerWantIDs(r)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	stored, err := h.deps.Service.ListCompatState(r.Context(), models.FacadeE2B)
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}

	localItems := make([]listedSandboxResponse, 0, len(sandboxes))
	for _, sandbox := range sandboxes {
		if sandbox == nil {
			continue
		}
		if peerIDs != nil {
			if _, ok := peerIDs[sandbox.ID]; !ok {
				continue
			}
		}
		var statePtr *models.SandboxCompatState
		if s, ok := stored[sandbox.ID]; ok {
			copied := s
			statePtr = &copied
		}
		meta, err := sandboxMetaFromState(statePtr, sandbox)
		if err != nil {
			writeStoreAwareError(h.deps.Logger, w, err)
			return
		}
		state := mapSandboxState(sandbox.Status)
		if len(stateFilter) > 0 {
			if _, ok := stateFilter[state]; !ok {
				continue
			}
		}
		if len(metadataFilter) > 0 && !metadataContains(meta.Metadata, metadataFilter) {
			continue
		}
		localItems = append(localItems, h.toListedSandboxResponse(sandbox, meta))
	}

	items, cov, next, viewReady := h.listFacadeClusterItems(r, localItems)
	if !viewReady {
		w.Header().Set("Retry-After", "1")
		clusterlist.WriteCoverageHeaders(w, cov, "")
		WriteError(w, http.StatusServiceUnavailable, "placement view is not ready")
		return
	}
	clusterlist.WriteCoverageHeaders(w, cov, next)

	sort.Slice(items, func(i, j int) bool {
		if items[i].StartedAt == items[j].StartedAt {
			return items[i].SandboxID < items[j].SandboxID
		}
		return items[i].StartedAt > items[j].StartedAt
	})

	if inCluster {
		if next != "" {
			w.Header().Set("x-next-token", next)
		}
		writeJSON(w, http.StatusOK, items)
		return
	}

	page, nextToken := paginateListedSandboxes(items, offset, limit)
	if nextToken != "" {
		w.Header().Set("x-next-token", nextToken)
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *handlers) getSandbox(w http.ResponseWriter, r *http.Request) {
	sandbox, err := h.deps.Service.GetSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "Sandbox not found")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	detail := h.toSandboxDetailResponse(r, sandbox, meta)
	if !apihttp.CallerCan(r.Context(), controlplane.PermSandboxExec) {
		// The envd token opens the sandbox's toolbox (/e2b/runtime), so a
		// caller that may read the sandbox but not exec in it (a viewer or
		// auditor) gets the detail without it.
		detail.EnvdAccessToken = ""
	}
	writeJSON(w, http.StatusOK, detail)
}

func (h *handlers) deleteSandbox(w http.ResponseWriter, r *http.Request) {
	if err := h.deps.Service.DestroySandbox(r.Context(), r.PathValue("id")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "Sandbox not found")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) connectSandbox(w http.ResponseWriter, r *http.Request) {
	var req connectSandboxRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	h.connect(w, r, req.Timeout)
}

// connectSandboxV2 is POST /v2/sandboxes/{id}/connect, which E2B SDKs from
// 2.51 call. Its timeout may be left out (E2B then uses 300 s), and its
// memory flag needs nothing: the facade's pause is a stop, so every resume
// already boots from disk, which is what memory:false asks for.
func (h *handlers) connectSandboxV2(w http.ResponseWriter, r *http.Request) {
	var req connectSandboxV2Request
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	timeout := defaultSandboxTimeout
	if req.Timeout != nil {
		timeout = *req.Timeout
	}
	h.connect(w, r, timeout)
}

func (h *handlers) connect(w http.ResponseWriter, r *http.Request, timeoutSeconds int) {
	if timeoutSeconds <= 0 {
		WriteError(w, http.StatusBadRequest, "timeout must be greater than zero")
		return
	}

	// Connect is E2B's resume: start a stopped sandbox, no-op a started one,
	// 409 anything else — one locked transition in the service (D7). The 404
	// keeps E2B's wording; the 409 (ErrSandboxNotResumable) is reworded by the
	// classifier to "Sandbox is not available for connect".
	sandbox, err := h.deps.Service.ResumeSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "Sandbox not found")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}

	// Extend the timeout, but never shorten a longer one on reconnect — the
	// patch reads the current Lifecycle under the sandbox lock and signals "no
	// change" when the new deadline is not later.
	updated, changed, err := h.deps.Service.ApplyLifecyclePatch(r.Context(), sandbox.ID, func(sb *models.Sandbox) (models.Lifecycle, bool, error) {
		currentDeadline, hasDeadline := timeoutDeadline(sb, meta)
		desiredLifecycle := lifecycleForTimeout(sb, meta.OnTimeout, timeoutSeconds)
		desiredDeadline, _ := timeoutDeadline(&models.Sandbox{CreatedAt: sb.CreatedAt, Lifecycle: desiredLifecycle}, meta)
		if hasDeadline && !desiredDeadline.After(currentDeadline) {
			return models.Lifecycle{}, false, nil
		}
		return desiredLifecycle, true, nil
	})
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// The timeout lives only on the native lifecycle the patch just wrote; the
	// E2B compat blob never stores it (compatBlob). So nothing is saved here:
	// re-saving the blob wrote the same bytes and, since facade state rides
	// the replicated spec (B11), cost a Raft write per reconnect.
	if changed {
		meta.TimeoutSeconds = timeoutSeconds
	}

	writeJSON(w, http.StatusOK, h.toSandboxResponse(r, updated, meta))
}

func (h *handlers) pauseSandbox(w http.ResponseWriter, r *http.Request) {
	// The "running" precondition and the stop are one locked transition in the
	// service (D7); an already-stopped sandbox is a no-op. The 404 keeps E2B's
	// wording; the 409 (ErrSandboxNotRunning) is reworded by the classifier.
	if _, err := h.deps.Service.PauseSandbox(r.Context(), r.PathValue("id")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "Sandbox not found")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) updateTimeout(w http.ResponseWriter, r *http.Request) {
	var req timeoutRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	if req.Timeout <= 0 {
		WriteError(w, http.StatusBadRequest, "timeout must be greater than zero")
		return
	}

	sandbox, err := h.deps.Service.GetSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "Sandbox not found")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}

	// Reset the timeout timers, reading the current Lifecycle under the sandbox
	// lock so a concurrent idle-timer change can't be clobbered (D7). OnTimeout
	// is fixed at create, so reading meta outside the lock is safe.
	//
	// The native lifecycle is the only copy of the timeout: the E2B compat blob
	// does not store it, and reads derive it from the lifecycle. Do not save
	// the blob here; it would write the same bytes and, because facade state
	// rides the replicated spec (B11), cost a second Raft write per call.
	if _, _, err := h.deps.Service.ApplyLifecyclePatch(r.Context(), sandbox.ID, func(sb *models.Sandbox) (models.Lifecycle, bool, error) {
		return lifecycleForTimeout(sb, meta.OnTimeout, req.Timeout), true, nil
	}); err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// updateNetwork is E2B's PUT /sandboxes/{id}/network
// (SandboxNetworkUpdateConfig): it replaces the sandbox's egress rules, and
// an omitted field is cleared. The native policy changes first, through the
// same live update as PUT /v1/.../network/policy; the E2B spelling GET echoes
// is recorded after, and a retry of the same body converges both.
func (h *handlers) updateNetwork(w http.ResponseWriter, r *http.Request) {
	var req sandboxNetworkUpdateRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	if err := unsupportedNetworkFields(req.EgressProxy, req.Rules); err != nil {
		writeKnownError(w, err)
		return
	}
	sandbox, err := h.deps.Service.GetSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "Sandbox not found")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// E2B can't express egress profiles, so the update keeps the sandbox's
	// (D19).
	blockAll, allow, deny := e2bEgressPolicy(req.AllowOut, req.DenyOut, req.AllowInternetAccess)
	if _, err := h.deps.Service.UpdateNetworkLists(r.Context(), sandbox.ID, blockAll, allow, deny); err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta.NetworkAllowOut, meta.NetworkDenyOut = cloneStringSlice(req.AllowOut), cloneStringSlice(req.DenyOut)
	if err := h.persistSandboxMeta(r.Context(), sandbox.ID, meta); err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// unsupportedNetworkFields refuses E2B network features this server doesn't
// have. Silently dropping either would leave traffic untunneled or requests
// untransformed while the caller believes otherwise.
func unsupportedNetworkFields(egressProxy, rules json.RawMessage) error {
	if rawPresent(egressProxy) {
		return notImplemented("network.egressProxy is not supported by this server")
	}
	if rawPresent(rules) {
		return notImplemented("network.rules is not supported by this server")
	}
	return nil
}

// rawPresent reports whether an optional JSON field carries a value: absent,
// null and an empty object or list all mean "not set".
func rawPresent(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "", "null", "{}", "[]":
		return false
	}
	return true
}

func (h *handlers) createSnapshot(w http.ResponseWriter, r *http.Request) {
	var req createSnapshotRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	sandbox, err := h.deps.Service.GetSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "Sandbox not found")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}

	snapshotName := canonicalSnapshotName(req.Name)
	if snapshotName == "" {
		snapshotName = defaultSnapshotName(sandbox.ID)
	}

	h.snapshotMu.Lock()
	defer h.snapshotMu.Unlock()

	// Commit the snapshot and its E2B alias in one service call — the alias
	// id and names derive from the (stable) requested name (D8).
	snapshotID := snapshotIDFromName(snapshotName)
	snapshot, _, err := h.deps.Service.CreateSnapshotWithAlias(r.Context(), sandbox.ID,
		models.CreateSandboxSnapshotRequest{Name: snapshotName},
		models.SnapshotAlias{
			Alias:      snapshotID,
			Facade:     models.FacadeE2B,
			ExtraNames: []string{canonicalSnapshotName(snapshotName)},
		})
	if err != nil {
		if errors.Is(err, store.ErrSnapshotNameConflict) {
			WriteError(w, http.StatusConflict, "Snapshot name already in use")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	writeJSON(w, http.StatusCreated, snapshotInfoResponse{
		SnapshotID: snapshotID,
		Names:      []string{canonicalSnapshotName(snapshot.Name)},
	})
}

func (h *handlers) listSnapshots(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parsePagination(r, 100)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	sandboxFilter := strings.TrimSpace(r.URL.Query().Get("sandboxID"))

	// Page the caller's catalogue in the store with the E2B alias joined per
	// row, instead of loading every tenant's snapshots and alias rows and
	// filtering in Go (D9). The sandbox filter is pushed into the store scan.
	pageRows, err := h.deps.Service.ListOwnedSnapshots(r.Context(), sandboxFilter, models.FacadeE2B)
	if err != nil {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}

	type snapshotRow struct {
		response  snapshotInfoResponse
		createdAt time.Time
	}
	rows := make([]snapshotRow, 0, len(pageRows))
	for _, pageRow := range pageRows {
		snapshot := pageRow.Snapshot
		if snapshot == nil {
			continue
		}
		response := snapshotInfoResponse{
			SnapshotID: snapshotIDFromName(snapshot.Name),
			Names:      []string{canonicalSnapshotName(snapshot.Name)},
		}
		createdAt := snapshot.CreatedAt
		if alias := pageRow.Alias; alias != nil {
			if strings.TrimSpace(alias.Alias) != "" {
				response.SnapshotID = strings.TrimSpace(alias.Alias)
			}
			if len(alias.ExtraNames) > 0 {
				response.Names = cloneStringSlice(alias.ExtraNames)
			}
			if !alias.CreatedAt.IsZero() {
				createdAt = alias.CreatedAt
			}
		}
		rows = append(rows, snapshotRow{response: response, createdAt: createdAt})
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].createdAt.Equal(rows[j].createdAt) {
			return rows[i].response.SnapshotID < rows[j].response.SnapshotID
		}
		return rows[i].createdAt.After(rows[j].createdAt)
	})

	items := make([]snapshotInfoResponse, len(rows))
	for i, row := range rows {
		items[i] = row.response
	}
	page, nextToken := paginateSnapshots(items, offset, limit)
	if nextToken != "" {
		w.Header().Set("x-next-token", nextToken)
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *handlers) deleteSnapshot(w http.ResponseWriter, r *http.Request) {
	snapshotID := strings.TrimSpace(r.PathValue("id"))
	if snapshotID == "" {
		WriteError(w, http.StatusNotFound, "Snapshot not found")
		return
	}

	targetName, storedID, err := h.resolveSnapshotDeleteTarget(r.Context(), snapshotID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "Snapshot not found")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if err := h.deps.Service.DeleteSnapshot(r.Context(), targetName); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "Snapshot not found")
			return
		}
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// The FK cascade on snapshot_aliases.snapshot_name → sandbox_snapshots.name
	// already removed the alias when DeleteSnapshot ran. We still delete by
	// alias explicitly to absorb the case where the caller addressed the
	// snapshot by its native name and the alias has a different identifier.
	if storedID != "" {
		if err := h.deps.Service.DeleteSnapshotAlias(r.Context(), storedID); err != nil && !errors.Is(err, store.ErrNotFound) {
			writeStoreAwareError(h.deps.Logger, w, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) translateCreateSandboxRequest(ctx context.Context, req createSandboxRequest) (models.CreateSandboxRequest, sandboxMeta, error) {
	templateID := strings.TrimSpace(req.TemplateID)
	if templateID == "" {
		return models.CreateSandboxRequest{}, sandboxMeta{}, badRequest("templateID is required")
	}
	wantsMCP, err := parseMCPOption(req.MCP)
	if err != nil {
		return models.CreateSandboxRequest{}, sandboxMeta{}, err
	}
	// Refused like network.rules (the only consumer of these tokens): the
	// sandbox would start without the identity its code expects.
	if req.IAM != nil && len(req.IAM.Tokens) > 0 {
		return models.CreateSandboxRequest{}, sandboxMeta{}, notImplemented("iam workload identity is not supported by this server")
	}
	// Translate E2B volumeMounts → the neutral platform-volume references the
	// service resolves against the operator's shared backend. The facade only
	// carries name+path; the service owns tenant scoping, credentials, and the
	// enabled/runtime/quota gates. E2B's DTO has no read-only flag, so volumes
	// mount read-write.
	platformVolumes := make([]models.PlatformVolumeMount, 0, len(req.VolumeMounts))
	volumeMountPayloads := make([]sandboxVolumeMountPayload, 0, len(req.VolumeMounts))
	for _, vm := range req.VolumeMounts {
		platformVolumes = append(platformVolumes, models.PlatformVolumeMount{
			Name: vm.Name,
			Path: vm.Path,
		})
		volumeMountPayloads = append(volumeMountPayloads, sandboxVolumeMountPayload{
			Name: vm.Name,
			Path: vm.Path,
		})
	}

	metadata, err := stringMap(req.Metadata, "metadata")
	if err != nil {
		return models.CreateSandboxRequest{}, sandboxMeta{}, err
	}
	envVars, err := stringMap(req.EnvVars, "envVars")
	if err != nil {
		return models.CreateSandboxRequest{}, sandboxMeta{}, err
	}

	networkAllowOut := []string{}
	networkDenyOut := []string{}
	allowPublicTraffic := (*bool)(nil)
	maskRequestHost := ""
	if req.Network != nil {
		if err := unsupportedNetworkFields(req.Network.EgressProxy, req.Network.Rules); err != nil {
			return models.CreateSandboxRequest{}, sandboxMeta{}, err
		}
		networkAllowOut = cloneStringSlice(req.Network.AllowOut)
		networkDenyOut = cloneStringSlice(req.Network.DenyOut)
		allowPublicTraffic = cloneBoolPtr(req.Network.AllowPublicTraffic)
		maskRequestHost = strings.TrimSpace(req.Network.MaskRequestHost)
	}
	// E2B sandboxes are publicly addressable by contract (getHost / per-port
	// URLs), so the facade opts in explicitly when the client didn't say
	// otherwise — the core create default is private (no public route).
	if allowPublicTraffic == nil {
		public := true
		allowPublicTraffic = &public
	}

	secure := true
	if req.Secure != nil {
		secure = *req.Secure
	}
	allowInternetAccess := cloneBoolPtr(req.AllowInternetAccess)
	networkBlockAll, egressAllowOut, egressDenyOut := e2bEgressPolicy(networkAllowOut, networkDenyOut, allowInternetAccess)
	if networkBlockAll && allowInternetAccess == nil {
		value := false
		allowInternetAccess = &value
	}

	timeoutSeconds := defaultSandboxTimeout
	if req.Timeout != nil {
		timeoutSeconds = *req.Timeout
	}
	if timeoutSeconds <= 0 {
		return models.CreateSandboxRequest{}, sandboxMeta{}, badRequest("timeout must be greater than zero")
	}

	autoPause := req.AutoPause != nil && *req.AutoPause
	autoResume := req.AutoResume != nil && req.AutoResume.Enabled
	onTimeout := "kill"
	if autoPause || autoResume {
		onTimeout = "pause"
	}

	serverless := serverlessFromMetadata(metadata)
	lifecycle := lifecyclePtr(timeoutSeconds, onTimeout)
	if serverless {
		lifecycle.Serverless = true
		if lifecycle.StopAtAge > 0 {
			lifecycle.StopIfIdleFor = lifecycle.StopAtAge
			lifecycle.StopAtAge = 0
		} else if lifecycle.DestroyAtAge > 0 {
			lifecycle.StopIfIdleFor = lifecycle.DestroyAtAge
			lifecycle.DestroyAtAge = 0
		}
	}

	if wasmReq, ok, err := facadeutil.TranslateWasmCreate(ctx, h.deps.Service, templateID, metadata); err != nil {
		return models.CreateSandboxRequest{}, sandboxMeta{}, err
	} else if ok {
		// WASM egress lists are enforced by the worker's mediator; the service
		// owns that decision (and the 501 on builds without it), so the lists
		// pass through like any other runtime's.
		wasmReq.NetworkAllowOut = egressAllowOut
		wasmReq.NetworkDenyOut = egressDenyOut
		// WASM has no container filesystem, so a bind-mounted volume could
		// never appear. Reject rather than silently drop it.
		if len(platformVolumes) > 0 {
			return models.CreateSandboxRequest{}, sandboxMeta{}, notImplemented("volume mounts are not supported for wasm sandboxes")
		}
		if wantsMCP {
			return models.CreateSandboxRequest{}, sandboxMeta{}, notImplemented(mcpWasmUnsupported)
		}
		wasmReq.Env = envVars
		wasmReq.NetworkBlockAll = networkBlockAll
		wasmReq.AllowPublicTraffic = allowPublicTraffic
		wasmReq.MaskRequestHost = maskRequestHost
		wasmReq.Lifecycle = lifecycle
		wasmReq.Tags = cloneStringMap(metadata)
		meta := sandboxMeta{
			TemplateID:          templateID,
			Metadata:            metadata,
			TimeoutSeconds:      timeoutSeconds,
			OnTimeout:           onTimeout,
			AutoResume:          autoResume,
			Secure:              secure,
			AllowInternetAccess: allowInternetAccess,
			NetworkAllowOut:     networkAllowOut,
			NetworkDenyOut:      networkDenyOut,
			AllowPublicTraffic:  allowPublicTraffic,
			MaskRequestHost:     maskRequestHost,
		}
		return wasmReq, meta, nil
	}

	resolvedImage, templateAlias, err := h.resolveTemplate(ctx, templateID)
	if err != nil {
		if wantsMCP {
			err = mcpTemplateError(templateID, err)
		}
		return models.CreateSandboxRequest{}, sandboxMeta{}, err
	}

	serviceReq := models.CreateSandboxRequest{
		Image:              resolvedImage,
		Env:                envVars,
		NetworkBlockAll:    networkBlockAll,
		NetworkAllowOut:    egressAllowOut,
		NetworkDenyOut:     egressDenyOut,
		AllowPublicTraffic: allowPublicTraffic,
		MaskRequestHost:    maskRequestHost,
		PlatformVolumes:    platformVolumes,
		Lifecycle:          lifecycle,
		// E2B's metadata is the same shape as Daytona's labels — write it
		// into the native tags column so it round-trips through any API
		// surface, not just /e2b.
		Tags: cloneStringMap(metadata),
	}
	meta := sandboxMeta{
		TemplateID:          templateID,
		TemplateAlias:       templateAlias,
		Metadata:            metadata,
		TimeoutSeconds:      timeoutSeconds,
		OnTimeout:           onTimeout,
		AutoResume:          autoResume,
		Secure:              secure,
		AllowInternetAccess: allowInternetAccess,
		NetworkAllowOut:     networkAllowOut,
		NetworkDenyOut:      networkDenyOut,
		AllowPublicTraffic:  allowPublicTraffic,
		MaskRequestHost:     maskRequestHost,
		VolumeMounts:        volumeMountPayloads,
		MCP:                 wantsMCP,
	}
	return serviceReq, meta, nil
}

func (h *handlers) resolveTemplate(ctx context.Context, templateID string) (string, string, error) {
	if alias, err := h.deps.Service.GetSnapshotAlias(ctx, templateID); err == nil {
		return strings.TrimSpace(alias.SnapshotName), "", nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", "", err
	}
	if decoded, ok := snapshotNameFromID(templateID); ok {
		if snapshot, err := h.deps.Service.GetSnapshot(ctx, decoded); err == nil {
			return snapshot.Name, "", nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", "", err
		}
	}
	if snapshot, err := h.deps.Service.GetSnapshot(ctx, templateID); err == nil {
		return snapshot.Name, "", nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", "", err
	}
	if canonical := canonicalSnapshotName(templateID); canonical != templateID {
		if snapshot, err := h.deps.Service.GetSnapshot(ctx, canonical); err == nil {
			return snapshot.Name, "", nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", "", err
		}
	}
	if image, ok := h.templateMap[templateID]; ok {
		return image, "", nil
	}
	return "", "", badRequest(fmt.Sprintf("unsupported templateID %q", templateID))
}

func (h *handlers) loadSandboxMeta(ctx context.Context, sandbox *models.Sandbox) (sandboxMeta, error) {
	if sandbox == nil {
		return defaultSandboxMeta(nil), nil
	}
	stored, err := h.deps.Service.GetCompatState(ctx, sandbox.ID, models.FacadeE2B)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return defaultSandboxMeta(sandbox), nil
		}
		return sandboxMeta{}, err
	}
	return sandboxMetaFromState(stored, sandbox)
}

func (h *handlers) persistSandboxMeta(ctx context.Context, sandboxID string, meta sandboxMeta) error {
	if h.deps.Service == nil {
		return nil
	}
	stateJSON, err := sandboxMetaToState(meta)
	if err != nil {
		return err
	}
	return h.deps.Service.UpsertCompatState(ctx, sandboxID, models.FacadeE2B, stateJSON)
}

func (h *handlers) loadReplayableCreateResult(ctx context.Context, record *models.IdempotentRequestRecord) (*models.Sandbox, sandboxMeta, bool, error) {
	if record == nil || strings.TrimSpace(record.TargetID) == "" {
		return nil, sandboxMeta{}, false, nil
	}
	sandbox, err := h.deps.Service.GetSandbox(ctx, record.TargetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if deleteErr := h.deps.Service.DeleteIdempotentRequest(ctx, record.Scope, record.Fingerprint); deleteErr != nil && !errors.Is(deleteErr, store.ErrNotFound) {
				return nil, sandboxMeta{}, false, deleteErr
			}
			return nil, sandboxMeta{}, false, nil
		}
		return nil, sandboxMeta{}, false, err
	}
	meta, err := h.loadSandboxMeta(ctx, sandbox)
	if err != nil {
		return nil, sandboxMeta{}, false, err
	}
	return sandbox, meta, true, nil
}

func (h *handlers) waitForCreateReplay(ctx context.Context, fingerprint string) (*models.Sandbox, sandboxMeta, bool, error) {
	deadline := time.Now().UTC().Add(e2bCreateWaitTimeout)
	for {
		if err := ctx.Err(); err != nil {
			return nil, sandboxMeta{}, false, err
		}
		now := time.Now().UTC()
		if !now.Before(deadline) {
			return nil, sandboxMeta{}, false, serviceUnavailable("An identical sandbox create is already in progress; retry shortly.")
		}

		record, err := h.deps.Service.GetIdempotentRequest(ctx, idempotencyScopeCreate, fingerprint)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, sandboxMeta{}, false, nil
			}
			return nil, sandboxMeta{}, false, err
		}

		if record.State == models.RequestStateReady {
			if record.ReplayUntil.IsZero() || !record.ReplayUntil.After(now) {
				if err := h.deps.Service.DeleteIdempotentRequest(ctx, idempotencyScopeCreate, fingerprint); err != nil && !errors.Is(err, store.ErrNotFound) {
					return nil, sandboxMeta{}, false, err
				}
				return nil, sandboxMeta{}, false, nil
			}
			return h.loadReplayableCreateResult(ctx, record)
		}
		if record.State != models.RequestStatePending || !record.LockedUntil.After(now) {
			return nil, sandboxMeta{}, false, nil
		}

		waitFor := e2bCreatePollInterval
		if remaining := time.Until(deadline); remaining > 0 && remaining < waitFor {
			waitFor = remaining
		}
		if remaining := time.Until(record.LockedUntil); remaining > 0 && remaining < waitFor {
			waitFor = remaining
		}
		timer := time.NewTimer(waitFor)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, sandboxMeta{}, false, ctx.Err()
		case <-timer.C:
		}
	}
}

func (h *handlers) resolveSnapshotDeleteTarget(ctx context.Context, snapshotID string) (string, string, error) {
	if alias, err := h.deps.Service.GetSnapshotAlias(ctx, snapshotID); err == nil {
		return strings.TrimSpace(alias.SnapshotName), strings.TrimSpace(alias.Alias), nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", "", err
	}
	if decoded, ok := snapshotNameFromID(snapshotID); ok {
		return decoded, snapshotID, nil
	}
	if snapshot, err := h.deps.Service.GetSnapshot(ctx, snapshotID); err == nil {
		return snapshot.Name, snapshotIDFromName(snapshot.Name), nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", "", err
	}
	if canonical := canonicalSnapshotName(snapshotID); canonical != snapshotID {
		if snapshot, err := h.deps.Service.GetSnapshot(ctx, canonical); err == nil {
			return snapshot.Name, snapshotIDFromName(snapshot.Name), nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", "", err
		}
	}
	return "", "", store.ErrNotFound
}

func (h *handlers) toSandboxResponse(r *http.Request, sandbox *models.Sandbox, meta sandboxMeta) sandboxResponse {
	token := envdAccessToken(sandbox, meta)
	return sandboxResponse{
		ClientID:           h.clientID,
		EnvdVersion:        h.defaultEnvdVer,
		SandboxID:          sandbox.ID,
		TemplateID:         firstNonEmpty(meta.TemplateID, sandbox.Image),
		Alias:              meta.TemplateAlias,
		Domain:             requestDomain(r),
		EnvdAccessToken:    token,
		TrafficAccessToken: responseTrafficToken(sandbox, meta),
	}
}

// responseTrafficToken is the trafficAccessToken a create or connect hands
// out. The code-interpreter SDKs send only E2B-Traffic-Access-Token on
// their /contexts calls, never X-Access-Token, so a secure sandbox's
// interpreter is unreachable without it. An insecure sandbox whose public
// traffic is off gets one too, as on E2B, which asks for it on that
// sandbox's ports. It is its own value, not the envd token
// (trafficAccessToken in runtime_proxy.go). Other insecure sandboxes get
// none, as on E2B.
func responseTrafficToken(sandbox *models.Sandbox, meta sandboxMeta) *string {
	if !meta.Secure && !privateTraffic(meta) {
		return nil
	}
	token := trafficAccessToken(sandbox)
	if token == "" {
		return nil
	}
	return &token
}

func (h *handlers) toListedSandboxResponse(sandbox *models.Sandbox, meta sandboxMeta) listedSandboxResponse {
	endAt := timeoutEndAt(sandbox, meta)
	return listedSandboxResponse{
		ClientID:     h.clientID,
		CPUCount:     sandboxCPUCount(sandbox),
		DiskSizeMB:   sandbox.DiskGB * 1024,
		EndAt:        endAt.Format(time.RFC3339Nano),
		EnvdVersion:  h.defaultEnvdVer,
		MemoryMB:     sandbox.MemoryMB,
		SandboxID:    sandbox.ID,
		StartedAt:    startedAt(sandbox).Format(time.RFC3339Nano),
		State:        mapSandboxState(sandbox.Status),
		TemplateID:   firstNonEmpty(meta.TemplateID, sandbox.Image),
		Alias:        meta.TemplateAlias,
		Metadata:     cloneStringMap(meta.Metadata),
		VolumeMounts: cloneVolumeMounts(meta.VolumeMounts),
	}
}

func (h *handlers) toSandboxDetailResponse(r *http.Request, sandbox *models.Sandbox, meta sandboxMeta) sandboxDetailResponse {
	endAt := timeoutEndAt(sandbox, meta)
	return sandboxDetailResponse{
		ClientID:            h.clientID,
		CPUCount:            sandboxCPUCount(sandbox),
		DiskSizeMB:          sandbox.DiskGB * 1024,
		EndAt:               endAt.Format(time.RFC3339Nano),
		EnvdVersion:         h.defaultEnvdVer,
		MemoryMB:            sandbox.MemoryMB,
		SandboxID:           sandbox.ID,
		StartedAt:           startedAt(sandbox).Format(time.RFC3339Nano),
		State:               mapSandboxState(sandbox.Status),
		TemplateID:          firstNonEmpty(meta.TemplateID, sandbox.Image),
		Alias:               meta.TemplateAlias,
		AllowInternetAccess: cloneBoolPtr(meta.AllowInternetAccess),
		Domain:              requestDomain(r),
		EnvdAccessToken:     envdAccessToken(sandbox, meta),
		Lifecycle:           lifecyclePayload(meta),
		Metadata:            cloneStringMap(meta.Metadata),
		Network:             networkPayload(meta),
		VolumeMounts:        cloneVolumeMounts(meta.VolumeMounts),
	}
}

func lifecyclePayload(meta sandboxMeta) *sandboxLifecyclePayload {
	if strings.TrimSpace(meta.OnTimeout) == "" {
		return nil
	}
	return &sandboxLifecyclePayload{AutoResume: meta.AutoResume, OnTimeout: meta.OnTimeout}
}

// e2bEgressPolicy maps E2B's egress fields onto the native policy, the same
// way for create and updateNetwork. allow_internet_access false, or denyOut
// ["0.0.0.0/0"] with no allowOut (E2B's "no internet"), is block-all,
// carried by the blanket DROP with no lists. Otherwise both lists pass
// through: allowOut alone is an allowlist (stricter than E2B, D11), denyOut
// alone a deny list, both together allow-wins (D4); allowOut plus denyOut
// ["0.0.0.0/0"] is the portable allowlist spelling. Hostnames in allowOut
// put a container sandbox in gateway mode.
func e2bEgressPolicy(allowOut, denyOut []string, allowInternetAccess *bool) (blockAll bool, allow, deny []string) {
	if allowInternetAccess != nil && !*allowInternetAccess {
		return true, nil, nil
	}
	if len(allowOut) == 0 && len(denyOut) == 1 && denyOut[0] == "0.0.0.0/0" {
		return true, nil, nil
	}
	return false, allowOut, denyOut
}

func networkPayload(meta sandboxMeta) *sandboxNetworkPayload {
	if len(meta.NetworkAllowOut) == 0 && len(meta.NetworkDenyOut) == 0 && meta.AllowPublicTraffic == nil && strings.TrimSpace(meta.MaskRequestHost) == "" {
		return nil
	}
	return &sandboxNetworkPayload{
		AllowOut:           cloneStringSlice(meta.NetworkAllowOut),
		AllowPublicTraffic: cloneBoolPtr(meta.AllowPublicTraffic),
		DenyOut:            cloneStringSlice(meta.NetworkDenyOut),
		MaskRequestHost:    strings.TrimSpace(meta.MaskRequestHost),
	}
}

func lifecyclePtr(timeoutSeconds int, onTimeout string) *models.Lifecycle {
	lifecycle := models.Lifecycle{}
	duration := time.Duration(timeoutSeconds) * time.Second
	if strings.EqualFold(onTimeout, "pause") {
		lifecycle.StopAtAge = duration
	} else {
		lifecycle.DestroyAtAge = duration
	}
	return &lifecycle
}

func lifecycleForTimeout(sandbox *models.Sandbox, onTimeout string, timeoutSeconds int) models.Lifecycle {
	base := models.Lifecycle{}
	if sandbox != nil {
		base = sandbox.Lifecycle
	}
	base.StopAtAge = 0
	base.DestroyAtAge = 0
	duration := time.Duration(timeoutSeconds) * time.Second
	if sandbox != nil && !sandbox.CreatedAt.IsZero() {
		elapsed := time.Since(sandbox.CreatedAt)
		if elapsed > 0 {
			duration += elapsed
		}
	}
	if strings.EqualFold(onTimeout, "pause") {
		base.StopAtAge = duration
	} else {
		base.DestroyAtAge = duration
	}
	return base
}

func timeoutDeadline(sandbox *models.Sandbox, meta sandboxMeta) (time.Time, bool) {
	if sandbox == nil || sandbox.CreatedAt.IsZero() {
		return time.Time{}, false
	}
	switch strings.ToLower(strings.TrimSpace(meta.OnTimeout)) {
	case "pause":
		if sandbox.Lifecycle.StopAtAge > 0 {
			return sandbox.CreatedAt.Add(sandbox.Lifecycle.StopAtAge), true
		}
	case "kill":
		if sandbox.Lifecycle.DestroyAtAge > 0 {
			return sandbox.CreatedAt.Add(sandbox.Lifecycle.DestroyAtAge), true
		}
	}
	if sandbox.Lifecycle.DestroyAtAge > 0 {
		return sandbox.CreatedAt.Add(sandbox.Lifecycle.DestroyAtAge), true
	}
	if sandbox.Lifecycle.StopAtAge > 0 {
		return sandbox.CreatedAt.Add(sandbox.Lifecycle.StopAtAge), true
	}
	return time.Time{}, false
}

func timeoutEndAt(sandbox *models.Sandbox, meta sandboxMeta) time.Time {
	if deadline, ok := timeoutDeadline(sandbox, meta); ok {
		return deadline
	}
	if sandbox != nil && meta.TimeoutSeconds > 0 {
		return sandbox.CreatedAt.Add(time.Duration(meta.TimeoutSeconds) * time.Second)
	}
	if sandbox != nil && !sandbox.CreatedAt.IsZero() {
		return sandbox.CreatedAt
	}
	return time.Now().UTC()
}

func envdAccessToken(sandbox *models.Sandbox, meta sandboxMeta) string {
	if sandbox == nil || !meta.Secure {
		return ""
	}
	return sandbox.ToolboxToken
}

func sandboxCPUCount(sandbox *models.Sandbox) int {
	if sandbox == nil || sandbox.CPU <= 0 {
		return 1
	}
	return int(math.Ceil(sandbox.CPU))
}

func startedAt(sandbox *models.Sandbox) time.Time {
	if sandbox == nil || sandbox.CreatedAt.IsZero() {
		return time.Now().UTC()
	}
	return sandbox.CreatedAt
}

func mapSandboxState(status models.SandboxStatus) string {
	if status == models.SandboxStatusStarted {
		return "running"
	}
	return "paused"
}

func metadataContains(values map[string]string, filter map[string]string) bool {
	for key, value := range filter {
		if values[key] != value {
			return false
		}
	}
	return true
}

func parseMetadataFilter(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parsed, err := url.ParseQuery(raw)
	if err != nil {
		return nil, badRequest("invalid metadata filter")
	}
	result := make(map[string]string, len(parsed))
	for key, values := range parsed {
		if len(values) == 0 {
			result[key] = ""
			continue
		}
		result[key] = values[len(values)-1]
	}
	return result, nil
}

func parseStateFilter(raw string) (map[string]struct{}, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	result := map[string]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		state := strings.ToLower(strings.TrimSpace(part))
		switch state {
		case "running", "paused":
			result[state] = struct{}{}
		default:
			return nil, badRequest(fmt.Sprintf("invalid state %q", part))
		}
	}
	return result, nil
}

func parsePagination(r *http.Request, defaultLimit int) (int, int, error) {
	limit := defaultLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			return 0, 0, badRequest("invalid limit")
		}
		limit = parsed
	}
	offset := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("nextToken")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			return 0, 0, badRequest("invalid nextToken")
		}
		offset = parsed
	}
	return limit, offset, nil
}

func paginateListedSandboxes(items []listedSandboxResponse, offset, limit int) ([]listedSandboxResponse, string) {
	if offset > len(items) {
		offset = len(items)
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	page := items[offset:end]
	if end < len(items) {
		return page, strconv.Itoa(end)
	}
	return page, ""
}

func paginateSnapshots(items []snapshotInfoResponse, offset, limit int) ([]snapshotInfoResponse, string) {
	if offset > len(items) {
		offset = len(items)
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	page := items[offset:end]
	if end < len(items) {
		return page, strconv.Itoa(end)
	}
	return page, ""
}

func stringMap(input map[string]any, field string) (map[string]string, error) {
	if len(input) == 0 {
		return map[string]string{}, nil
	}
	result := make(map[string]string, len(input))
	for key, value := range input {
		stringValue, ok := value.(string)
		if !ok {
			return nil, badRequest(fmt.Sprintf("%s values must be strings", field))
		}
		result[key] = stringValue
	}
	return result, nil
}

// defaultCodeInterpreterImage backs E2B's code-interpreter-v1, the template
// the code-interpreter SDKs ask for by default. It needs only python3 for
// Python contexts; an operator who wants E2B's other languages maps the
// template to an image with node, R and Java (SB_E2B_TEMPLATE_MAP_JSON).
const defaultCodeInterpreterImage = "python:3.12-slim"

func loadTemplateMap(raw string, logger *slog.Logger) map[string]string {
	aliases := map[string]string{"base": "ubuntu:22.04", "code-interpreter-v1": defaultCodeInterpreterImage}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return aliases
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		if logger != nil {
			logger.Warn("invalid SB_E2B_TEMPLATE_MAP_JSON, using defaults", "error", err)
		}
		return aliases
	}
	for key, value := range parsed {
		trimmedKey := strings.TrimSpace(key)
		trimmedValue := strings.TrimSpace(value)
		if trimmedKey != "" && trimmedValue != "" {
			aliases[trimmedKey] = trimmedValue
		}
	}
	if _, ok := aliases["base"]; !ok {
		aliases["base"] = "ubuntu:22.04"
	}
	return aliases
}

func loadClientID(clientID string) string {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return defaultClientID
	}
	return clientID
}

func requestDomain(r *http.Request) *string {
	if r == nil {
		return nil
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return nil
	}
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	return &host
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
