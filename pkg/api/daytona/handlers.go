package daytona

import (
	"context"
	"encoding/json"
	"errors"
	"math"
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
	"github.com/aerol-ai/microvm/pkg/api/facadeutil"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
)

type handlers struct {
	deps       Deps
	httpClient *http.Client
}

func newHandlers(d Deps) *handlers {
	return &handlers{
		deps:       d,
		httpClient: &http.Client{},
	}
}

func (h *handlers) createSandbox(w http.ResponseWriter, r *http.Request) {
	var req createSandboxRequest
	// Buffer the body: clustercreate may forward this request to the
	// placement target, which re-reads the original Daytona wire body (B2).
	if _, err := apihttp.DecodeAndBufferJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// A keyed create replays only the request it was made with: digest the
	// Daytona request as the client sent it. A forward re-sends this same
	// wire body, so the target node digests it the same way.
	idempotencyKey := strings.TrimSpace(r.Header.Get(clustercreate.HeaderIdempotencyKey))
	var requestDigests []string
	if idempotencyKey != "" {
		r = r.WithContext(service.WithIdempotencyKey(r.Context(), idempotencyKey))
		canonical, err := json.Marshal(req)
		if err == nil {
			requestDigests, err = h.deps.Service.CreateRequestDigests("daytona", canonical)
		}
		if err != nil {
			apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
			return
		}
	}

	placementReq, err := h.clusterPlacementRequest(r.Context(), req)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	// An Idempotency-Key header makes the create retry-stable. On the cluster
	// path the derived id is the reservation id, so a retry routes to the
	// existing placement; on the single-node / local-image path it is the
	// CreateOptions.SandboxID below, so CreateSandboxWithID replays the
	// existing sandbox. Empty leaves both to mint a fresh id (the default).
	preferredID := clustercreate.DeterministicSandboxID(h.deps.Service, service.OwnerRefForCreate(r.Context()), r.Header.Get(clustercreate.HeaderIdempotencyKey))
	decision, ok := clustercreate.Prepare(w, r, h.deps.Service, placementReq, apihttp.WriteErrorCode, clustercreate.PrepareOptions{PreferredSandboxID: preferredID, Logger: h.deps.Logger})
	if !ok {
		return
	}

	// One create of a sandbox id runs on this node at a time, through the
	// facade's own steps too: the translate (which may cancel the
	// reservation), the create, and the state row whose failure rolls the
	// sandbox back. A keyed retry arriving meanwhile waits here for all of
	// them, then replays the sandbox (or creates afresh after a failure),
	// instead of rolling back a sandbox that is not its own. The service
	// create inside joins this lease.
	ctx := r.Context()
	if id := firstNonEmpty(decision.ReservationID, preferredID); id != "" {
		var release func()
		ctx, release, err = h.deps.Service.BeginSandboxCreate(ctx, id, requestDigests)
		if err != nil {
			apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
			return
		}
		defer release()
	}

	serviceReq, freshlyBuiltImage, err := h.translateCreateSandboxRequest(ctx, req)
	if err != nil {
		clustercreate.CancelReservationBestEffort(context.Background(), h.deps.Service, h.deps.Logger, decision.ReservationID)
		// Build failures map like every surface's (service.BuildImage):
		// 504/502 for the daemon's, 400 for the caller's.
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}

	serviceReq.CreateRequestDigests = requestDigests
	response, err := clustercreate.CreateOnSelectedNode(ctx, h.deps.Service, h.deps.Logger, serviceReq, decision.ReservationID, clustercreate.CreateOptions{PromoteWithSpec: true, SandboxID: preferredID})
	if err != nil {
		// A build this request made is now orphaned: no sandbox row
		// references it. Hand it back so a storm of failed creates does not
		// fill the image store.
		if freshlyBuiltImage != "" {
			h.deps.Service.DiscardBuiltImage(r.Context(), freshlyBuiltImage)
		}
		// Native uniqueness constraint on sandboxes.name surfaces as
		// ErrSandboxNameConflict — translate to Daytona's wire-shape
		// 409 message before falling through to the generic mapper.
		if errors.Is(err, store.ErrSandboxNameConflict) {
			apihttp.WriteError(w, http.StatusConflict, errNameConflict.Error())
			return
		}
		// Service-side createSandbox timeout fires as DeadlineExceeded;
		// map it to 504 consistent with the v1 and image-build handlers.
		// A guest agent that did not answer in its node's handshake time
		// gets its own answer, a 500 that names the setting to raise
		// (apihttp.Classify), not this 504 and its fixed words.
		if errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, models.ErrGuestAgentTimeout) {
			apihttp.WriteError(w, http.StatusGatewayTimeout, "sandbox create exceeded timeout")
			return
		}
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}

	meta := sandboxMetaFromNative(&response.Sandbox, compatBlob{
		Snapshot:            strings.TrimSpace(valueOrEmpty(req.Snapshot)),
		Target:              trimmedString(req.Target),
		NetworkAllowList:    strings.TrimSpace(valueOrEmpty(req.NetworkAllowList)),
		AutoArchiveInterval: float32(int32Value(req.AutoArchiveInterval, 0)),
	})
	if err := h.persistSandboxMeta(ctx, response.ID, meta); err != nil {
		// A replay's sandbox is the earlier create's, whose state row is in
		// place: answer the error, never destroy it.
		if !response.Replayed {
			clustercreate.RollbackLocalCreate(context.Background(), h.deps.Service, h.deps.Logger, response.ID)
		}
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}

	// 200, as Daytona answers (its OpenAPI spec: createSandbox "200"). The
	// Daytona Python SDK reads a body only from the status its spec names,
	// so a 201 left every Python create with no sandbox.
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, &response.Sandbox, meta))
}

func (h *handlers) clusterPlacementRequest(ctx context.Context, req createSandboxRequest) (models.CreateSandboxRequest, error) {
	if req.NetworkAllowList != nil && strings.TrimSpace(*req.NetworkAllowList) != "" {
		return models.CreateSandboxRequest{}, errors.New("networkAllowList is not supported by the Daytona facade")
	}
	if req.Gpu != nil && *req.Gpu > 0 {
		return models.CreateSandboxRequest{}, errors.New("gpu allocation is not supported by the Daytona facade")
	}
	// Volumes are resolved + gated on the real create path
	// (translateCreateSandboxRequest + the service); placement doesn't need the
	// mount set, so we let volume-bearing requests through here.
	image := "daytona-create"
	var distribution models.ImageDistributionMetadata
	if snapshotName := strings.TrimSpace(valueOrEmpty(req.Snapshot)); snapshotName != "" {
		image = snapshotName
		if h.deps.Service != nil {
			if resolved, err := h.deps.Service.GetSnapshot(ctx, snapshotName); err == nil && resolved != nil {
				if resolvedImage := strings.TrimSpace(resolved.Image); resolvedImage != "" {
					image = resolvedImage
				}
				distribution = resolved.ImageDistribution()
			}
		}
	}
	out := models.CreateSandboxRequest{
		Image:              "daytona-create",
		CPU:                float64(int32Value(req.Cpu, 0)),
		MemoryMB:           int(int32Value(req.Memory, 0)) * 1024,
		DiskGB:             int(int32Value(req.Disk, 0)),
		Name:               trimmedString(req.Name),
		Tags:               cloneStringMap(mapValue(req.Labels)),
		NetworkBlockAll:    boolValue(req.NetworkBlockAll),
		AllowPublicTraffic: daytonaPublicFlag(req.Public),
	}
	out.Image = image
	if !distribution.IsZero() {
		out.ApplyImageDistribution(distribution)
	}
	// Placement must know the runtime: without this a WASM sandbox is scored
	// as docker and can land on a node with no WASM support (B4). The create
	// path translates the request fully (translateCreateSandboxRequest); here
	// we need only the runtime, so run the same WASM detection and carry its
	// runtime/module ref onto the placement request.
	catalogueID := strings.TrimSpace(valueOrEmpty(req.Snapshot))
	if catalogueID == "" {
		catalogueID = strings.TrimSpace(valueOrEmpty(req.Name))
	}
	var wasmGetter facadeutil.WasmModuleGetter
	if h.deps.Service != nil {
		wasmGetter = h.deps.Service
	}
	if wasmReq, ok, err := facadeutil.TranslateWasmCreate(ctx, wasmGetter, catalogueID, mapValue(req.Labels)); err != nil {
		return models.CreateSandboxRequest{}, err
	} else if ok {
		out.Runtime = wasmReq.Runtime
		out.ModuleRef = wasmReq.ModuleRef
		out.Image = wasmReq.Image
	}
	return out, nil
}

func (h *handlers) listSnapshots(w http.ResponseWriter, r *http.Request) {
	filters, page, limit, err := parseSnapshotListFilters(r)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	// A list that walks the cluster takes one of this node's list slots, or
	// is answered 503 + Retry-After at once when they are all taken.
	release, err := clusterlist.Admit(h.deps.ListGate, h.deps.Service.Cluster(), r)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	defer release()
	// Page the caller's catalogue in the store instead of loading every
	// tenant's rows and filtering in Go (D9), on every node that holds some
	// of it (allSnapshots). Daytona's name filter, arbitrary sort and
	// page-number pagination then run over just this owner's rows.
	snapshots, cov, inCluster, err := h.allSnapshots(r)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if inCluster {
		clusterlist.WriteCoverageHeaders(w, cov, "")
		if !cov.PlacementViewReady {
			// As the sandbox list does: a replica still catching up could
			// leave snapshots out, and a short list must never look whole.
			w.Header().Set("Retry-After", "1")
			apihttp.WriteError(w, http.StatusServiceUnavailable, "snapshot index is not ready")
			return
		}
	}

	items := h.filteredSnapshots(r, snapshots, filters)
	total := len(items)
	start := int((page - 1) * limit)
	if start > total {
		start = total
	}
	end := start + int(limit)
	if end > total {
		end = total
	}
	totalPages := float32(0)
	if total > 0 {
		totalPages = float32((total + int(limit) - 1) / int(limit))
	}

	apihttp.WriteJSON(w, http.StatusOK, paginatedSnapshotsResponse{
		Items:      items[start:end],
		Total:      float32(total),
		Page:       page,
		TotalPages: totalPages,
	})
}

func (h *handlers) getSnapshot(w http.ResponseWriter, r *http.Request) {
	snapshot, err := h.deps.Service.GetSnapshot(r.Context(), r.PathValue("id"))
	if err != nil {
		h.writeSnapshotError(w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, h.toSnapshotResponse(r, snapshot))
}

func (h *handlers) deleteSnapshot(w http.ResponseWriter, r *http.Request) {
	if err := h.deps.Service.DeleteSnapshot(r.Context(), r.PathValue("id")); err != nil {
		h.writeSnapshotError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// createSnapshotFromImage handles POST /daytona/snapshots — the Daytona SDK's
// snapshot.create({ name, imageName | buildInfo, resources, regionId }) call.
//
// Two image-resolution paths:
//
//  1. imageName: caller hands us a pre-built registry reference. We register
//     the snapshot row pointing at that reference and trust the runtime's
//     docker pull at sandbox-create time to fail loudly if the image
//     doesn't exist.
//  2. buildInfo: caller hands us a Dockerfile (and optionally contextHashes,
//     which today require operator-side object-store wiring — gated by
//     SB_IMAGE_BUILD_CONTEXT_ENABLED). The same resolveBuildInfo used by the
//     create-sandbox path produces a local image tag we then register.
//
// The SDK polls the snapshot until state hits a terminal value; we return
// state=active synchronously, so its poll loop exits on the first read.
func (h *handlers) createSnapshotFromImage(w http.ResponseWriter, r *http.Request) {
	var req createSnapshotRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "name is required")
		return
	}

	imageName := strings.TrimSpace(valueOrEmpty(req.ImageName))
	hasBuildInfo := req.BuildInfo != nil && strings.TrimSpace(valueOrEmpty(req.BuildInfo.DockerfileContent)) != ""
	if imageName == "" && !hasBuildInfo {
		apihttp.WriteError(w, http.StatusBadRequest, "imageName or buildInfo.dockerfileContent is required")
		return
	}
	if imageName != "" && hasBuildInfo {
		apihttp.WriteError(w, http.StatusBadRequest, "imageName and buildInfo are mutually exclusive")
		return
	}

	snapshot := &models.SandboxSnapshot{
		Name:       req.Name,
		Image:      imageName,
		Entrypoint: append([]string{}, req.Entrypoint...),
		RegionID:   strings.TrimSpace(valueOrEmpty(req.RegionID)),
		CPU:        float64(float32Value(req.CPU)),
		GPU:        float64(float32Value(req.GPU)),
		MemoryMB:   int(float32Value(req.Memory)) * 1024,
		DiskGB:     int(float32Value(req.Disk)),
	}
	var registered *models.SandboxSnapshot
	var err error
	if hasBuildInfo {
		registered, err = h.deps.Service.RegisterSnapshotFromDockerfile(r.Context(), snapshot, service.BuildImageRequest{
			Dockerfile:    valueOrEmpty(req.BuildInfo.DockerfileContent),
			ContextHashes: req.BuildInfo.ContextHashes,
		})
	} else {
		registered, err = h.deps.Service.RegisterSnapshot(r.Context(), snapshot)
	}
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}

	// 200, as Daytona answers (createSnapshot "200"); see the sandbox create.
	apihttp.WriteJSON(w, http.StatusOK, h.toSnapshotResponse(r, registered))
}

// listFacadeClusterItems merges local facade list items with peer facade lists
// so remote owner nodes contribute their own compat metadata (not the ingress
// node's empty local map).
//
// In cluster mode this is a placement-cursor API: page_token/limit select the
// placement page; native Daytona page/limit must not re-slice the merge. Callers
// must 503 when viewReady is false (matches /v1/sandboxes).
func (h *handlers) listFacadeClusterItems(r *http.Request, local []sandboxResponse) ([]sandboxResponse, clusterlist.Coverage, string, bool) {
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	return clusterlist.FacadeListPage(r, c, local, func(it sandboxResponse) string { return it.ID }, clusterlist.FacadeListOptions{
		Path:       PathPrefix + "/sandbox",
		AuthHeader: r.Header.Get("Authorization"),
		Warn: func(msg, peer string, peerErr error) {
			if h.deps.Logger != nil {
				h.deps.Logger.Warn(msg, "peer", peer, "error", peerErr)
			}
		},
	})
}

func clusterListMode(svc *service.Service, r *http.Request) bool {
	if svc == nil {
		return false
	}
	return clusterlist.ListMode(svc.Cluster(), r)
}

func (h *handlers) listSandboxes(w http.ResponseWriter, r *http.Request) {
	filters, err := parseListFilters(r)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	// SDKs from 0.180 read a cursor page, older clients the bare array
	// (list_cursor.go).
	cursorList := wantsCursorList(r)
	var page cursorListPage
	if cursorList {
		if page, err = parseCursorListPage(r); err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if h.deps.Service == nil {
		if cursorList {
			apihttp.WriteJSON(w, http.StatusOK, cursorSandboxPage(nil, page))
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, []sandboxResponse{})
		return
	}
	release, err := clusterlist.Admit(h.deps.ListGate, h.deps.Service.Cluster(), r)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	defer release()
	sandboxes, err := h.deps.Service.ListSandboxes(r.Context(), nil)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	metadata, err := h.listSandboxMeta(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	localItems := h.filteredSandboxes(r, sandboxes, metadata, filters)

	// The unpaginated Daytona list returns every sandbox the caller owns: an
	// older client reads a bare array with no cursor field, so a next-page
	// token in a response header is invisible to it, and a cursor page is
	// cut from the same whole list. In a cluster the merge is
	// placement-paged, so walk all pages and concatenate instead of returning
	// only the first page (~100) and stranding the rest (B10). Single node
	// returns its one page (all local rows) in a single iteration.
	gatherReq := r
	if cursorList {
		// A cursor page's limit and cursor shape the reply only. Left in,
		// the placement walk would read limit as its own page size: a
		// limit of 1 would take one placement per page and stop at
		// maxUnpaginatedListPages sandboxes.
		gatherReq = withoutQueryKeys(r, "limit", "cursor")
	}
	items, cov, ok := gatherAllClusterPages(gatherReq, localItems, func(it sandboxResponse) string { return it.ID }, h.listFacadeClusterItems)
	if !ok {
		w.Header().Set("Retry-After", "1")
		clusterlist.WriteCoverageHeaders(w, cov, "")
		apihttp.WriteError(w, http.StatusServiceUnavailable, "placement view is not ready")
		return
	}
	// The whole list was gathered, so there is no next-page token to surface;
	// coverage headers still report any owner node that did not answer.
	clusterlist.WriteCoverageHeaders(w, cov, "")
	if cursorList {
		apihttp.WriteJSON(w, http.StatusOK, cursorSandboxPage(items, page))
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, items)
}

// maxUnpaginatedListPages bounds the placement-page walk the unpaginated list
// does, so a cursor bug can never spin forever. At the default page size this is
// far more than any one owner holds.
const maxUnpaginatedListPages = 1000

// gatherAllClusterPages walks every placement page and concatenates the results,
// deduped by id — the unpaginated list returns all the owner's sandboxes (B10).
// fetch returns one page for a request carrying its page_token; ok == false when
// a page's placement view is not ready (the caller should 503).
func gatherAllClusterPages[T any](r *http.Request, local []T, idFn func(T) string, fetch func(*http.Request, []T) ([]T, clusterlist.Coverage, string, bool)) ([]T, clusterlist.Coverage, bool) {
	items := make([]T, 0, len(local))
	seen := make(map[string]struct{})
	var lastCov clusterlist.Coverage
	pageReq := r
	for i := 0; i < maxUnpaginatedListPages; i++ {
		page, cov, next, viewReady := fetch(pageReq, local)
		if !viewReady {
			return nil, cov, false
		}
		lastCov = cov
		for _, it := range page {
			if id := idFn(it); id != "" {
				if _, dup := seen[id]; dup {
					continue
				}
				seen[id] = struct{}{}
			}
			items = append(items, it)
		}
		if next == "" {
			break
		}
		pageReq = withPageToken(r, next)
	}
	return items, lastCov, true
}

// withPageToken returns a shallow clone of r with the cluster page_token query
// set, so the unpaginated list can walk successive placement pages without
// mutating the caller's request.
func withPageToken(r *http.Request, token string) *http.Request {
	clone := r.Clone(r.Context())
	q := clone.URL.Query()
	q.Set("page_token", token)
	clone.URL.RawQuery = q.Encode()
	return clone
}

// withoutQueryKeys returns a shallow clone of r without the given query
// keys, leaving the caller's request untouched.
func withoutQueryKeys(r *http.Request, keys ...string) *http.Request {
	clone := r.Clone(r.Context())
	q := clone.URL.Query()
	for _, key := range keys {
		q.Del(key)
	}
	clone.URL.RawQuery = q.Encode()
	return clone
}

func (h *handlers) listSandboxesPaginated(w http.ResponseWriter, r *http.Request) {
	filters, err := parseListFilters(r)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.deps.Service == nil {
		apihttp.WriteJSON(w, http.StatusOK, paginatedSandboxesResponse{})
		return
	}
	release, err := clusterlist.Admit(h.deps.ListGate, h.deps.Service.Cluster(), r)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	defer release()
	sandboxes, err := h.deps.Service.ListSandboxes(r.Context(), nil)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	metadata, err := h.listSandboxMeta(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}

	page, err := parsePositiveFloatQuery(r, "page", 1)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	limit, err := parsePositiveFloatQuery(r, "limit", 100)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	inCluster := clusterListMode(h.deps.Service, r)
	if inCluster {
		// Cluster mode is placement-cursor based. Accept pageToken as alias for
		// page_token. Native page>1 without a cursor would slice one placement
		// page into empty results while more pages remain — reject that footgun.
		pageToken := strings.TrimSpace(r.URL.Query().Get("page_token"))
		if pageToken == "" {
			pageToken = strings.TrimSpace(r.URL.Query().Get("pageToken"))
		}
		if page > 1 && pageToken == "" {
			apihttp.WriteError(w, http.StatusBadRequest, "cluster list requires pageToken/page_token for page>1; use nextPageToken or X-Cluster-List-Next-Page-Token")
			return
		}
	}

	localItems := h.filteredSandboxes(r, sandboxes, metadata, filters)
	items, cov, next, viewReady := h.listFacadeClusterItems(r, localItems)
	if !viewReady {
		w.Header().Set("Retry-After", "1")
		clusterlist.WriteCoverageHeaders(w, cov, "")
		apihttp.WriteError(w, http.StatusServiceUnavailable, "placement view is not ready")
		return
	}
	clusterlist.WriteCoverageHeaders(w, cov, next)

	if inCluster {
		// Return the full placement-page hydration; do not re-slice with
		// native page/limit. Next cursor is nextPageToken (+ coverage header).
		// totalPages is unknown in cluster mode (-1).
		apihttp.WriteJSON(w, http.StatusOK, paginatedSandboxesResponse{
			Items:         items,
			Total:         float32(len(items)),
			Page:          1,
			TotalPages:    -1,
			NextPageToken: next,
		})
		return
	}

	total := len(items)
	start := int((page - 1) * limit)
	if start > total {
		start = total
	}
	end := start + int(limit)
	if end > total {
		end = total
	}
	totalPages := float32(0)
	if total > 0 {
		totalPages = float32((total + int(limit) - 1) / int(limit))
	}

	apihttp.WriteJSON(w, http.StatusOK, paginatedSandboxesResponse{
		Items:      items[start:end],
		Total:      float32(total),
		Page:       page,
		TotalPages: totalPages,
	})
}

func (h *handlers) getSandbox(w http.ResponseWriter, r *http.Request) {
	sandbox, _, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// D9 opt-in, mirroring /v1: env is omitted by default and returned only on
	// an explicit request, which internal/service audits. Without this the
	// facade could never return env at all — resolveSandbox goes through the
	// no-options Get — so a Daytona client had no way to read it back.
	if err := h.hydrateEnvIfRequested(r, sandbox); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, sandbox, meta))
}

func (h *handlers) destroySandbox(w http.ResponseWriter, r *http.Request) {
	sandbox, sandboxID, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if errors.Is(err, store.ErrNotFound) {
		h.destroyAbandonedSandbox(w, r)
		return
	}
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if err := h.deps.Service.DestroySandbox(r.Context(), sandboxID); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	snapshot := *sandbox
	snapshot.Status = models.SandboxStatusDestroyed
	now := time.Now().UTC()
	snapshot.UpdatedAt = now
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, &snapshot, meta))
}

// destroyAbandonedSandbox is the DELETE of a sandbox with no row here. On a
// server that is how a sandbox left on a node an operator deleted arrives
// (the router sends its delete to a server, clusterDestroyForwardWrap): the
// service deletes the placement and returns the sandbox as the cluster still
// knows it, and the answer is the same Sandbox body as above, which the
// Daytona SDKs parse. Any other sandbox with no row is not found, as before,
// and so is another tenant's.
func (h *handlers) destroyAbandonedSandbox(w http.ResponseWriter, r *http.Request) {
	ref := strings.TrimSpace(r.PathValue("idOrName"))
	sandbox, state, err := h.deps.Service.DestroyAbandonedSandbox(r.Context(), ref, true, models.FacadeDaytona)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if sandbox.ID != ref {
		// Named by its name: the call's api record must carry the id.
		auditlog.NoteSandbox(r.Context(), sandbox.ID)
	}
	meta, err := sandboxMetaFromState(state, sandbox)
	if err != nil {
		// The sandbox is deleted; a facade state that does not decode
		// costs only its own fields in the answer.
		meta = defaultSandboxMeta(sandbox)
	}
	sandbox.UpdatedAt = time.Now().UTC()
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, sandbox, meta))
}

func (h *handlers) startSandbox(w http.ResponseWriter, r *http.Request) {
	_, sandboxID, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	sandbox, err := h.deps.Service.StartSandbox(r.Context(), sandboxID)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, sandbox, meta))
}

func (h *handlers) stopSandbox(w http.ResponseWriter, r *http.Request) {
	_, sandboxID, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	sandbox, err := h.deps.Service.StopSandbox(r.Context(), sandboxID)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, sandbox, meta))
}

func (h *handlers) createSnapshot(w http.ResponseWriter, r *http.Request) {
	var req createSandboxSnapshotRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	sandbox, sandboxID, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}

	if _, err := h.deps.Service.CreateSnapshot(r.Context(), sandboxID, models.CreateSandboxSnapshotRequest{Name: req.Name}); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}

	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, sandbox, meta))
}

func (h *handlers) resizeSandbox(w http.ResponseWriter, r *http.Request) {
	_, sandboxID, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}

	var req resizeSandboxRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	sandbox, err := h.deps.Service.ResizeSandbox(r.Context(), sandboxID, models.ResizeSandboxRequest{
		CPU:      float64(int32Value(req.Cpu, 0)),
		MemoryMB: int(int32Value(req.Memory, 0)) * 1024,
		DiskGB:   int(int32Value(req.Disk, 0)),
	})
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, sandbox, meta))
}

func (h *handlers) toolboxProxyURL(w http.ResponseWriter, r *http.Request) {
	_, _, err := h.resolveSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, toolboxProxyURLResponse{URL: h.toolboxProxyBaseURL(r)})
}

func (h *handlers) previewURL(w http.ResponseWriter, r *http.Request) {
	_, sandboxID, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	port, err := strconv.Atoi(r.PathValue("port"))
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid port")
		return
	}
	preview, err := h.deps.Service.ExposePort(r.Context(), sandboxID, port, models.ExposedPortProtocolHTTP)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, portPreviewURLResponse{
		SandboxID: sandboxID,
		URL:       preview.PublicURL,
		Token:     "",
	})
}

func (h *handlers) replaceLabels(w http.ResponseWriter, r *http.Request) {
	_, sandboxID, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	var req sandboxLabelsResponse
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// Labels are stored natively on sandboxes.tags_json — no compat-state
	// write is needed for this endpoint. The compat blob never carried
	// label data after the consolidation; only echo-back fields remain.
	if err := h.deps.Service.UpdateTags(r.Context(), sandboxID, cloneStringMap(req.Labels)); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, sandboxLabelsResponse{Labels: cloneStringMap(req.Labels)})
}

func (h *handlers) setAutoStopInterval(w http.ResponseWriter, r *http.Request) {
	h.updateIdleLifecycle(w, r, true)
}

func (h *handlers) setAutoDeleteInterval(w http.ResponseWriter, r *http.Request) {
	h.updateIdleLifecycle(w, r, false)
}

func (h *handlers) setAutoArchiveInterval(w http.ResponseWriter, r *http.Request) {
	sandbox, sandboxID, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	interval, err := parseFloat32Path(r, "interval")
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid interval")
		return
	}
	intervalPtr, err := intervalMetadataPtr(interval)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	meta, err := h.loadSandboxMeta(r.Context(), sandbox)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	meta.AutoArchiveInterval = intervalPtr
	if err := h.persistSandboxMeta(r.Context(), sandboxID, meta); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, sandbox, meta))
}

func (h *handlers) updateIdleLifecycle(w http.ResponseWriter, r *http.Request, stop bool) {
	_, sandboxID, err := h.resolveSandbox(r.Context(), r.PathValue("idOrName"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	interval, err := parseFloat32Path(r, "interval")
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid interval")
		return
	}
	intervalPtr, err := intervalMetadataPtr(interval)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Patch only the idle timer this route owns, reading the current Lifecycle
	// under the sandbox lock so a concurrent E2B timeout change (which rewrites
	// StopAtAge/DestroyAtAge) can't clobber it, and vice versa (D7).
	updated, _, err := h.deps.Service.ApplyLifecyclePatch(r.Context(), sandboxID, func(sb *models.Sandbox) (models.Lifecycle, bool, error) {
		lifecycle := sb.Lifecycle
		if stop {
			if intervalPtr == nil {
				lifecycle.StopIfIdleFor = 0
			} else {
				lifecycle.StopIfIdleFor = durationFromMinutes(interval)
			}
		} else {
			if intervalPtr == nil {
				lifecycle.DestroyIfIdleFor = 0
			} else {
				lifecycle.DestroyIfIdleFor = durationFromMinutes(interval)
			}
		}
		return lifecycle, true, nil
	})
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// Auto-stop / auto-delete intervals are derived from Lifecycle on
	// read, so the UpdateLifecycle call above is the only persistence
	// step. Load meta against the updated sandbox so the response
	// reflects the new interval.
	meta, err := h.loadSandboxMeta(r.Context(), updated)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, h.toSandboxResponse(r, updated, meta))
}

// hydrateEnvIfRequested re-reads the sandbox with IncludeEnv when the caller
// passed ?include_env=true, and copies the env onto the sandbox the handler
// already holds. A no-op otherwise, so the default response carries no env and
// emits no audit event.
//
// Accepts the same spellings as /v1's parseIncludeEnv (true|1|yes,
// case-insensitive) so the two surfaces cannot drift apart.
func (h *handlers) hydrateEnvIfRequested(r *http.Request, sandbox *models.Sandbox) error {
	if sandbox == nil || !includeEnvRequested(r) || h.deps.Service == nil {
		return nil
	}
	withEnv, err := h.deps.Service.GetSandboxWithOptions(r.Context(), sandbox.ID, service.GetSandboxOptions{
		IncludeEnv:    true,
		CorrelationID: r.Header.Get("X-Correlation-Id"),
	})
	if err != nil {
		return err
	}
	sandbox.Env = withEnv.Env
	return nil
}

// includeEnvRequested is the parse the route's permission classifier uses
// (apihttp.ReadOrSecrets), so any spelling that returns env needed
// sandbox.secrets to get here.
func includeEnvRequested(r *http.Request) bool {
	return apihttp.IncludeEnvRequested(r)
}

func (h *handlers) resolveSandbox(ctx context.Context, idOrName string) (*models.Sandbox, string, error) {
	trimmed := strings.TrimSpace(idOrName)
	sandbox, err := h.deps.Service.GetSandbox(ctx, trimmed)
	if err == nil {
		return sandbox, sandbox.ID, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, "", err
	}
	resolved, err := h.deps.Service.ResolveSandboxIDByName(ctx, trimmed)
	if errors.Is(err, store.ErrNotFound) {
		return nil, "", err
	}
	if err != nil {
		return nil, "", err
	}
	sandbox, err = h.deps.Service.GetSandbox(ctx, resolved)
	if err != nil {
		return nil, "", err
	}
	// The path named the sandbox by its name: the call's api record must
	// carry the id, or the sandbox's own audit history would not find it.
	auditlog.NoteSandbox(ctx, sandbox.ID)
	return sandbox, sandbox.ID, nil
}

func (h *handlers) filteredSandboxes(r *http.Request, sandboxes []*models.Sandbox, metadata map[string]compatBlob, filters listFilters) []sandboxResponse {
	items := make([]sandboxResponse, 0, len(sandboxes))
	for _, sandbox := range sandboxes {
		if sandbox == nil {
			continue
		}
		if filters.IDs != nil {
			if _, ok := filters.IDs[sandbox.ID]; !ok {
				continue
			}
		}
		meta := sandboxMetaFromNative(sandbox, metadata[sandbox.ID])
		item := h.toSandboxResponse(r, sandbox, meta)
		if filters.ID != "" && !strings.Contains(item.ID, filters.ID) {
			continue
		}
		if filters.Name != "" && !strings.Contains(strings.ToLower(item.Name), strings.ToLower(filters.Name)) {
			continue
		}
		if len(filters.Labels) > 0 && !labelsMatch(item.Labels, filters.Labels) {
			continue
		}
		if len(filters.States) > 0 {
			state := ""
			if item.State != nil {
				state = *item.State
			}
			if _, ok := filters.States[state]; !ok {
				continue
			}
		}
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool {
		left := ""
		right := ""
		if items[i].CreatedAt != nil {
			left = *items[i].CreatedAt
		}
		if items[j].CreatedAt != nil {
			right = *items[j].CreatedAt
		}
		return left > right
	})
	return items
}

func (h *handlers) filteredSnapshots(r *http.Request, snapshots []*models.SandboxSnapshot, filters snapshotListFilters) []snapshotResponse {
	items := make([]snapshotResponse, 0, len(snapshots))
	for _, snapshot := range snapshots {
		if snapshot == nil {
			continue
		}
		item := h.toSnapshotResponse(r, snapshot)
		if filters.Name != "" && !strings.Contains(strings.ToLower(item.Name), strings.ToLower(filters.Name)) {
			continue
		}
		items = append(items, item)
	}

	sort.SliceStable(items, func(i, j int) bool {
		left, right := snapshotSortKey(items[i], filters.Sort), snapshotSortKey(items[j], filters.Sort)
		if left == right {
			if filters.Order == "asc" {
				return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
			}
			return strings.ToLower(items[i].Name) > strings.ToLower(items[j].Name)
		}
		if filters.Order == "asc" {
			return left < right
		}
		return left > right
	})
	return items
}

func (h *handlers) persistSandboxMeta(ctx context.Context, sandboxID string, meta sandboxMeta) error {
	stateJSON, err := sandboxMetaToState(meta)
	if err != nil {
		return err
	}
	return h.deps.Service.UpsertCompatState(ctx, sandboxID, models.FacadeDaytona, stateJSON)
}

func (h *handlers) loadSandboxMeta(ctx context.Context, sandbox *models.Sandbox) (sandboxMeta, error) {
	if sandbox == nil {
		return sandboxMeta{Labels: map[string]string{}}, nil
	}
	stored, err := h.deps.Service.GetCompatState(ctx, sandbox.ID, models.FacadeDaytona)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return defaultSandboxMeta(sandbox), nil
		}
		return sandboxMeta{}, err
	}
	return sandboxMetaFromState(stored, sandbox)
}

// listSandboxMeta returns a sandbox-id keyed map of the persisted compat
// blobs for the Daytona facade. Sandboxes with no compat row are absent
// from the map; their native fields still shape the response via the
// zero-valued blob the map default returns at lookup time.
func (h *handlers) listSandboxMeta(ctx context.Context) (map[string]compatBlob, error) {
	stored, err := h.deps.Service.ListCompatState(ctx, models.FacadeDaytona)
	if err != nil {
		return nil, err
	}
	items := make(map[string]compatBlob, len(stored))
	for sandboxID, state := range stored {
		var blob compatBlob
		if strings.TrimSpace(state.StateJSON) != "" {
			if err := json.Unmarshal([]byte(state.StateJSON), &blob); err != nil {
				return nil, err
			}
		}
		items[sandboxID] = blob
	}
	return items, nil
}

func labelsMatch(labels map[string]string, wanted map[string]string) bool {
	for key, value := range wanted {
		if labels[key] != value {
			return false
		}
	}
	return true
}

func parseListFilters(r *http.Request) (listFilters, error) {
	peerIDs, err := clusterlist.PeerWantIDs(r)
	if err != nil {
		return listFilters{}, err
	}
	filters := listFilters{
		ID:   strings.TrimSpace(r.URL.Query().Get("id")),
		IDs:  peerIDs,
		Name: strings.TrimSpace(r.URL.Query().Get("name")),
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("labels")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &filters.Labels); err != nil {
			return listFilters{}, errors.New("labels must be a JSON object")
		}
	}
	if states := r.URL.Query()["states"]; len(states) > 0 {
		filters.States = make(map[string]struct{}, len(states))
		for _, state := range states {
			trimmed := strings.TrimSpace(state)
			if trimmed != "" {
				filters.States[trimmed] = struct{}{}
			}
		}
	}
	return filters, nil
}

func parseSnapshotListFilters(r *http.Request) (snapshotListFilters, float32, float32, error) {
	page, err := parsePositiveFloatQuery(r, "page", 1)
	if err != nil {
		return snapshotListFilters{}, 0, 0, err
	}
	limit, err := parsePositiveFloatQuery(r, "limit", 100)
	if err != nil {
		return snapshotListFilters{}, 0, 0, err
	}
	if limit > 200 {
		return snapshotListFilters{}, 0, 0, errors.New("limit must be less than or equal to 200")
	}

	filters := snapshotListFilters{
		Name:  strings.TrimSpace(r.URL.Query().Get("name")),
		Sort:  strings.TrimSpace(r.URL.Query().Get("sort")),
		Order: strings.TrimSpace(r.URL.Query().Get("order")),
	}
	if filters.Sort == "" {
		filters.Sort = "lastUsedAt"
	}
	switch filters.Sort {
	case "name", "state", "lastUsedAt", "createdAt":
	default:
		return snapshotListFilters{}, 0, 0, errors.New("sort must be one of: name, state, lastUsedAt, createdAt")
	}
	if filters.Order == "" {
		filters.Order = "desc"
	}
	if filters.Order != "asc" && filters.Order != "desc" {
		return snapshotListFilters{}, 0, 0, errors.New("order must be one of: asc, desc")
	}
	return filters, page, limit, nil
}

// wholeUnits rounds a sandbox's CPU or memory (in GB) up to a whole number.
// Daytona only has whole CPUs and GB, and its Python SDK refuses anything
// else (the fields are StrictInt). A WASM sandbox's 256 MB (0.25 GB) or a
// container's half CPU made every sandbox call from that SDK fail. Up, not
// down, so the answer never says a sandbox has less than it has.
func wholeUnits(v float64) float32 { return float32(math.Ceil(v)) }

func (h *handlers) toSandboxResponse(r *http.Request, sandbox *models.Sandbox, meta sandboxMeta) sandboxResponse {
	name := firstNonEmpty(meta.Name, sandbox.ID)
	user := firstNonEmpty(meta.User, sandbox.OSUser)
	labels := cloneStringMap(meta.Labels)
	state := stringPtr(mapSandboxState(sandbox.Status))
	var errorReason *string
	if strings.TrimSpace(sandbox.LastError) != "" {
		errorReason = stringPtr(strings.TrimSpace(sandbox.LastError))
	}
	gpu := float32(0)
	if sandbox.GPUs != nil && sandbox.GPUs.Count != 0 {
		gpu = float32(sandbox.GPUs.Count)
	}
	return sandboxResponse{
		ID:                  sandbox.ID,
		OrganizationID:      strings.TrimSpace(r.Header.Get("X-Daytona-Organization-ID")),
		Name:                name,
		Snapshot:            cloneStringPtr(meta.Snapshot),
		User:                user,
		Env:                 cloneStringMap(sandbox.Env),
		Labels:              labels,
		Public:              sandbox.AllowPublicTraffic == nil || *sandbox.AllowPublicTraffic,
		NetworkBlockAll:     sandbox.NetworkBlockAll,
		NetworkAllowList:    cloneStringPtr(meta.NetworkAllowList),
		Target:              meta.Target,
		CPU:                 wholeUnits(sandbox.CPU),
		GPU:                 gpu,
		Memory:              wholeUnits(float64(sandbox.MemoryMB) / 1024),
		Disk:                float32(sandbox.DiskGB),
		State:               state,
		ErrorReason:         errorReason,
		AutoStopInterval:    firstFloat32Ptr(meta.AutoStopInterval, durationMinutesPtr(sandbox.Lifecycle.StopIfIdleFor)),
		AutoArchiveInterval: cloneFloat32Ptr(meta.AutoArchiveInterval),
		AutoDeleteInterval:  firstFloat32Ptr(meta.AutoDeleteInterval, durationMinutesPtr(sandbox.Lifecycle.DestroyIfIdleFor)),
		CreatedAt:           timePtr(sandbox.CreatedAt),
		UpdatedAt:           timePtr(sandbox.UpdatedAt),
		LastActivityAt:      timePtr(sandbox.LastActiveAt),
		ToolboxProxyURL:     h.toolboxProxyBaseURL(r),
	}
}

func (h *handlers) toSnapshotResponse(r *http.Request, snapshot *models.SandboxSnapshot) snapshotResponse {
	createdAt := snapshot.CreatedAt.UTC().Format(time.RFC3339)
	organizationID := strings.TrimSpace(r.Header.Get("X-Daytona-Organization-ID"))
	imageName := nonEmptyStringPtr(&snapshot.Image)
	id := firstNonEmpty(strings.TrimSpace(snapshot.ImageID), snapshot.Name)

	entrypoint := snapshot.Entrypoint
	if entrypoint == nil {
		entrypoint = []string{}
	}

	var regionIDs []string
	if region := strings.TrimSpace(snapshot.RegionID); region != "" {
		regionIDs = []string{region}
	}

	// MemoryMB is stored on the model in MB; the Daytona API reports it
	// in GB to match the create payload's units.
	memGB := float32(0)
	if snapshot.MemoryMB > 0 {
		memGB = float32(snapshot.MemoryMB) / 1024
	}

	state, errorReason := daytonaSnapshotState(snapshot)

	return snapshotResponse{
		ID:             id,
		OrganizationID: nonEmptyStringPtr(&organizationID),
		General:        false,
		Name:           snapshot.Name,
		ImageName:      imageName,
		State:          state,
		Size:           nil,
		Entrypoint:     entrypoint,
		CPU:            float32(snapshot.CPU),
		GPU:            float32(snapshot.GPU),
		Mem:            memGB,
		Disk:           float32(snapshot.DiskGB),
		ErrorReason:    errorReason,
		CreatedAt:      createdAt,
		UpdatedAt:      createdAt,
		LastUsedAt:     nil,
		Ref:            cloneStringPtr(imageName),
		RegionIDs:      regionIDs,
	}
}

// daytonaSnapshotState maps the internal snapshot push lifecycle to
// Daytona's published snapshot states. The Daytona SDK polls until state
// reaches "active" or "error" — `pulling_image` keeps it in the polling
// loop without surfacing a transient error to the caller.
//
// Pre-feature snapshot rows that exist on warm-upgrade disks have an empty
// PushState; the store migration defaults them to "active", so the empty
// case here only fires for rows constructed in-memory without going
// through the store (e.g. some test setups). Treating empty as "active"
// keeps the response identical to today's behavior.
func daytonaSnapshotState(snapshot *models.SandboxSnapshot) (string, *string) {
	switch snapshot.PushState {
	case models.SnapshotPushStatePending, models.SnapshotPushStatePushing:
		return "pulling_image", nil
	case models.SnapshotPushStateError:
		reason := strings.TrimSpace(snapshot.PushError)
		if reason == "" {
			reason = "snapshot push failed"
		}
		return "error", &reason
	default:
		return "active", nil
	}
}

func (h *handlers) toolboxProxyBaseURL(r *http.Request) string {
	return requestBaseURL(r) + ToolboxPrefix
}

// translateCreateSandboxRequest converts the Daytona-shaped payload into the
// native CreateSandboxRequest. The second return value is the image tag of a
// fresh build performed during this call (empty when the image came from a
// snapshot, a bare reference, or the build cache). Callers use it to roll
// back the image if the subsequent CreateSandbox fails — that's the only
// path that can orphan a built image, since the normal reference-counted
// GC (service.maybeRemoveImage) needs a sandbox row to fire.
func (h *handlers) translateCreateSandboxRequest(ctx context.Context, req createSandboxRequest) (models.CreateSandboxRequest, string, error) {
	if req.NetworkAllowList != nil && strings.TrimSpace(*req.NetworkAllowList) != "" {
		return models.CreateSandboxRequest{}, "", errors.New("networkAllowList is not supported by the Daytona facade")
	}
	if req.Gpu != nil && *req.Gpu > 0 {
		return models.CreateSandboxRequest{}, "", errors.New("gpu allocation is not supported by the Daytona facade")
	}
	// Resolve attach-at-create volumes ({volumeId, mountPath}) to the neutral
	// platform-volume references the service mounts. The id → name lookup is
	// tenant-scoped, so a caller can only attach its own volumes.
	platformVolumes, err := h.resolveDaytonaVolumes(ctx, req.Volumes)
	if err != nil {
		return models.CreateSandboxRequest{}, "", err
	}

	lifecycle := models.Lifecycle{}
	if req.AutoStopInterval != nil && *req.AutoStopInterval > 0 {
		lifecycle.StopIfIdleFor = durationFromMinutes(float32(*req.AutoStopInterval))
	}
	if req.AutoDeleteInterval != nil && *req.AutoDeleteInterval > 0 {
		lifecycle.DestroyIfIdleFor = durationFromMinutes(float32(*req.AutoDeleteInterval))
	}

	catalogueID := strings.TrimSpace(valueOrEmpty(req.Snapshot))
	if catalogueID == "" {
		catalogueID = strings.TrimSpace(valueOrEmpty(req.Name))
	}
	if wasmReq, ok, err := facadeutil.TranslateWasmCreate(ctx, h.deps.Service, catalogueID, mapValue(req.Labels)); err != nil {
		return models.CreateSandboxRequest{}, "", err
	} else if ok {
		// WASM has no container filesystem, so a bind-mounted volume could
		// never appear. Reject rather than silently drop it.
		if len(platformVolumes) > 0 {
			return models.CreateSandboxRequest{}, "", errors.New("volume mounts are not supported for wasm sandboxes")
		}
		wasmReq.CPU = float64(int32Value(req.Cpu, 0))
		wasmReq.MemoryMB = int(int32Value(req.Memory, 0)) * 1024
		wasmReq.DiskGB = int(int32Value(req.Disk, 0))
		wasmReq.Env = cloneStringMap(mapValue(req.Env))
		wasmReq.OSUser = trimmedString(req.User)
		wasmReq.NetworkBlockAll = boolValue(req.NetworkBlockAll)
		wasmReq.Name = trimmedString(req.Name)
		wasmReq.Tags = cloneStringMap(mapValue(req.Labels))
		wasmReq.AllowPublicTraffic = daytonaPublicFlag(req.Public)
		if !lifecycle.IsZero() {
			wasmReq.Lifecycle = &lifecycle
		}
		return wasmReq, "", nil
	}

	image, freshlyBuilt, err := h.createImage(ctx, req)
	if err != nil {
		return models.CreateSandboxRequest{}, "", err
	}

	serviceReq := models.CreateSandboxRequest{
		Image:              image,
		CPU:                float64(int32Value(req.Cpu, 0)),
		MemoryMB:           int(int32Value(req.Memory, 0)) * 1024,
		DiskGB:             int(int32Value(req.Disk, 0)),
		Env:                cloneStringMap(mapValue(req.Env)),
		OSUser:             trimmedString(req.User),
		NetworkBlockAll:    boolValue(req.NetworkBlockAll),
		Name:               trimmedString(req.Name),
		Tags:               cloneStringMap(mapValue(req.Labels)),
		PlatformVolumes:    platformVolumes,
		AllowPublicTraffic: daytonaPublicFlag(req.Public),
	}
	if !lifecycle.IsZero() {
		serviceReq.Lifecycle = &lifecycle
	}
	return serviceReq, freshlyBuilt, nil
}

// daytonaPublicFlag maps the Daytona create "public" field onto the core
// allow_public_traffic flag. Daytona's platform default is public preview
// links, so an omitted field opts in; an explicit public=false maps to a
// fully private sandbox — stricter than Daytona (which still serves
// token-authenticated previews), because AerolVM has no auth-gated public
// route.
func daytonaPublicFlag(public *bool) *bool {
	v := public == nil || *public
	return &v
}

// resolveDaytonaVolumes turns the Daytona attach-at-create shape
// (volumes: [{volumeId, mountPath}]) into neutral platform-volume references.
// Each volumeId is resolved to its name through the tenant-scoped store, so a
// caller can only mount volumes it owns; an unknown id surfaces as a 400/404
// upstream via the service's store.ErrNotFound.
func (h *handlers) resolveDaytonaVolumes(ctx context.Context, raw []map[string]any) ([]models.PlatformVolumeMount, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]models.PlatformVolumeMount, 0, len(raw))
	for _, entry := range raw {
		volumeID := strings.TrimSpace(stringFromAny(entry["volumeId"]))
		mountPath := strings.TrimSpace(stringFromAny(entry["mountPath"]))
		if volumeID == "" || mountPath == "" {
			return nil, errors.New("each volume requires volumeId and mountPath")
		}
		vol, err := h.deps.Service.GetPlatformVolume(ctx, volumeID)
		if err != nil {
			return nil, err
		}
		out = append(out, models.PlatformVolumeMount{Name: vol.Name, Path: mountPath})
	}
	return out, nil
}

func stringFromAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func (h *handlers) createImage(ctx context.Context, req createSandboxRequest) (string, string, error) {
	if snapshot := strings.TrimSpace(valueOrEmpty(req.Snapshot)); snapshot != "" {
		// First check the snapshot store — the Daytona SDK's
		// daytona.snapshot.create() + daytona.create({snapshot: name}) flow
		// passes a snapshot *name*, which the facade resolves to the
		// underlying image reference here. Fall back to treating the string
		// as a direct image reference for backwards compatibility with
		// callers that already pass a registry path (e.g. create-vm example).
		if resolved, err := h.deps.Service.GetSnapshot(ctx, snapshot); err == nil {
			image := strings.TrimSpace(resolved.Image)
			if image == "" {
				image = strings.TrimSpace(resolved.ImageID)
			}
			if image != "" {
				return image, "", nil
			}
		}
		return snapshot, "", nil
	}
	if req.BuildInfo != nil {
		return h.resolveBuildInfo(ctx, req.BuildInfo)
	}
	if configured := strings.TrimSpace(h.deps.DefaultImage); configured != "" {
		return configured, "", nil
	}
	return "ubuntu:22.04", "", nil
}

// resolveBuildInfo builds a Daytona buildInfo payload through the service
// (Service.BuildImage, with the single-line FROM shortcut): the same owner
// rule, tag scheme and errors as every other build. It returns the image to
// start and, when this call built it fresh, the tag a failed create hands
// back with Service.DiscardBuiltImage.
func (h *handlers) resolveBuildInfo(ctx context.Context, info *buildInfoRequest) (string, string, error) {
	dockerfile := strings.TrimSpace(valueOrEmpty(info.DockerfileContent))
	if dockerfile == "" {
		return "", "", errors.New("buildInfo is only supported when dockerfileContent is present")
	}
	built, err := h.deps.Service.BuildImage(ctx, service.BuildImageRequest{Dockerfile: dockerfile, ContextHashes: info.ContextHashes, BaseShortcut: true})
	if err != nil {
		return "", "", err
	}
	if built.Fresh {
		return built.Image, built.Image, nil
	}
	return built.Image, "", nil
}

func parsePositiveFloatQuery(r *http.Request, key string, fallback float32) (float32, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseFloat(raw, 32)
	if err != nil || value <= 0 {
		return 0, errors.New(key + " must be a positive number")
	}
	return float32(value), nil
}

func parseFloat32Path(r *http.Request, name string) (float32, error) {
	value, err := strconv.ParseFloat(strings.TrimSpace(r.PathValue(name)), 32)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, errors.New(name + " must be finite")
	}
	return float32(value), nil
}

func mapSandboxState(status models.SandboxStatus) string {
	switch status {
	case models.SandboxStatusCreating:
		return "creating"
	case models.SandboxStatusStarted:
		return "started"
	case models.SandboxStatusStopped:
		return "stopped"
	case models.SandboxStatusDestroyed:
		return "destroyed"
	case models.SandboxStatusError:
		return "error"
	default:
		return "unknown"
	}
}

func snapshotSortKey(item snapshotResponse, sortBy string) string {
	switch sortBy {
	case "name":
		return strings.ToLower(item.Name)
	case "state":
		return strings.ToLower(item.State)
	case "createdAt":
		return item.CreatedAt
	default:
		if item.LastUsedAt != nil && *item.LastUsedAt != "" {
			return *item.LastUsedAt
		}
		return item.CreatedAt
	}
}

func (h *handlers) writeSnapshotError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		apihttp.WriteError(w, http.StatusNotFound, "snapshot not found")
		return
	}
	apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
}

func requestBaseURL(r *http.Request) string {
	scheme := "http"
	if forwarded := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); forwarded != "" {
		scheme = strings.Split(forwarded, ",")[0]
	} else if r.TLS != nil {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	return scheme + "://" + host
}

func durationFromMinutes(value float32) time.Duration {
	if value <= 0 {
		return 0
	}
	return time.Duration(float64(value) * float64(time.Minute))
}

func durationMinutesPtr(value time.Duration) *float32 {
	if value <= 0 {
		return nil
	}
	v := float32(float64(value) / float64(time.Minute))
	return &v
}

func timePtr(value time.Time) *string {
	if value.IsZero() {
		return nil
	}
	v := value.UTC().Format(time.RFC3339)
	return &v
}

func int32MinutesPtr(value *int32) *float32 {
	if value == nil {
		return nil
	}
	if *value <= 0 {
		return nil
	}
	v := float32(*value)
	return &v
}

func int32Value(value *int32, fallback int32) int32 {
	if value == nil {
		return fallback
	}
	return *value
}

func boolValue(value *bool) bool {
	return value != nil && *value
}

func mapValue(value *map[string]string) map[string]string {
	if value == nil {
		return nil
	}
	return *value
}

func trimmedString(value *string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(*value)
}

func nonEmptyStringPtr(value *string) *string {
	trimmed := trimmedString(value)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func valueOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func stringPtr(value string) *string {
	return &value
}

func float32Ptr(value float32) *float32 {
	return &value
}

func intervalMetadataPtr(value float32) (*float32, error) {
	if value < 0 {
		return nil, errors.New("interval must be non-negative")
	}
	if value == 0 {
		return nil, nil
	}
	return float32Ptr(value), nil
}

func firstFloat32Ptr(primary *float32, fallback *float32) *float32 {
	if primary != nil {
		return cloneFloat32Ptr(primary)
	}
	return cloneFloat32Ptr(fallback)
}
