package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	"golang.org/x/sync/singleflight"
)

// Cluster-wide catalogue lists for per-worker artifacts (Firecracker
// templates, JS bundles). The artifact lives on the worker that built or
// received it and nowhere else, so an ingress node has none of them: a
// complete list has to ask the workers that can hold one. Every such list
// shares one shape, and this file is that shape:
//
//   - ingress forwards to the Raft leader so there is one aggregator;
//   - the leader answers from a short per-caller cache, and concurrent
//     callers of the same owner share one sweep through singleflight;
//   - the sweep asks only workers that advertise the artifact's runtime, with
//     bounded parallelism and a per-peer deadline, and counts every peer that
//     did not answer so a partial result is never silently short.
//
// Cost is O(eligible workers) per uncached sweep, not O(fleet) and not
// O(artifacts). If a catalogue ever becomes hot, the next step is recording
// its metadata on the leader at write time — not replicating bytes.

const (
	clusterListConcurrency  = 64
	clusterListMaxBytes     = 16 << 20
	clusterListPeerTimeout  = 5 * time.Second
	clusterListSweepTimeout = 10 * time.Second
	clusterListCacheTTL     = 2 * time.Second
	// clusterListMaxConcurrentSweeps bounds sweeps across ALL callers.
	// singleflight only coalesces identical owner keys, so without a global
	// bound N tenants missing the cache at once start N independent fleet
	// sweeps: at 2,000 workers and clusterListConcurrency workers each, the
	// leader's goroutine count and peer fan-out scale with the number of
	// distinct tenants polling, not with the size of the fleet. Four
	// concurrent sweeps keep the worst case at a few hundred in-flight peer
	// requests; the rest wait briefly and then get a retryable answer.
	clusterListMaxConcurrentSweeps = 4
	// clusterListAdmissionWait is how long a caller waits for a sweep slot
	// before being told to retry. Short on purpose: queueing past this just
	// converts a fast 429 into a slow 504.
	clusterListAdmissionWait = 2 * time.Second
	// ClusterListRetryAfterSeconds is the Retry-After for a shed list.
	ClusterListRetryAfterSeconds = 2
)

// ErrClusterListBusy is returned when every sweep slot is taken. It is a
// backpressure signal, not a failure: the caller retries and usually lands on
// a warm cache entry left by the sweep that was already running.
var ErrClusterListBusy = errors.New("cluster catalogue list is busy; retry shortly")

// clusterListAdmission is the process-wide sweep bound. Buffered channel
// rather than a counter so waiting is context-aware and release cannot be
// forgotten (every acquire is paired with a defer).
var clusterListAdmission = make(chan struct{}, clusterListMaxConcurrentSweeps)

// acquireClusterListSlot takes one sweep slot, waiting at most
// clusterListAdmissionWait and never past the caller's own deadline.
func acquireClusterListSlot(ctx context.Context) (release func(), err error) {
	timer := time.NewTimer(clusterListAdmissionWait)
	defer timer.Stop()
	select {
	case clusterListAdmission <- struct{}{}:
		return func() { <-clusterListAdmission }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, ErrClusterListBusy
	}
}

// clusterListAggregate is one merged sweep.
type clusterListAggregate[T any] struct {
	rows        []T
	failedPeers int
}

// clusterListCache holds the last sweep per caller for clusterListCacheTTL
// and coalesces concurrent misses for that same caller. Bundles (and any
// other owner-scoped catalogue) must never share one slot: a 2s TTL keyed on
// a literal "all" would hand tenant B tenant A's rows.
type clusterListCache[T any] struct {
	mu      sync.RWMutex
	entries map[string]clusterListCacheEntry[T]
	group   singleflight.Group
}

type clusterListCacheEntry[T any] struct {
	expires time.Time
	value   clusterListAggregate[T]
}

func (c *clusterListCache[T]) get(key string, now time.Time) (clusterListAggregate[T], bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[key]
	if !ok || e.expires.IsZero() || !now.Before(e.expires) {
		return clusterListAggregate[T]{}, false
	}
	return e.value, true
}

func (c *clusterListCache[T]) put(key string, now time.Time, value clusterListAggregate[T]) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]clusterListCacheEntry[T])
	}
	for k, e := range c.entries {
		if e.expires.IsZero() || !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
	c.entries[key] = clusterListCacheEntry[T]{expires: now.Add(clusterListCacheTTL), value: value}
}

// clusterListCallerKey isolates cached catalogues by tenant: the same
// tenant key the list gate's fairness uses (apihttp.FlowOf). Operator and
// unscoped callers share one fleet-wide slot; a user token never reads it.
func clusterListCallerKey(r *http.Request) string {
	if r == nil {
		return apihttp.OperatorFlow
	}
	return apihttp.FlowOf(r.Context())
}

func clusterListSweepContext(parent *http.Request) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), clusterListSweepTimeout)
	if parent != nil {
		if access, ok := controlplane.AccessFromContext(parent.Context()); ok {
			ctx = controlplane.ContextWithAccess(ctx, access)
		}
	}
	return ctx, cancel
}

// cached returns the cached sweep or runs one, sharing it with every caller
// of the same owner that arrives while it is in flight. The sweep runs on
// its own context so the first ingress caller leaving does not abort work
// others are waiting on, but Access is copied so local owner scoping still
// applies.
func (c *clusterListCache[T]) cached(r *http.Request, sweep func(*http.Request) (clusterListAggregate[T], error)) (clusterListAggregate[T], error) {
	key := clusterListCallerKey(r)
	if v, ok := c.get(key, time.Now()); ok {
		return v, nil
	}
	value, err, _ := c.group.Do(key, func() (any, error) {
		if v, ok := c.get(key, time.Now()); ok {
			return v, nil
		}
		// Admission is taken inside the singleflight so every caller
		// coalesced onto this sweep shares one slot.
		parentCtx := context.Background()
		if r != nil {
			parentCtx = r.Context()
		}
		release, err := acquireClusterListSlot(parentCtx)
		if err != nil {
			return clusterListAggregate[T]{}, err
		}
		defer release()
		ctx, cancel := clusterListSweepContext(r)
		defer cancel()
		request := r.Clone(ctx)
		request.Header = r.Header.Clone()
		aggregate, err := sweep(request)
		if err != nil {
			return clusterListAggregate[T]{}, err
		}
		c.put(key, time.Now(), aggregate)
		return aggregate, nil
	})
	if err != nil {
		return clusterListAggregate[T]{}, err
	}
	return value.(clusterListAggregate[T]), nil
}

// writeClusterListError maps a catalogue-list failure. Sweep admission
// backpressure is a 429 with Retry-After — the caller's next attempt usually
// reads the cache entry the in-flight sweep is about to leave — and everything
// else falls through to the shared store-aware mapping.
func writeClusterListError(logger *slog.Logger, w http.ResponseWriter, err error) {
	if errors.Is(err, ErrClusterListBusy) {
		w.Header().Set("Retry-After", strconv.Itoa(ClusterListRetryAfterSeconds))
		apihttp.WriteError(w, http.StatusTooManyRequests, ErrClusterListBusy.Error())
		return
	}
	apihttp.WriteStoreAwareError(logger, w, err)
}

// clusterRuntimeMemberEligible identifies workers whose local catalogue for
// runtimeName belongs in the cluster view: sandbox-owning roles that
// advertise the runtime, excluding self (self is listed locally). Drain state
// intentionally does not apply: draining prevents new placement, not
// administration of artifacts the worker already holds.
func clusterRuntimeMemberEligible(c cluster.Client, member cluster.Member, runtimeName string) bool {
	return c != nil && member.NodeID != "" && member.NodeID != c.SelfNodeID() &&
		clusterMemberCanOwnSandbox(member.Role) &&
		clusterMemberSupportsRuntime(member, runtimeName)
}

// clusterArtifactLocationIndex reads a peer's gossiped inventory for one
// catalogue: the artifact keys it holds, and whether that list is
// authoritative. A nil index means "no location information for this
// catalogue" and every eligible peer is asked, as before.
//
// This is the registry the catalogue sweep needs, and for templates it
// already exists — capacity heartbeats publish LocalTemplateCatalogIDs for
// O(1) control-plane routing. The sweep simply was not consulting it, so an
// administrative list fanned out to every runtime worker in the fleet and
// merged each one's complete answer.
type clusterArtifactLocationIndex func(cluster.Member) (keys []string, known bool)

// clusterTemplateLocationIndex is the template catalogue's location index.
// It lists every locally-owned row regardless of lifecycle status, which is
// exactly the set the administrative list can return.
func clusterTemplateLocationIndex(m cluster.Member) ([]string, bool) {
	return m.Capacity.LocalTemplateCatalogIDs, m.Capacity.LocalTemplateCatalogInventoryKnown
}

// clusterPeerCanContribute reports whether asking this peer could add a row
// the caller does not already have.
//
// It is a strict narrowing, never a behaviour change: the sweep dedupes by key
// with local rows winning, so a peer whose authoritative inventory is entirely
// covered by `have` could only ever return rows that are discarded. A peer
// with no published inventory (pre-upgrade, just joined) is always asked.
func clusterPeerCanContribute(index clusterArtifactLocationIndex, m cluster.Member, have map[string]struct{}) bool {
	if index == nil {
		return true
	}
	keys, known := index(m)
	if !known {
		return true
	}
	for _, k := range keys {
		if k = strings.TrimSpace(k); k == "" {
			continue
		}
		if _, dup := have[k]; !dup {
			return true
		}
	}
	return false
}

// clusterRuntimePeers returns the eligible workers that can be asked now,
// narrowed by the catalogue's location index.
func clusterRuntimePeers(c cluster.Client, runtimeName string, index clusterArtifactLocationIndex, have map[string]struct{}, published map[string]struct{}) []cluster.Member {
	if c == nil {
		return nil
	}
	out := make([]cluster.Member, 0)
	for _, m := range clusterSweepMembers(c) {
		if !clusterRuntimeMemberEligible(c, m, runtimeName) || !m.Alive || strings.TrimSpace(m.InternalURL) == "" {
			continue
		}
		// A node whose metadata is already in the replicated catalogue has
		// nothing to add: its rows are in the answer.
		if _, covered := published[strings.TrimSpace(m.NodeID)]; covered {
			continue
		}
		if !clusterPeerCanContribute(index, m, have) {
			continue
		}
		out = append(out, m)
	}
	return out
}

// clusterArtifactCatalog reads the replicated metadata for this request's
// catalogue: the rows themselves plus the nodes they cover. ok=false means
// there is no catalogue to read (standalone, or the control plane could not
// answer), and the sweep behaves exactly as it did before.
type clusterArtifactCatalog[T any] func(*http.Request) (rows []T, publishers []string, ok bool)

// clusterRuntimeUnavailablePeerCount counts eligible workers that cannot be
// asked (dead or without an internal endpoint). They are reported as missing
// coverage rather than pretended absent.
func clusterRuntimeUnavailablePeerCount(c cluster.Client, runtimeName string, index clusterArtifactLocationIndex, have map[string]struct{}, published map[string]struct{}) int {
	if c == nil {
		return 0
	}
	count := 0
	for _, m := range clusterSweepMembers(c) {
		if !clusterRuntimeMemberEligible(c, m, runtimeName) {
			continue
		}
		// Its rows are in the catalogue, so a dead node is not missing
		// coverage — we already have its metadata.
		if _, covered := published[strings.TrimSpace(m.NodeID)]; covered {
			continue
		}
		if !m.Alive || strings.TrimSpace(m.InternalURL) == "" {
			// A peer whose authoritative inventory adds nothing is not
			// missing coverage — its rows are already in the answer. Counting
			// it would mark a complete list partial.
			if !clusterPeerCanContribute(index, m, have) {
				continue
			}
			count++
		}
	}
	return count
}

type clusterListPeerResult[T any] struct {
	peerID string
	rows   []T
	err    error
}

// clusterListFromPeers re-issues the caller's GET to each peer with
// forwardedHeader set (so the peer answers locally and never re-fans-out) and
// the caller's Authorization (so each peer applies its own owner scoping).
func clusterListFromPeers[T any](parent *http.Request, c cluster.Client, peers []cluster.Member, forwardedHeader string) <-chan clusterListPeerResult[T] {
	results := make(chan clusterListPeerResult[T], len(peers))
	if len(peers) == 0 {
		close(results)
		return results
	}
	workers := min(clusterListConcurrency, len(peers))
	jobs := make(chan cluster.Member)
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for peer := range jobs {
				rows, err := clusterListFromPeer[T](parent, c, peer, forwardedHeader)
				results <- clusterListPeerResult[T]{peerID: peer.NodeID, rows: rows, err: err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, peer := range peers {
			select {
			case jobs <- peer:
			case <-parent.Context().Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()
	return results
}

func clusterListFromPeer[T any](parent *http.Request, c cluster.Client, peer cluster.Member, forwardedHeader string) ([]T, error) {
	client, base, err := dialClusterPeer(c, peer)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent.Context(), clusterListPeerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+parent.URL.RequestURI(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(forwardedHeader, "1")
	// The caller's own credential follows; StampForward then adds the
	// forwarded marker, the selected team and the correlation id, and
	// drops a credential only this node accepts (a local tool's token).
	cluster.SetPeerNodeIDHeader(req, c.SelfNodeID())
	if auth := parent.Header.Get("Authorization"); auth != "" {
		req.Header.Set("Authorization", auth)
	}
	access, _ := controlplane.AccessFromContext(parent.Context())
	cluster.StampForward(req, access)
	resp, err := cluster.DoPeer(client, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var rows []T
	dec := json.NewDecoder(io.LimitReader(resp.Body, clusterListMaxBytes+1))
	if err := dec.Decode(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}

// clusterListSweep merges the local rows with every eligible peer's rows,
// deduplicated by key (local wins), and reports how many eligible peers did
// not contribute. The sweep context may expire before every peer is
// dispatched; each undispatched peer still counts as missing.
func clusterListSweep[T any](r *http.Request, c cluster.Client, runtimeName, forwardedHeader string,
	local []T, localErr error, key func(T) string, logger interface {
		Warn(string, ...any)
	}, what string, index clusterArtifactLocationIndex, catalog clusterArtifactCatalog[T],
) (clusterListAggregate[T], error) {
	// The node aggregating may not run this runtime at all: a server or an
	// ingress on a cluster whose isolate or Firecracker work lives on
	// dedicated workers. That is "no rows here", not a failed peer. Counting
	// it as one marked every such list partial (X-Aerol-Partial) on a
	// healthy cluster, and with no rows yet answered 501 for a runtime the
	// cluster does run.
	if errors.Is(localErr, models.ErrRuntimeNotImplemented) {
		local, localErr = nil, nil
	}
	if localErr != nil && logger != nil {
		logger.Warn("cluster "+what+": local list failed", "err", localErr)
	}
	merged := make([]T, 0, len(local))
	seen := map[string]struct{}{}
	for _, row := range local {
		k := key(row)
		if k == "" {
			continue
		}
		seen[k] = struct{}{}
		merged = append(merged, row)
	}
	// The replicated catalogue answers for every node that has published its
	// inventory, so the sweep is left with the nodes nobody has metadata for
	// — a set that empties as a rolling upgrade completes. Without it, a
	// dense fleet costs one request per worker per uncached list, whatever
	// the gossip location index says, because an entry node holds no rows of
	// its own to narrow against.
	published := map[string]struct{}{}
	if catalog != nil {
		rows, publishers, ok := catalog(r)
		if ok {
			for _, nodeID := range publishers {
				published[strings.TrimSpace(nodeID)] = struct{}{}
			}
			for _, row := range rows {
				k := key(row)
				if k == "" {
					continue
				}
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				merged = append(merged, row)
			}
		}
	}
	// The local rows are known BEFORE the fan-out, so the location index can
	// drop every peer that could only return rows this answer already holds.
	peers := clusterRuntimePeers(c, runtimeName, index, seen, published)
	unavailable := clusterRuntimeUnavailablePeerCount(c, runtimeName, index, seen, published)
	successful := 0
	for result := range clusterListFromPeers[T](r, c, peers, forwardedHeader) {
		if result.err != nil {
			if logger != nil {
				logger.Warn("cluster "+what+": peer list failed", "peer", result.peerID, "err", result.err)
			}
			continue
		}
		successful++
		for _, row := range result.rows {
			k := key(row)
			if k == "" {
				continue
			}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			merged = append(merged, row)
		}
	}
	if localErr != nil && len(merged) == 0 {
		return clusterListAggregate[T]{}, localErr
	}
	failed := unavailable + len(peers) - successful
	if localErr != nil {
		failed++
	}
	return clusterListAggregate[T]{rows: merged, failedPeers: failed}, nil
}

// forwardListToLeader sends an ingress list to the Raft leader, marking it
// with routedHeader so the leader aggregates instead of forwarding again.
// Returns false when self is the leader, or in remote mode, where the
// leader is the cell's (cluster_remote.go): aggregate here.
func (h *handlers) forwardListToLeader(w http.ResponseWriter, r *http.Request, c cluster.Client, routedHeader string) bool {
	if clusterRemoteMode(c) {
		return false
	}
	return h.forwardTemplateToLeader(w, r, c, routedHeader)
}

// writeClusterListCoverage marks a partial list so a client can tell "these
// are all of them" from "some workers did not answer".
func writeClusterListCoverage(w http.ResponseWriter, failedPeers int, missingHeader string) {
	if failedPeers > 0 {
		w.Header().Set("X-Aerol-Partial", "true")
		w.Header().Set(missingHeader, fmt.Sprint(failedPeers))
	}
}

// readClusterArtifactCatalog decodes the replicated metadata for one
// catalogue into the list's own row type, walking the cursor to the end.
//
// A catalogue the control plane could not answer for reads as "no catalogue",
// so the sweep falls back to asking peers — never to reporting a tenant's
// artifacts as absent. A partial walk does the same: coverage is only claimed
// for a page set that was read in full, or the aggregator would skip nodes
// whose rows it never received.
func readClusterArtifactCatalog[T any](r *http.Request, svc clusterArtifactCatalogService, kind, tenant string) ([]T, []string, bool) {
	if svc == nil || r == nil {
		return nil, nil, false
	}
	var (
		rows       []T
		publishers []string
		token      string
	)
	for page := 0; page < maxClusterArtifactCatalogPages; page++ {
		got, ok := svc.ClusterArtifactCatalog(r.Context(), cluster.ArtifactCatalogRequest{
			Kind:      kind,
			Tenant:    tenant,
			PageToken: token,
		})
		if !ok {
			return nil, nil, false
		}
		if page == 0 {
			// Coverage is a property of the kind and complete on the first
			// page; the cursor only carries rows.
			publishers = got.Publishers
		}
		for _, row := range got.Rows {
			var decoded T
			if err := json.Unmarshal(row.Payload, &decoded); err != nil {
				// A row this build cannot read is not a reason to drop the
				// whole catalogue; the sweep still has the node's own list if
				// it needs it.
				continue
			}
			rows = append(rows, decoded)
		}
		if got.NextPageToken == "" || got.NextPageToken == token {
			return rows, publishers, true
		}
		token = got.NextPageToken
	}
	// The walk did not finish. Claiming coverage now would drop every row
	// behind the cursor from the answer.
	return nil, nil, false
}

// maxClusterArtifactCatalogPages bounds one list's walk. At
// cluster.MaxArtifactCatalogPageRows per page this covers far more artifacts
// than a tenant can hold; it exists so a control plane that keeps emitting
// cursors cannot spin a list request forever.
const maxClusterArtifactCatalogPages = 512

// clusterArtifactCatalogService is the service capability the readers need,
// declared here so the handlers stay testable with a stub.
type clusterArtifactCatalogService interface {
	ClusterArtifactCatalog(ctx context.Context, req cluster.ArtifactCatalogRequest) (cluster.ArtifactCatalogPage, bool)
}
