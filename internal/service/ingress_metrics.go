package service

import (
	"context"
	"expvar"
	"hash/fnv"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/scaleobs"
	"github.com/aerol-ai/microvm/pkg/models"
)

// clusterIngressMaxConcurrentWrites caps in-flight Caddy admin calls per
// reconcile tick. It is 1: Caddy applies config changes one at a time and
// restarts its admin endpoint on each, so parallel writes never shortened a
// tick, and the caddy client now serializes them anyway (pkg/caddy
// admin_lock.go). It used to be 8, and those 8 goroutines raced their own
// reloads: on 2026-10-04 a pass's second write rode a connection the first
// write's reload was closing and failed with EOF. With one worker a pass
// also never queues more than one write ahead of a CreateSandbox route
// write waiting on the same admin lock.
const clusterIngressMaxConcurrentWrites = 1

// clusterIngressBatchSize caps how many route mutations one reconcile pass
// offers to the worker pool at once. Large failover or reshard events still
// converge, but Caddy gets a bounded stream of batches instead of a single
// unbounded wave of admin writes.
const clusterIngressBatchSize = 256

func runIngressOpsBatched(ctx context.Context, ops []func(context.Context) error, concurrency int, batchSize int) error {
	if batchSize <= 0 {
		batchSize = clusterIngressBatchSize
	}
	for start := 0; start < len(ops); start += batchSize {
		end := start + batchSize
		if end > len(ops) {
			end = len(ops)
		}
		recordIngressCaddyBatch(end - start)
		if err := runIngressOps(ctx, ops[start:end], concurrency); err != nil {
			return err
		}
	}
	return nil
}

// runIngressOps fans `ops` out across at most `concurrency` worker goroutines
// and returns the first error any op produced. Cancellation is propagated
// via ctx; remaining queued ops short-circuit once an error is recorded so
// we don't pile up admin calls behind a known-failing reconcile.
func runIngressOps(ctx context.Context, ops []func(context.Context) error, concurrency int) error {
	if len(ops) == 0 {
		return nil
	}
	if concurrency < 1 {
		concurrency = 1
	}

	type ingressOp struct {
		run   func(context.Context) error
		start func()
	}
	work := make(chan ingressOp)
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	worker := func() {
		defer wg.Done()
		for op := range work {
			op.start()
			// Bail out early if a previous op already errored — saves us
			// from posting 9999 admin calls behind a connection failure.
			mu.Lock()
			haveErr := firstErr != nil
			mu.Unlock()
			if haveErr {
				finishIngressCaddyOp()
				continue
			}
			if err := op.run(ctx); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
			finishIngressCaddyOp()
		}
	}
	if concurrency > len(ops) {
		concurrency = len(ops)
	}
	wg.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go worker()
	}
	for _, op := range ops {
		queued := queueIngressCaddyOp()
		select {
		case <-ctx.Done():
			queued(false)
			close(work)
			wg.Wait()
			return ctx.Err()
		case work <- ingressOp{run: op, start: func() { queued(true) }}:
		}
	}
	close(work)
	wg.Wait()
	return firstErr
}

// expvar names exposed at /debug/vars by the standard library. Stage-2 §06
// (release gates) calls out route-lag, Caddy admin latency, and route counts
// as the SLO targets — these are the cheapest place to land them without
// dragging in a metrics library.
var (
	ingressRoutesTotal      = expvar.NewInt("aerolvm_ingress_routes_total")
	ingressRoutesHTTP       = expvar.NewInt("aerolvm_ingress_routes_http")
	ingressRoutesTLS        = expvar.NewInt("aerolvm_ingress_routes_tls")
	ingressRoutesTCP        = expvar.NewInt("aerolvm_ingress_routes_tcp")
	ingressReconcileTotal   = expvar.NewInt("aerolvm_ingress_reconcile_total")
	ingressReconcileSkipped = expvar.NewInt("aerolvm_ingress_reconcile_skipped_total")
	ingressReconcileErrors  = expvar.NewInt("aerolvm_ingress_reconcile_errors_total")
	// ingressReconcileNanos is the wall-clock duration of the most recent
	// reconcile pass. Exposed as a single value rather than a histogram
	// because we don't have a histogram dependency here; operators can pipe
	// /debug/vars into prom-exporter-for-expvar if they want percentiles.
	ingressReconcileNanos = expvar.NewInt("aerolvm_ingress_reconcile_last_nanos")
	// ingressPlacementVersionMax tracks the highest placement.Version the
	// reconciler has installed routes for. The gap between this and the
	// FSM's current max version is the route-lag signal stage-2 §06 asks
	// for; an operator can scrape both and subtract.
	ingressPlacementVersionMax = expvar.NewInt("aerolvm_ingress_placement_version_max")
	// ingressRouteLagVersions is route-lag pre-computed for operators who
	// don't want to subtract two gauges in their dashboard. Updated on every
	// reconcile pass as max(0, FSM.PlacementVersion - last reconciled max).
	// Lag of N means N placement-mutating raft applies have not yet been
	// reflected in this node's ingress routes. Persistent non-zero lag means
	// the reconciler is falling behind raft.
	ingressRouteLagVersions = expvar.NewInt("aerolvm_ingress_route_lag_versions")
	// ingressRouteMissesTotal increments when a cross-node API forward can't
	// find a usable peer endpoint for the placement (no InternalURL AND no
	// APIURL — the peer is announced but has no advertised forwarding URL
	// yet, or the placement view is mid-rollover). A persistently growing
	// counter under steady-state traffic means gossip→placement convergence
	// is lagging or a peer is misconfigured. Distinct from
	// reconcile_errors_total: those count Caddy admin failures, not
	// API-routing failures.
	ingressRouteMissesTotal    = expvar.NewInt("aerolvm_ingress_route_misses_total")
	ingressRouteMissesByReason = expvar.NewMap("aerolvm_ingress_route_misses_by_reason_total")
)

var (
	ingressRouteShardKeysMu sync.Mutex
	ingressRouteShardKeys   = make(map[string]struct{})
)

// RecordRouteMiss bumps the route-miss counter from the API layer. Exported so
// pkg/api/v1 can wire it in without exposing the expvar directly (keeps the
// metric name owned by this package). Service has no logical role here — this
// is a package-level counter the v1 wrap layer pokes when it observes the
// no-usable-URL case.
func RecordRouteMiss(reasons ...string) {
	ingressRouteMissesTotal.Add(1)
	reason := "owner_url_unknown"
	if len(reasons) > 0 && reasons[0] != "" {
		reason = reasons[0]
	}
	scaleobs.Add(ingressRouteMissesByReason, reason, 1)
}

// IngressInstalledVersion returns the highest placement.Version this node's
// ingress reconciler has finished installing routes for. The /v1/cluster/
// placements/{id} convergence-status read compares this against the per-
// placement Version to answer "has this node bound the cluster-stable TCP
// route yet?" without reaching into Caddy state. Zero means the reconciler
// has not yet run a successful pass (fresh boot) — treat as "not converged"
// for any non-zero placement.Version.
func IngressInstalledVersion() uint64 {
	v := ingressPlacementVersionMax.Value()
	if v < 0 {
		return 0
	}
	return uint64(v)
}

// placementViewResetter is the cluster client whose placement view a cell
// generation reset (a restore) can move back: the Agent.
type placementViewResetter interface {
	PlacementViewResets() uint64
}

// placementViewResetsOf is c's view reset count; 0 for a client whose view
// never moves back (a server reads its own FSM, which the restore replaced
// with the process).
func placementViewResetsOf(c cluster.Client) uint64 {
	if r, ok := c.(placementViewResetter); ok {
		return r.PlacementViewResets()
	}
	return 0
}

// viewInstalledVersion is the version a pass over a view installs: the
// view's own version, or a row above it (a server reads its FSM version
// before its rows, so a row may be a little newer). A view current to no
// version (0) installs none, whatever its rows say: a node without the
// placement feed whose first walk after a cell generation reset fails
// hands out its cache from before the reset at version 0 (#2097). Those
// rows keep routing, but their versions are the old history's, and the
// installed version was just set back to 0 for the new one.
func viewInstalledVersion(rowsMax, view uint64) uint64 {
	if view == 0 {
		return 0
	}
	return max(rowsMax, view)
}

// noteIngressViewResets is called before a pass records what it installed,
// with the view reset count read before its view. When the count moved
// since the last record, the view is of a restored cell's history, whose
// versions may all be below the installed version: it is set back to 0,
// so the record that follows sets it from this view instead of leaving it
// at the old history's high. Without this IngressInstalledVersion would
// claim routes the new history has not installed, and the lag would read
// 0, until the new history passed the old high (P3-6). The applied and
// failed revisions are the old history's numbers too: the applied one
// only moves up, so the dashboards' desired minus applied would read
// below 0, and hide the new history's lag, until the new history passed
// it (#2097).
func (s *Service) noteIngressViewResets(n uint64) {
	if s.ingressViewResets.Swap(n) != n {
		ingressPlacementVersionMax.Set(0)
		ingressRouteAppliedRevision.Set(0)
		ingressRouteFailedRevision.Set(0)
	}
}

// SetIngressRouteLag is the post-tick hook the reconciler calls with the
// FSM's current PlacementVersion. Lag is computed as
// max(0, fsmVersion - ingressPlacementVersionMax). Computed here (not at
// recordIngressReconcile) so callers that only have the FSM version can
// still publish the lag without needing the reconciler's maxVersion.
func SetIngressRouteLag(fsmVersion uint64) {
	ingressRouteDesiredRevision.Set(int64(fsmVersion))
	installed := ingressPlacementVersionMax.Value()
	if fsmVersion == 0 || int64(fsmVersion) <= installed {
		ingressRouteLagVersions.Set(0)
		return
	}
	ingressRouteLagVersions.Set(int64(fsmVersion) - installed)
}

// recordIngressReconcile updates the expvar gauges after a reconcile pass.
// Called from ReconcileClusterIngress whether the pass succeeded, failed, or
// was idle-skipped — the gauges decompose the three outcomes.
func recordIngressReconcile(outcome reconcileOutcome, elapsed time.Duration, counts ingressRouteCounts, maxVersion uint64) {
	ingressReconcileTotal.Add(1)
	switch outcome {
	case reconcileSkipped:
		ingressReconcileSkipped.Add(1)
	case reconcileErrored:
		ingressReconcileErrors.Add(1)
	}
	ingressReconcileNanos.Set(elapsed.Nanoseconds())
	ingressRoutesHTTP.Set(int64(counts.http))
	ingressRoutesTLS.Set(int64(counts.tls))
	ingressRoutesTCP.Set(int64(counts.tcp))
	ingressRoutesTotal.Set(int64(counts.http + counts.tls + counts.tcp))
	recordIngressRoutesByShard(counts.shards)
	if outcome != reconcileErrored && maxVersion > 0 && int64(maxVersion) > ingressPlacementVersionMax.Value() {
		ingressPlacementVersionMax.Set(int64(maxVersion))
	}
	if maxVersion > 0 {
		switch outcome {
		case reconcileErrored:
			ingressRouteFailedRevision.Set(int64(maxVersion))
		default:
			if int64(maxVersion) > ingressRouteAppliedRevision.Value() {
				ingressRouteAppliedRevision.Set(int64(maxVersion))
			}
		}
	}
}

type reconcileOutcome int

const (
	reconcileApplied reconcileOutcome = iota
	reconcileSkipped
	reconcileErrored
)

type ingressRouteCounts struct {
	http   int
	tls    int
	tcp    int
	shards map[int]int
}

func (c *ingressRouteCounts) addShard(shard int) {
	if c.shards == nil {
		c.shards = make(map[int]int)
	}
	c.shards[shard]++
}

func recordIngressRoutesByShard(counts map[int]int) {
	ingressRouteShardKeysMu.Lock()
	defer ingressRouteShardKeysMu.Unlock()
	next := make(map[string]struct{}, len(counts))
	for shard, count := range counts {
		key := strconv.Itoa(shard)
		next[key] = struct{}{}
		ingressRoutesByShard.Set(key, newExpvarInt(int64(count)))
	}
	for key := range ingressRouteShardKeys {
		if _, ok := next[key]; !ok {
			ingressRoutesByShard.Delete(key)
		}
	}
	ingressRouteShardKeys = next
}

func newExpvarInt(value int64) *expvar.Int {
	v := new(expvar.Int)
	v.Set(value)
	return v
}

// hashPlacementView produces a stable digest of the placements relevant to
// the cluster-ingress reconciler. Local-owner routes are excluded because the
// local sandbox reconciler owns them; orphaned/unreachable-owner placements
// stay in the hash because the cluster ingress reconciler installs in-flux
// 503 routes for them. Identical input → identical hash → the reconciler
// skips Caddy admin calls entirely.
func hashPlacementView(self string, placements []cluster.Placement) (uint64, ingressRouteCounts, uint64) {
	h := fnv.New64a()
	var counts ingressRouteCounts
	var maxVersion uint64

	// Sort by sandbox ID so an unrelated map iteration order doesn't flip
	// the hash on every tick.
	ids := make([]string, 0, len(placements))
	idx := make(map[string]cluster.Placement, len(placements))
	for _, p := range placements {
		if p.SandboxID == "" {
			continue
		}
		ids = append(ids, p.SandboxID)
		idx[p.SandboxID] = p
	}
	sort.Strings(ids)

	for _, id := range ids {
		p := idx[id]
		if p.OwnerNodeID == self {
			continue
		}
		shard := cluster.PlacementShardForSandbox(id, cluster.DefaultPlacementShardCount)
		if p.Version > maxVersion {
			maxVersion = p.Version
		}
		h.Write([]byte(id))
		h.Write([]byte{0})
		h.Write([]byte(p.OwnerNodeID))
		h.Write([]byte{0})
		h.Write([]byte(p.OwnerAPIURL))
		h.Write([]byte{0})
		h.Write([]byte(p.OwnerDataPlaneHost))
		h.Write([]byte{0})
		h.Write([]byte(strconv.FormatUint(p.Version, 10)))
		h.Write([]byte{0})
		// Per-placement route count, also stable-sorted by port number.
		ports := cluster.ExposedPortRoutesForPlacement(p)
		portNums := make([]int, 0, len(ports))
		for port := range ports {
			portNums = append(portNums, port)
		}
		sort.Ints(portNums)
		for _, port := range portNums {
			route := ports[port]
			h.Write([]byte(strconv.Itoa(port)))
			h.Write([]byte{0})
			h.Write([]byte(route.Protocol))
			h.Write([]byte{0})
			h.Write([]byte(strconv.Itoa(route.HostPort)))
			h.Write([]byte{0})
			switch route.Protocol {
			case models.ExposedPortProtocolTLS:
				counts.tls++
			case models.ExposedPortProtocolTCP:
				counts.tcp++
			default:
				counts.http++
			}
			counts.addShard(shard)
		}
		// The sandbox itself contributes one HTTP-or-TLS route depending on
		// whether the deployment uses a domain. We count it generically here
		// so the metric matches the work the reconciler actually does; the
		// reconciler itself decides HTTP vs TLS at apply time.
		counts.http++
		counts.addShard(shard)
	}

	return h.Sum64(), counts, maxVersion
}
