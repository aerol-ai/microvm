package service

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// AutoImportPendingStore is the narrow store surface the reconciler needs.
// Pulled out as an interface so the reconciler can be tested without
// instantiating a full SQLite store — and so future store backends can
// satisfy it without growing the reconciler's dependency surface.
type AutoImportPendingStore interface {
	ListAutoImportPendingIDs(ctx context.Context) ([]string, error)
	Get(ctx context.Context, id string) (*models.Sandbox, error)
	SetAutoImportPending(ctx context.Context, id string, pending bool) error
}

// AutoImportSpecResolver lets the reconciler look up the replicated
// CreateSandboxRequest that owns a given sandbox. The reconciler needs
// this because the spec carries the original upstream ref + the failover
// policy (the gate for whether import should happen at all), but the
// sandbox row only carries the runtime view. In cluster mode the spec is
// in the Raft FSM: a server node reads its own replica, a worker asks a
// server. Standalone mode (cluster.Noop) keeps no replicated spec, so every
// lookup finds none and the flag is dropped.
//
// Returns nil, false, nil when no replicated spec exists — the reconciler
// treats that as "drop the flag, nothing to retry", since a sandbox
// without a spec cannot meaningfully be recreated elsewhere anyway. A read
// that failed, or one from a restarted server whose replica has not caught
// up, must return its error instead (Service.LookupReplicatedSpec): the
// spec may well be there, so the row stays pending for the next sweep.
type AutoImportSpecResolver interface {
	GetSandboxSpec(ctx context.Context, sandboxID string) (*models.CreateSandboxRequest, bool, error)
}

// AutoImportSpecMutator is the optional write-back hook. After a successful
// import, the reconciler calls MarkImported so the replicated spec carries
// the new cluster registry ref and `aocr_imported` distribution mode. No
// recreate pulls that ref yet (see AutoImportResult).
//
// Implementations must be safe to call on a non-leader node: the leader-
// forwarding lives below this surface (cluster.UpsertSpec proposes through
// the Raft FSM regardless of caller node). An error means the spec was not
// written: the reconciler leaves the row pending and tries again next
// sweep, when AOCR answers "already present" and the write is retried. So a
// write that changes nothing must return nil without writing.
//
// A nil mutator disables write-through cleanly; the reconciler logs the new
// ref and moves on. This is the standalone-mode default.
type AutoImportSpecMutator interface {
	MarkImported(ctx context.Context, sandboxID string, registryRef string) error
}

// AutoImportReconciler walks the rows the post-pull path flagged
// `auto_import_pending = true` and re-tries them. One ticker per node;
// fan-out inside a single tick is capped to keep a recovery storm from
// saturating the local Docker daemon or AOCR.
//
// The reconciler does not own a goroutine — `RunOnce` is the unit of
// work, and a thin wrapper in main.go schedules it on a ticker. That
// keeps the type fully testable (table-driven, no time.Tick) and lets
// the operator trigger an immediate retry from a debug endpoint if
// they want.
type AutoImportReconciler struct {
	importer    *AutoImporter
	store       AutoImportPendingStore
	specs       AutoImportSpecResolver
	mutator     AutoImportSpecMutator
	logger      *slog.Logger
	maxInFlight int
}

// SetSpecMutator installs the optional write-back hook. Calling again
// replaces the previous one; pass nil to disable. Separated from the
// constructor so existing call sites (and tests) keep working unchanged —
// the mutator is a strict upgrade, not a required dependency.
func (r *AutoImportReconciler) SetSpecMutator(m AutoImportSpecMutator) {
	if r == nil {
		return
	}
	r.mutator = m
}

// NewAutoImportReconciler builds the reconciler. Returns nil if the
// importer is nil (auto-import disabled) so callers can `if r == nil
// { return }` cheaply. maxInFlight clamps fan-out per tick; pass 0 for
// the safe default (4).
func NewAutoImportReconciler(importer *AutoImporter, store AutoImportPendingStore, specs AutoImportSpecResolver, logger *slog.Logger, maxInFlight int) *AutoImportReconciler {
	if importer == nil || store == nil || specs == nil {
		return nil
	}
	if maxInFlight <= 0 {
		maxInFlight = 4
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &AutoImportReconciler{
		importer:    importer,
		store:       store,
		specs:       specs,
		logger:      logger,
		maxInFlight: maxInFlight,
	}
}

// AutoImportReconcileStats is what RunOnce reports back. Used by tests
// and by the metrics-collection wrapper in main.go.
type AutoImportReconcileStats struct {
	Scanned   int
	Succeeded int
	Failed    int
	Skipped   int
}

// RunOnce processes one sweep of the auto-import pending queue. Blocks
// until all per-sandbox attempts have returned (success, failure, or
// context cancel). The bounded semaphore caps in-flight HTTP calls;
// the AOCR side is happy with the load but the local Docker network
// stack is not infinitely parallel.
func (r *AutoImportReconciler) RunOnce(ctx context.Context) (AutoImportReconcileStats, error) {
	if r == nil {
		return AutoImportReconcileStats{}, nil
	}
	ids, err := r.store.ListAutoImportPendingIDs(ctx)
	if err != nil {
		return AutoImportReconcileStats{}, err
	}
	stats := AutoImportReconcileStats{Scanned: len(ids)}
	if len(ids) == 0 {
		return stats, nil
	}

	sem := make(chan struct{}, r.maxInFlight)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()

			outcome := r.retryOne(ctx, id)
			mu.Lock()
			switch outcome {
			case retrySucceeded:
				stats.Succeeded++
			case retryFailed:
				stats.Failed++
			case retrySkipped:
				stats.Skipped++
			}
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	return stats, nil
}

type retryOutcome int

const (
	retrySucceeded retryOutcome = iota
	retryFailed
	retrySkipped
)

// retryOne re-imports a single sandbox. Errors are logged and turned into
// `retryFailed` (the row stays pending for the next tick); they are not
// propagated up because one bad sandbox should not abort the whole sweep.
// The retry is best-effort by design — the cluster failover path will
// fall back to F17 wrap-creds if the import never succeeds.
func (r *AutoImportReconciler) retryOne(ctx context.Context, sandboxID string) retryOutcome {
	sandbox, err := r.store.Get(ctx, sandboxID)
	if err != nil {
		// Sandbox was deleted between the scan and the retry — drop the
		// flag is not possible (the row is gone), so treat as skip.
		r.logger.Debug("auto-import retry: sandbox vanished",
			"sandbox_id", sandboxID, "error", err)
		return retrySkipped
	}
	if !sandbox.AutoImportPending {
		// Concurrent reconcile (or operator-cleared) won the race. Nothing
		// to do — the index scan saw it but it's no longer pending.
		return retrySkipped
	}

	spec, ok, err := r.specs.GetSandboxSpec(ctx, sandboxID)
	if err != nil {
		// A restarted server answers ErrNotCaughtUp for every row until its
		// replica catches up, and the first sweep may run then: that is
		// expected, so it does not warn once per pending row.
		level := slog.LevelWarn
		if errors.Is(err, cluster.ErrNotCaughtUp) {
			level = slog.LevelDebug
		}
		r.logger.Log(ctx, level, "auto-import retry: spec read failed; retrying next sweep",
			"sandbox_id", sandboxID, "error", err)
		return retryFailed
	}
	if !ok || spec == nil {
		// No replicated spec → no useful import. Clear the flag so we
		// don't keep scanning this row forever; recreate is already
		// impossible without a spec.
		if err := r.store.SetAutoImportPending(ctx, sandboxID, false); err != nil {
			r.logger.Warn("auto-import retry: drop pending flag failed",
				"sandbox_id", sandboxID, "error", err)
		}
		return retrySkipped
	}

	req, ok := autoImportRequestFromSpec(spec)
	if !ok {
		// Spec no longer eligible (e.g. failover policy was patched to
		// "none" after the import was scheduled). Drop the flag.
		if err := r.store.SetAutoImportPending(ctx, sandboxID, false); err != nil {
			r.logger.Warn("auto-import retry: drop pending flag failed",
				"sandbox_id", sandboxID, "error", err)
		}
		return retrySkipped
	}

	result, err := r.importer.Import(ctx, req)
	if errors.Is(err, errAutoImportTagTooLong) {
		// No sweep can import this one before a restart with a shorter
		// suffix (see errAutoImportTagTooLong), so drop the row and say so
		// once, not every sweep. A dropped row is not flagged again after
		// such a restart. The spec is left as it is: a recreate pulls the
		// upstream image, as with auto-import off.
		r.logger.Warn("auto-import retry: imported tag would be too long; not importing this sandbox",
			"sandbox_id", sandboxID, "upstream", req.UpstreamHost+"/"+req.UpstreamRepo, "error", err)
		if err := r.store.SetAutoImportPending(ctx, sandboxID, false); err != nil {
			r.logger.Warn("auto-import retry: drop pending flag failed",
				"sandbox_id", sandboxID, "error", err)
		}
		return retrySkipped
	}
	if err != nil {
		r.logger.Warn("auto-import retry: import call failed",
			"sandbox_id", sandboxID, "upstream", req.UpstreamHost+"/"+req.UpstreamRepo, "error", err)
		return retryFailed
	}

	// Import succeeded: write the spec, then clear the flag. In that order,
	// a failed spec write leaves the row pending, so the next sweep writes
	// it again; the other way round it was never retried. A spec write that
	// landed before a failed flag clear is not repeated either: the next
	// sweep finds the spec already imported and only drops the flag.
	if r.mutator != nil {
		if err := r.mutator.MarkImported(ctx, sandboxID, result.RegistryRef); err != nil {
			r.logger.Warn("auto-import retry: imported but spec write failed; retrying next sweep",
				"sandbox_id", sandboxID, "ref", result.RegistryRef, "error", err)
			return retryFailed
		}
	}
	if err := r.store.SetAutoImportPending(ctx, sandboxID, false); err != nil {
		r.logger.Warn("auto-import retry: succeeded but flag clear failed",
			"sandbox_id", sandboxID, "ref", result.RegistryRef, "error", err)
		return retryFailed
	}
	r.logger.Info("auto-import retry: succeeded",
		"sandbox_id", sandboxID, "registry_ref", result.RegistryRef,
		"already_present", result.AlreadyPresent)
	return retrySucceeded
}

// autoImportRequestFromSpec extracts the upstream coordinates from a
// replicated create-spec. Returns ok=false when the spec is no longer
// eligible (no failover, no upstream digest, mode is already
// `aocr_imported`, etc.) so the reconciler can clear the flag without
// firing a doomed retry.
func autoImportRequestFromSpec(spec *models.CreateSandboxRequest) (AutoImportRequest, bool) {
	if spec == nil {
		return AutoImportRequest{}, false
	}
	if spec.Failover == nil || !spec.Failover.ShouldRecreate() {
		return AutoImportRequest{}, false
	}
	if spec.ImageDistributionMode == models.ImageDistributionAOCRImported {
		// Already imported — nothing to do.
		return AutoImportRequest{}, false
	}
	// We need the digest to do a deterministic mount-from-repo. Without
	// it the import is non-idempotent and a tag race could overwrite the
	// wrong manifest.
	if spec.ImageDigest == "" {
		return AutoImportRequest{}, false
	}
	host, repo, tag := parseUpstreamFromRegistryRef(spec.ImageRegistryRef, spec.Image)
	if host == "" || repo == "" {
		return AutoImportRequest{}, false
	}
	if tag == "" {
		// The ref names a digest and no tag. AOCR refuses an import with
		// no tag, so the copy is named by the digest it holds.
		tag = digestImportTag(spec.ImageDigest)
	}
	return AutoImportRequest{
		UpstreamHost:   host,
		UpstreamRepo:   repo,
		UpstreamTag:    tag,
		UpstreamDigest: spec.ImageDigest,
	}, true
}

// parseUpstreamFromRegistryRef splits a reference into the upstream host,
// repository path and tag that auto-import asks AOCR to copy. Prefers the
// explicit ImageRegistryRef (set during pull classification) and falls
// back to the user-supplied Image string. The digest is what makes the
// import authoritative; the tag only names the cluster's copy. All three
// are "" when the ref names no upstream to import from.
//
// A name with no tag and no digest gets the tag "latest". AOCR refuses an
// import with no tag, so with none the reconciler would ask again on every
// sweep and never import. The tag is only a label: every request carries
// the create's digest, and neither the pull nor AOCR checks that upstream
// "latest" points at it, the same as for a tag the caller writes. "latest"
// is used because Docker reads it into a bare name, so the caller did name
// it, and the request is the one "ghcr.io/org/app:latest" already sends.
// A digest alone gets no tag here: "latest" there would be a tag the caller
// never wrote. autoImportRequestFromSpec names that copy by its digest
// instead (digestImportTag).
//
// It reads the ref with docker.ParseRegistryRepo, the one reading the
// pull, its credential and the tenant checks share, so a ref names the
// same upstream here as everywhere else: "docker://" in front is the same
// registry pull, a first segment with an upper-case letter is a host, and
// a digest is never read as a tag. A ref with no host is Docker Hub, which
// the mirror does not front, so it gets no auto-import.
//
// This deliberately does NOT understand AOCR mirror-prefix rewriting
// (`mirror.aocr.aerol.ai/aocr/ghcr/...`): the AutoImport path runs against
// the *original* upstream ref, not the mirror-rewritten one. The mirror
// rewrite is a pull-time concern only.
func parseUpstreamFromRegistryRef(registryRef, image string) (host, repo, tag string) {
	pick := registryRef
	if pick == "" {
		pick = image
	}
	ref, ok := docker.ParseRegistryRepo(pick)
	// A path with an empty segment ("ghcr.io//app", "docker.io/") names no
	// repository. AOCR would refuse it, and the reconciler would ask again
	// on every sweep, so it gets no request.
	if !ok || ref.Host == "" || slices.Contains(strings.Split(ref.Path, "/"), "") {
		return "", "", ""
	}
	tag = ref.Tag
	if tag == "" && ref.Digest == "" {
		tag = docker.DefaultImageTag
	}
	// Hosts are case-insensitive. The mirror matches them that way and AOCR
	// files an import under the lower-case host, so send that.
	return strings.ToLower(ref.Host), ref.Path, tag
}

// importDigestPattern is AOCR's DIGEST_PATTERN, for a digest already in
// lower case: the only digests its import takes.
var importDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// digestImportTag is the tag for a ref with a digest and no tag: "sha256-"
// and the digest's 64 hex digits, in lower case (71 characters). Unlike
// "latest", it names the content itself.
//
// It is made from the request's digest (the spec's ImageDigest), not the
// digest written in the ref. AOCR fetches the manifest at the request's
// digest and uses the tag only to name the copy, so this way the tag names
// what AOCR copied. The two digests can differ: the registry ref is the
// name as the caller wrote it, and nothing checks its digest against
// image_digest (a caller can set image_registry_ref, and a spec stored
// before #83 can pair a multi-arch index in the ref with one platform's
// manifest in image_digest). Named by the ref, that platform copy would
// carry the index's name, and sandboxes on two platforms would move one
// tag back and forth between their two copies.
//
// Lower case, because AOCR fetches the digest in lower case: two spellings
// of one digest name one copy. A digest that is not sha256 gets no tag.
// AOCR refuses its digest anyway, so nothing changes for it.
func digestImportTag(digest string) string {
	d := strings.ToLower(strings.TrimSpace(digest))
	if !importDigestPattern.MatchString(d) {
		return ""
	}
	return "sha256-" + strings.TrimPrefix(d, "sha256:")
}

// AutoImportDisabledError is returned by callsites that want to distinguish
// "feature off" from "feature on, but failed". main() can switch on it to
// suppress alerts.
var AutoImportDisabledError = errors.New("auto-import disabled")
