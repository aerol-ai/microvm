package service

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// TemplateRotationStoreAdapter wraps the real *store.Store into the
// narrow TemplateRotationStore interface the reconciler uses. Lives in
// this package so the rotation reconciler has zero dependencies on
// internal/store at the type-level (the adapter is a one-method shim;
// the rest of the file stays unit-testable with a fake).
type TemplateRotationStoreAdapter struct {
	Store templateReadyBeforeQuerier
}

// templateReadyBeforeQuerier is the slice of *store.Store the adapter
// needs. Named so callers can spell out exactly which methods the
// adapter touches; *store.Store satisfies it via its
// ListTemplatesReadyBefore method.
type templateReadyBeforeQuerier interface {
	ListTemplatesReadyBefore(ctx context.Context, cutoff time.Time) ([]*models.Template, error)
}

// ListTemplatesReadyBefore satisfies TemplateRotationStore. The store
// lists the ready templates that became ready before cutoff; of those it
// keeps the ones whose snapshot was also last saved before it
// (TemplateSnapshotSavedAt). A save again leaves ready_at alone, so without
// this a template rotation just saved would be found stale again on every
// sweep. A snapshot is saved no earlier than its template became ready, so
// the store's list holds every template this keeps.
func (a *TemplateRotationStoreAdapter) ListTemplatesReadyBefore(ctx context.Context, cutoff time.Time) ([]*templateRotationCandidate, error) {
	if a == nil || a.Store == nil {
		return nil, errors.New("TemplateRotationStoreAdapter: store is required")
	}
	rows, err := a.Store.ListTemplatesReadyBefore(ctx, cutoff)
	if err != nil {
		return nil, err
	}
	out := make([]*templateRotationCandidate, 0, len(rows))
	for _, tpl := range rows {
		if tpl == nil {
			continue
		}
		saved := TemplateSnapshotSavedAt(tpl)
		if !saved.IsZero() && !saved.Before(cutoff) {
			continue
		}
		out = append(out, &templateRotationCandidate{ID: tpl.ID, SavedAt: saved})
	}
	return out, nil
}

// TemplateRotationStore is the narrow store surface the rotation
// reconciler needs. Mirrors TemplateArtifactPushStore in shape so the
// reconciler is testable without a real SQLite store, and so a future
// refactor that splits store responsibilities along sub-interfaces
// doesn't have to revisit this file.
type TemplateRotationStore interface {
	// ListTemplatesReadyBefore returns templates with status='ready'
	// whose snapshot was last saved before cutoff. The reconciler is the
	// only caller.
	ListTemplatesReadyBefore(ctx context.Context, cutoff time.Time) ([]*templateRotationCandidate, error)
}

// templateRotationCandidate is the minimal view of a Template the
// rotation path needs: the reconciler queues IDs, and logs when each
// snapshot was saved. Local struct (not pkg/models.Template) so the fake
// in template_rotation_test.go doesn't have to carry the full row.
type templateRotationCandidate struct {
	ID      string
	SavedAt time.Time
}

// TemplateRotationConfig pins the operator-tunable knobs the reconciler
// reads. Cached on the struct rather than re-read off cfg every tick so
// a config rewrite under a live reconciler doesn't change MaxAge
// mid-sweep. (Production has no config-rewrite path; this is defensive.)
type TemplateRotationConfig struct {
	Interval time.Duration
	MaxAge   time.Duration
}

// IsEnabled returns true when both knobs are non-zero. Rotation is
// opt-in (Phase 6 PR-E); a daemon that sets Interval but leaves MaxAge
// zero would tick forever and find nothing — main.go warns at boot.
func (c TemplateRotationConfig) IsEnabled() bool {
	return c.Interval > 0 && c.MaxAge > 0
}

// TemplateRotationReconciler walks `ready` templates whose snapshot was
// last saved more than MaxAge ago and queues each for a save again
// (QueueTemplateRotation), so a kernel or Firecracker upgrade reaches it.
//
// It used to mark each one unhealthy (MarkSnapshotCorrupt), which started
// one rebuild goroutine per template, with only a per-template lock. A
// sweep then booted a VM for every stale template at once, and templates
// built on one day all go stale on one day, a new node's most of all; each
// was unhealthy, so its creates booted the kernel, until its rebuild
// ended; and a rebuild that failed left it ready_no_snapshot (#148). The
// re-save queue saves one template at a time, the template stays ready
// with its old snapshot until the new one is swapped in, and a failed save
// keeps the old one.
//
// Like the other reconcilers in this package, the type does not own a
// goroutine. RunOnce is the unit of work; the ticker lives in main.go.
// That keeps the type fully unit-testable and lets an operator trigger
// an immediate rotation sweep from a debug endpoint (future).
type TemplateRotationReconciler struct {
	cfg    TemplateRotationConfig
	store  TemplateRotationStore
	marker rotationMarker
	logger *slog.Logger
	now    func() time.Time
}

// rotationMarker is the seam the reconciler hands stale templates to.
// Production wires (*Service).QueueTemplateRotation; tests stub it to
// count invocations without depending on a real Service. It reports
// whether the template was queued: false when it already is, when a
// failed save holds it off, or when the node cannot save snapshots.
type rotationMarker interface {
	QueueTemplateRotation(templateID string) bool
}

// NewTemplateRotationReconciler builds the reconciler. Returns nil if
// rotation is disabled so callers can `if r == nil { return }` cheaply.
// store/marker must both be non-nil when rotation is enabled.
func NewTemplateRotationReconciler(cfg TemplateRotationConfig, store TemplateRotationStore, marker rotationMarker, logger *slog.Logger) (*TemplateRotationReconciler, error) {
	if !cfg.IsEnabled() {
		return nil, nil
	}
	if store == nil {
		return nil, errors.New("TemplateRotationReconciler: store is required")
	}
	if marker == nil {
		return nil, errors.New("TemplateRotationReconciler: marker is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &TemplateRotationReconciler{
		cfg:    cfg,
		store:  store,
		marker: marker,
		logger: logger,
		now:    time.Now,
	}, nil
}

// TemplateRotationStats is what RunOnce reports. Used by tests and by
// the metrics-aware ticker wrapper in main.go.
type TemplateRotationStats struct {
	Scanned int
	Marked  int
	Skipped int
}

// RunOnce processes a single rotation sweep. Each stale `ready` row is
// queued for a save again; the queue's one worker saves them in turn, so a
// sweep that finds every template stale still boots one VM at a time.
// Marked counts the rows queued, Skipped the rows that were not (already
// queued, held off after a failed save, or no snapshotter).
//
// Failure modes:
//   - store.ListTemplatesReadyBefore failure: returned to the caller;
//     the ticker wrapper logs and waits for the next tick.
//   - a save that fails: the template keeps its old snapshot and stays
//     ready, and the next sweep queues it again.
func (r *TemplateRotationReconciler) RunOnce(ctx context.Context) (TemplateRotationStats, error) {
	if r == nil {
		return TemplateRotationStats{}, nil
	}
	cutoff := r.now().Add(-r.cfg.MaxAge)
	candidates, err := r.store.ListTemplatesReadyBefore(ctx, cutoff)
	if err != nil {
		return TemplateRotationStats{}, err
	}
	stats := TemplateRotationStats{Scanned: len(candidates)}
	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		if cand == nil || cand.ID == "" {
			stats.Skipped++
			continue
		}
		// The save logs "audit template snapshot saved again" with
		// reason=rotation, so rotation's saves can be told from the
		// others in the audit log.
		if !r.marker.QueueTemplateRotation(cand.ID) {
			stats.Skipped++
			continue
		}
		stats.Marked++
		if r.logger != nil {
			r.logger.Info("audit template rotation queued",
				"template_id", cand.ID, "saved_at", cand.SavedAt,
				"age", r.now().Sub(cand.SavedAt).Truncate(time.Minute),
				"reason", "rotation")
		}
	}
	return stats, nil
}
