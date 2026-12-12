package service

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"slices"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The fresh-boot back-fill (plans/firecracker-v1.18-kvm.md D12). A KVM stop
// from before Release A records no disk layout or VM size. A fresh boot of
// it (after Release B's binary, which cannot load its memory) reads them
// from the template's row, and only while the row's snapshot is no newer
// than the sandbox. Release A's first start saves every x86_64 template
// again (nested virtualization), and Release B's binary saves every
// template again (its format), so the row stops telling them. Each start of
// sandboxd therefore writes them down for each of this node's template
// sandboxes, while the row still tells them, before any template is saved
// again: the driver keeps them with the stop (its manifest) or the running
// VM (its record), never on the template, so no later save can hide them.
//
// Ordering. The daemon calls BackfillFreshBootFactsAtStart once, right
// after the Firecracker driver is wired and its running VMs adopted, and
// before anything that saves a template can run: the warm pool (whose
// corrupt-snapshot report rebuilds), the start sweeps (the unhealthy
// rekick, and the nested-virtualization and format re-saves with their
// queue), the template push, rotation and pull loops, and the API (a
// create's format report, a rebuild request). Each template's sandboxes
// are also done under that template's snapshot lock, which every save
// takes: one that is running already makes the back-fill skip the
// template (its row is moving on), and one that comes later waits.
//
// Bounds. One pass per start, each sandbox at most once, one sandbox at a
// time under its lifecycle lock (a bounded wait). No network: the
// template's row is read, never its files. Not on the create path. A
// sandbox whose facts are written already is read and left alone, so a
// second start writes nothing. A failure is retried by a later start only
// while the row still tells; on Release A's first start on x86_64 the
// nested-virtualization re-save runs later in that same start, so a
// failure there is final (freshBootFactsFailedLog). The sweep is not held
// back for it, on purpose: one stop that cannot be written would otherwise
// keep its template on the old save.

// freshBootFactsRecorder is what the back-fill needs of the Firecracker
// driver (internal/runtime/firecracker fresh_boot_facts.go).
type freshBootFactsRecorder interface {
	RecordFreshBootFacts(ctx context.Context, sandboxID string, spec runtime.StartSpec) (runtime.FreshBootFactsOutcome, error)
}

// freshBootFactsBusy: the sandbox's lifecycle lock was not free in time, or
// a save of its template was running. Nothing was written.
const freshBootFactsBusy runtime.FreshBootFactsOutcome = "busy"

// freshBootFactsLockWait bounds the wait for one sandbox's lifecycle lock.
// At a start of sandboxd nothing holds one yet (the API does not serve), so
// it only guards a call made later.
var freshBootFactsLockWait = 10 * time.Second

// freshBootFactsLogSample caps the sandbox IDs the summary names for an
// outcome that is not logged one by one.
const freshBootFactsLogSample = 10

// freshBootFactsFailedLog is the one WARN line a failed sandbox gets, with
// its ID and the reason. A later start tries again, but only while the
// template's row still tells: on Release A's first start on x86_64 the
// nested-virtualization re-save later in that same start moves the row, so
// a failure there is final and that stop's fresh boot refuses as before.
const freshBootFactsFailedLog = "fresh-boot facts not written down; a later start tries again only if the template is not saved again first (on Release A's first x86_64 start it is, later in this start), else a fresh boot of this stop refuses"

// freshBootFactsTotal counts the back-fill's outcomes since sandboxd
// started, by outcome.
var freshBootFactsTotal = expvar.NewMap("aerolvm_firecracker_fresh_boot_facts_total")

// FreshBootFactsSummary is one back-fill pass: the count of each outcome.
type FreshBootFactsSummary map[runtime.FreshBootFactsOutcome]int

func (s FreshBootFactsSummary) add(outcome runtime.FreshBootFactsOutcome, n int) {
	s[outcome] += n
	freshBootFactsTotal.Add(string(outcome), int64(n))
}

// BackfillFreshBootFactsAtStart writes down, for each of this node's
// sandboxes made from a template, what a fresh boot of its stop would read
// from the template's row today, where the stop (or the running VM) does
// not record it. Call it once at a start of sandboxd, before anything can
// save a template (see "Ordering" above). Best effort: what it cannot write
// is logged and counted, and that sandbox's fresh boot refuses as before.
//
// It reads and writes only this node's own files (the stop folder, the VM
// record) and this node's template rows, and starts, stops or moves
// nothing, so in cluster mode it needs no placement read: a row the
// cluster has since placed elsewhere only gets true facts on its own
// folder here. A node without Firecracker, or with no template sandbox,
// does nothing. Returns the pass's counts; nil when it did nothing.
func (s *Service) BackfillFreshBootFactsAtStart(ctx context.Context) FreshBootFactsSummary {
	rec, ok := s.firecracker.(freshBootFactsRecorder)
	if !ok || rec == nil {
		return nil
	}
	rows, err := s.store.ListByRuntime(ctx, models.RuntimeFirecracker)
	if err != nil {
		s.logger.Warn("fresh-boot facts not written down: the Firecracker sandboxes could not be listed; the next start tries again",
			"error", err)
		return nil
	}
	byTemplate := map[string][]string{}
	for _, sb := range rows {
		if sb == nil || sb.TemplateID == "" || sb.Status == models.SandboxStatusDestroyed {
			continue
		}
		byTemplate[sb.TemplateID] = append(byTemplate[sb.TemplateID], sb.ID)
	}
	if len(byTemplate) == 0 {
		return nil
	}
	began := time.Now()
	sum := FreshBootFactsSummary{}
	unknown := []string{}
	templates := make([]string, 0, len(byTemplate))
	for id := range byTemplate {
		templates = append(templates, id)
	}
	slices.Sort(templates)
	for _, templateID := range templates {
		ids := byTemplate[templateID]
		s.backfillTemplate(ctx, rec, templateID, ids, sum, &unknown)
	}
	s.logger.Info("firecracker: fresh-boot facts written down before any template is saved again",
		"recorded", sum[runtime.FreshBootFactsRecorded], "present", sum[runtime.FreshBootFactsPresent],
		"not_needed", sum[runtime.FreshBootFactsNotNeeded], "unknown", sum[runtime.FreshBootFactsUnknown],
		"failed", sum[runtime.FreshBootFactsFailed], "busy", sum[freshBootFactsBusy],
		"unknown_sandboxes", unknown, "templates", len(templates), "elapsed", time.Since(began))
	return sum
}

// backfillTemplate does templateID's sandboxes under the template's snapshot
// lock, so no save of it runs meanwhile. A save running already holds the
// lock: its row is moving on, so its sandboxes are left as they are.
func (s *Service) backfillTemplate(ctx context.Context, rec freshBootFactsRecorder, templateID string, ids []string, sum FreshBootFactsSummary, unknown *[]string) {
	unlock, ok := s.tryLockTemplateSnapshot(templateID)
	if !ok {
		s.logger.Warn("fresh-boot facts not written down: a save of the template is running, so its row may no longer tell them",
			"template_id", templateID, "sandboxes", len(ids))
		sum.add(freshBootFactsBusy, len(ids))
		return
	}
	defer unlock()
	for _, id := range ids {
		outcome := s.backfillFreshBootFacts(ctx, rec, id)
		sum.add(outcome, 1)
		if outcome == runtime.FreshBootFactsUnknown && len(*unknown) < freshBootFactsLogSample {
			*unknown = append(*unknown, id)
		}
	}
}

// backfillFreshBootFacts is one sandbox, under its lifecycle lock: no
// start, stop, move or delete changes its stop while the driver reads and
// writes it. The row is read again under the lock and handed over as a
// start would hand it (startSpecFor).
func (s *Service) backfillFreshBootFacts(ctx context.Context, rec freshBootFactsRecorder, id string) runtime.FreshBootFactsOutcome {
	lockCtx, cancel := context.WithTimeout(ctx, freshBootFactsLockWait)
	unlock, err := s.lifecycleLocks.lockCtx(lockCtx, id)
	cancel()
	if err != nil {
		s.logger.Warn("fresh-boot facts not written down: the sandbox stayed busy", "sandbox_id", id, "error", err)
		return freshBootFactsBusy
	}
	defer unlock()
	sb, err := s.store.Get(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return runtime.FreshBootFactsNotNeeded
	case err != nil:
		s.logger.Warn(freshBootFactsFailedLog, "sandbox_id", id, "error", fmt.Errorf("read the sandbox's row: %w", err))
		return runtime.FreshBootFactsFailed
	case sb.Runtime != models.RuntimeFirecracker || sb.TemplateID == "" || sb.Status == models.SandboxStatusDestroyed:
		return runtime.FreshBootFactsNotNeeded
	}
	outcome, err := rec.RecordFreshBootFacts(ctx, id, s.startSpecFor(ctx, sb))
	switch outcome {
	case runtime.FreshBootFactsFailed:
		s.logger.Warn(freshBootFactsFailedLog, "sandbox_id", id, "template_id", sb.TemplateID, "error", err)
	case runtime.FreshBootFactsUnknown:
		// Each start meets it again: one line each time, not a warning.
		s.logger.Info("fresh-boot facts not written down: its template's row no longer tells them, so a fresh boot of it refuses as before",
			"sandbox_id", id, "template_id", sb.TemplateID, "reason", err)
	}
	return outcome
}
