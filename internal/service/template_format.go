package service

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Template snapshot formats, the service side (plans/firecracker-v1.18-kvm.md
// §4.4, D9). Each template row records the Firecracker snapshot format its
// snapshot is in, tied to the snapshot's checksum. A node whose binary
// cannot load it boots the template's disks for each create (the driver,
// internal/runtime/firecracker template_format.go) and saves the snapshot
// again, once, here. A row saved before formats were recorded is described
// once, by the start sweep or, for a pulled template, by the pull that
// fetched it (EnsureTemplateLocal).

// TemplateSnapshotFormats is the Firecracker driver's side: the snapshot
// format its latched binary writes, and a describe of a template's state
// file that checks the file's bytes against the template's checksum first.
// The daemon wires *firecracker.Driver; nil (no Firecracker, tests) leaves
// every format unknown, and unknown is never judged.
type TemplateSnapshotFormats interface {
	BinarySnapshotFormat() string
	DescribeTemplateSnapshot(ctx context.Context, statePath, checksum string) (string, error)
}

// SetTemplateSnapshotFormats wires the driver's format seam, for the start
// sweep and the puller. At wiring only, before any pull.
func (s *Service) SetTemplateSnapshotFormats(f TemplateSnapshotFormats) {
	s.templateFormats = f
	if s.templateArtifactPuller != nil {
		s.templateArtifactPuller.formats = f
	}
}

// binarySnapshotFormat is this node's binary's snapshot format, from the
// driver's latch; unknown without the seam or before a probe has worked.
func (s *Service) binarySnapshotFormat() firecracker.SnapshotFormat {
	if s.templateFormats == nil {
		return firecracker.SnapshotFormatUnknown
	}
	return firecracker.SnapshotFormat(s.templateFormats.BinarySnapshotFormat())
}

// describeTemplateFormat records the format of a ready template snapshot
// saved before formats were recorded, as this node's binary describes it,
// and sets it on tpl. The driver describes only bytes whose digest is the
// one in the row's checksum. No answer (a timeout, a binary that cannot
// run) records nothing, so the next start asks again; a file that is not
// the one the checksum names is logged and left to the load path, as
// before formats were recorded; each start hashes it again.
func (s *Service) describeTemplateFormat(ctx context.Context, tpl *models.Template) {
	if s.templateFormats == nil || tpl.SnapshotFormat != "" || !tpl.HasSnapshot || tpl.SnapshotStatePath == "" {
		return
	}
	format, err := s.templateFormats.DescribeTemplateSnapshot(ctx, tpl.SnapshotStatePath, tpl.SnapshotChecksum)
	if err != nil || format == "" {
		s.logger.Warn("template snapshot format not described; the next start asks again",
			"template_id", tpl.ID, "error", err)
		return
	}
	recorded, err := s.store.RecordTemplateSnapshotFormat(ctx, tpl.ID, tpl.SnapshotChecksum, format)
	if err != nil {
		s.logger.Warn("template snapshot format not recorded; the next start asks again",
			"template_id", tpl.ID, "error", err)
		return
	}
	if recorded {
		tpl.SnapshotFormat = format
		s.logger.Info("template snapshot format described",
			"template_id", tpl.ID, "snapshot_format", format)
	}
}

// templateResaveRetryAfter is how long a template whose save failed waits
// before a create may start another: creates that keep meeting a format the
// binary cannot load would otherwise boot one save VM after another.
var templateResaveRetryAfter = time.Minute

// claimTemplateResave takes the template's re-save flag: false while a
// re-save of it is queued or running, or failed less than
// templateResaveRetryAfter ago. This makes one re-save for any number of
// creates and the start sweep, and keeps each template in the queue at
// most once (queueTemplateResave).
func (s *Service) claimTemplateResave(templateID string) bool {
	_, held := s.templateResaves.LoadOrStore(templateID, struct{}{})
	return !held
}

// templateResavesPending lists the templates whose snapshot a re-save is
// queued for or saving now, with when each was queued. A template held off
// after a failed save is not pending: its snapshot stays as it is.
func (s *Service) templateResavesPending() map[string]time.Time {
	s.templateResaveMu.Lock()
	defer s.templateResaveMu.Unlock()
	pending := make(map[string]time.Time, len(s.templateResaveQueue)+1)
	for _, id := range s.templateResaveQueue {
		pending[id] = s.templateResaveSince[id]
	}
	if s.templateResaveSaving != "" {
		pending[s.templateResaveSaving] = s.templateResaveSince[s.templateResaveSaving]
	}
	return pending
}

// releaseTemplateResave lets go of the flag: at once when the save worked
// or was no longer needed, else after templateResaveRetryAfter.
func (s *Service) releaseTemplateResave(templateID string, err error) {
	if err == nil || errors.Is(err, errTemplateMovedOn) {
		s.templateResaves.Delete(templateID)
		return
	}
	time.AfterFunc(templateResaveRetryAfter, func() { s.templateResaves.Delete(templateID) })
}

// ResaveTemplateForFormat saves a template's snapshot again, in the
// background, because this node's binary cannot load its format: a create
// met it and booted the template's disks instead. Satisfies the driver's
// TemplateFormatNotifier. Never blocks the create: the template is queued
// once however many creates report it, and its save re-reads the row under
// the template's snapshot lock, so a template another save already fixed
// is left alone. The new snapshot is pushed when the node pushes templates
// (resaveTemplateSnapshotLocked).
func (s *Service) ResaveTemplateForFormat(templateID string) {
	if s.templateSnapshotter == nil || s.templateCIDAllocator == nil || !s.claimTemplateResave(templateID) {
		return
	}
	s.queueTemplateResave(templateID)
}

// queueTemplateResave queues a template whose re-save flag the caller took,
// and starts the queue's worker when none is running. One worker saves the
// queued templates one at a time, for the start sweep and for creates
// alike. Each save boots a template VM, which holds a TAP slot, a build
// slot and the template VM's memory for up to the build timeout. A node
// can meet many such templates at once: after a new binary, when its probe
// latches late, or when the holds after failed saves end together. It must
// not boot one VM per template then. The flag keeps each template in the
// queue at most once, so the queue is never longer than the node's
// template count.
func (s *Service) queueTemplateResave(templateID string) {
	s.templateResaveMu.Lock()
	defer s.templateResaveMu.Unlock()
	s.templateResaveQueue = append(s.templateResaveQueue, templateID)
	if s.templateResaveSince == nil {
		s.templateResaveSince = map[string]time.Time{}
	}
	s.templateResaveSince[templateID] = time.Now()
	if s.templateResaveRunning {
		return
	}
	s.templateResaveRunning = true
	s.templateRebuildWG.Add(1)
	go s.drainTemplateResaves()
}

// drainTemplateResaves is the queue's worker. It ends when the queue is
// empty, under the same lock queueTemplateResave takes, so a template
// queued as it ends starts the next worker.
//
// When the queue is empty it counts the templates that need creating again
// (#1792) once more. That count left out the templates queued here, as a
// re-save can give a template a writable-root snapshot and so settle it
// (countTemplatesNeedingRecreate); now their new snapshots are known.
func (s *Service) drainTemplateResaves() {
	defer s.templateRebuildWG.Done()
	for {
		s.templateResaveMu.Lock()
		// The template saved last is no longer pending: its row holds its
		// new snapshot, or its old one after a failed save. Unless a create
		// queued it again once its flag was let go: that is a new wait.
		if !slices.Contains(s.templateResaveQueue, s.templateResaveSaving) {
			delete(s.templateResaveSince, s.templateResaveSaving)
		}
		if len(s.templateResaveQueue) == 0 {
			s.templateResaveQueue = nil
			s.templateResaveSaving = ""
			s.templateResaveRunning = false
			s.templateResaveMu.Unlock()
			s.flagTemplatesNeedingRecreateFromStore(context.Background(), "after saving template snapshots again")
			return
		}
		templateID := s.templateResaveQueue[0]
		s.templateResaveQueue = s.templateResaveQueue[1:]
		s.templateResaveSaving = templateID
		s.templateResaveMu.Unlock()

		err := s.withTemplateSnapshotLock(templateID, s.templateSaveTimeout(), func(ctx context.Context) error {
			return s.resaveTemplateSnapshotLocked(ctx, templateID)
		})
		s.releaseTemplateResave(templateID, err)
		if err != nil && !errors.Is(err, errTemplateMovedOn) {
			s.logger.Warn("template snapshot not saved again; it keeps its old snapshot until a create or the next start asks again",
				"template_id", templateID, "error", err)
		}
	}
}
