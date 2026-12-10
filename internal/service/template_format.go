package service

import (
	"context"
	"errors"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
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
// templateResaveRetryAfter ago. With withTemplateSnapshotLock, this makes
// one re-save for any number of creates and the start sweep.
func (s *Service) claimTemplateResave(templateID string) bool {
	_, held := s.templateResaves.LoadOrStore(templateID, struct{}{})
	return !held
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
// TemplateFormatNotifier. Never blocks the create: one re-save runs for
// the template however many creates report it, under the template's
// snapshot lock, and it re-reads the row there, so a template another save
// already fixed is left alone. The new snapshot is pushed only for a
// template this node built (resaveTemplateSnapshotLocked).
func (s *Service) ResaveTemplateForFormat(templateID string) {
	if s.templateSnapshotter == nil || s.templateCIDAllocator == nil || !s.claimTemplateResave(templateID) {
		return
	}
	timeout := s.templateSaveTimeout()
	s.templateRebuildWG.Add(1)
	go func() {
		defer s.templateRebuildWG.Done()
		err := s.withTemplateSnapshotLock(templateID, timeout, func(ctx context.Context) error {
			tpl, err := s.store.GetTemplate(ctx, templateID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return errTemplateMovedOn
				}
				return err
			}
			return s.resaveTemplateSnapshotLocked(ctx, tpl)
		})
		s.releaseTemplateResave(templateID, err)
		switch {
		case errors.Is(err, errTemplateMovedOn):
			// Saved again or changed by someone else meanwhile.
		case err != nil:
			s.logger.Warn("template snapshot not saved again for the snapshot format; creates keep booting its disks",
				"template_id", templateID, "error", err)
		default:
			s.logger.Info("audit template snapshot saved again",
				"template_id", templateID, "reason", "snapshot_format", "binary_format", s.binarySnapshotFormat())
		}
	}()
}
