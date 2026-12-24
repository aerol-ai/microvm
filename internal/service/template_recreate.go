package service

// template_recreate.go finds the Firecracker templates whose sandboxes may
// have no DNS (#1792) and tells the operator to create them again. It never
// rebuilds one itself: a rebuild pulls the image tag again, so the disk's
// bytes could change without anyone choosing that, and a template's disk
// must stay the one its operator built and checked.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// templateDiskRecordFilename sits next to a template's disk (rootfs.ext4).
const templateDiskRecordFilename = "disk.json"

// templateDiskRecord is what the build that made a template's disk put on
// it, written next to the disk by kickTemplateBuild. A re-save and a
// snapshot rebuild reuse the disk, so they keep its record, and a push
// carries it with the disk, so a pull puts it back (template_push.go,
// template_pull.go). A disk with no record was built by a release before
// the record existed.
type templateDiskRecord struct {
	// ResolvConf: the build put /etc/resolv.conf on the disk (#1792). Before
	// that, the guest's init copied the resolvers there at boot, which fails
	// on a read-only root.
	ResolvConf bool `json:"resolv_conf"`
}

// maxTemplateDiskRecordBytes bounds a record read from a pulled template.
// One written here is a few dozen bytes.
const maxTemplateDiskRecordBytes = 4 << 10

func writeTemplateDiskRecord(dir string, rec templateDiskRecord) error {
	buf, _ := json.Marshal(rec) // a struct of a bool always encodes
	return os.WriteFile(filepath.Join(dir, templateDiskRecordFilename), buf, 0o644)
}

// decodeTemplateDiskRecord decodes a record of at most
// maxTemplateDiskRecordBytes.
func decodeTemplateDiskRecord(buf []byte) (templateDiskRecord, bool) {
	var rec templateDiskRecord
	if len(buf) > maxTemplateDiskRecordBytes || json.Unmarshal(buf, &rec) != nil {
		return templateDiskRecord{}, false
	}
	return rec, true
}

// readTemplateDiskRecord reads the record next to the disk at rootfsPath.
// ok is false with no record, or one that does not decode: a disk built
// before the record, as far as anyone can tell.
func readTemplateDiskRecord(rootfsPath string) (rec templateDiskRecord, ok bool) {
	buf, err := os.ReadFile(filepath.Join(filepath.Dir(rootfsPath), templateDiskRecordFilename))
	if err != nil {
		return templateDiskRecord{}, false
	}
	return decodeTemplateDiskRecord(buf)
}

// templateDiskHasResolvConf reads the record next to the disk at
// rootfsPath. No record, or one that does not decode, counts as a disk
// built before the record.
func templateDiskHasResolvConf(rootfsPath string) bool {
	rec, ok := readTemplateDiskRecord(rootfsPath)
	return ok && rec.ResolvConf
}

// templateNeedsRecreate says whether a template's sandboxes may have no DNS,
// so an operator must create it again (#1792). Only a template a sandbox
// can boot from counts (the statuses templateResolverAdapter accepts).
//
// It is affected when its disk has no record of /etc/resolv.conf and
// nothing shows its guest could write the file at boot. A snapshot whose
// guest had a writable root shows that (firecracker.HasRootOverlay on the
// row's checksum): its init copied the resolvers in before the save, and
// every clone starts from there. Any other template without the record
// counts, read-only root or not snapshotted: a cold-booted one whose init
// would get a writable root is a false alarm, never a missed one.
func templateNeedsRecreate(tpl *models.Template) bool {
	switch tpl.Status {
	case models.TemplateStatusReady, models.TemplateStatusReadyNoSnapshot, models.TemplateStatusUnhealthy:
	default:
		return false
	}
	if tpl.RootfsPath == "" || firecracker.HasRootOverlay(tpl.SnapshotChecksum) {
		return false
	}
	return !templateDiskHasResolvConf(tpl.RootfsPath)
}

// countTemplatesNeedingRecreate lists this node's templates and counts the
// ones that need creating again (templateNeedsRecreate) into the
// aerolvm_firecracker_templates_needing_recreate gauge, and logs one
// warning per template per start, with what to do. It changes no template.
// It returns the list, for GET /v1/templates.
//
// It is the only code that sets the gauge, and it runs one count at a time
// (templateRecreateCountMu), with the list read inside: the count that sets
// the gauge last is the one that read the newest list. A count that took a
// list from its caller could read it before a re-save ended and set the
// gauge after the count that ran when it ended, from the old snapshot.
//
// A template whose snapshot a re-save is queued for or saving now is left
// out, counted and warned about by the count that runs when the re-saves
// end (drainTemplateResaves): a re-save of a disk whose guest gets a
// writable root gives it a writable-root snapshot, which settles it, so
// counting it before would be a false alarm. The pending re-saves are read
// before the list: a re-save that ends between the two reads is still left
// out, and the count when the re-saves end takes it in. Read the other way,
// the list could hold the old snapshot and the pending set no longer the
// template, and the count would warn about a template its re-save settled.
//
// A template stays out for at most one save's time limit
// (templateSaveTimeout) from when it was queued. A re-save waits for the
// ones queued before it and for the template's snapshot lock, so it can
// take longer; past the limit the template is counted, and its warning
// says its re-save is still pending. That fails toward a false alarm,
// which the count when the re-saves end takes off the gauge, never toward
// a template left out for as long as a re-save hangs.
//
// It reads one small file per template whose snapshot does not settle the
// question, so it runs at start, when the re-saves end and when an
// operator lists templates, never on a create or a warm-pool refill.
func (s *Service) countTemplatesNeedingRecreate(ctx context.Context) ([]*models.Template, error) {
	s.templateRecreateCountMu.Lock()
	defer s.templateRecreateCountMu.Unlock()
	pending := s.templateResavesPending()
	if s.testAfterRecreateCountPending != nil {
		s.testAfterRecreateCountPending()
	}
	templates, err := s.store.ListTemplates(ctx)
	if err != nil {
		return nil, err
	}
	var count int64
	now, limit := time.Now(), s.templateSaveTimeout()
	for _, tpl := range templates {
		since, isPending := pending[tpl.ID]
		overdue := isPending && now.Sub(since) >= limit
		if (isPending && !overdue) || !templateNeedsRecreate(tpl) {
			continue
		}
		count++
		if _, warned := s.templateRecreateWarned.LoadOrStore(tpl.ID, struct{}{}); warned {
			continue
		}
		attrs := []any{"template_id", tpl.ID, "image", tpl.Image, "status", tpl.Status,
			"why", "an older release built its disk without /etc/resolv.conf, so name lookups can fail with \"bad address\" (musl) or \"Temporary failure in name resolution\" (glibc)",
			"fix", "create a new template from the same image under a new name, move new sandboxes to it, then delete this one; sandboxd never rebuilds a template by itself"}
		if overdue {
			attrs = append(attrs, "resave_pending_for", now.Sub(since).Round(time.Second).String(),
				"note", "a re-save of its snapshot is still pending, longer than one save may take; it is counted now, and the count when the re-saves end drops it from the gauge if the new snapshot settles it")
		}
		s.logger.Warn("template must be created again: its sandboxes may have no DNS", attrs...)
	}
	templatesNeedingRecreateGauge.Set(count)
	return templates, nil
}

// ListTemplatesCountingRecreate is GET /v1/templates' local list: this
// node's templates, counted as countTemplatesNeedingRecreate counts them.
// The warm pool's refill lists with ListTemplates, which does not count.
func (s *Service) ListTemplatesCountingRecreate(ctx context.Context) ([]*models.Template, error) {
	return s.countTemplatesNeedingRecreate(ctx)
}

// FlagTemplatesNeedingRecreateAtStart counts the templates needing
// recreate once per start, after the start has queued its re-saves. A list
// failure is only logged: the next list or start counts again.
func (s *Service) FlagTemplatesNeedingRecreateAtStart(ctx context.Context) {
	s.flagTemplatesNeedingRecreateFromStore(ctx, "at start")
}

func (s *Service) flagTemplatesNeedingRecreateFromStore(ctx context.Context, when string) {
	if _, err := s.countTemplatesNeedingRecreate(ctx); err != nil {
		s.logger.Warn("flag templates needing recreate: list failed", "when", when, "error", err)
	}
}
