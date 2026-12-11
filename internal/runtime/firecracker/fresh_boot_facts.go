package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
)

// Writing down a stop's fresh-boot facts (plans/firecracker-v1.18-kvm.md
// D12). A fresh boot of a stop that recorded no disk layout or VM size
// (every stop from before Release A) reads them from its template's row,
// and only while the row's snapshot is no newer than the sandbox
// (keptTemplate): a save puts the root drive as the settings of the day
// say, and gives the snapshot a new CID. Release A's first start saves
// every x86_64 template again (nested virtualization), and Release B's
// binary saves every template again (its format). So such a stop, still
// stopped when Release B lands, could never be started again.
//
// So a start of sandboxd writes down, before any template is saved again,
// what that fresh boot would read from the row today (planFreshBoot):
//
//   - for a stopped sandbox, on its stop's manifest, as fresh_boot. A fresh
//     boot reads it before the row; a restore takes its layout as the
//     VM's, so the next stop records the layout itself; a move carries it
//     with the file. It is the stop's own: a new stop replaces the
//     manifest, and a delete removes it with the folder.
//   - for a running VM a release before Release A started (taken over by
//     AdoptRunningVMs, so its record has no layout), in its facts and its
//     record, so its next stop records the layout.
//
// The service calls it once per sandbox at a start of sandboxd, under the
// sandbox's lifecycle lock and the template's snapshot lock (internal/
// service fresh_boot_facts.go).

// freshBootFacts is what planFreshBoot worked out from the template's row
// for a stop that did not record its layout, its size, or both. The size
// is whole vCPUs and MiB, as a manifest's vcpu_count and mem_size_mib.
type freshBootFacts struct {
	RootReadOnly bool `json:"root_read_only"`
	RootOverlay  bool `json:"root_overlay"`
	VcpuCount    int  `json:"vcpu_count"`
	MemSizeMib   int  `json:"mem_size_mib"`
	// MadeFromSnapshot: the row said the VM was made from the template's
	// snapshot (madeFromSnapshot), so it ran with the template's size.
	MadeFromSnapshot bool `json:"made_from_snapshot"`
	// LayoutFrom and SizeFrom say where planFreshBoot took each:
	// "template", "record" or "manifest".
	LayoutFrom string `json:"layout_from"`
	SizeFrom   string `json:"size_from"`
	// TemplateID and RecordedAt say which row it was read from, and when,
	// for whoever reads the file.
	TemplateID string    `json:"template_id"`
	RecordedAt time.Time `json:"recorded_at"`
}

// usable reports whether f holds a whole size and says where each fact came
// from. One that lacks any of them (damaged, or from a build that wrote
// less) is not used: the fresh boot falls back to the row, as before.
func (f *freshBootFacts) usable() bool {
	return f != nil && f.VcpuCount > 0 && f.MemSizeMib > 0 && f.LayoutFrom != "" && f.SizeFrom != ""
}

// diskLayout is the layout a VM restored from m keeps: the one the stop
// recorded, else the one written down for it, else unknown (nil).
func (m *sandboxSnapshotManifest) diskLayout() *DiskLayout {
	if m.DiskLayout != nil {
		return m.DiskLayout
	}
	if m.FreshBoot.usable() {
		return &DiskLayout{RootReadOnly: m.FreshBoot.RootReadOnly, RootOverlay: m.FreshBoot.RootOverlay}
	}
	return nil
}

// facts is what p keeps for a stop's manifest.
func (p freshBootPlan) facts(templateID string, now time.Time) freshBootFacts {
	return freshBootFacts{
		RootReadOnly: p.layout.sharedRoot, RootOverlay: p.layout.rootOverlay,
		VcpuCount: vcpuFromRequest(p.req.CPU), MemSizeMib: p.req.MemoryMB,
		MadeFromSnapshot: p.cloned, LayoutFrom: p.layoutFrom, SizeFrom: p.sizeFrom,
		TemplateID: templateID, RecordedAt: now.UTC(),
	}
}

// templateRecordResolver is a TemplateResolver that can read a template's
// row without fetching its files (the daemon's adapter). A fresh boot and
// the back-fill need the row alone, and a back-fill at the start of
// sandboxd must not pull a template from a registry. ResolveRecord answers
// (nil, nil) for a row that is not there, which keptTemplate reads as gone
// (FreshBootFactsUnknown); an error is a row that could not be read.
type templateRecordResolver interface {
	ResolveRecord(ctx context.Context, templateID string) (*TemplateResolution, error)
}

// errStopChanged: the stop's manifest on disk is no longer the one the
// facts were worked out for.
var errStopChanged = errors.New("the stop changed while its fresh-boot facts were worked out")

// RecordFreshBootFacts writes down what a fresh boot of sandboxID would
// read from its template's row today, where its stop or its running VM
// does not record it. spec is the sandbox's record, as a start hands it.
// The caller holds the sandbox's lifecycle lock (no start, stop or move
// meanwhile) and the template's snapshot lock (no save meanwhile).
//
// Nothing is written when nothing is missing, for an image's sandbox
// (its fresh boot reads the record alone), on a Nitro node, or when the
// row can no longer tell (FreshBootFactsUnknown, with the fresh boot's own
// refusal): the fresh boot then refuses as before. Calling it again finds
// the facts present and changes nothing.
func (d *Driver) RecordFreshBootFacts(ctx context.Context, sandboxID string, spec sbruntime.StartSpec) (sbruntime.FreshBootFactsOutcome, error) {
	if err := validateSandboxID(sandboxID); err != nil {
		return sbruntime.FreshBootFactsFailed, fmt.Errorf("firecracker runtime: fresh-boot facts: %w", err)
	}
	// A Nitro start boots its disks with a root of their own every time.
	if d.nitro() || spec.TemplateID == "" {
		return sbruntime.FreshBootFactsNotNeeded, nil
	}
	d.mu.Lock()
	_, running := d.vmms[sandboxID]
	facts, cid := d.facts[sandboxID], d.guestCID[sandboxID]
	d.mu.Unlock()
	if running {
		return d.recordRunningLayout(ctx, sandboxID, spec, facts, cid)
	}
	return d.recordStopFacts(ctx, sandboxID, spec)
}

// recordStopFacts is RecordFreshBootFacts for a stopped sandbox: the facts
// go on its stop's manifest as fresh_boot, if the file is still that stop.
func (d *Driver) recordStopFacts(ctx context.Context, sandboxID string, spec sbruntime.StartSpec) (sbruntime.FreshBootFactsOutcome, error) {
	m, err := d.readSandboxSnapshotManifest(sandboxID)
	if errors.Is(err, os.ErrNotExist) {
		return sbruntime.FreshBootFactsNotNeeded, nil
	}
	if err != nil {
		return sbruntime.FreshBootFactsFailed, fmt.Errorf("firecracker runtime: fresh-boot facts of %s: %w", sandboxID, err)
	}
	switch {
	case m.Cold:
		// A Nitro stop: started from its disks with a root of their own.
		return sbruntime.FreshBootFactsNotNeeded, nil
	case m.VcpuCount > 0 && m.MemSizeMib > 0 && m.DiskLayout != nil, m.FreshBoot.usable():
		return sbruntime.FreshBootFactsPresent, nil
	}
	plan, outcome, err := d.planFromRow(ctx, sandboxID, m, spec)
	if err != nil {
		return outcome, err
	}
	facts := plan.facts(spec.TemplateID, time.Now())
	_, _, _, _, _, path := d.sandboxSnapshotPaths(sandboxID)
	err = editManifest(path, func(fields map[string]json.RawMessage) error {
		if err := sameStop(fields, m); err != nil {
			return err
		}
		value, err := json.Marshal(facts)
		if err != nil {
			return err
		}
		fields["fresh_boot"] = value
		return nil
	})
	if err != nil {
		return sbruntime.FreshBootFactsFailed, fmt.Errorf("firecracker runtime: fresh-boot facts of %s: write them down: %w", sandboxID, err)
	}
	d.log().Info("firecracker: wrote down a stop's fresh-boot facts while its template's row still tells them",
		"sandbox_id", sandboxID, "template_id", spec.TemplateID,
		"root_read_only", facts.RootReadOnly, "root_overlay", facts.RootOverlay, "layout_from", facts.LayoutFrom,
		"vcpus", facts.VcpuCount, "memory_mb", facts.MemSizeMib, "size_from", facts.SizeFrom,
		"made_from_snapshot", facts.MadeFromSnapshot)
	return sbruntime.FreshBootFactsRecorded, nil
}

// sameStop checks that the manifest's fields on disk are still the stop m
// was read from: the same sandbox, memory, CID and time. A stop that
// replaced it meanwhile records its own facts.
func sameStop(fields map[string]json.RawMessage, m *sandboxSnapshotManifest) error {
	raw, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	var cur sandboxSnapshotManifest
	if err := json.Unmarshal(raw, &cur); err != nil {
		return fmt.Errorf("decode the manifest: %w", err)
	}
	if cur.SandboxID != m.SandboxID || cur.SnapshotChecksum != m.SnapshotChecksum || cur.VsockCID != m.VsockCID || !cur.CreatedAt.Equal(m.CreatedAt) {
		return errStopChanged
	}
	return nil
}

// recordRunningLayout is RecordFreshBootFacts for a running VM: one taken
// over from a release that did not record its layout gets it in its facts
// and its record, so its next stop writes it into the manifest. The size
// is not kept: that stop reads it from the VMM.
func (d *Driver) recordRunningLayout(ctx context.Context, sandboxID string, spec sbruntime.StartSpec, facts vmFacts, cid uint32) (sbruntime.FreshBootFactsOutcome, error) {
	if facts.DiskLayout != nil {
		return sbruntime.FreshBootFactsPresent, nil
	}
	// The VM's CID, as its stop would record it, tells a clone from a
	// template boot (madeFromSnapshot).
	plan, outcome, err := d.planFromRow(ctx, sandboxID, &sandboxSnapshotManifest{SandboxID: sandboxID, VsockCID: cid}, spec)
	if err != nil {
		return outcome, err
	}
	layout := plan.layout.layout()
	d.mu.Lock()
	_, running := d.vmms[sandboxID]
	cur := d.facts[sandboxID]
	if !running || cur.DiskLayout != nil {
		d.mu.Unlock()
		// Gone, or given a layout meanwhile: nothing of ours to keep.
		return sbruntime.FreshBootFactsPresent, nil
	}
	cur.DiskLayout = layout
	d.facts[sandboxID] = cur
	d.mu.Unlock()
	if err := d.setVMMRecordLayout(sandboxID, layout); err != nil {
		return sbruntime.FreshBootFactsFailed, fmt.Errorf("firecracker runtime: fresh-boot facts of %s: the running VM has its layout until sandboxd stops, but its record could not keep it: %w", sandboxID, err)
	}
	d.log().Info("firecracker: wrote down a running VM's disk layout while its template's row still tells it",
		"sandbox_id", sandboxID, "template_id", spec.TemplateID,
		"root_read_only", layout.RootReadOnly, "root_overlay", layout.RootOverlay, "layout_from", plan.layoutFrom)
	return sbruntime.FreshBootFactsRecorded, nil
}

// planFromRow is planFreshBoot for m on the sandbox's own slot: what a
// fresh boot would read from the template's row now. A row that cannot
// tell is FreshBootFactsUnknown; any other error FreshBootFactsFailed.
func (d *Driver) planFromRow(ctx context.Context, sandboxID string, m *sandboxSnapshotManifest, spec sbruntime.StartSpec) (freshBootPlan, sbruntime.FreshBootFactsOutcome, error) {
	slot, err := d.keptSlot(ctx, sandboxID)
	if err != nil {
		return freshBootPlan{}, sbruntime.FreshBootFactsFailed, err
	}
	plan, err := d.planFreshBoot(ctx, m, spec, slot.VsockCID)
	switch {
	case errors.Is(err, errFreshBootLayoutUnknown):
		return freshBootPlan{}, sbruntime.FreshBootFactsUnknown, fmt.Errorf("firecracker runtime: fresh-boot facts of %s: %w", sandboxID, err)
	case err != nil:
		return freshBootPlan{}, sbruntime.FreshBootFactsFailed, fmt.Errorf("firecracker runtime: fresh-boot facts of %s: %w", sandboxID, err)
	}
	return plan, "", nil
}

// setVMMRecordLayout writes layout into sandboxID's VM record, so the next
// sandboxd takes it back with the VM (vmmRecord.facts). With no record (a
// host that cannot hand VMs over, or a record lost) the VM's facts keep it
// for this sandboxd only.
func (d *Driver) setVMMRecordLayout(sandboxID string, layout *DiskLayout) error {
	dir := d.vmmRecordDir()
	if dir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, sandboxID+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rec vmmRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return fmt.Errorf("decode the record: %w", err)
	}
	if rec.SandboxID != sandboxID {
		return fmt.Errorf("the record belongs to %q", rec.SandboxID)
	}
	rec.DiskLayout = layout
	return writeRecordFile(dir, rec)
}
