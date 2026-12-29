package firecracker

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// The jailer's default user moved from uid 1000 to 61002 (#2460). A
// template or a stopped sandbox's snapshot made while VMs ran as 1000
// starts after the upgrade: every file its VM reads is staged for the
// jailer's ids of the day when the VM starts, so none is left 1000's.

const oldJailerID = 1000

// stagedForNewJailer checks every regular file in the VM's run dir: it was
// staged (chowned) since call from, last for the current jailer, and never
// for the old one. Shared files are root's with the jailer's group, the
// VM's own files the jailer's user's.
func stagedForNewJailer(t *testing.T, owners *ownerHistory, runDir string, from int) {
	t.Helper()
	entries, err := os.ReadDir(runDir)
	if err != nil {
		t.Fatal(err)
	}
	newID := config.DefaultJailerID
	staged := 0
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		p := filepath.Join(runDir, e.Name())
		calls := owners.of(t, p, from)
		if len(calls) == 0 {
			t.Errorf("%s: never staged for the jailer when the VM started", e.Name())
			continue
		}
		for _, c := range calls {
			if c.uid == oldJailerID || c.gid == oldJailerID {
				t.Errorf("%s: given to the old jailer's ids %d:%d", e.Name(), c.uid, c.gid)
			}
		}
		if last := calls[len(calls)-1]; last.gid != newID || (last.uid != 0 && last.uid != newID) {
			t.Errorf("%s: left %d:%d, want root's or %d's, group %d", e.Name(), last.uid, last.gid, newID, newID)
		}
		staged++
	}
	if staged == 0 {
		t.Fatalf("no file staged in %s", runDir)
	}
}

// TestWarmSlotOfTemplateFromOldJailerUser: a template whose rootfs and
// snapshot were staged for slots run as 1000 fills a warm slot run as
// 61002, with each file it reads staged for 61002.
func TestWarmSlotOfTemplateFromOldJailerUser(t *testing.T) {
	owners := recordOwnerHistory(t)
	rootfs, mem, state := writeWarmTemplate(t)
	spawn := func(id string, jailer int) string {
		f, chroot := newJailedWarmFixture(t)
		f.driver.cfg.JailerUID, f.driver.cfg.JailerGID = jailer, jailer
		if _, err := f.driver.WarmSpawn(context.Background(), WarmSpawnRequest{
			SlotID: id, TemplateID: "tpl-old", RootfsPath: rootfs,
			SnapshotMemoryPath: mem, SnapshotStatePath: state, VsockCID: 200, HasOverlay: true,
		}); err != nil {
			t.Fatalf("warm spawn as %d: %v", jailer, err)
		}
		return chroot
	}
	spawn("vmms-old-jailer", oldJailerID)
	from := owners.len()
	stagedForNewJailer(t, owners, spawn("vmms-new-jailer", config.DefaultJailerID), from)
}

// TestStoppedSandboxSnapshotFromOldJailerUser: a stopped sandbox's
// snapshot taken while it ran as 1000 restores as 61002: its rootfs, its
// overlay and the snapshot's memory and state are staged for 61002.
func TestStoppedSandboxSnapshotFromOldJailerUser(t *testing.T) {
	owners := recordOwnerHistory(t)
	snapDir := t.TempDir()
	mem, state := writeLoadArtifacts(t, snapDir)
	restore := func(jailer int) (string, int) {
		runDir := t.TempDir()
		rootfs, overlay := filepath.Join(runDir, rootfsFileName), filepath.Join(runDir, overlayFileName)
		for _, p := range []string{rootfs, overlay} {
			if err := os.WriteFile(p, []byte(filepath.Base(p)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		d := &Driver{cfg: Config{UseJailer: true, JailerUID: jailer, JailerGID: jailer}}
		from := owners.len()
		if err := d.configureSandboxSnapshotRestore(context.Background(), newFakeClient(), &sandboxSnapshotManifest{HasOverlay: true},
			mem, state, rootfs, &TapSlot{TapName: "tap0"}, overlay); err != nil {
			t.Fatalf("restore as %d: %v", jailer, err)
		}
		return runDir, from
	}
	restore(oldJailerID)
	runDir, from := restore(config.DefaultJailerID)
	stagedForNewJailer(t, owners, runDir, from)
}
