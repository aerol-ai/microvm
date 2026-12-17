//go:build !linux

package firecracker

import (
	"log/slog"
	"testing"
)

// The stubs in vmm_process_other.go and readahead_other.go: no cgroup v2,
// no /proc, so each refuses or does nothing. On Linux the same names read
// /proc and the cgroup tree; vmm_process_linux_test.go and
// readahead_linux_test.go test those.
func TestCoverage98HostSeamStubs(t *testing.T) {
	if err := moveToVMMCgroup(1, "g"); err == nil {
		t.Fatal("moveToVMMCgroup")
	}
	if _, err := vmmCgroupPIDs(); err != nil {
		t.Fatal(err)
	}
	if _, err := procStartTicks(1); err == nil {
		t.Fatal("procStartTicks")
	}
	if _, err := currentBootID(); err == nil {
		t.Fatal("boot id")
	}
	if _, err := openLiveProcess(1, 0); err == nil {
		t.Fatal("openLiveProcess")
	}
	if err := killCgroupStray(1); err == nil {
		t.Fatal("killCgroupStray")
	}
	if _, err := procCmdline(1); err == nil {
		t.Fatal("procCmdline")
	}
	if _, _, err := vmmProcessGroup(1); err == nil {
		t.Fatal("vmmProcessGroup")
	}
	if err := setVMMGroupFrozen("sb", true); err == nil {
		t.Fatal("setVMMGroupFrozen")
	}
	if vmmGroupFrozen("sb") {
		t.Fatal("frozen")
	}
	removeVMMGroup("sb")
	removeEmptyVMMGroups()
	fadviseWillNeed(nil, 0, 0)
	// snapshot_io_other.go's cgroup is off and has no folder. On Linux
	// path() is the folder under the configured root.
	if p := newSnapshotIOCgroup(slog.New(slog.DiscardHandler), "", 0).path(); p != "" {
		t.Fatalf("cgroup path off Linux = %q", p)
	}
}
