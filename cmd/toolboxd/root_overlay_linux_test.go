//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The real system calls, each only where it cannot change the machine the
// test runs on: statfs, a folder in a temp dir, an unmount of a folder
// that is no mount, a mount of a device that does not exist, and a move
// into a folder that does not exist (it fails at open, before any
// pivot_root). makeRootPrivate and a real pivot are never called: as root
// they would change this machine's own root. The full move runs on a real
// kernel in the PR's container check and on the live KVM kit (fchost
// part C).
func TestLinuxRootOverlayOpsSafeCalls(t *testing.T) {
	ops := linuxRootOverlayOps{}
	if _, err := ops.rootIsOverlay(); err != nil {
		t.Fatalf("rootIsOverlay: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "a", "b")
	if err := ops.mkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdirAll: %v", err)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("mkdirAll made %v, %v", info, err)
	}
	if err := ops.unmount(dir); err == nil {
		t.Fatal("unmounted a folder that is no mount")
	}
	if err := ops.mountDisk(filepath.Join(t.TempDir(), "no-such-disk"), dir); err == nil {
		t.Fatal("mounted a device that does not exist")
	}
	err := ops.pivotInto(filepath.Join(t.TempDir(), "no-such-root"))
	if err == nil || !strings.Contains(err.Error(), "open") {
		t.Fatalf("pivotInto a missing folder = %v, want an open error before any pivot", err)
	}
}
