package firecracker

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime"
)

// writeTestManifest puts m as sandboxID's stop manifest, in <dir> or, with
// old, in <dir>.old as a crash between writeStopDir's renames leaves it.
func writeTestManifest(t *testing.T, d *Driver, sandboxID string, m sandboxSnapshotManifest, old bool) string {
	t.Helper()
	dir, _, _, _, _, _ := d.sandboxSnapshotPaths(sandboxID)
	if old {
		dir += ".old"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, sandboxSnapshotManifestName)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The pre-step's rule, by manifest: a KVM stop with neither a freeze nor
// a sync done needs a start and a stop before the Firecracker swap; any
// stop that flushed does not, nor a Nitro stop, nor a sandbox with no
// stop kept.
func TestStopUnflushed(t *testing.T) {
	at := time.Date(2026, 12, 10, 1, 2, 3, 0, time.UTC)
	for _, tc := range []struct {
		name string
		m    sandboxSnapshotManifest
		want bool
	}{
		{"a stop from before guest_flush", sandboxSnapshotManifest{}, true},
		{"an overlay root from before Release A", sandboxSnapshotManifest{GuestFlush: guestFlushRootOverlay}, true},
		{"an old agent from before Release A", sandboxSnapshotManifest{GuestFlush: guestFlushUnsupported}, true},
		{"a freeze that failed", sandboxSnapshotManifest{GuestFlush: guestFlushFailed}, true},
		{"a sync that failed", sandboxSnapshotManifest{GuestFlush: guestFlushRootOverlay, GuestSync: guestSyncFailed}, true},
		{"a sync skipped for time", sandboxSnapshotManifest{GuestFlush: guestFlushUnsupported, GuestSync: guestSyncSkipped, GuestSyncReason: guestSyncNoTime}, true},
		{"the guest froze", sandboxSnapshotManifest{GuestFlush: guestFlushDone}, false},
		{"the guest synced", sandboxSnapshotManifest{GuestFlush: guestFlushRootOverlay, GuestSync: guestSyncDone}, false},
		{"a cold stop keeps only disks", sandboxSnapshotManifest{Cold: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Driver{cfg: Config{RunDir: t.TempDir()}}
			id := "sb-flush"
			tc.m.Version, tc.m.SandboxID, tc.m.VsockCID, tc.m.CreatedAt = 1, id, 3, at
			writeTestManifest(t, d, id, tc.m, false)
			got, stoppedAt, err := d.StopUnflushed(id)
			if err != nil || got != tc.want {
				t.Fatalf("StopUnflushed = %v, %v; want %v", got, err, tc.want)
			}
			if !stoppedAt.Equal(at) {
				t.Fatalf("stoppedAt = %s, want the manifest's created_at %s", stoppedAt, at)
			}
		})
	}
}

// It only reads. The stop folder a crash left as <dir>.old is read where
// it is and never renamed back: a stop of the same sandbox may be swapping
// its folder in right then (writeStopDir), and this read holds no lock.
func TestStopUnflushedOnlyReads(t *testing.T) {
	d := &Driver{cfg: Config{RunDir: t.TempDir()}}
	id := "sb-old-dir"
	old := writeTestManifest(t, d, id, sandboxSnapshotManifest{Version: 1, SandboxID: id, VsockCID: 3}, true)
	got, _, err := d.StopUnflushed(id)
	if err != nil || !got {
		t.Fatalf("StopUnflushed(.old) = %v, %v; want an unflushed stop", got, err)
	}
	dir, _, _, _, _, _ := d.sandboxSnapshotPaths(id)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the read made %s (%v); it must change nothing", dir, err)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("the read moved %s: %v", old, err)
	}
	// With <dir> in place, its manifest wins over a leftover .old.
	writeTestManifest(t, d, id, sandboxSnapshotManifest{Version: 1, SandboxID: id, VsockCID: 3, GuestFlush: guestFlushDone}, false)
	if got, _, err := d.StopUnflushed(id); err != nil || got {
		t.Fatalf("StopUnflushed = %v, %v; want the flushed stop in place", got, err)
	}
	// <dir> in place with no manifest is not the crash's shape (that one
	// has no <dir>): the .old beside it is not read, and there is no stop.
	other := "sb-dir-no-manifest"
	writeTestManifest(t, d, other, sandboxSnapshotManifest{Version: 1, SandboxID: other, VsockCID: 3}, true)
	dir, _, _, _, _, _ = d.sandboxSnapshotPaths(other)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, _, err := d.StopUnflushed(other); err != nil || got {
		t.Fatalf("StopUnflushed = %v, %v; want no stop: the .old is read only when <dir> is gone", got, err)
	}
}

func TestStopUnflushedRefusals(t *testing.T) {
	d := &Driver{cfg: Config{RunDir: t.TempDir()}}
	// No stop kept: nothing to flush, and no error.
	if got, _, err := d.StopUnflushed("sb-none"); err != nil || got {
		t.Fatalf("no stop folder = %v, %v", got, err)
	}
	// A folder with no manifest and no .old: nothing either.
	dir, _, _, _, _, _ := d.sandboxSnapshotPaths("sb-empty")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, _, err := d.StopUnflushed("sb-empty"); err != nil || got {
		t.Fatalf("empty stop folder = %v, %v", got, err)
	}
	for _, tc := range []struct {
		name, id string
		raw      string
		want     string
	}{
		{"not JSON", "sb-bad", "{", "decode"},
		{"another version", "sb-v2", `{"version":2,"sandbox_id":"sb-v2"}`, "version=2"},
		{"another sandbox's", "sb-mine", `{"version":1,"sandbox_id":"sb-theirs"}`, `belongs to "sb-theirs"`},
	} {
		dir, _, _, _, _, path := d.sandboxSnapshotPaths(tc.id)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(tc.raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := d.StopUnflushed(tc.id); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	if _, _, err := d.StopUnflushed("../x"); err == nil {
		t.Fatal("a bad sandbox ID was read")
	}
	// A manifest that cannot be read (a folder where the file should be).
	dir, _, _, _, _, path := d.sandboxSnapshotPaths("sb-unreadable")
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil || dir == "" {
		t.Fatal(err)
	}
	if _, _, err := d.StopUnflushed("sb-unreadable"); err == nil || !strings.Contains(err.Error(), "read sandbox snapshot manifest") {
		t.Fatalf("unreadable manifest: err = %v", err)
	}
	// A Nitro node keeps disks only: never a stop to flush.
	nitro := &Driver{cfg: Config{RunDir: d.cfg.RunDir, Backend: config.FirecrackerBackendNitro}}
	if got, _, err := nitro.StopUnflushed("sb-bad"); err != nil || got {
		t.Fatalf("nitro = %v, %v", got, err)
	}
}

// End to end with A3's stop: the manifest a real KVM stop writes is read
// as the pre-step needs. A guest that froze, or whose old agent synced
// over its exec API, is flushed; one whose sync failed is not.
func TestStopUnflushedReadsARealStop(t *testing.T) {
	failExec := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"no shell found in the sandbox"}`))
	}
	for _, tc := range []struct {
		name   string
		freeze string
		answer func(http.ResponseWriter, *http.Request)
		want   bool
	}{
		{"the guest froze", "", nil, false},
		{"an old agent synced over exec", overlayRefusalOld, nil, false},
		{"a new agent synced by itself", overlayRefusalSynced, nil, false},
		{"no shell to sync with", overlayRefusalOld, failExec, true},
		{"a freeze that failed", "freeze root filesystem: device busy", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "sb-real-" + strings.ReplaceAll(tc.name, " ", "-")
			f, ip, exec, _ := guestSyncFixture(t, id, tc.freeze)
			exec.answer = tc.answer
			ctx := runtime.WithGuestAgent(context.Background(), runtime.GuestAgent{Address: ip, Token: syncTokenCanary})
			before := time.Now().Add(-time.Second)
			if err := f.driver.Stop(ctx, id); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			got, stoppedAt, err := f.driver.StopUnflushed(id)
			if err != nil || got != tc.want {
				t.Fatalf("StopUnflushed = %v, %v; want %v", got, err, tc.want)
			}
			if stoppedAt.Before(before) {
				t.Fatalf("stoppedAt = %s, want this stop's time", stoppedAt)
			}
		})
	}
}
