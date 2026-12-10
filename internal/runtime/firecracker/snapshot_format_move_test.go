package firecracker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// withFormat gives f a Firecracker binary that writes format, probed as
// at daemon start: a VM made then records the format, its stop's manifest
// keeps it, and an import checks the binary loads it.
func withFormat(t *testing.T, f *driverFixture, format string) *fakeFirecracker {
	t.Helper()
	fc := newFakeFirecracker(t, "v1.15.1", format, "echo "+format)
	f.driver.cfg.FirecrackerBinary = fc.bin
	f.driver.ProbeFirecracker(context.Background())
	return fc
}

// moveNode is a KVM node for a move test: newDriverFixture with a binary
// of format v9.0.0.
func moveNode(t *testing.T) *driverFixture {
	t.Helper()
	f := newDriverFixture(t)
	withFormat(t, f, "v9.0.0")
	return f
}

// swapBinary rewrites fc in place as a binary of another format, and
// probes it again, as an upgrade that swapped the file does.
func swapBinary(t *testing.T, d *Driver, fc *fakeFirecracker, format string) {
	t.Helper()
	fc.write(t, "v1.18.0", format, "echo "+format)
	if _, err := d.firecrackerProbeNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := d.SnapshotFormat(); got != firecracker.SnapshotFormat(format) {
		t.Fatalf("after the swap the node's format = %q, want %q", got, format)
	}
}

// manifestKeys is the manifest's JSON on disk, key by key.
func manifestKeys(t *testing.T, d *Driver, id string) map[string]json.RawMessage {
	t.Helper()
	_, _, _, _, _, path := d.sandboxSnapshotPaths(id)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	return keys
}

// The node's format is the latch's, read with no exec: a binary swapped
// since stays unseen until something probes again (the import does). A
// Nitro node, and one whose probe never worked, report none.
func TestNodeSnapshotFormat(t *testing.T) {
	f := newDriverFixture(t)
	if got := f.driver.SnapshotFormat(); got != firecracker.SnapshotFormatUnknown {
		t.Fatalf("a node never probed reports %q", got)
	}
	fc := withFormat(t, f, "v9.0.0")
	if got := f.driver.SnapshotFormat(); got != "v9.0.0" {
		t.Fatalf("node format = %q, want v9.0.0", got)
	}
	before := len(fc.runs(t))
	fc.write(t, "v1.18.0", "v12.0.0", "")
	if got := f.driver.SnapshotFormat(); got != "v9.0.0" || len(fc.runs(t)) != before {
		t.Fatalf("node format = %q after %d runs; want the latched v9.0.0 and no run", got, len(fc.runs(t))-before)
	}
	n := nitroFixture(t, 4)
	withFormat(t, n, "v9.0.0")
	if got := n.driver.SnapshotFormat(); got != firecracker.SnapshotFormatUnknown {
		t.Fatalf("a Nitro node reports %q", got)
	}
}

// Each sandbox's own format: a running VM's is the binary's it started
// under, a stopped one's its manifest's, and either can be older than its
// node's after a swap. A stop from before Release A is described once,
// and its manifest keeps the answer, every other key as it was.
func TestSandboxSnapshotFormat(t *testing.T) {
	ctx := context.Background()

	t.Run("an old VM", func(t *testing.T) {
		f := newDriverFixture(t)
		fc := withFormat(t, f, "v9.0.0")
		kvmCreate(t, f, "sb-old-vm")
		swapBinary(t, f.driver, fc, "v12.0.0")
		got, running, err := f.driver.SandboxSnapshotFormat(ctx, "sb-old-vm")
		if err != nil || !running || got != "v9.0.0" {
			t.Fatalf("an old VM = %q running=%v %v; want v9.0.0 running", got, running, err)
		}
	})

	t.Run("an old stop", func(t *testing.T) {
		fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "echo v9.0.0")
		f, _ := stoppedSandbox(t, fc)
		swapBinary(t, f.driver, fc, "v12.0.0")
		got, running, err := f.driver.SandboxSnapshotFormat(ctx, "sb-fmt")
		if err != nil || running || got != "v9.0.0" {
			t.Fatalf("an old stop = %q running=%v %v; want v9.0.0 stopped", got, running, err)
		}
	})

	t.Run("a stop with no format is described once and kept", func(t *testing.T) {
		fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "echo v9.0.0")
		f, _ := stoppedSandbox(t, fc)
		rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" })
		_, _, _, _, _, path := f.driver.sandboxSnapshotPaths("sb-fmt")
		var fields map[string]any
		raw, _ := os.ReadFile(path)
		_ = json.Unmarshal(raw, &fields)
		fields["a_later_field"] = "kept"
		raw, _ = json.Marshal(fields)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		before := manifestKeys(t, f.driver, "sb-fmt")
		runs := len(fc.runs(t))
		for range 2 {
			got, running, err := f.driver.SandboxSnapshotFormat(ctx, "sb-fmt")
			if err != nil || running || got != "v9.0.0" {
				t.Fatalf("a stop with no format = %q running=%v %v", got, running, err)
			}
		}
		if described := len(fc.runs(t)) - runs; described != 1 {
			t.Fatalf("described %d times, want once", described)
		}
		after := manifestKeys(t, f.driver, "sb-fmt")
		if string(after["snapshot_format"]) != `"v9.0.0"` {
			t.Fatalf("the manifest keeps %s", after["snapshot_format"])
		}
		delete(after, "snapshot_format")
		for k, v := range before {
			if string(after[k]) != string(v) {
				t.Errorf("key %s changed: %s, was %s", k, after[k], v)
			}
		}
		if len(after) != len(before) {
			t.Errorf("keys %d, were %d", len(after), len(before))
		}
		if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
			t.Fatal("the rewrite left its temp file")
		}
	})

	t.Run("unknown", func(t *testing.T) {
		for _, tc := range []struct {
			name, describe string
			edit           func(*sandboxSnapshotManifest)
		}{
			{"the binary cannot read the file", "echo 'cannot read' >&2; exit 1", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" }},
			{"no checksum to check the file against", "echo v9.0.0", func(m *sandboxSnapshotManifest) { m.SnapshotFormat, m.SnapshotChecksum = "", "" }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", tc.describe)
				f, _ := stoppedSandbox(t, fc)
				rewriteManifest(t, f.driver, "sb-fmt", tc.edit)
				got, running, err := f.driver.SandboxSnapshotFormat(ctx, "sb-fmt")
				if err != nil || running || got != firecracker.SnapshotFormatUnknown {
					t.Fatalf("= %q running=%v %v; want unknown", got, running, err)
				}
				if _, ok := manifestKeys(t, f.driver, "sb-fmt")["snapshot_format"]; ok {
					t.Fatal("the manifest got a format")
				}
			})
		}
	})

	t.Run("errors", func(t *testing.T) {
		f := moveNode(t)
		if _, _, err := f.driver.SandboxSnapshotFormat(ctx, "../x"); err == nil {
			t.Fatal("a bad sandbox ID was read")
		}
		if _, _, err := f.driver.SandboxSnapshotFormat(ctx, "sb-none"); err == nil {
			t.Fatal("a sandbox with no VM and no stop has a format")
		}
		// A describe that could not run is retried later: an error, not
		// unknown, so the release is not answered as no node loads it.
		fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "echo v9.0.0")
		s, _ := stoppedSandbox(t, fc)
		rewriteManifest(t, s.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" })
		s.driver.cfg.FirecrackerBinary = fc.bin + ".gone"
		if _, _, err := s.driver.SandboxSnapshotFormat(ctx, "sb-fmt"); !errors.Is(err, errSnapshotFormatUnchecked) {
			t.Fatalf("a describe that could not run = %v, want errSnapshotFormatUnchecked", err)
		}
	})
}

// The export fills in a stop's missing format once, so the target gets
// one; a stop the binary cannot read has none and is refused there, as is
// one a describe could not reach yet (retried on the next pass).
func TestExportFillsTheSnapshotFormat(t *testing.T) {
	ctx := context.Background()
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "echo v9.0.0")
	f, _ := stoppedSandbox(t, fc)
	rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" })
	var bundle bytes.Buffer
	if err := f.driver.ExportSandboxSnapshot(ctx, "sb-fmt", &bundle); err != nil {
		t.Fatalf("export: %v", err)
	}
	tr := tar.NewReader(&bundle)
	if h, err := tr.Next(); err != nil || h.Name != sandboxSnapshotManifestName {
		t.Fatalf("first entry %v %v", h, err)
	}
	var sent sandboxSnapshotManifest
	if err := json.NewDecoder(tr).Decode(&sent); err != nil || sent.SnapshotFormat != "v9.0.0" {
		t.Fatalf("the bundle's manifest format = %q (%v), want v9.0.0", sent.SnapshotFormat, err)
	}
	if m, _ := f.driver.readSandboxSnapshotManifest("sb-fmt"); m.SnapshotFormat != "v9.0.0" {
		t.Fatalf("the source's manifest keeps %q", m.SnapshotFormat)
	}

	for _, tc := range []struct {
		name     string
		describe string
		want     error
	}{
		{"the binary cannot read it", "echo 'cannot read' >&2; exit 1", errSnapshotFormatMismatch},
		{"a describe that could not run", "", errSnapshotFormatUnchecked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", tc.describe)
			f, _ := stoppedSandbox(t, fc)
			rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" })
			if tc.describe == "" {
				f.driver.cfg.FirecrackerBinary = fc.bin + ".gone"
			}
			var out bytes.Buffer
			if err := f.driver.ExportSandboxSnapshot(ctx, "sb-fmt", &out); !errors.Is(err, tc.want) {
				t.Fatalf("export = %v, want %v", err, tc.want)
			}
			if out.Len() != 0 {
				t.Fatalf("a refused export wrote %d bytes", out.Len())
			}
		})
	}

	// The described format must be kept before it is sent: a manifest it
	// cannot rewrite fails the export, and the old manifest stays whole.
	t.Run("a manifest it cannot rewrite", func(t *testing.T) {
		fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "echo v9.0.0")
		f, _ := stoppedSandbox(t, fc)
		rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" })
		_, _, _, _, _, manifestPath := f.driver.sandboxSnapshotPaths("sb-fmt")
		before, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		names := func() string {
			entries, err := os.ReadDir(filepath.Dir(manifestPath))
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, e := range entries {
				out = append(out, e.Name())
			}
			return strings.Join(out, ",")
		}
		filesBefore := names()
		renameManifest = func(string, string) error { return os.ErrPermission }
		t.Cleanup(func() { renameManifest = os.Rename })
		var out bytes.Buffer
		err = f.driver.ExportSandboxSnapshot(ctx, "sb-fmt", &out)
		if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "keep the described snapshot format") {
			t.Fatalf("export = %v, want the rewrite's failure", err)
		}
		if out.Len() != 0 {
			t.Fatalf("a failed export wrote %d bytes", out.Len())
		}
		if after, _ := os.ReadFile(manifestPath); !bytes.Equal(after, before) {
			t.Fatalf("the old manifest changed:\n%s", after)
		}
		if got := names(); got != filesBefore {
			t.Fatalf("the snapshot folder holds %s, want %s: the new manifest's temp file was left", got, filesBefore)
		}
	})
}

// tripwire reads a bundle up to the end of its first entry, the manifest,
// and fails any read past it: an import that reads on has taken the
// memory file's way.
type tripwire struct {
	r    io.Reader
	left int
}

func (w *tripwire) Read(p []byte) (int, error) {
	if w.left <= 0 {
		return 0, errors.New("tripwire: read past the manifest")
	}
	if len(p) > w.left {
		p = p[:w.left]
	}
	n, err := w.r.Read(p)
	w.left -= n
	return n, err
}

// bundleWithFormat exports a stopped sandbox from a node of format v9.0.0,
// with its manifest's format set to format, and the length of the bundle's
// first entry (its header and padded body).
func bundleWithFormat(t *testing.T, id, format string) ([]byte, int) {
	t.Helper()
	ctx := context.Background()
	a := moveNode(t)
	kvmCreate(t, a, id)
	if err := a.driver.Stop(ctx, id); err != nil {
		t.Fatal(err)
	}
	rewriteManifest(t, a.driver, id, func(m *sandboxSnapshotManifest) { m.SnapshotFormat = firecracker.SnapshotFormat(format) })
	if format == "" {
		// As a peer from before this check would send it, but only its
		// manifest: the import must refuse on that, and the caller's
		// tripwire fails the test if it reads on. Sending the disks too
		// meant reading each one whole, sparse overlay included, into
		// memory (8 GiB under -race).
		_, _, _, _, _, path := a.driver.sandboxSnapshotPaths(id)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{Name: sandboxSnapshotManifestName, Mode: 0o600, Size: int64(len(raw)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(raw)
		_ = tw.Close()
		return buf.Bytes(), firstEntryLen(t, a.driver, id)
	}
	var bundle bytes.Buffer
	if err := a.driver.ExportSandboxSnapshot(ctx, id, &bundle); err != nil {
		t.Fatal(err)
	}
	return bundle.Bytes(), firstEntryLen(t, a.driver, id)
}

func firstEntryLen(t *testing.T, d *Driver, id string) int {
	t.Helper()
	_, _, _, _, _, path := d.sandboxSnapshotPaths(id)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return 512 + int((fi.Size()+511)/512*512)
}

// The import refuses a memory snapshot this node's binary cannot load, or
// one with no format, as soon as the manifest arrives: nothing past it is
// read, nothing is left behind, no slot is taken. The binary is checked as
// it is now, not as the heartbeat said: a node whose binary was swapped
// since its last probe (its heartbeat still names a format that loads the
// snapshot) still refuses. A newer minor format loads an older one.
func TestImportRefusesAFormatItCannotLoad(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		format string // the bundle's
		target func(t *testing.T, f *driverFixture)
		want   string // "" when the import takes it
	}{
		{"the same format", "v9.0.0", func(t *testing.T, f *driverFixture) { withFormat(t, f, "v9.0.0") }, ""},
		{"a newer minor loads an older one", "v9.0.0", func(t *testing.T, f *driverFixture) { withFormat(t, f, "v9.1.0") }, ""},
		{"a newer minor snapshot", "v9.1.0", func(t *testing.T, f *driverFixture) { withFormat(t, f, "v9.0.0") }, "writes snapshot format v9.0.0 and cannot load v9.1.0"},
		{"another major", "v9.0.0", func(t *testing.T, f *driverFixture) { withFormat(t, f, "v12.0.0") }, "writes snapshot format v12.0.0 and cannot load v9.0.0"},
		{"no format", "", func(t *testing.T, f *driverFixture) { withFormat(t, f, "v9.0.0") }, "format is unknown, so no node"},
		{"a target whose binary cannot be probed", "v9.0.0", func(*testing.T, *driverFixture) {}, "snapshot format is unknown"},
		{"a stale heartbeat: the binary was swapped since the probe", "v9.0.0", func(t *testing.T, f *driverFixture) {
			fc := withFormat(t, f, "v9.0.0")
			fc.write(t, "v1.18.0", "v12.0.0", "")
			if got := f.driver.SnapshotFormat(); got != "v9.0.0" {
				t.Fatalf("the heartbeat's format = %q, want the stale v9.0.0", got)
			}
		}, "writes snapshot format v12.0.0 and cannot load v9.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle, first := bundleWithFormat(t, "sb-fmt-mv", tc.format)
			b := newDriverFixture(t)
			tc.target(t, b)
			var r io.Reader = bytes.NewReader(bundle)
			if tc.want != "" {
				r = &tripwire{r: r, left: first}
			}
			err := b.driver.ImportSandboxSnapshot(ctx, "sb-fmt-mv", r)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("import: %v", err)
				}
				return
			}
			if !errors.Is(err, errSnapshotFormatMismatch) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("import = %v, want a format refusal naming %q", err, tc.want)
			}
			if _, err := os.Stat(b.driver.sandboxSnapshotDir("sb-fmt-mv")); !os.IsNotExist(err) || b.pool.alloc != 0 {
				t.Fatalf("a refused import left a folder (%v) or took a slot (%d)", err, b.pool.alloc)
			}
		})
	}
}

// A Nitro node's disk move and a KVM node's are judged apart: the KVM
// format rule never touches a Nitro disk.
func TestMovedFormatRefusalSkipsDisks(t *testing.T) {
	ctx := context.Background()
	n := nitroFixture(t, 4)
	if err := n.driver.movedFormatRefusal(ctx, &sandboxSnapshotManifest{}); err != nil {
		t.Fatalf("a Nitro node: %v", err)
	}
	k := newDriverFixture(t)
	if err := k.driver.movedFormatRefusal(ctx, &sandboxSnapshotManifest{Cold: true}); err != nil {
		t.Fatalf("a disk: %v", err)
	}
	if err := k.driver.fillSnapshotFormat(ctx, "sb-x", &sandboxSnapshotManifest{Cold: true}); err != nil {
		t.Fatalf("a disk is never described: %v", err)
	}
}

// A manifest the rewrite cannot read or write is an error, and the old
// file stays.
func TestSetManifestSnapshotFormatFailures(t *testing.T) {
	dir := t.TempDir()
	if err := setManifestSnapshotFormat(dir+"/none.json", "v9.0.0"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing manifest = %v", err)
	}
	bad := dir + "/bad.json"
	if err := os.WriteFile(bad, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setManifestSnapshotFormat(bad, "v9.0.0"); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("a manifest that is not JSON = %v", err)
	}
	ro := t.TempDir()
	path := ro + "/m.json"
	if err := os.WriteFile(path, []byte(`{"sandbox_id":"sb"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
	if os.Geteuid() != 0 {
		if err := setManifestSnapshotFormat(path, "v9.0.0"); err == nil {
			t.Fatal("a manifest in a folder it cannot write was rewritten")
		}
		if raw, _ := os.ReadFile(path); string(raw) != `{"sandbox_id":"sb"}` {
			t.Fatalf("the old manifest changed: %s", raw)
		}
	}
}

// A VM's stop on a node of one format, moved whole to a node of the same
// format, carries its format with it.
func TestMovedSnapshotKeepsItsFormat(t *testing.T) {
	ctx := context.Background()
	a, b := moveNode(t), moveNode(t)
	if _, err := a.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1}, "sb-keep-fmt", "tok", nil); err != nil {
		t.Fatal(err)
	}
	if err := a.driver.Stop(ctx, "sb-keep-fmt"); err != nil {
		t.Fatal(err)
	}
	var bundle bytes.Buffer
	if err := a.driver.ExportSandboxSnapshot(ctx, "sb-keep-fmt", &bundle); err != nil {
		t.Fatal(err)
	}
	if err := b.driver.ImportSandboxSnapshot(ctx, "sb-keep-fmt", &bundle); err != nil {
		t.Fatal(err)
	}
	got, running, err := b.driver.SandboxSnapshotFormat(ctx, "sb-keep-fmt")
	if err != nil || running || got != "v9.0.0" {
		t.Fatalf("the moved stop's format = %q running=%v %v", got, running, err)
	}
}

// A stop this binary could not describe is not described again for the
// same stop: a drain asks for the sandbox's format on each pass until it
// is booted again in the node's format (plans/firecracker-v1.18-kvm.md
// D10), and the answer cannot change while neither the stop nor the binary
// does. Another stop, a new binary (probed again), or a binary changed
// with no probe since describes again; Destroy forgets it.
func TestSandboxSnapshotFormatKeepsARefusedDescribe(t *testing.T) {
	ctx := context.Background()
	refuse := "echo 'cannot read' >&2; exit 1"
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", refuse)
	f, _ := stoppedSandbox(t, fc)
	rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" })
	describes := func() int {
		n := 0
		for _, r := range fc.runs(t) {
			if r == "--describe-snapshot" {
				n++
			}
		}
		return n
	}
	ask := func(want firecracker.SnapshotFormat) {
		t.Helper()
		got, running, err := f.driver.SandboxSnapshotFormat(ctx, "sb-fmt")
		if err != nil || running || got != want {
			t.Fatalf("format = %q running=%v %v, want %q", got, running, err, want)
		}
	}
	for range 3 {
		ask(firecracker.SnapshotFormatUnknown)
	}
	if n := describes(); n != 1 {
		t.Fatalf("described %d times, want once", n)
	}

	// The same stop with a format in its manifest: the manifest wins, and
	// the kept refusal goes.
	rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "v9.0.0" })
	ask("v9.0.0")
	rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" })
	ask(firecracker.SnapshotFormatUnknown)
	if n := describes(); n != 2 {
		t.Fatalf("after the manifest had a format, described %d times, want 2", n)
	}

	// Another stop: new state bytes, with their checksum. It is described,
	// and then it is the one kept.
	_, _, statePath, _, _, _ := f.driver.sandboxSnapshotPaths("sb-fmt")
	if err := os.WriteFile(statePath, []byte("another stop"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateHex, _, err := hashFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) {
		memHex, _, err := parseSnapshotChecksum(m.SnapshotChecksum)
		if err != nil {
			t.Fatal(err)
		}
		m.SnapshotChecksum = formatSnapshotChecksum(memHex, stateHex)
	})
	for range 2 {
		ask(firecracker.SnapshotFormatUnknown)
	}
	if n := describes(); n != 3 {
		t.Fatalf("another stop: described %d times, want 3", n)
	}

	// A checksum the state file cannot be checked against: never described.
	rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotChecksum = "sha256:" + strings.Repeat("0", 64) })
	ask(firecracker.SnapshotFormatUnknown)
	if n := describes(); n != 3 {
		t.Fatalf("a stop whose checksum does not match was described: %d", n)
	}
	rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotChecksum = "" })
	ask(firecracker.SnapshotFormatUnknown)

	// A binary changed with no probe since: no current probe, so the
	// answer is neither trusted nor kept.
	fc2 := newFakeFirecracker(t, "v1.15.1", "v9.0.0", refuse)
	g, _ := stoppedSandbox(t, fc2)
	rewriteManifest(t, g.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" })
	fc2.write(t, "v1.15.1", "v9.0.0", refuse+" ")
	for range 2 {
		if got, _, err := g.driver.SandboxSnapshotFormat(ctx, "sb-fmt"); err != nil || got != firecracker.SnapshotFormatUnknown {
			t.Fatalf("format = %q %v", got, err)
		}
	}
	n := 0
	for _, r := range fc2.runs(t) {
		if r == "--describe-snapshot" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("with no current probe described %d times, want each time", n)
	}
	if _, ok := g.driver.refusedDescribes.Load("sb-fmt"); ok {
		t.Fatal("a refusal was kept with no current probe")
	}

	// A new binary that reads it, probed: described again, and its format
	// is the answer from then on.
	h, _ := stoppedSandbox(t, newFakeFirecracker(t, "v1.15.1", "v9.0.0", refuse))
	hfc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", refuse)
	h.driver.cfg.FirecrackerBinary = hfc.bin
	h.driver.ProbeFirecracker(ctx)
	rewriteManifest(t, h.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = "" })
	if got, _, _ := h.driver.SandboxSnapshotFormat(ctx, "sb-fmt"); got != firecracker.SnapshotFormatUnknown {
		t.Fatalf("format = %q", got)
	}
	swapBinary(t, h.driver, hfc, "v9.0.0")
	if got, _, err := h.driver.SandboxSnapshotFormat(ctx, "sb-fmt"); err != nil || got != "v9.0.0" {
		t.Fatalf("after a new binary, format = %q %v, want v9.0.0", got, err)
	}

	// Destroy forgets it.
	f.driver.refusedDescribes.Store("sb-gone", refusedDescribe{checksum: "x", probe: f.driver.latchedProbe()})
	if err := f.driver.Destroy(ctx, &models.Sandbox{ID: "sb-gone"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.driver.refusedDescribes.Load("sb-gone"); ok {
		t.Fatal("Destroy kept the refusal")
	}
}
