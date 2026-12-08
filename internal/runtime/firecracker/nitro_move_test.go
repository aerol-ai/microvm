package firecracker

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// noEnv is a start's env loader for a guest that gets none.
func noEnv(context.Context) (map[string]string, error) { return nil, nil }

// A confidential disk is a sparse file of gigabytes (10 GiB by default),
// and reading one whole reads every hole as zeros: these tests once held
// several such copies in memory, which a Linux CI runner could not. So a
// bundle goes to a file, never to memory, and disks are compared a chunk
// at a time over their data ranges (sameDisk). moveTestDiskGB keeps the
// disk at 1 GiB as well, which bounds what a slip would cost.
const moveTestDiskGB = 1

// countWriter counts what an export writes and keeps none of it.
type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// moveEntry is one entry of a move bundle as it was sent: its header (a
// disk's carries the sparse size) and its body (a disk's is its sparse
// table and data ranges, never its holes).
type moveEntry struct {
	hdr  *tar.Header
	body []byte
}

// exportMoveFile exports id's stopped sandbox from f to a file.
func exportMoveFile(t *testing.T, f *driverFixture, id string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bundle.tar")
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.driver.ExportSandboxSnapshot(context.Background(), id, out); err != nil {
		_ = out.Close()
		t.Fatalf("export: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// importBundle imports the bundle file at path into f as id.
func importBundle(f *driverFixture, id, path string) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	return f.driver.ImportSandboxSnapshot(context.Background(), id, in)
}

// bundleEntries reads a bundle file's entries, in order.
func bundleEntries(t *testing.T, path string) []moveEntry {
	t.Helper()
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	var out []moveEntry
	tr := tar.NewReader(in)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, moveEntry{h, body})
	}
}

// writeBundle writes entries to a new bundle file, each with its own
// header, so a disk entry stays sparse.
func writeBundle(t *testing.T, entries ...moveEntry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bundle.tar")
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	tw := tar.NewWriter(out)
	for _, e := range entries {
		h := *e.hdr
		h.Size = int64(len(e.body))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// fileEntry is a plain bundle entry.
func fileEntry(name string, body []byte) moveEntry {
	return moveEntry{&tar.Header{Name: name, Mode: 0o600, Typeflag: tar.TypeReg}, body}
}

// sameDisk reports whether the files at a and b have the same size and
// bytes. It compares a MiB at a time over the ranges either file may hold
// data in; the rest of both is holes, which read as zeros.
func sameDisk(t *testing.T, a, b string) bool {
	t.Helper()
	fa, err := os.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	defer fa.Close()
	fb, err := os.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer fb.Close()
	sa, err := fa.Stat()
	if err != nil {
		t.Fatal(err)
	}
	sb, err := fb.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if sa.Size() != sb.Size() {
		return false
	}
	size := sa.Size()
	ba, bb := make([]byte, sparseBufSize), make([]byte, sparseBufSize)
	for _, r := range append(dataRanges(fa, size), dataRanges(fb, size)...) {
		for off := r.start; off < r.end; {
			n := int(min(int64(len(ba)), r.end-off))
			if got, err := fa.ReadAt(ba[:n], off); got < n {
				t.Fatalf("read %s at %d: %v", a, off, err)
			}
			if got, err := fb.ReadAt(bb[:n], off); got < n {
				t.Fatalf("read %s at %d: %v", b, off, err)
			}
			if !bytes.Equal(ba[:n], bb[:n]) {
				return false
			}
			off += int64(n)
		}
	}
	return true
}

// writeGuestData writes what a guest leaves on its disk at path: random
// (ciphertext-like) blocks among the holes, one not block-aligned. Only on
// Linux (diskUseChecked): APFS allocates a whole truncated file on the
// first write into it.
func writeGuestData(t *testing.T, path string) map[int64][]byte {
	t.Helper()
	if !diskUseChecked {
		return nil
	}
	w := map[int64][]byte{0: make([]byte, 4096), 300<<20 + 512: make([]byte, 70_000), moveTestDiskGB<<30 - 4096: make([]byte, 4096)}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for off, b := range w {
		_, _ = rand.Read(b)
		if _, err := f.WriteAt(b, off); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// stoppedKMSSandbox is a KMS node with sb-kms (a moveTestDiskGB disk)
// created and stopped on it, and the measure its create made.
func stoppedKMSSandbox(t *testing.T) (*driverFixture, guestMeasure) {
	t.Helper()
	f, _ := kmsFixture(t, &fakeInit{})
	if _, err := kmsCreate(f, "sb-kms", moveTestDiskGB); err != nil {
		t.Fatalf("Create: %v", err)
	}
	created, _ := f.driver.guestMeasureOf("sb-kms")
	var running countWriter
	if err := f.driver.ExportSandboxSnapshot(context.Background(), "sb-kms", &running); !errors.Is(err, errSandboxRunning) || running.n != 0 {
		t.Fatalf("export of a running VM = %v after %d bytes, want errSandboxRunning before any", err, running.n)
	}
	if err := f.driver.Stop(context.Background(), "sb-kms"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	return f, created
}

// A confidential sandbox on a KMS node moves by its disk (D19): the bundle
// holds the manifest and the encrypted disk, nothing else (no memory, no
// state, no agent drive), and the disk's bytes as the stop kept them, sent
// as its data ranges only and landing with its holes. The target takes a
// network slot and starts it as any stopped sandbox: the guest boots with
// the create's measure and wrapped key, this node's agent, and a release
// from this node's releaser. No new disk key.
func TestNitroConfidentialSandboxMovesByItsDisk(t *testing.T) {
	ctx := context.Background()
	a, created := stoppedKMSSandbox(t)
	_, _, _, sourceRootfs, _, _ := a.driver.sandboxSnapshotPaths("sb-kms")
	wrote := writeGuestData(t, sourceRootfs)
	bundle := exportMoveFile(t, a, "sb-kms")
	entries := bundleEntries(t, bundle)
	if len(entries) != 2 || entries[0].hdr.Name != sandboxSnapshotManifestName || entries[1].hdr.Name != sandboxSnapshotRootfsFileName {
		t.Fatalf("%d bundle entries: want the manifest and the disk only", len(entries))
	}
	var sent sandboxSnapshotManifest
	if err := json.Unmarshal(entries[0].body, &sent); err != nil || sent.GuestMeasure == nil ||
		sent.GuestMeasure.WrappedKey != created.WrappedKey || !sent.Cold {
		t.Fatalf("the bundle's manifest %+v (%v)", sent, err)
	}
	// The disk goes as its data ranges with its full size, not its holes:
	// a few KiB for a 1 GiB disk (and for a 10 GiB one).
	if got := entries[1].hdr.PAXRecords[sparseSizeKey]; got != fmt.Sprint(int64(moveTestDiskGB)<<30) {
		t.Fatalf("the disk's entry has sparse size %q, want %d", got, int64(moveTestDiskGB)<<30)
	}
	st, err := os.Stat(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > 1<<20 {
		t.Fatalf("the bundle of a %d GiB disk is %d bytes, want its data only", moveTestDiskGB, st.Size())
	}

	init := &fakeInit{}
	b, rb := kmsFixture(t, init)
	if err := importBundle(b, "sb-kms", bundle); err != nil {
		t.Fatalf("import: %v", err)
	}
	if b.pool.alloc == 0 {
		t.Fatal("the target gave the sandbox no network slot")
	}
	// The disk lands byte for byte: no host decrypts or re-encrypts it.
	// Its holes stay holes.
	_, _, _, targetRootfs, _, _ := b.driver.sandboxSnapshotPaths("sb-kms")
	if !sameDisk(t, sourceRootfs, targetRootfs) {
		t.Fatal("the target's disk is not the source's")
	}
	if len(wrote) > 0 {
		tf, err := os.Open(targetRootfs)
		if err != nil {
			t.Fatal(err)
		}
		defer tf.Close()
		n := 0
		for off, want := range wrote {
			got := make([]byte, len(want))
			if _, err := tf.ReadAt(got, off); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("the target's disk at %d is not what the guest wrote (%v)", off, err)
			}
			n += len(want)
		}
		if used := allocated(t, targetRootfs); used > 4<<20 {
			t.Fatalf("the target's disk takes %d bytes for %d GiB with %d bytes written", used, moveTestDiskGB, n)
		}
	}
	if _, err := b.driver.StartWithIdentityEnv(ctx, "sb-kms", "sb-kms", "tok", noEnv); err != nil {
		t.Fatalf("start on the target: %v", err)
	}
	if len(init.boots) != 1 || len(rb.releases) != 1 || rb.releases[0] != "sb-kms" {
		t.Fatalf("the target's boots %d, releases %v", len(init.boots), rb.releases)
	}
	boot := init.boots[0]
	if boot.WrappedKey != created.WrappedKey || *boot.KMS != *created.KMS || boot.Image != created.Image || boot.Profile != created.Profile {
		t.Fatalf("the target's BOOT %+v, the create's measure %+v", boot, created)
	}
	if strings.Join(init.reqs, ",") != "BOOT,ATTEST,DISK,DONE" {
		t.Fatalf("the target's requests %v", init.reqs)
	}
	if got, ok := b.driver.guestMeasureOf("sb-kms"); !ok || got.WrappedKey != created.WrappedKey {
		t.Fatalf("the started VM's measure %+v", got)
	}
	if err := importBundle(b, "sb-kms", bundle); !errors.Is(err, errSandboxRunning) {
		t.Fatalf("import over a running VM = %v", err)
	}
}

// sameDisk compares over both files' data ranges, so a difference on
// either side counts, and a size difference does too.
func TestSameDisk(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, size int64, data map[int64]string) string {
		p := filepath.Join(dir, name)
		writeHoley(t, p, size, data)
		return p
	}
	base := mk("base", 8<<20, map[int64]string{4096: "data"})
	for _, tc := range []struct {
		name string
		path string
		same bool
	}{
		{"the same bytes", mk("same", 8<<20, map[int64]string{4096: "data"}), true},
		{"other bytes", mk("other", 8<<20, map[int64]string{4096: "date"}), false},
		{"data where base has a hole", mk("extra", 8<<20, map[int64]string{4096: "data", 6 << 20: "x"}), false},
		{"a hole where base has data", mk("holes", 8<<20, nil), false},
		{"another size", mk("size", 9<<20, map[int64]string{4096: "data"}), false},
	} {
		if got := sameDisk(t, base, tc.path); got != tc.same {
			t.Errorf("%s: sameDisk = %v, want %v", tc.name, got, tc.same)
		}
		if got := sameDisk(t, tc.path, base); got != tc.same {
			t.Errorf("%s, the other way: sameDisk = %v, want %v", tc.name, got, tc.same)
		}
	}
}

// What a disk move refuses. The target refuses, before the disk comes over
// and leaving nothing behind, a disk it could not start: another KMS key or
// issuer, a manifest with no wrapped key, a node that is not confidential,
// a KVM node, or a file a Nitro stop does not keep. The source refuses to
// send one it could not start either, and a direct-mode node sends none.
func TestNitroDiskMoveRefuses(t *testing.T) {
	ctx := context.Background()
	a, _ := stoppedKMSSandbox(t)
	sent := bundleEntries(t, exportMoveFile(t, a, "sb-kms"))
	if len(sent) != 2 {
		t.Fatalf("%d bundle entries, want the manifest and the disk", len(sent))
	}
	manifest, disk := sent[0], sent[1]
	edited := func(edit func(*sandboxSnapshotManifest)) moveEntry {
		var m sandboxSnapshotManifest
		if err := json.Unmarshal(manifest.body, &m); err != nil {
			t.Fatal(err)
		}
		edit(&m)
		raw, _ := json.Marshal(m)
		return moveEntry{manifest.hdr, raw}
	}
	whole := writeBundle(t, manifest, disk)
	kms := func(t *testing.T) *driverFixture { f, _ := kmsFixture(t, &fakeInit{}); return f }
	for _, tc := range []struct {
		name   string
		target func(t *testing.T) *driverFixture
		bundle string
		want   string
	}{
		{"a target with another KMS key", func(t *testing.T) *driverFixture {
			f := kms(t)
			f.driver.cfg.ConfidentialKMSKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/another"
			return f
		}, whole, "this node uses another KMS key or issuer"},
		{"a target with another issuer", func(t *testing.T) *driverFixture {
			f := kms(t)
			f.driver.cfg.IdentityIssuerURL = "https://other.example.com"
			return f
		}, whole, "this node uses another KMS key or issuer"},
		{"a target that releases nothing", func(t *testing.T) *driverFixture {
			f := kms(t)
			f.driver.SetGuestReleaser(nil)
			return f
		}, whole, "nothing releases"},
		{"a direct-mode target", func(t *testing.T) *driverFixture {
			f := kms(t)
			f.driver.cfg.NitroMode = "direct"
			return f
		}, whole, "cannot move with its memory"},
		{"a KVM target", func(t *testing.T) *driverFixture { return newDriverFixture(t) }, whole, "boots only on a Nitro node"},
		{"no wrapped key", kms, writeBundle(t, edited(func(m *sandboxSnapshotManifest) { m.GuestMeasure.WrappedKey = "" }), disk),
			"cannot stop or start"},
		{"not a stopped Nitro disk", kms, writeBundle(t, edited(func(m *sandboxSnapshotManifest) { m.Cold = false })),
			"only a stopped Nitro sandbox's disk"},
		{"memory sent with it", kms, writeBundle(t, manifest, fileEntry(sandboxSnapshotMemoryFileName, []byte("mem")), disk),
			"not part of a sandbox snapshot"},
		{"no disk", kms, writeBundle(t, manifest), "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.target(t)
			err := importBundle(b, "sb-kms", tc.bundle)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("import = %v, want it to mention %q", err, tc.want)
			}
			if _, err := os.Stat(b.driver.sandboxSnapshotDir("sb-kms")); !os.IsNotExist(err) {
				t.Fatal("a refused import left a snapshot folder")
			}
			if b.pool.alloc != 0 {
				t.Fatal("a refused import took a network slot")
			}
		})
	}

	t.Run("the source", func(t *testing.T) {
		var out countWriter
		a.driver.cfg.ConfidentialKMSKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/another"
		if err := a.driver.ExportSandboxSnapshot(ctx, "sb-kms", &out); err == nil || !strings.Contains(err.Error(), "this node uses another KMS key or issuer") {
			t.Fatalf("export with another key = %v", err)
		}
		a.driver.cfg.ConfidentialKMSKeyARN = testKMSKey
		a.driver.cfg.NitroMode = "direct"
		if err := a.driver.ExportSandboxSnapshot(ctx, "sb-kms", &out); !errors.Is(err, models.ErrRuntimeNotImplemented) {
			t.Fatalf("export from a direct-mode node = %v", err)
		}
		if out.n != 0 {
			t.Fatal("a refused export wrote bytes")
		}
	})
}
