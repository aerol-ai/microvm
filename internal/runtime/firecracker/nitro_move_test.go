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

	"github.com/aerol-ai/microvm/pkg/models"
)

// noEnv is a start's env loader for a guest that gets none.
func noEnv(context.Context) (map[string]string, error) { return nil, nil }

// bundleEntries reads a move bundle's tar entries, by name, in order.
func bundleEntries(t *testing.T, bundle []byte) ([]string, map[string][]byte) {
	t.Helper()
	var names []string
	body := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(bundle))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names, body
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		body[h.Name] = raw
	}
}

// stoppedKMSSandbox is a KMS node with sb-kms created and stopped on it,
// and the measure its create made.
func stoppedKMSSandbox(t *testing.T) (*driverFixture, guestMeasure) {
	t.Helper()
	f, _ := kmsFixture(t, &fakeInit{})
	if _, err := kmsCreate(f, "sb-kms"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	created, _ := f.driver.guestMeasureOf("sb-kms")
	var running bytes.Buffer
	if err := f.driver.ExportSandboxSnapshot(context.Background(), "sb-kms", &running); !errors.Is(err, errSandboxRunning) {
		t.Fatalf("export of a running VM = %v, want errSandboxRunning", err)
	}
	if err := f.driver.Stop(context.Background(), "sb-kms"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	return f, created
}

// A confidential sandbox on a KMS node moves by its disk (D19): the bundle
// holds the manifest and the encrypted disk, nothing else (no memory, no
// state, no agent drive), and the disk's bytes as the stop kept them. The
// target takes a network slot and starts it as any stopped sandbox: the
// guest boots with the create's measure and wrapped key, this node's
// agent, and a release from this node's releaser. No new disk key.
func TestNitroConfidentialSandboxMovesByItsDisk(t *testing.T) {
	ctx := context.Background()
	a, created := stoppedKMSSandbox(t)
	var bundle bytes.Buffer
	if err := a.driver.ExportSandboxSnapshot(ctx, "sb-kms", &bundle); err != nil {
		t.Fatalf("export: %v", err)
	}
	names, body := bundleEntries(t, bundle.Bytes())
	if strings.Join(names, ",") != sandboxSnapshotManifestName+","+sandboxSnapshotRootfsFileName {
		t.Fatalf("bundle entries %v: want the manifest and the disk only", names)
	}
	var sent sandboxSnapshotManifest
	if err := json.Unmarshal(body[sandboxSnapshotManifestName], &sent); err != nil || sent.GuestMeasure == nil ||
		sent.GuestMeasure.WrappedKey != created.WrappedKey || !sent.Cold {
		t.Fatalf("the bundle's manifest %+v (%v)", sent, err)
	}

	init := &fakeInit{}
	b, rb := kmsFixture(t, init)
	if err := b.driver.ImportSandboxSnapshot(ctx, "sb-kms", bytes.NewReader(bundle.Bytes())); err != nil {
		t.Fatalf("import: %v", err)
	}
	if b.pool.alloc == 0 {
		t.Fatal("the target gave the sandbox no network slot")
	}
	// The disk lands byte for byte: no host decrypts or re-encrypts it.
	_, _, _, sourceRootfs, _, _ := a.driver.sandboxSnapshotPaths("sb-kms")
	_, _, _, targetRootfs, _, _ := b.driver.sandboxSnapshotPaths("sb-kms")
	was, err := os.ReadFile(sourceRootfs)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(targetRootfs); err != nil || !bytes.Equal(got, was) {
		t.Fatalf("the target's disk is not the source's (%v)", err)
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
	if err := b.driver.ImportSandboxSnapshot(ctx, "sb-kms", bytes.NewReader(bundle.Bytes())); !errors.Is(err, errSandboxRunning) {
		t.Fatalf("import over a running VM = %v", err)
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
	dir := a.driver.sandboxSnapshotDir("sb-kms")
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	manifest, rootfs := read(sandboxSnapshotManifestName), read(sandboxSnapshotRootfsFileName)
	build := func(entries ...[2]any) []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, e := range entries {
			name, body := e[0].(string), e[1].([]byte)
			_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
			_, _ = tw.Write(body)
		}
		_ = tw.Close()
		return buf.Bytes()
	}
	edited := func(edit func(*sandboxSnapshotManifest)) []byte {
		var m sandboxSnapshotManifest
		if err := json.Unmarshal(manifest, &m); err != nil {
			t.Fatal(err)
		}
		edit(&m)
		raw, _ := json.Marshal(m)
		return raw
	}
	whole := build([2]any{sandboxSnapshotManifestName, manifest}, [2]any{sandboxSnapshotRootfsFileName, rootfs})
	kms := func(t *testing.T) *driverFixture { f, _ := kmsFixture(t, &fakeInit{}); return f }
	for _, tc := range []struct {
		name   string
		target func(t *testing.T) *driverFixture
		bundle []byte
		want   string
	}{
		{"a target with another KMS key", func(t *testing.T) *driverFixture {
			f := kms(t)
			f.driver.cfg.ConfidentialKMSKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/another"
			return f
		}, whole, "this node now uses key"},
		{"a target with another issuer", func(t *testing.T) *driverFixture {
			f := kms(t)
			f.driver.cfg.IdentityIssuerURL = "https://other.example.com"
			return f
		}, whole, "this node now uses key"},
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
		{"no wrapped key", kms, build([2]any{sandboxSnapshotManifestName, edited(func(m *sandboxSnapshotManifest) { m.GuestMeasure.WrappedKey = "" })},
			[2]any{sandboxSnapshotRootfsFileName, rootfs}), "cannot stop or start"},
		{"not a stopped Nitro disk", kms, build([2]any{sandboxSnapshotManifestName, edited(func(m *sandboxSnapshotManifest) { m.Cold = false })}),
			"only a stopped Nitro sandbox's disk"},
		{"memory sent with it", kms, build([2]any{sandboxSnapshotManifestName, manifest}, [2]any{sandboxSnapshotMemoryFileName, []byte("mem")},
			[2]any{sandboxSnapshotRootfsFileName, rootfs}), "not part of a sandbox snapshot"},
		{"no disk", kms, build([2]any{sandboxSnapshotManifestName, manifest}), "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.target(t)
			err := b.driver.ImportSandboxSnapshot(ctx, "sb-kms", bytes.NewReader(tc.bundle))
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
		var out bytes.Buffer
		a.driver.cfg.ConfidentialKMSKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/another"
		if err := a.driver.ExportSandboxSnapshot(ctx, "sb-kms", &out); err == nil || !strings.Contains(err.Error(), "this node now uses key") {
			t.Fatalf("export with another key = %v", err)
		}
		a.driver.cfg.ConfidentialKMSKeyARN = testKMSKey
		a.driver.cfg.NitroMode = "direct"
		if err := a.driver.ExportSandboxSnapshot(ctx, "sb-kms", &out); !errors.Is(err, models.ErrRuntimeNotImplemented) {
			t.Fatalf("export from a direct-mode node = %v", err)
		}
		if out.Len() != 0 {
			t.Fatal("a refused export wrote bytes")
		}
	})
}
