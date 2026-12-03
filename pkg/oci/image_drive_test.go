package oci

import (
	"archive/tar"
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

// fakeRegistry is a registry's blobs by digest, served by a fake skopeo:
// `inspect --raw <ref>` prints raw/<hex>; `copy ... <ref> dir:<path>`
// copies blobs/ into <path>. Every call's arguments go to calls.
type fakeRegistry struct {
	dir   string
	calls string
}

func newFakeRegistry(t *testing.T) (*fakeRegistry, Config) {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"raw", "blobs"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := &fakeRegistry{dir: dir, calls: filepath.Join(dir, "calls")}
	skopeo := writeFake(t, dir, "skopeo", `
echo "$*" >> "`+r.calls+`"
last=""; prev=""
for a in "$@"; do prev="$last"; last="$a"; done
case "$*" in
  *" inspect --raw "*)
    hex="${last##*sha256:}"
    if [ -f "`+dir+`/raw/fail" ]; then echo "registry down" >&2; exit 1; fi
    cat "`+dir+`/raw/$hex" ;;
  *" copy "*)
    path="${last#dir:}"
    mkdir -p "$path" && cp "`+dir+`/blobs/"* "$path/" ;;
esac
`)
	return r, Config{SkopeoBin: skopeo, UmociBin: "umoci", Mkfs4Bin: "mkfs", WorkDir: filepath.Join(dir, "work")}
}

// put stores raw under its digest, as a manifest (raw) or a blob.
func (r *fakeRegistry) put(t *testing.T, sub string, raw []byte) driveDescriptor {
	t.Helper()
	d := sha256Of(raw)
	if err := os.WriteFile(filepath.Join(r.dir, sub, strings.TrimPrefix(d, "sha256:")), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return driveDescriptor{Digest: d, Size: int64(len(raw))}
}

// image stores a manifest of two layers; it returns the manifest's digest.
func (r *fakeRegistry) image(t *testing.T) (string, []byte) {
	t.Helper()
	config := r.put(t, "blobs", []byte(`{"os":"linux"}`))
	config.MediaType = "application/vnd.oci.image.config.v1+json"
	l1 := r.put(t, "blobs", []byte("layer one"))
	l2 := r.put(t, "blobs", []byte("layer two"))
	l1.MediaType, l2.MediaType = "application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar"
	raw, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": config, "layers": []driveDescriptor{l1, l2}})
	return r.put(t, "raw", raw).Digest, raw
}

func (r *fakeRegistry) index(t *testing.T, manifest string, size int) (string, []byte) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaOCIIndex, "manifests": []map[string]any{
		{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": sha256Of([]byte("arm")), "size": 3,
			"platform": map[string]string{"architecture": "arm64", "os": "linux"}},
		{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manifest, "size": size,
			"platform": map[string]string{"architecture": "amd64", "os": "linux"}},
	}})
	return r.put(t, "raw", raw).Digest, raw
}

// driveEntries reads a drive back: each entry's name and body.
func driveEntries(t *testing.T, path string) ([]string, map[string][]byte) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	var names []string
	bodies := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names, bodies
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg || h.Mode != 0o444 {
			t.Errorf("entry %s: type %c mode %o", h.Name, h.Typeflag, h.Mode)
		}
		names = append(names, h.Name)
		b, _ := io.ReadAll(tr)
		bodies[h.Name] = append(bodies[h.Name], b...)
	}
}

func agentFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "toolboxd")
	if err := os.WriteFile(p, []byte("the agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildImageDrive(t *testing.T) {
	ctx := context.Background()
	t.Run("a manifest: manifest, config, layers, agent", func(t *testing.T) {
		reg, cfg := newFakeRegistry(t)
		digest, manifest := reg.image(t)
		b, _ := New(cfg)
		out := filepath.Join(t.TempDir(), "image.drive")
		d, err := b.BuildImageDrive(ctx, ImageDriveRequest{ImageRef: "docker://example.com/app@" + digest, Digest: digest,
			AgentPath: agentFile(t), OutPath: out})
		if err != nil {
			t.Fatal(err)
		}
		names, bodies := driveEntries(t, out)
		if strings.Join(names, ",") != "manifest,config,layer,layer,agent" {
			t.Fatalf("entries %v", names)
		}
		if string(bodies["manifest"]) != string(manifest) || string(bodies["layer"]) != "layer onelayer two" || string(bodies["agent"]) != "the agent" {
			t.Errorf("bodies %q", bodies)
		}
		if d.Agent != sha256Of([]byte("the agent")) || d.Manifest != digest || d.SizeBytes <= 0 {
			t.Errorf("drive %+v", d)
		}
		// The copy keeps the registry's bytes.
		if calls, _ := os.ReadFile(reg.calls); !strings.Contains(string(calls), "copy --preserve-digests docker://example.com/app@"+digest+" dir:") {
			t.Errorf("skopeo calls:\n%s", calls)
		}
	})
	t.Run("an index: the index first, then its linux/amd64 image", func(t *testing.T) {
		reg, cfg := newFakeRegistry(t)
		manifest, raw := reg.image(t)
		index, _ := reg.index(t, manifest, len(raw))
		b, _ := New(cfg)
		out := filepath.Join(t.TempDir(), "image.drive")
		d, err := b.BuildImageDrive(ctx, ImageDriveRequest{ImageRef: "docker://app@" + index, Digest: index, AgentPath: agentFile(t), OutPath: out,
			Auth: &models.RegistryAuth{Username: "u", Password: "secret-pw"}})
		if err != nil {
			t.Fatal(err)
		}
		if names, _ := driveEntries(t, out); strings.Join(names, ",") != "index,manifest,config,layer,layer,agent" {
			t.Fatalf("entries %v", names)
		}
		if d.Manifest != manifest {
			t.Errorf("manifest %s, want %s", d.Manifest, manifest)
		}
		calls, _ := os.ReadFile(reg.calls)
		if !strings.Contains(string(calls), "inspect --raw --authfile ") || !strings.Contains(string(calls), "--src-authfile ") ||
			strings.Contains(string(calls), "secret-pw") {
			t.Errorf("the credential did not go by file:\n%s", calls)
		}
		if entries, _ := os.ReadDir(cfg.WorkDir); len(entries) != 0 {
			t.Errorf("the staging folder (and its auth file) stayed: %v", entries)
		}
	})
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, reg *fakeRegistry, req *ImageDriveRequest)
		want string
	}{
		{"a ref by tag", func(_ *testing.T, _ *fakeRegistry, req *ImageDriveRequest) { req.ImageRef = "docker://app:latest" }, "is not an image named by its sha256 digest"},
		{"a ref naming another digest", func(_ *testing.T, _ *fakeRegistry, req *ImageDriveRequest) {
			req.Digest = sha256Of([]byte("x"))
		}, "is not an image named by its sha256 digest"},
		{"no agent", func(_ *testing.T, _ *fakeRegistry, req *ImageDriveRequest) { req.AgentPath = "" }, "OutPath and AgentPath are required"},
		{"the agent is missing", func(_ *testing.T, _ *fakeRegistry, req *ImageDriveRequest) {
			req.AgentPath = "/nonexistent/toolboxd"
		}, "image drive agent"},
		{"the registry is down", func(t *testing.T, reg *fakeRegistry, _ *ImageDriveRequest) {
			_ = os.WriteFile(filepath.Join(reg.dir, "raw", "fail"), nil, 0o644)
		}, "registry down"},
		{"the registry's manifest is not the digest's", func(t *testing.T, reg *fakeRegistry, req *ImageDriveRequest) {
			hex := strings.TrimPrefix(req.Digest, "sha256:")
			_ = os.WriteFile(filepath.Join(reg.dir, "raw", hex), []byte(`{"tampered":true}`), 0o644)
		}, "hashes to"},
		{"a layer blob that is not the manifest's", func(t *testing.T, reg *fakeRegistry, _ *ImageDriveRequest) {
			_ = os.WriteFile(filepath.Join(reg.dir, "blobs", strings.TrimPrefix(sha256Of([]byte("layer two")), "sha256:")), []byte("layer 2!!"), 0o644)
		}, "the blob hashes to"},
		{"a layer blob of another size", func(t *testing.T, reg *fakeRegistry, _ *ImageDriveRequest) {
			_ = os.WriteFile(filepath.Join(reg.dir, "blobs", strings.TrimPrefix(sha256Of([]byte("layer one")), "sha256:")), []byte("x"), 0o644)
		}, "1 bytes, the manifest says 9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, cfg := newFakeRegistry(t)
			digest, _ := reg.image(t)
			b, _ := New(cfg)
			out := filepath.Join(t.TempDir(), "image.drive")
			req := ImageDriveRequest{ImageRef: "docker://app@" + digest, Digest: digest, AgentPath: agentFile(t), OutPath: out}
			tc.edit(t, reg, &req)
			_, err := b.BuildImageDrive(ctx, req)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("BuildImageDrive = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a failed build left its drive: %v", err)
			}
		})
	}
	t.Run("an index with no linux/amd64 image", func(t *testing.T) {
		reg, cfg := newFakeRegistry(t)
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaOCIIndex, "manifests": []map[string]any{
			{"digest": sha256Of([]byte("arm")), "platform": map[string]string{"architecture": "arm64", "os": "linux"}}}})
		index := reg.put(t, "raw", raw).Digest
		b, _ := New(cfg)
		_, err := b.BuildImageDrive(ctx, ImageDriveRequest{ImageRef: "docker://app@" + index, Digest: index, AgentPath: agentFile(t),
			OutPath: filepath.Join(t.TempDir(), "d")})
		if err == nil || !strings.Contains(err.Error(), "no linux/amd64 image") {
			t.Fatalf("BuildImageDrive = %v", err)
		}
	})
	// What the guest would refuse fails here, before a VM boots.
	for name, tc := range map[string]struct {
		doc  func(t *testing.T, reg *fakeRegistry, manifest string, size int) map[string]any
		want string
	}{
		"a zstd layer": {func(*testing.T, *fakeRegistry, string, int) map[string]any {
			return map[string]any{"schemaVersion": 2, "config": map[string]any{"digest": sha256Of([]byte("c")), "size": 1},
				"layers": []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": sha256Of([]byte("z")), "size": 1}}}
		}, `layer 0 is "application/vnd.oci.image.layer.v1.tar+zstd": a confidential sandbox takes plain or gzip tar layers only`},
		"a layer of no media type": {func(*testing.T, *fakeRegistry, string, int) map[string]any {
			return map[string]any{"schemaVersion": 2, "config": map[string]any{"digest": sha256Of([]byte("c")), "size": 1},
				"layers": []map[string]any{{"digest": sha256Of([]byte("z")), "size": 1}}}
		}, `layer 0 is ""`},
		"an index that is also a manifest": {func(_ *testing.T, _ *fakeRegistry, manifest string, size int) map[string]any {
			return map[string]any{"schemaVersion": 2, "manifests": []map[string]any{{"mediaType": "application/vnd.oci.image.manifest.v1+json",
				"digest": manifest, "size": size, "platform": map[string]string{"architecture": "amd64", "os": "linux"}}},
				"config": map[string]any{"digest": sha256Of([]byte("c")), "size": 1}}
		}, "is both an index and a manifest"},
		"keys in another case": {func(_ *testing.T, _ *fakeRegistry, manifest string, size int) map[string]any {
			return map[string]any{"schemaVersion": 2, "Manifests": []map[string]any{}, "LAYERS": []map[string]any{}}
		}, "is both an index and a manifest"},
		"an index whose amd64 entry is an index": {func(t *testing.T, reg *fakeRegistry, manifest string, size int) map[string]any {
			inner, _ := reg.index(t, manifest, size)
			return map[string]any{"schemaVersion": 2, "mediaType": mediaOCIIndex, "manifests": []map[string]any{{"digest": inner,
				"size": 1, "platform": map[string]string{"architecture": "amd64", "os": "linux"}}}}
		}, "its linux/amd64 entry is another index"},
	} {
		t.Run(name, func(t *testing.T) {
			reg, cfg := newFakeRegistry(t)
			manifest, raw := reg.image(t)
			doc, _ := json.Marshal(tc.doc(t, reg, manifest, len(raw)))
			digest := reg.put(t, "raw", doc).Digest
			b, _ := New(cfg)
			out := filepath.Join(t.TempDir(), "d")
			_, err := b.BuildImageDrive(ctx, ImageDriveRequest{ImageRef: "docker://app@" + digest, Digest: digest, AgentPath: agentFile(t), OutPath: out})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("BuildImageDrive = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a refused image left a drive: %v", err)
			}
		})
	}
	t.Run("a manifest with no layers", func(t *testing.T) {
		reg, cfg := newFakeRegistry(t)
		raw, _ := json.Marshal(map[string]any{"schemaVersion": 2, "config": map[string]any{"digest": sha256Of([]byte("c"))}})
		digest := reg.put(t, "raw", raw).Digest
		b, _ := New(cfg)
		_, err := b.BuildImageDrive(ctx, ImageDriveRequest{ImageRef: "docker://app@" + digest, Digest: digest, AgentPath: agentFile(t),
			OutPath: filepath.Join(t.TempDir(), "d")})
		if err == nil || !strings.Contains(err.Error(), "names no layers") {
			t.Fatalf("BuildImageDrive = %v", err)
		}
	})
}

func TestRunStageOutput(t *testing.T) {
	bin := writeFake(t, t.TempDir(), "tool", `printf '%s' "$1"`)
	if out, err := runStageOutput(context.Background(), "tool", bin, []string{"hello"}, 5); err != nil || string(out) != "hello" {
		t.Fatalf("runStageOutput = %q, %v", out, err)
	}
	if _, err := runStageOutput(context.Background(), "tool", bin, []string{"hello!"}, 5); err == nil || !strings.Contains(err.Error(), "more than 5 bytes") {
		t.Fatalf("over the limit = %v", err)
	}
	if _, err := runStageOutput(context.Background(), "tool", "", nil, 5); err == nil {
		t.Fatal("no binary took")
	}
}

// The rest of the ways a pull can fail before a VM boots: each fails the
// build and leaves no drive.
func TestBuildImageDriveFailures(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, reg *fakeRegistry, cfg *Config, req *ImageDriveRequest)
		want string
	}{
		{"a work folder that cannot be made", func(t *testing.T, _ *fakeRegistry, cfg *Config, _ *ImageDriveRequest) {
			file := filepath.Join(t.TempDir(), "file")
			_ = os.WriteFile(file, nil, 0o644)
			cfg.WorkDir = filepath.Join(file, "work")
		}, "mkdir workdir"},
		{"an answer that is not JSON", func(t *testing.T, reg *fakeRegistry, _ *Config, req *ImageDriveRequest) {
			d := reg.put(t, "raw", []byte("not json")).Digest
			req.ImageRef, req.Digest = "docker://app@"+d, d
		}, "is not JSON"},
		{"an index whose manifest is not JSON", func(t *testing.T, reg *fakeRegistry, _ *Config, req *ImageDriveRequest) {
			bad := reg.put(t, "raw", []byte("not json"))
			index, _ := reg.index(t, bad.Digest, int(bad.Size))
			req.ImageRef, req.Digest = "docker://app@"+index, index
		}, "is not JSON"},
		{"an index whose manifest the registry lacks", func(t *testing.T, reg *fakeRegistry, _ *Config, req *ImageDriveRequest) {
			index, _ := reg.index(t, sha256Of([]byte("absent")), 6)
			req.ImageRef, req.Digest = "docker://app@"+index, index
		}, "skopeo"},
		{"the copy fails", func(t *testing.T, reg *fakeRegistry, _ *Config, _ *ImageDriveRequest) {
			_ = os.Remove(filepath.Join(reg.dir, "blobs", strings.TrimPrefix(sha256Of([]byte("layer one")), "sha256:")))
			_ = os.Remove(filepath.Join(reg.dir, "blobs", strings.TrimPrefix(sha256Of([]byte("layer two")), "sha256:")))
			_ = os.Remove(filepath.Join(reg.dir, "blobs", strings.TrimPrefix(sha256Of([]byte(`{"os":"linux"}`)), "sha256:")))
		}, "skopeo"},
		{"no folder for the drive", func(t *testing.T, _ *fakeRegistry, _ *Config, req *ImageDriveRequest) {
			req.OutPath = filepath.Join(t.TempDir(), "no", "such", "drive")
		}, "oci: image drive"},
		{"a config digest that is not sha256", func(t *testing.T, reg *fakeRegistry, _ *Config, req *ImageDriveRequest) {
			raw := []byte(`{"schemaVersion":2,"config":{"digest":"md5:x","size":1},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"` +
				sha256Of([]byte("layer one")) + `","size":9}]}`)
			d := reg.put(t, "raw", raw).Digest
			req.ImageRef, req.Digest = "docker://app@"+d, d
		}, `digest "md5:x"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, cfg := newFakeRegistry(t)
			digest, _ := reg.image(t)
			out := filepath.Join(t.TempDir(), "image.drive")
			req := ImageDriveRequest{ImageRef: "docker://app@" + digest, Digest: digest, AgentPath: agentFile(t), OutPath: out}
			tc.edit(t, reg, &cfg, &req)
			b, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.BuildImageDrive(ctx, req); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("BuildImageDrive = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a failed build left its drive: %v", err)
			}
		})
	}
}
