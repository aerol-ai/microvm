package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aerol-ai/microvm/pkg/models"
)

// The image drive of a confidential Nitro sandbox (plans/security-gaps-
// m1-m4.md §5.2 point 3): the host never builds such a sandbox's disk. It
// hands the guest the image as it is in the registry, as one tar on a
// read-only drive, and the guest's init (cmd/aerolvm-guest-init image.go)
// checks every blob against the digest the create named and unpacks it
// onto a disk only the guest can read. The entries, in this order:
//
//	index     the image index, only when the digest names one
//	manifest  the linux/amd64 image manifest
//	config    its config
//	layer     each layer, in the manifest's order, as the registry holds it
//	agent     the agent (toolboxd), last, so no layer can replace it
//
// Nothing here is trusted by the guest: the checks below only fail a bad
// pull before a VM boots for it. Blobs are copied byte for byte (skopeo
// --preserve-digests to its dir: transport), never converted, so their
// digests stay the registry's.

// The drive's entry names (cmd/aerolvm-guest-init image.go).
const (
	DriveIndex    = "index"
	DriveManifest = "manifest"
	DriveConfig   = "config"
	DriveLayer    = "layer"
	DriveAgent    = "agent"
)

const (
	// maxRawManifest bounds an index or a manifest read from skopeo, as
	// the guest bounds them.
	maxRawManifest = 4 << 20
	mediaOCIIndex  = "application/vnd.oci.image.index.v1+json"
	mediaDockerLst = "application/vnd.docker.distribution.manifest.list.v2+json"
)

// driveLayerTypes are the layer media types the guest unpacks (cmd/
// aerolvm-guest-init image.go parseManifest): plain and gzip tar. The
// guest refuses any other, zstd among them (Go's standard library reads
// no zstd, and recompressing would change the digests); refusing here
// fails the create before a VM boots for it.
var driveLayerTypes = map[string]bool{
	"application/vnd.oci.image.layer.v1.tar":            true,
	"application/vnd.oci.image.layer.v1.tar+gzip":       true,
	"application/vnd.docker.image.rootfs.diff.tar.gzip": true,
}

var sha256DigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ImageDriveRequest is one image drive to build.
type ImageDriveRequest struct {
	// ImageRef is the image by digest, docker://<repo>@sha256:<hex>, and
	// Digest that digest.
	ImageRef string
	Digest   string
	// Auth is the registry credential; nil pulls anonymously. It reaches
	// skopeo through a file in the build's staging folder, never argv.
	Auth *models.RegistryAuth
	// AgentPath is the agent binary the drive ends with.
	AgentPath string
	// OutPath is the drive file written.
	OutPath string
}

// ImageDrive is a built drive.
type ImageDrive struct {
	SizeBytes int64
	// Agent is the agent's SHA-256 (sha256:<hex>): the guest measures the
	// same into PCR16.
	Agent string
	// Manifest is the digest of the linux/amd64 manifest the drive holds:
	// Digest itself unless that names an index.
	Manifest string
}

type driveDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		Architecture string `json:"architecture"`
		OS           string `json:"os"`
	} `json:"platform,omitempty"`
}

type driveImage struct {
	MediaType string            `json:"mediaType"`
	Manifests []driveDescriptor `json:"manifests"`
	Config    driveDescriptor   `json:"config"`
	Layers    []driveDescriptor `json:"layers"`
}

// BuildImageDrive pulls the image by digest and writes its drive. A
// failure removes whatever it wrote.
func (b *Builder) BuildImageDrive(ctx context.Context, req ImageDriveRequest) (drive *ImageDrive, err error) {
	repo, digest, ok := strings.Cut(strings.TrimPrefix(req.ImageRef, "docker://"), "@")
	if !ok || digest != req.Digest || !sha256DigestRE.MatchString(digest) || repo == "" {
		return nil, fmt.Errorf("oci: image drive: %q is not an image named by its sha256 digest %q", req.ImageRef, req.Digest)
	}
	if req.OutPath == "" || req.AgentPath == "" {
		return nil, errors.New("oci: image drive: OutPath and AgentPath are required")
	}
	if err := os.MkdirAll(b.cfg.WorkDir, 0o755); err != nil {
		return nil, fmt.Errorf("oci: mkdir workdir: %w", err)
	}
	staging, err := os.MkdirTemp(b.cfg.WorkDir, "oci-drive-*")
	if err != nil {
		return nil, fmt.Errorf("oci: mkdtemp: %w", err)
	}
	defer os.RemoveAll(staging)
	authFile := ""
	if req.Auth != nil && req.Auth.Username != "" {
		if authFile, err = writeSkopeoAuthFile(staging, req.ImageRef, req.Auth); err != nil {
			return nil, fmt.Errorf("oci: registry credential: %w", err)
		}
	}
	ref := func(d string) string { return "docker://" + repo + "@" + d }

	top, err := b.rawManifest(ctx, ref(digest), digest, authFile)
	if err != nil {
		return nil, err
	}
	var index []byte
	manifestDigest, manifest := digest, top
	parsed, isIndex, err := parseDriveDocument(top, digest)
	if err != nil {
		return nil, err
	}
	if isIndex {
		index = top
		if manifestDigest, err = linuxAMD64(parsed.Manifests); err != nil {
			return nil, fmt.Errorf("oci: image drive: %s: %w", digest, err)
		}
		if manifest, err = b.rawManifest(ctx, ref(manifestDigest), manifestDigest, authFile); err != nil {
			return nil, err
		}
		if parsed, isIndex, err = parseDriveDocument(manifest, manifestDigest); err != nil {
			return nil, err
		}
		if isIndex {
			return nil, fmt.Errorf("oci: image drive: %s: its linux/amd64 entry is another index", digest)
		}
	}
	if len(parsed.Layers) == 0 {
		return nil, fmt.Errorf("oci: image drive: %s names no layers", manifestDigest)
	}
	for i, l := range parsed.Layers {
		if !driveLayerTypes[l.MediaType] {
			return nil, fmt.Errorf("oci: image drive: %s layer %d is %q: a confidential sandbox takes plain or gzip tar layers only (not zstd)",
				manifestDigest, i, l.MediaType)
		}
	}
	blobs := filepath.Join(staging, "blobs")
	args := []string{"--insecure-policy", "copy", "--preserve-digests"}
	if authFile != "" {
		args = append(args, "--src-authfile", authFile)
	}
	if err := runStage(ctx, "skopeo", b.cfg.SkopeoBin, append(args, ref(manifestDigest), "dir:"+blobs)); err != nil {
		return nil, err
	}

	defer func() {
		if err != nil {
			_ = os.Remove(req.OutPath)
		}
	}()
	out, err := os.OpenFile(req.OutPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, fmt.Errorf("oci: image drive: %w", err)
	}
	defer out.Close()
	w := tar.NewWriter(out)
	if index != nil {
		if err := writeDriveBytes(w, DriveIndex, index); err != nil {
			return nil, err
		}
	}
	if err := writeDriveBytes(w, DriveManifest, manifest); err != nil {
		return nil, err
	}
	blob := func(name string, d driveDescriptor) error {
		if !sha256DigestRE.MatchString(d.Digest) {
			return fmt.Errorf("oci: image drive %s: digest %q", name, d.Digest)
		}
		_, err := writeDriveFile(w, name, filepath.Join(blobs, strings.TrimPrefix(d.Digest, "sha256:")), d.Digest, d.Size)
		return err
	}
	if err := blob(DriveConfig, parsed.Config); err != nil {
		return nil, err
	}
	for _, layer := range parsed.Layers {
		if err := blob(DriveLayer, layer); err != nil {
			return nil, err
		}
	}
	agent, err := writeDriveFile(w, DriveAgent, req.AgentPath, "", -1)
	if err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("oci: image drive: %w", err)
	}
	if err := out.Close(); err != nil {
		return nil, fmt.Errorf("oci: image drive: %w", err)
	}
	st, err := os.Stat(req.OutPath)
	if err != nil {
		return nil, fmt.Errorf("oci: image drive: %w", err)
	}
	return &ImageDrive{SizeBytes: st.Size(), Agent: agent, Manifest: manifestDigest}, nil
}

// parseDriveDocument reads an index or a manifest and says which it is. A
// document that names both manifests (an index) and a config or layers (a
// manifest) is refused: the guest refuses it too (cmd/aerolvm-guest-init
// image.go oneRole), since one digest would name two images. Keys match
// whatever their case, as encoding/json matches them to fields.
func parseDriveDocument(raw []byte, digest string) (driveImage, bool, error) {
	var parsed driveImage
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return parsed, false, fmt.Errorf("oci: image drive: %s is not JSON: %w", digest, err)
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return parsed, false, fmt.Errorf("oci: image drive: %s is not JSON: %w", digest, err)
	}
	isIndex, isManifest := parsed.MediaType == mediaOCIIndex || parsed.MediaType == mediaDockerLst, false
	for k := range keys {
		switch {
		case strings.EqualFold(k, "manifests"):
			isIndex = true
		case strings.EqualFold(k, "config"), strings.EqualFold(k, "layers"):
			isManifest = true
		}
	}
	if isIndex && isManifest {
		return parsed, false, fmt.Errorf("oci: image drive: %s is both an index and a manifest: one digest would name two images", digest)
	}
	return parsed, isIndex, nil
}

// rawManifest is `skopeo inspect --raw` of ref, which must hash to digest.
func (b *Builder) rawManifest(ctx context.Context, ref, digest, authFile string) ([]byte, error) {
	args := []string{"--insecure-policy", "inspect", "--raw"}
	if authFile != "" {
		args = append(args, "--authfile", authFile)
	}
	raw, err := runStageOutput(ctx, "skopeo", b.cfg.SkopeoBin, append(args, ref), maxRawManifest)
	if err != nil {
		return nil, err
	}
	if got := sha256Of(raw); got != digest {
		return nil, fmt.Errorf("oci: image drive: the registry's %s hashes to %s", ref, got)
	}
	return raw, nil
}

// linuxAMD64 is the digest of an index's linux/amd64 manifest.
func linuxAMD64(manifests []driveDescriptor) (string, error) {
	for _, m := range manifests {
		if m.Platform != nil && m.Platform.OS == "linux" && m.Platform.Architecture == "amd64" {
			if !sha256DigestRE.MatchString(m.Digest) {
				return "", fmt.Errorf("its linux/amd64 entry's digest %q", m.Digest)
			}
			return m.Digest, nil
		}
	}
	return "", errors.New("no linux/amd64 image in the index")
}

func writeDriveBytes(w *tar.Writer, name string, body []byte) error {
	if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o444, Size: int64(len(body)), Format: tar.FormatPAX}); err != nil {
		return fmt.Errorf("oci: image drive: %w", err)
	}
	_, err := w.Write(body)
	return err
}

// writeDriveFile copies the file at path into the drive as name and
// returns its SHA-256. When digest is set, the file must have it and size
// bytes.
func writeDriveFile(w *tar.Writer, name, path, digest string, size int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("oci: image drive %s: %w", name, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("oci: image drive %s: %w", name, err)
	}
	if size >= 0 && st.Size() != size {
		return "", fmt.Errorf("oci: image drive %s %s: %d bytes, the manifest says %d", name, digest, st.Size(), size)
	}
	if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o444, Size: st.Size(), Format: tar.FormatPAX}); err != nil {
		return "", fmt.Errorf("oci: image drive %s: %w", name, err)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), f); err != nil {
		return "", fmt.Errorf("oci: image drive %s: %w", name, err)
	}
	got := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if digest != "" && got != digest {
		return "", fmt.Errorf("oci: image drive %s: the blob hashes to %s, the manifest says %s", name, got, digest)
	}
	return got, nil
}

func sha256Of(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// runStageOutput is runStage that returns the tool's standard output, at
// most limit bytes of it.
func runStageOutput(ctx context.Context, label, binary string, args []string, limit int) ([]byte, error) {
	if binary == "" {
		return nil, fmt.Errorf("oci: %s binary not configured", label)
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	tail := newCappedBuffer(stderrTailCap)
	out := &limitedBuffer{limit: limit}
	cmd.Stdout, cmd.Stderr = out, tail
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("oci: %s %s: %w (stderr: %s)", label, strings.Join(args, " "), err, tail.String())
	}
	if out.over {
		return nil, fmt.Errorf("oci: %s %s: more than %d bytes of output", label, strings.Join(args, " "), limit)
	}
	return out.buf.Bytes(), nil
}

// limitedBuffer keeps at most limit bytes and notes more.
type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.limit {
		l.over = true
		return len(p), nil
	}
	return l.buf.Write(p)
}
