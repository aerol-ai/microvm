package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
)

// The image drive (plans/security-gaps-m1-m4.md §5.2 point 3): the host
// hands a confidential guest its image as one tar on a read-only drive,
// never as a disk it built. The guest reads the drive once, as a stream,
// from the first byte to the last. Each entry of the image is checked
// against a digest; the agent is measured:
//
//	index     the image index, only when the create's digest names one
//	manifest  the image manifest
//	config    the image config
//	layer     each layer, in the manifest's order
//	agent     the agent (toolboxd) the sandbox runs
//
// The index's (or else the manifest's) SHA-256 must be the digest the
// create named, which the init then measures into PCR16. Every other blob
// must have the size and digest its parent names. A layer is unpacked
// while it is hashed, so its files are on the disk before its check ends;
// a wrong digest or size then fails the boot before any of them runs, and
// the disk dies with the guest, since its key never left it. The
// drive is read once on purpose: a second read could see other bytes, since
// the host owns the drive. No file system is mounted from it, so the
// guest's kernel never parses a disk the host made. The agent comes last,
// so nothing in the image can replace it; its SHA-256 is measured too.

// The entry names on the drive.
const (
	driveIndex    = "index"
	driveManifest = "manifest"
	driveConfig   = "config"
	driveLayer    = "layer"
	driveAgent    = "agent"
)

// The limits on what the drive holds. An index, a manifest and a config
// are JSON of kilobytes; the bounds keep a hostile one from filling the
// guest's memory. maxLayers is the most a registry takes (127), rounded up.
const (
	maxIndex    = 4 << 20
	maxManifest = 4 << 20
	maxConfig   = 8 << 20
	maxAgent    = 256 << 20
	maxLayers   = 128
)

// The media types the guest takes. zstd layers are refused in v1: Go's
// standard library has no zstd reader, and recompressing them would change
// their digests.
const (
	mediaOCIIndex     = "application/vnd.oci.image.index.v1+json"
	mediaDockerList   = "application/vnd.docker.distribution.manifest.list.v2+json"
	mediaOCIManifest  = "application/vnd.oci.image.manifest.v1+json"
	mediaDockerV2     = "application/vnd.docker.distribution.manifest.v2+json"
	mediaOCIConfig    = "application/vnd.oci.image.config.v1+json"
	mediaDockerConfig = "application/vnd.docker.container.image.v1+json"
	mediaOCILayer     = "application/vnd.oci.image.layer.v1.tar"
	mediaOCILayerGzip = "application/vnd.oci.image.layer.v1.tar+gzip"
	mediaDockerLayer  = "application/vnd.docker.image.rootfs.diff.tar.gzip"
)

// descriptor is an OCI content descriptor: what a blob must be.
type descriptor struct {
	MediaType string    `json:"mediaType"`
	Digest    string    `json:"digest"`
	Size      int64     `json:"size"`
	URLs      []string  `json:"urls,omitempty"`
	Platform  *platform `json:"platform,omitempty"`
}

type platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
}

type imageIndex struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Manifests     []descriptor `json:"manifests"`
}

type imageManifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
}

// imageResult is what an installed image measures: the agent's digest.
type imageResult struct {
	agent string // sha256:<hex>
	// agentFile is the agent, open to read: the init runs it through this
	// file (writeAgent). The caller closes it.
	agentFile *os.File
	// skipped counts the device files and FIFOs the layers held: the guest
	// never makes one (the sandbox's /dev is the kernel's).
	skipped int
	// config is the image config's program fields (program.go), checked
	// with the config's digest: nil on a cold start, whose drive holds the
	// agent only.
	config *imageConfig
}

// installImage reads the image drive r, checks it against digest (the
// create's, sha256:<hex>), unpacks the layers into root and writes the
// agent there. Any check that fails is an error: the caller fails the boot.
// On success the result holds the agent's open file.
func installImage(r io.Reader, digest string, root *os.Root) (res imageResult, err error) {
	tr := tar.NewReader(bufio.NewReaderSize(r, 1<<20))
	hdr, err := nextEntry(tr)
	if err != nil {
		return res, err
	}
	want := descriptor{Digest: digest, Size: -1}
	if hdr.Name == driveIndex {
		raw, err := readBlob(tr, hdr, want, maxIndex)
		if err != nil {
			return res, fmt.Errorf("index: %w", err)
		}
		if want, err = pickManifest(raw); err != nil {
			return res, fmt.Errorf("index: %w", err)
		}
		if hdr, err = nextEntry(tr); err != nil {
			return res, err
		}
	}
	if hdr.Name != driveManifest {
		return res, fmt.Errorf("the drive holds %q where the manifest belongs", hdr.Name)
	}
	raw, err := readBlob(tr, hdr, want, maxManifest)
	if err != nil {
		return res, fmt.Errorf("manifest: %w", err)
	}
	m, err := parseManifest(raw, want.MediaType)
	if err != nil {
		return res, fmt.Errorf("manifest: %w", err)
	}
	if hdr, err = nextEntry(tr); err != nil {
		return res, err
	}
	if hdr.Name != driveConfig {
		return res, fmt.Errorf("the drive holds %q where the config belongs", hdr.Name)
	}
	configRaw, err := readBlob(tr, hdr, m.Config, maxConfig)
	if err != nil {
		return res, fmt.Errorf("config: %w", err)
	}
	config, err := parseImageConfig(configRaw)
	if err != nil {
		return res, fmt.Errorf("config: %w", err)
	}
	for i, layer := range m.Layers {
		if hdr, err = nextEntry(tr); err != nil {
			return res, err
		}
		if hdr.Name != driveLayer {
			return res, fmt.Errorf("the drive holds %q where layer %d belongs", hdr.Name, i)
		}
		n, err := unpackBlob(tr, hdr, layer, root)
		res.skipped += n
		if err != nil {
			return res, fmt.Errorf("layer %d (%s): %w", i, layer.Digest, err)
		}
	}
	agent, err := installAgent(tr, root)
	agent.skipped, agent.config = res.skipped, &config
	return agent, err
}

// installAgentOnly reads a cold start's drive: one entry, the agent,
// written in place of whatever the sandbox left at the agent's path (the
// disk holds the image already; the sandbox may have changed that file).
func installAgentOnly(r io.Reader, root *os.Root) (imageResult, error) {
	return installAgent(tar.NewReader(bufio.NewReaderSize(r, 1<<20)), root)
}

// installAgent reads the drive's last entry, the agent, writes it and
// hashes it, and checks nothing follows it.
func installAgent(tr *tar.Reader, root *os.Root) (res imageResult, err error) {
	hdr, err := nextEntry(tr)
	if err != nil {
		return res, err
	}
	if hdr.Name != driveAgent {
		return res, fmt.Errorf("the drive holds %q where the agent belongs", hdr.Name)
	}
	if hdr.Size <= 0 || hdr.Size > maxAgent {
		return res, fmt.Errorf("the agent is %d bytes, not 1 to %d", hdr.Size, maxAgent)
	}
	h := sha256.New()
	if res.agentFile, err = writeAgent(root, io.TeeReader(tr, h)); err != nil {
		return res, fmt.Errorf("agent: %w", err)
	}
	defer func() {
		if err != nil {
			_ = res.agentFile.Close()
			res.agentFile = nil
		}
	}()
	res.agent = "sha256:" + hex.EncodeToString(h.Sum(nil))
	if hdr, err := tr.Next(); !errors.Is(err, io.EOF) {
		if err == nil {
			return res, fmt.Errorf("the drive holds %q after the agent", hdr.Name)
		}
		return res, fmt.Errorf("after the agent: %w", err)
	}
	return res, nil
}

// nextEntry is the drive's next entry, which must be a regular file. The
// end of the drive here is an error: an entry was due.
func nextEntry(tr *tar.Reader) (*tar.Header, error) {
	hdr, err := tr.Next()
	if errors.Is(err, io.EOF) {
		return nil, errors.New("the drive ends early")
	}
	if err != nil {
		return nil, fmt.Errorf("the drive: %w", err)
	}
	if hdr.Typeflag != tar.TypeReg {
		return nil, fmt.Errorf("the drive's entry %q is not a regular file", hdr.Name)
	}
	return hdr, nil
}

// readBlob reads a small blob whole: its size must be want's (when want
// names one) and at most limit, and its SHA-256 want's digest.
func readBlob(tr *tar.Reader, hdr *tar.Header, want descriptor, limit int64) ([]byte, error) {
	if hdr.Size > limit || (want.Size >= 0 && hdr.Size != want.Size) {
		return nil, fmt.Errorf("%d bytes on the drive, want %d (at most %d)", hdr.Size, want.Size, limit)
	}
	raw := make([]byte, hdr.Size)
	if _, err := io.ReadFull(tr, raw); err != nil {
		return nil, fmt.Errorf("cut short: %w", err)
	}
	sum := sha256.Sum256(raw)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != want.Digest {
		return nil, fmt.Errorf("digest %s, want %s", got, want.Digest)
	}
	return raw, nil
}

// pickManifest reads an index and returns the descriptor of its linux/amd64
// image manifest, the only platform a Nitro guest runs.
func pickManifest(raw []byte) (descriptor, error) {
	if err := oneRole(raw); err != nil {
		return descriptor{}, err
	}
	var idx imageIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return descriptor{}, fmt.Errorf("not JSON: %w", err)
	}
	if idx.SchemaVersion != 2 || (idx.MediaType != "" && idx.MediaType != mediaOCIIndex && idx.MediaType != mediaDockerList) {
		return descriptor{}, fmt.Errorf("schema %d, media type %q: not an image index", idx.SchemaVersion, idx.MediaType)
	}
	for _, d := range idx.Manifests {
		if d.Platform == nil || d.Platform.OS != "linux" || d.Platform.Architecture != "amd64" {
			continue
		}
		if d.MediaType != mediaOCIManifest && d.MediaType != mediaDockerV2 {
			return descriptor{}, fmt.Errorf("its linux/amd64 entry is a %q", d.MediaType)
		}
		if err := checkDescriptor(d); err != nil {
			return descriptor{}, err
		}
		return d, nil
	}
	return descriptor{}, errors.New("no linux/amd64 image in it")
}

// parseManifest reads an image manifest; mediaType is the index's word for
// it ("" when the create named the manifest itself).
func parseManifest(raw []byte, mediaType string) (imageManifest, error) {
	var m imageManifest
	if err := oneRole(raw); err != nil {
		return m, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("not JSON: %w", err)
	}
	if mediaType == "" {
		mediaType = m.MediaType
	}
	if mediaType == "" {
		mediaType = mediaOCIManifest // the OCI field is optional
	}
	if m.SchemaVersion != 2 || (mediaType != mediaOCIManifest && mediaType != mediaDockerV2) ||
		(m.MediaType != "" && m.MediaType != mediaType) {
		return m, fmt.Errorf("schema %d, media type %q: not an image manifest (an index digest names a list)", m.SchemaVersion, m.MediaType)
	}
	if m.Config.MediaType != mediaOCIConfig && m.Config.MediaType != mediaDockerConfig {
		return m, fmt.Errorf("config media type %q", m.Config.MediaType)
	}
	if err := checkDescriptor(m.Config); err != nil {
		return m, fmt.Errorf("config: %w", err)
	}
	if len(m.Layers) == 0 || len(m.Layers) > maxLayers {
		return m, fmt.Errorf("%d layers, want 1 to %d", len(m.Layers), maxLayers)
	}
	for i, l := range m.Layers {
		switch {
		case strings.Contains(l.MediaType, "zstd"):
			return m, fmt.Errorf("layer %d is zstd (%s): a confidential sandbox takes gzip or plain layers only", i, l.MediaType)
		case l.MediaType != mediaOCILayer && l.MediaType != mediaOCILayerGzip && l.MediaType != mediaDockerLayer:
			return m, fmt.Errorf("layer %d media type %q", i, l.MediaType)
		}
		if err := checkDescriptor(l); err != nil {
			return m, fmt.Errorf("layer %d: %w", i, err)
		}
	}
	return m, nil
}

// oneRole refuses a document that is both an index (it names manifests)
// and an image manifest (it names a config or layers). Read as an index it
// is one image and read as a manifest another, both under one digest, and
// the host's drive would choose which. Real images are one or the other.
// encoding/json matches a key to a field whatever its case, so this check
// ignores case too.
func oneRole(raw []byte) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	index, manifest := false, false
	for k := range keys {
		switch {
		case strings.EqualFold(k, "manifests"):
			index = true
		case strings.EqualFold(k, "config"), strings.EqualFold(k, "layers"):
			manifest = true
		}
	}
	if index && manifest {
		return errors.New("it names both manifests (an index) and a config or layers (a manifest): one digest, two images")
	}
	return nil
}

// checkDescriptor: a SHA-256 digest, a size, and no foreign URLs (the host
// would fetch those, unchecked).
func checkDescriptor(d descriptor) error {
	switch {
	case !digestRE.MatchString(d.Digest):
		return fmt.Errorf("digest %q is not sha256:<64 hex digits>", d.Digest)
	case d.Size < 0:
		return fmt.Errorf("size %d", d.Size)
	case len(d.URLs) > 0:
		return errors.New("a foreign layer (urls)")
	}
	return nil
}

// unpackBlob unpacks one layer from the drive into root while hashing it:
// every byte of the blob goes through the hash, the tar's padding included,
// and the size and digest are checked once the blob ends. It returns how
// many device files it skipped.
func unpackBlob(tr *tar.Reader, hdr *tar.Header, layer descriptor, root *os.Root) (int, error) {
	if hdr.Size != layer.Size {
		return 0, fmt.Errorf("%d bytes on the drive, the manifest says %d", hdr.Size, layer.Size)
	}
	h := sha256.New()
	blob := &countingReader{r: io.TeeReader(tr, h)}
	var content io.Reader = blob
	if layer.MediaType != mediaOCILayer {
		zr, err := gzip.NewReader(blob)
		if err != nil {
			return 0, fmt.Errorf("gzip: %w", err)
		}
		defer zr.Close()
		content = zr
	}
	skipped, err := applyLayer(root, tar.NewReader(content))
	if err != nil {
		return skipped, err
	}
	// The rest of the blob (gzip's trailer, padding after the tar's end)
	// still counts toward its digest.
	if _, err := io.Copy(io.Discard, blob); err != nil {
		return skipped, err
	}
	return skipped, checkHash(h, blob.n, layer)
}

func checkHash(h hash.Hash, n int64, want descriptor) error {
	if n != want.Size {
		return fmt.Errorf("cut short: %d of %d bytes", n, want.Size)
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != want.Digest {
		return fmt.Errorf("digest %s, want %s", got, want.Digest)
	}
	return nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
