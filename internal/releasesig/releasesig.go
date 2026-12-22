// Package releasesig is the release key's signature on what a release
// publishes beside aerolvm-rootd (plans/managed-sandbox-plane.md Phase 0
// G9): checksums.txt, which every node upgrade's file hashes come from, and
// the list of the release's image digests, which the Kubernetes operator
// runs. Both are signed by the release workflow with the key that signs
// aerolvm-rootd, and checked against the same public keys
// (internal/rootswap release-keys.pub): one key, one file of public keys,
// so a release key change reaches every check at once.
//
// A signature is the rootd one: a detached ed25519 signature over the
// file's exact bytes, base64 in a file of its own (<file>.sig). It needs no
// network and no transparency log, so it works on a mirror and offline.
//
// One key signs three kinds of file, so no signed file may pass for
// another: a rootd manifest is strict JSON of kind "aerolvm-rootd", the
// image list strict JSON of kind ImagesKind with no field of the other, and
// checksums.txt lines of "<sha256>  <name>", which no JSON object is. Each
// check parses what it verified by its own strict rule
// (TestSignedFilesNeverPassForEachOther).
package releasesig

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aerol-ai/microvm/internal/rootswap"
	"github.com/aerol-ai/microvm/pkg/release"
)

// Release asset names.
const (
	ChecksumsName    = release.ChecksumsName
	ChecksumsSigName = release.ChecksumsSigName
	ImagesName       = "release-images.json"
	ImagesSigName    = ImagesName + SigSuffix
	SigSuffix        = ".sig"
)

// ImagesKind is the image list's kind.
const ImagesKind = "aerolvm-release-images"

// Size bounds on what a check reads: checksums.txt is a few KiB, the image
// list a few hundred bytes, a signature 89.
const (
	MaxChecksumsSize = 1 << 20
	MaxImagesSize    = 64 << 10
	MaxSigSize       = 1 << 10
)

var (
	// ErrNoKey: the binary has no release key, so nothing can be checked.
	ErrNoKey = errors.New("this build has no release key, so no release file can be checked")
	// ErrBadSignature: no release key signed the file, or the signature
	// file is not one signature.
	ErrBadSignature = errors.New("no release key signed it")
)

var (
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// versionRe is a release tag, the shape release.yml accepts.
	versionRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)
	// imageNameRe is one image's name in the list: a repository's last
	// part, as ghcr.io/aerol-ai/<name>.
	imageNameRe = regexp.MustCompile(`^[a-z0-9]+(?:[-_.][a-z0-9]+)*$`)
)

// ReleaseKeys are the release public keys built into this binary: the ones
// the root helper's check trusts.
func ReleaseKeys() ([]ed25519.PublicKey, error) { return rootswap.ReleaseKeys() }

// ParsePrivateKey reads a release private key: an ed25519 key in a PKCS#8
// PRIVATE KEY block, as `aerolvm-rootd-sign -genkey` writes it.
func ParsePrivateKey(raw []byte) (ed25519.PrivateKey, error) {
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "PRIVATE KEY" {
		return nil, errors.New("no PRIVATE KEY block")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("a %T, want an ed25519 key", k)
	}
	return priv, nil
}

// Sign is the signature file for data: base64 and a newline.
func Sign(priv ed25519.PrivateKey, data []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("not an ed25519 private key")
	}
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)) + "\n"), nil
}

// Verify checks that one of keys signed data. It says nothing of what data
// holds: each kind of file has its own check below.
func Verify(keys []ed25519.PublicKey, data, sig []byte) error {
	if len(keys) == 0 {
		return ErrNoKey
	}
	s, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(sig)))
	if err != nil || len(s) != ed25519.SignatureSize {
		return fmt.Errorf("%w: the signature file does not hold one base64 ed25519 signature", ErrBadSignature)
	}
	for _, k := range keys {
		if ed25519.Verify(k, data, s) {
			return nil
		}
	}
	return ErrBadSignature
}

// VerifyChecksums checks checksums.txt's signature and reads it: each
// file's name to its SHA-256. Only signed bytes are parsed.
func VerifyChecksums(keys []ed25519.PublicKey, checksums, sig []byte) (map[string]string, error) {
	if len(checksums) > MaxChecksumsSize {
		return nil, fmt.Errorf("%s is over %d bytes", ChecksumsName, MaxChecksumsSize)
	}
	if err := Verify(keys, checksums, sig); err != nil {
		return nil, fmt.Errorf("%s: %w", ChecksumsName, err)
	}
	return ParseChecksums(checksums)
}

// ParseChecksums reads sha256sum output, "<hex>  <name>" (or "<hex>
// *<name>") a line. A line it cannot read is an error, not a skip, and so
// is a name given two hashes.
func ParseChecksums(raw []byte) (map[string]string, error) {
	sums := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		sum, name, ok := strings.Cut(text, " ")
		name = strings.TrimPrefix(strings.TrimSpace(name), "*")
		if !ok || !sha256Re.MatchString(sum) || name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\`) {
			return nil, fmt.Errorf("%s line %d is not \"<sha256>  <file>\"", ChecksumsName, line)
		}
		if prev, dup := sums[name]; dup && prev != sum {
			return nil, fmt.Errorf("%s names %s twice with different hashes", ChecksumsName, name)
		}
		sums[name] = sum
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", ChecksumsName, err)
	}
	if len(sums) == 0 {
		return nil, fmt.Errorf("%s is empty", ChecksumsName)
	}
	return sums, nil
}

// Images is a release's image list: each image's name (aerolvm,
// aerolvm-edge, ...) to the digest the release pushed and signed, for one
// version. No registry: a mirror that copies the images as they are keeps
// their digests.
type Images struct {
	Kind    string            `json:"kind"`
	Version string            `json:"version"`
	Digests map[string]string `json:"digests"`
}

// NewImages is version's image list.
func NewImages(version string, digests map[string]string) (Images, error) {
	l := Images{Kind: ImagesKind, Version: version, Digests: digests}
	return l, l.check()
}

func (l Images) check() error {
	if l.Kind != ImagesKind {
		return fmt.Errorf("%s: kind %q, want %q", ImagesName, l.Kind, ImagesKind)
	}
	if !versionRe.MatchString(l.Version) {
		return fmt.Errorf("%s: version %q is not a release tag", ImagesName, l.Version)
	}
	if len(l.Digests) == 0 {
		return fmt.Errorf("%s names no image", ImagesName)
	}
	for _, name := range sortedKeys(l.Digests) {
		if !imageNameRe.MatchString(name) {
			return fmt.Errorf("%s: %q is not an image name", ImagesName, name)
		}
		if !digestRe.MatchString(l.Digests[name]) {
			return fmt.Errorf("%s: %s's digest %q is not sha256:<64 hex>", ImagesName, name, l.Digests[name])
		}
	}
	return nil
}

// Marshal is the list's file: JSON, names sorted, and a newline.
func (l Images) Marshal() ([]byte, error) {
	if err := l.check(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// VerifyImages checks the image list's signature and reads it, strictly:
// no field it does not know, nothing after it, and the version it names
// must be version, so one release's list never passes for another's.
func VerifyImages(keys []ed25519.PublicKey, raw, sig []byte, version string) (Images, error) {
	if len(raw) > MaxImagesSize {
		return Images{}, fmt.Errorf("%s is over %d bytes", ImagesName, MaxImagesSize)
	}
	if err := Verify(keys, raw, sig); err != nil {
		return Images{}, fmt.Errorf("%s: %w", ImagesName, err)
	}
	var l Images
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return Images{}, fmt.Errorf("%s: %w", ImagesName, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Images{}, fmt.Errorf("%s: data after the list", ImagesName)
	}
	if err := l.check(); err != nil {
		return Images{}, err
	}
	if l.Version != version {
		return Images{}, fmt.Errorf("%s is %s's, not %s's", ImagesName, l.Version, version)
	}
	return l, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
