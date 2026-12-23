// Command aerolvm-release-sign signs what a release publishes beside
// aerolvm-rootd (internal/releasesig; plans/managed-sandbox-plane.md Phase
// 0 G9): the release's checksums.txt, which every node upgrade's file
// hashes come from, and the list of the image digests the release pushed,
// which the Kubernetes operator runs. It signs with the key that signs
// aerolvm-rootd (aerolvm-rootd-sign -genkey makes it), so one file of
// public keys (internal/rootswap/release-keys.pub) checks all of them. It
// runs where the release is built, never on a node.
//
//	aerolvm-release-sign -key <private key file> -version <vX.Y.Z> -checksums <checksums.txt> -out <dir> -image <name>=sha256:<hex>...
//	    Writes <dir>/checksums.txt.sig, <dir>/release-images.json and
//	    <dir>/release-images.json.sig. -image is given once per image (the
//	    repository's last part, as ghcr.io/aerol-ai/<name>), at least once.
//	    checksums.txt must read as a node reads it and name this version's
//	    own files, so another release's list is never signed as this one's.
//
//	aerolvm-release-sign -verify <public keys file> -version <vX.Y.Z> -checksums <checksums.txt> -dir <dir>
//	    Checks the three files in dir against the public keys, as nodes and
//	    the operator will: the release's proof that the key it signed with
//	    is the one the code trusts.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aerol-ai/microvm/internal/releasesig"
	"github.com/aerol-ai/microvm/internal/rootswap"
)

func main() { os.Exit(mainCode(os.Args[1:], os.Stdout, os.Stderr)) }

const usageLine = "usage: aerolvm-release-sign -key <key file> -version <vX.Y.Z> -checksums <checksums.txt> -out <dir> -image <name>=sha256:<hex>... | -verify <public keys file> -version <vX.Y.Z> -checksums <checksums.txt> -dir <dir>"

// imageFlags is -image, given once per image. A name given twice is an
// error, not a last-one-wins: two digests for one image is a broken
// workflow, and signing either would hide it.
type imageFlags map[string]string

func (f imageFlags) String() string {
	out := make([]string, 0, len(f))
	for _, name := range sortedNames(f) {
		out = append(out, name+"="+f[name])
	}
	return strings.Join(out, ",")
}

func (f imageFlags) Set(v string) error {
	name, digest, ok := strings.Cut(v, "=")
	if !ok || name == "" || digest == "" {
		return errors.New("want <name>=sha256:<hex>")
	}
	if _, dup := f[name]; dup {
		return fmt.Errorf("%s is given twice", name)
	}
	f[name] = digest
	return nil
}

func mainCode(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aerolvm-release-sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "", "sign with the private key in this file (PKCS#8 PEM)")
	verify := fs.String("verify", "", "check the signatures against the public keys in this file")
	ver := fs.String("version", "", "the release version, vX.Y.Z")
	checksums := fs.String("checksums", "", "the release's checksums.txt")
	out := fs.String("out", "", "write the signatures and the image list to this folder")
	dir := fs.String("dir", "", "the folder that holds the signatures and the image list to check")
	images := imageFlags{}
	fs.Var(images, "image", "an image's `name=sha256:<hex>`; once per image")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// Exactly one mode, with its own flags and none of the other's.
	var err error
	switch {
	case fs.NArg() > 0 || *ver == "" || *checksums == "":
		fmt.Fprintln(stderr, usageLine)
		return 2
	case *keyFile != "" && *verify == "" && *out != "" && *dir == "":
		err = sign(*keyFile, *ver, *checksums, *out, images, stdout)
	case *verify != "" && *keyFile == "" && *dir != "" && *out == "" && len(images) == 0:
		err = verifyAll(*verify, *ver, *checksums, *dir, stdout)
	default:
		fmt.Fprintln(stderr, usageLine)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "aerolvm-release-sign:", err)
		return 1
	}
	return 0
}

// sign checks every input before it reads the key, so a bad run never
// holds the key in memory for nothing.
func sign(keyFile, version, checksumsPath, out string, digests imageFlags, stdout io.Writer) error {
	list, err := releasesig.NewImages(version, digests)
	if err != nil {
		return err
	}
	imagesRaw, err := list.Marshal()
	if err != nil {
		return err
	}
	sums, err := readBounded(checksumsPath, releasesig.MaxChecksumsSize)
	if err != nil {
		return err
	}
	files, err := releasesig.ParseChecksums(sums)
	if err != nil {
		return err
	}
	if err := namesVersion(files, version); err != nil {
		return err
	}
	priv, err := readPrivateKey(keyFile)
	if err != nil {
		return err
	}
	sumsSig, err := releasesig.Sign(priv, sums)
	if err != nil {
		return err
	}
	imagesSig, err := releasesig.Sign(priv, imagesRaw)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		releasesig.ChecksumsSigName: sumsSig,
		releasesig.ImagesName:       imagesRaw,
		releasesig.ImagesSigName:    imagesSig,
	} {
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "signed %s: %d files, sha256 %x\n", releasesig.ChecksumsName, len(files), sha256.Sum256(sums))
	fmt.Fprintf(stdout, "signed %s: %s, %s\n", releasesig.ImagesName, list.Version, digests)
	return nil
}

// namesVersion refuses a checksums.txt that lists none of version's own
// files: the release copies every asset under a "<tag>_" name, so a list
// without one is another release's (or no release's).
func namesVersion(files map[string]string, version string) error {
	for name := range files {
		if strings.HasPrefix(name, version+"_") {
			return nil
		}
	}
	return fmt.Errorf("%s names no %s_ file: it is not %s's", releasesig.ChecksumsName, version, version)
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	priv, err := releasesig.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return priv, nil
}

func verifyAll(keysFile, version, checksumsPath, dir string, stdout io.Writer) error {
	raw, err := os.ReadFile(keysFile)
	if err != nil {
		return err
	}
	keys, err := rootswap.ParseKeys(raw)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return fmt.Errorf("%s holds no PUBLIC KEY block", keysFile)
	}
	sums, err := readBounded(checksumsPath, releasesig.MaxChecksumsSize)
	if err != nil {
		return err
	}
	sumsSig, err := readBounded(filepath.Join(dir, releasesig.ChecksumsSigName), releasesig.MaxSigSize)
	if err != nil {
		return err
	}
	files, err := releasesig.VerifyChecksums(keys, sums, sumsSig)
	if err != nil {
		return err
	}
	imagesRaw, err := readBounded(filepath.Join(dir, releasesig.ImagesName), releasesig.MaxImagesSize)
	if err != nil {
		return err
	}
	imagesSig, err := readBounded(filepath.Join(dir, releasesig.ImagesSigName), releasesig.MaxSigSize)
	if err != nil {
		return err
	}
	list, err := releasesig.VerifyImages(keys, imagesRaw, imagesSig, version)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "ok %s: %d files\n", releasesig.ChecksumsName, len(files))
	fmt.Fprintf(stdout, "ok %s: %s, %s\n", releasesig.ImagesName, list.Version, imageFlags(list.Digests))
	return nil
}

// readBounded reads a file no larger than max: the checks read only small
// files, and a large one is the wrong file.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("%s is over %d bytes", path, max)
	}
	return raw, nil
}

func sortedNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
