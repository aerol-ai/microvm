// Command releasefirecracker writes the KVM backend's Firecracker files into
// a release's dist/ folder, so `sandboxd upgrade node` can carry them like
// the other binaries (plans/firecracker-v1.18-kvm.md §4.6, D4). For each
// CPU type sandboxd pins (internal/nodeupgrade FirecrackerPins, which a
// test keeps equal to install.sh's pins) it writes:
//
//	firecracker_linux_<arch>                   0755
//	jailer_linux_<arch>                        0755
//	firecracker-kernel_linux_<arch>            0644
//	firecracker-kernel_linux_<arch>.config     0644
//
// It takes them from where install.sh takes them: the binaries from
// Firecracker's release tarball on GitHub, the kernel and its config from
// Firecracker's CI bucket. Every download is checked against its pin, the
// tarball and each binary in it alike, and the config must set
// CONFIG_VMGENID=y as install.sh requires; nothing is written unless all
// of them pass. release.yml runs it before release.json, the tagged copies
// and checksums.txt, so checksums.txt lists every file:
//
//	go run ./cmd/releasefirecracker -dist dist
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
)

// The same upstream locations install.sh downloads from.
const (
	defaultGitHub = "https://github.com/firecracker-microvm/firecracker/releases/download"
	defaultBucket = "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci"
)

var (
	// pins is the list the files are checked against; tests stand one in.
	pins = nodeupgrade.FirecrackerPins
	// maxDownload caps each download and each file read from the tarball:
	// a tarball or kernel is tens of MiB. Tests lower it.
	maxDownload int64 = 512 << 20
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], &http.Client{Timeout: 10 * time.Minute}, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, client *http.Client, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("releasefirecracker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dist := fs.String("dist", "", "the release's dist/ folder to write the files into")
	github := fs.String("github", defaultGitHub, "where Firecracker's release tarballs are")
	bucket := fs.String("bucket", defaultBucket, "where Firecracker's CI kernels are")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *dist == "" {
		fmt.Fprintln(stderr, "usage: releasefirecracker -dist <folder>")
		return 2
	}
	files := map[string]asset{}
	for _, p := range pins() {
		got, err := fetchPin(ctx, client, *github, *bucket, p)
		if err != nil {
			fmt.Fprintf(stderr, "releasefirecracker: %s: %v\n", p.Arch, err)
			return 1
		}
		for name, a := range got {
			files[name] = a
		}
	}
	if len(files) == 0 {
		fmt.Fprintln(stderr, "releasefirecracker: no pins")
		return 1
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := writeNew(filepath.Join(*dist, n), files[n]); err != nil {
			fmt.Fprintf(stderr, "releasefirecracker: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s  %s\n", files[n].sha256, n)
	}
	return 0
}

// asset is one file to write.
type asset struct {
	data   []byte
	sha256 string
	mode   os.FileMode
}

// fetchPin downloads and checks one CPU type's four files, by release
// asset name.
func fetchPin(ctx context.Context, client *http.Client, github, bucket string, p nodeupgrade.FirecrackerPin) (map[string]asset, error) {
	v, ua := p.Version, p.UpstreamArch
	tgz, err := fetch(ctx, client, fmt.Sprintf("%s/%s/firecracker-%s-%s.tgz", github, v, v, ua), p.TarballSHA256)
	if err != nil {
		return nil, err
	}
	dir := fmt.Sprintf("release-%s-%s/", v, ua)
	bins, err := members(tgz, dir+"firecracker-"+v+"-"+ua, dir+"jailer-"+v+"-"+ua)
	if err != nil {
		return nil, err
	}
	base := fmt.Sprintf("%s/%s/%s/vmlinux-%s", bucket, p.KernelCIVersion, ua, p.KernelVersion)
	kernel, err := fetch(ctx, client, base, p.KernelSHA256)
	if err != nil {
		return nil, err
	}
	config, err := fetch(ctx, client, base+".config", p.KernelConfigSHA256)
	if err != nil {
		return nil, err
	}
	if !hasLine(config, "CONFIG_VMGENID=y") {
		return nil, fmt.Errorf("%s.config does not set CONFIG_VMGENID=y", base)
	}
	// The tarball matched its pin; each binary in it is held to its own
	// too, the pins the upgrader trusts.
	for i, want := range []string{p.FirecrackerSHA256, p.JailerSHA256} {
		if got := sum(bins[i]); got != want {
			return nil, fmt.Errorf("%s has sha256 %s, want %s", []string{"firecracker", "jailer"}[i], got, want)
		}
	}
	// TestWritesEachPinnedFile holds these role names to FirecrackerAssets'.
	names := nodeupgrade.FirecrackerAssets(p.Arch)
	return map[string]asset{
		names["firecracker"]:   {data: bins[0], sha256: p.FirecrackerSHA256, mode: 0o755},
		names["jailer"]:        {data: bins[1], sha256: p.JailerSHA256, mode: 0o755},
		names["kernel"]:        {data: kernel, sha256: p.KernelSHA256, mode: 0o644},
		names["kernel_config"]: {data: config, sha256: p.KernelConfigSHA256, mode: 0o644},
	}, nil
}

// fetch downloads url and checks it against want.
func fetch(ctx context.Context, client *http.Client, url, want string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if int64(len(data)) > maxDownload {
		return nil, fmt.Errorf("GET %s: more than %d MiB", url, maxDownload>>20)
	}
	if got := sum(data); got != want {
		return nil, fmt.Errorf("%s has sha256 %s, want %s", url, got, want)
	}
	return data, nil
}

// members reads the named regular files out of a .tgz, in the order named.
func members(tgz []byte, names ...string) ([][]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, err
	}
	want := map[string]int{}
	for i, n := range names {
		want[n] = i
	}
	out := make([][]byte, len(names))
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		i, ok := want[h.Name]
		if !ok || h.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxDownload+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxDownload {
			return nil, fmt.Errorf("%s: more than %d MiB", h.Name, maxDownload>>20)
		}
		out[i] = data
	}
	for i, n := range names {
		if out[i] == nil {
			return nil, fmt.Errorf("the tarball has no file %s", n)
		}
	}
	return out, nil
}

func hasLine(data []byte, line string) bool {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if sc.Text() == line {
			return true
		}
	}
	return false
}

// writeNew writes a file that must not exist yet: two pins naming one
// asset, or a dist/ that already has the file, is a mistake to stop on.
func writeNew(path string, a asset) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, a.mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(a.data); err != nil {
		_ = f.Close()
		return err
	}
	// The umask may have narrowed the mode; the release ships it exact.
	if err := f.Chmod(a.mode); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
