package firecracker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/internal/config"
)

// scripts/install.sh --with-firecracker sets a host up for this driver. These
// tests run install.sh's real Firecracker functions. uname, curl_download,
// apt-get, getent, useradd and id are bash stubs; PATH holds only the real
// tools the functions use (tar, install, sha256sum ...), so a call nobody
// stubbed fails instead of reaching the host; and every install path points
// into a temp dir. Downloads are fixture files whose SHA-256 the test pins,
// so the checksum checks are the real ones.

const installShPath = "../../../scripts/install.sh"

func installShSource(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(installShPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// installShFunctions returns the source of install.sh's top-level functions
// names, cut the way pkg/caddy's installShFunctions cuts them: a function
// runs to the next top-level function definition.
func installShFunctions(t *testing.T, src string, names ...string) string {
	t.Helper()
	nextFunc := regexp.MustCompile(`\n[a-z_]+\(\) \{\n`)
	var out strings.Builder
	for _, name := range names {
		start := strings.Index(src, "\n"+name+"() {\n")
		if start < 0 {
			t.Fatalf("install.sh has no %s()", name)
		}
		body := src[start+1:]
		if loc := nextFunc.FindStringIndex(body[len(name)+5:]); loc != nil {
			body = body[:len(name)+5+loc[0]+1]
		}
		out.WriteString(body)
	}
	return out.String()
}

// installShPins returns install.sh's download pins block (download_pins and
// the NAME="value" lines it reads) with each assignment turned into a
// default, NAME="${NAME-value}", so a value the test already set (a fixture's
// hash) wins over the real pin.
func installShPins(t *testing.T, src string) string {
	t.Helper()
	start := strings.Index(src, "\n# --- BEGIN DOWNLOAD PINS")
	end := strings.Index(src, "\n# --- END DOWNLOAD PINS")
	if start < 0 || end < start {
		t.Fatal("install.sh has no DOWNLOAD PINS block")
	}
	return regexp.MustCompile(`(?m)^([A-Z0-9_]+)="([^"]*)"$`).
		ReplaceAllString(src[start:end+1], `$1="$${$1-$2}"`)
}

// installShFetchFunctions are the download helpers the pinned downloads go
// through: fetch_pinned looks a file up in download_pins and hands it to
// fetch_with_fallback, which calls curl_download (stubbed) once per source.
var installShFetchFunctions = []string{"fetch_pinned", "fetch_with_fallback", "fetch_source",
	"download_mirror_on", "mirror_url_for", "sha256_of"}

// installShVar returns the value of install.sh's top-level NAME="value".
func installShVar(t *testing.T, src, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + name + `="([^"]*)"$`).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("install.sh has no top-level %s=\"...\"", name)
	}
	return m[1]
}

// installToolPath returns a directory holding only the real programs the
// Firecracker functions run.
func installToolPath(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mktemp", "rm", "rmdir", "mv", "tar", "gzip", "install", "grep", "cat", "sha256sum"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s not available", name)
		}
		if err := os.Symlink(path, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// runInstallFunctions runs script under bash with set -euo pipefail, env as
// shell variables, and PATH set to pathDir. It returns the calls the stubs
// logged, stdout, stderr and the exit error.
func runInstallFunctions(t *testing.T, script string, env map[string]string, pathDir string) (calls []string, stdout, stderr string, err error) {
	t.Helper()
	bash, lookErr := exec.LookPath("bash")
	if lookErr != nil {
		t.Skip("bash not available")
	}
	log := filepath.Join(t.TempDir(), "calls.log")
	vars := "set -euo pipefail\nPATH='" + pathDir + "'\nLOG='" + log + "'\n"
	for k, v := range env {
		vars += k + "='" + v + "'\n"
	}
	cmd := exec.Command(bash, "-c", vars+script)
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	raw, _ := os.ReadFile(log)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line != "" {
			calls = append(calls, line)
		}
	}
	return calls, out.String(), errOut.String(), err
}

// checkCallsInOrder fails unless want appears in calls in this order and
// nothing in never appears at all.
func checkCallsInOrder(t *testing.T, calls, want, never []string) {
	t.Helper()
	joined := strings.Join(calls, "\n")
	at := 0
	for _, w := range want {
		i := strings.Index(joined[at:], w)
		if i < 0 {
			t.Fatalf("want %q after offset %d, in order %q; calls:\n%s", w, at, want, joined)
		}
		at += i + len(w)
	}
	for _, n := range never {
		if strings.Contains(joined, n) {
			t.Errorf("unexpected call %q; calls:\n%s", n, joined)
		}
	}
}

// fcStubs replaces the programs that would change the host or reach the
// network. curl_download serves a fixture named like the URL's last path
// element; FAKE_DOWNLOAD_OK=0 fails every download, FAKE_GITHUB_DOWN=1
// fails every github.com one, and FAKE_BUCKET_DOWN=1 every one from
// Firecracker's CI bucket. getent reports the jailer user present when
// FAKE_JAILER_USER=1.
const fcStubs = `
uname() { case "$1" in -s) echo "$FAKE_OS" ;; -m) echo "$FAKE_ARCH" ;; esac; }
apt-get() { echo "apt-get $*" >>"$LOG"; }
curl_download() {
	echo "curl_download $1" >>"$LOG"
	[[ "${FAKE_GITHUB_DOWN:-0}" == 1 && "$1" == https://github.com/* ]] && return 22
	[[ "${FAKE_BUCKET_DOWN:-0}" == 1 && "$1" == https://s3.amazonaws.com/* ]] && return 22
	[[ "$FAKE_DOWNLOAD_OK" == 1 && -f "$FIXTURES/${1##*/}" ]] || return 1
	cat "$FIXTURES/${1##*/}" >"$3"
}
getent() { echo "getent $*" >>"$LOG"; [[ "$FAKE_JAILER_USER" == 1 ]]; }
useradd() { echo "useradd $*" >>"$LOG"; }
id() { case "$1" in -u) echo 997 ;; -g) echo 996 ;; esac; }
`

const fcVMGenIDConfig = "CONFIG_ACPI=y\nCONFIG_VMGENID=y\n"

// fakeVersionBinary is a firecracker/jailer stand-in that answers --version
// like the real one ("Firecracker v1.18.0", then a blank line).
func fakeVersionBinary(product, version string) []byte {
	return []byte("#!/bin/sh\nprintf '%s\\n\\n' '" + product + " " + version + "'\n")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fcReleaseTarball is the upstream release layout:
// release-<v>-<arch>/{firecracker,jailer}-<v>-<arch>.
func fcReleaseTarball(t *testing.T, version, arch string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	dir := "release-" + version + "-" + arch + "/"
	for name, body := range map[string][]byte{
		dir + "firecracker-" + version + "-" + arch: fakeVersionBinary("Firecracker", version),
		dir + "jailer-" + version + "-" + arch:      fakeVersionBinary("Jailer", version),
		dir + "LICENSE":                             []byte("Apache-2.0\n"),
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// fcHost is one test's fake host: where install.sh's Firecracker functions
// install, the fixtures they download, and the variables that point them
// there.
type fcHost struct {
	root, fixtures string
	bin, jailer    string
	kernel, config string
	templates      string
	chroot, tmp    string
	// version and kernelVersion are install.sh's pins for this CPU type.
	version, kernelVersion string
	env                    map[string]string
}

// shArch is install.sh's suffix for a CPU type's pins.
var shArch = map[string]string{"x86_64": "X86_64", "aarch64": "AARCH64"}

func newFCHost(t *testing.T, src, arch, kernelConfig string) *fcHost {
	t.Helper()
	root := t.TempDir()
	h := &fcHost{
		root:      root,
		fixtures:  filepath.Join(root, "fixtures"),
		bin:       filepath.Join(root, "usr/local/bin/firecracker"),
		jailer:    filepath.Join(root, "usr/local/bin/jailer"),
		kernel:    filepath.Join(root, "var/lib/sandboxd/firecracker/vmlinux"),
		config:    filepath.Join(root, "var/lib/sandboxd/firecracker/vmlinux.config"),
		templates: filepath.Join(root, "var/lib/sandboxd/firecracker/templates"),
		chroot:    filepath.Join(root, "srv/jailer"),
		tmp:       filepath.Join(root, "tmp"),
	}
	for _, d := range []string{h.fixtures, filepath.Dir(h.bin), h.tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	suffix := shArch[arch]
	h.version = installShVar(t, src, "FIRECRACKER_VERSION_"+suffix)
	h.kernelVersion = installShVar(t, src, "FIRECRACKER_KERNEL_VERSION_"+suffix)
	tarball := fcReleaseTarball(t, h.version, arch)
	kernel := []byte("vmlinux " + arch + "\n")
	// The CI bucket names both CPU types' kernel vmlinux-<version>; the
	// mirror adds the CPU type (download_pins).
	k := "vmlinux-" + h.kernelVersion
	fixtures := map[string][]byte{
		"firecracker-" + h.version + "-" + arch + ".tgz": tarball,
		k: kernel, k + ".config": []byte(kernelConfig),
		k + "-" + arch: kernel, k + "-" + arch + ".config": []byte(kernelConfig),
	}
	for name, body := range fixtures {
		if err := os.WriteFile(filepath.Join(h.fixtures, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The rest of the pins (versions, CI folders) are install.sh's own:
	// installShPins keeps any not set here.
	h.env = map[string]string{
		"FAKE_OS": "Linux", "FAKE_ARCH": arch, "FAKE_DOWNLOAD_OK": "1", "FAKE_JAILER_USER": "0",
		"FIXTURES": h.fixtures, "TMPDIR": h.tmp,
		"FIRECRACKER_BIN":           h.bin,
		"JAILER_BIN":                h.jailer,
		"FIRECRACKER_KERNEL_PATH":   h.kernel,
		"FIRECRACKER_TEMPLATES_DIR": h.templates,
		"JAILER_CHROOT_BASE":        h.chroot,
		"JAILER_USER":               installShVar(t, src, "JAILER_USER"),
		// No sandboxd in INSTALL_PREFIX: no hand-off, so a direct install
		// (firecracker_handoff_mode), unless a case puts one there.
		"INSTALL_PREFIX": filepath.Dir(h.bin), "BUILD_FROM_SOURCE": "false", "PRIVILEGE_MODE": "single",
	}
	// Both architectures' hashes are set, as in install.sh; only this
	// arch's fixtures exist, so the other arch's hashes are never used.
	// No kernel is an earlier release's unless a case says so.
	for _, a := range []string{"X86_64", "AARCH64"} {
		for _, v := range []string{"FIRECRACKER_SHA256_", "FIRECRACKER_KERNEL_SHA256_", "FIRECRACKER_KERNEL_CONFIG_SHA256_",
			"FIRECRACKER_BIN_SHA256_", "JAILER_BIN_SHA256_"} {
			h.env[v+a] = strings.Repeat("e", 64)
		}
		h.env["FIRECRACKER_PREVIOUS_KERNEL_SHA256_"+a] = ""
		h.env["FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256_"+a] = ""
	}
	h.env["FIRECRACKER_SHA256_"+suffix] = sha256Hex(tarball)
	h.env["FIRECRACKER_KERNEL_SHA256_"+suffix] = sha256Hex(kernel)
	h.env["FIRECRACKER_KERNEL_CONFIG_SHA256_"+suffix] = sha256Hex([]byte(kernelConfig))
	h.env["FIRECRACKER_BIN_SHA256_"+suffix] = sha256Hex(fakeVersionBinary("Firecracker", h.version))
	h.env["JAILER_BIN_SHA256_"+suffix] = sha256Hex(fakeVersionBinary("Jailer", h.version))
	return h
}

// installShFirecrackerFunctions are the install.sh functions
// install_firecracker and the hand-off of its files run, with the download
// pins and helpers.
func installShFirecrackerFunctions(t *testing.T, src string) string {
	t.Helper()
	funcs := installShPins(t, src) + installShFunctions(t, src, append([]string{"firecracker_binary_version", "firecracker_verify",
		"firecracker_pins_for", "install_firecracker_release", "firecracker_kernel_rule", "install_firecracker_kernel",
		"install_firecracker", "make_firecracker_templates_dir", "stage_switch_back_kernel", "switching_back_to_single",
		"firecracker_handoff_mode", "place_firecracker_files", "finish_firecracker_after_handoff", "firecracker_asset_sha256",
		"install_staged_firecracker", "remove_firecracker_stage", "handoff_add_pinned"},
		installShFetchFunctions...)...)
	// agent_may_own_folders is followed by the download pins, which would
	// put the real hashes back over the fixtures': only its own lines.
	mayOwn := installShFunctions(t, src, "agent_may_own_folders")
	return funcs + mayOwn[:strings.Index(mayOwn, "\n}\n")+3]
}

func writeHostFile(t *testing.T, path string, body []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatal(err)
	}
}

func TestInstallShInstallsFirecracker(t *testing.T) {
	src := installShSource(t)
	funcs := installShFirecrackerFunctions(t, src)
	pin := func(name, arch string) string { return installShVar(t, src, name+"_"+shArch[arch]) }
	version := pin("FIRECRACKER_VERSION", "x86_64")
	releaseURL := func(arch string) string {
		v := pin("FIRECRACKER_VERSION", arch)
		return "curl_download https://github.com/firecracker-microvm/firecracker/releases/download/" + v + "/firecracker-" + v + "-" + arch + ".tgz"
	}
	kernelURL := func(arch string) string {
		return "curl_download https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/" + pin("FIRECRACKER_KERNEL_CI_VERSION", arch) +
			"/" + arch + "/vmlinux-" + pin("FIRECRACKER_KERNEL_VERSION", arch)
	}
	mirrorURL := func(arch string) string {
		v := pin("FIRECRACKER_VERSION", arch)
		return "curl_download https://mirror.test/deps/firecracker/" + v + "/firecracker-" + v + "-" + arch + ".tgz"
	}
	kernelMirrorURL := func(arch string) string {
		return "curl_download https://mirror.test/deps/firecracker-kernel/" + pin("FIRECRACKER_KERNEL_CI_VERSION", arch) +
			"/vmlinux-" + pin("FIRECRACKER_KERNEL_VERSION", arch) + "-" + arch
	}
	const (
		apt     = "apt-get install -y skopeo umoci e2fsprogs iproute2"
		lookup  = "getent passwd sandboxd-jailer"
		useradd = "useradd --system --no-create-home --shell /usr/sbin/nologin --user-group sandboxd-jailer"
		// A kernel and config an earlier release installed, and a config
		// that is the node's own.
		oldKernel, oldConfig, ownConfig = "old kernel\n", "CONFIG_VMGENID=y\n# 5.10\n", "CONFIG_VMGENID=y\n# the node's own\n"
	)
	// installedPinned puts the pinned firecracker and jailer, a kernel and its
	// config where a previous run left them.
	installedPinned := func(t *testing.T, h *fcHost) {
		writeHostFile(t, h.bin, fakeVersionBinary("Firecracker", h.version), 0o755)
		writeHostFile(t, h.jailer, fakeVersionBinary("Jailer", h.version), 0o755)
		writeHostFile(t, h.kernel, []byte("operator kernel\n"), 0o644)
		writeHostFile(t, h.config, []byte(fcVMGenIDConfig), 0o644)
	}
	// previous makes the kernel (and config) at the kernel path an earlier
	// release's, among other hashes.
	previous := func(kernel, config string) map[string]string {
		env := map[string]string{"FIRECRACKER_PREVIOUS_KERNEL_SHA256_X86_64": strings.Repeat("1", 64) + " " + sha256Hex([]byte(kernel))}
		if config != "" {
			env["FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256_X86_64"] = sha256Hex([]byte(config)) + " " + strings.Repeat("2", 64)
		}
		return env
	}

	cases := []struct {
		name    string
		arch    string
		config  string // the kernel config fixture; default fcVMGenIDConfig
		env     map[string]string
		setup   func(t *testing.T, h *fcHost)
		want    []string // calls, in this order
		never   []string // calls that must not happen
		wantOut string   // on stdout
		wantErr string   // on stderr; "" means the install succeeds
		// After the run: the pinned firecracker and jailer are installed
		// (the release step runs first, so a later step's failure leaves
		// them, and a re-run skips them); the downloaded kernel is
		// installed; the operator's kernel from setup is still there; keepsOld,
		// when set, is still the kernel.
		wantRelease, wantKernel, keepsKernel bool
		keepsOld                             string
	}{
		{name: "x86_64: fresh host gets everything, checked, and the jailer user", arch: "x86_64",
			want:        []string{apt, releaseURL("x86_64"), kernelURL("x86_64"), kernelURL("x86_64") + ".config", lookup, useradd},
			wantRelease: true, wantKernel: true},
		{name: "aarch64 fetches the aarch64 release and kernel", arch: "aarch64",
			want:        []string{apt, releaseURL("aarch64"), kernelURL("aarch64"), kernelURL("aarch64") + ".config", useradd},
			never:       []string{"x86_64"},
			wantRelease: true, wantKernel: true},
		{name: "re-run with everything in place downloads nothing", arch: "x86_64",
			env: map[string]string{"FAKE_JAILER_USER": "1"}, setup: installedPinned,
			want: []string{apt, lookup}, never: []string{"curl_download", "useradd"},
			wantRelease: true, keepsKernel: true},
		{name: "another firecracker version is replaced; the kernel stays", arch: "x86_64",
			setup: func(t *testing.T, h *fcHost) {
				installedPinned(t, h)
				writeHostFile(t, h.bin, fakeVersionBinary("Firecracker", "v1.10.1"), 0o755)
			},
			want: []string{releaseURL("x86_64")}, never: []string{kernelURL("x86_64")},
			wantRelease: true, keepsKernel: true},
		{name: "a jailer from another version is replaced too", arch: "x86_64",
			setup: func(t *testing.T, h *fcHost) {
				installedPinned(t, h)
				writeHostFile(t, h.jailer, fakeVersionBinary("Jailer", "v1.10.1"), 0o755)
			},
			want: []string{releaseURL("x86_64")}, never: []string{kernelURL("x86_64")},
			wantRelease: true, keepsKernel: true},
		{name: "a release that fails its checksum installs nothing", arch: "x86_64",
			env:     map[string]string{"FIRECRACKER_SHA256_X86_64": strings.Repeat("0", 64)},
			want:    []string{releaseURL("x86_64")},
			never:   []string{kernelURL("x86_64"), "useradd"},
			wantErr: "checksum verification failed for firecracker-" + version + "-x86_64.tgz"},
		{name: "a kernel that fails its checksum is not installed", arch: "x86_64",
			env:     map[string]string{"FIRECRACKER_KERNEL_SHA256_X86_64": strings.Repeat("0", 64)},
			want:    []string{kernelURL("x86_64")},
			never:   []string{"useradd"},
			wantErr: "checksum verification failed for vmlinux", wantRelease: true},
		{name: "a kernel config that fails its checksum is not installed", arch: "aarch64",
			env:     map[string]string{"FIRECRACKER_KERNEL_CONFIG_SHA256_AARCH64": strings.Repeat("0", 64)},
			want:    []string{kernelURL("aarch64") + ".config"},
			wantErr: "checksum verification failed for vmlinux.config", wantRelease: true},
		{name: "a pinned kernel without CONFIG_VMGENID=y is refused before it is installed", arch: "x86_64",
			config:  "CONFIG_ACPI=y\n# CONFIG_VMGENID is not set\n",
			never:   []string{"useradd"},
			wantErr: "does not set CONFIG_VMGENID=y", wantRelease: true},
		{name: "an operator's kernel stays when its config sets CONFIG_VMGENID=y", arch: "x86_64",
			setup: func(t *testing.T, h *fcHost) {
				writeHostFile(t, h.kernel, []byte("operator kernel\n"), 0o644)
				writeHostFile(t, h.config, []byte(fcVMGenIDConfig), 0o644)
			},
			want: []string{releaseURL("x86_64")}, never: []string{kernelURL("x86_64")},
			wantRelease: true, keepsKernel: true},
		// The kernel rule (plans/firecracker-v1.18-kvm.md §4.6).
		{name: "the pinned kernel already there is kept, and nothing is downloaded for it", arch: "x86_64",
			setup: func(t *testing.T, h *fcHost) {
				writeHostFile(t, h.kernel, []byte("vmlinux x86_64\n"), 0o644)
				writeHostFile(t, h.config, []byte(fcVMGenIDConfig), 0o644)
			},
			want: []string{releaseURL("x86_64")}, never: []string{kernelURL("x86_64")},
			wantOut: "it is the pinned", wantRelease: true, wantKernel: true},
		{name: "a kernel an earlier release installed is replaced with its config", arch: "x86_64",
			env: previous(oldKernel, oldConfig),
			setup: func(t *testing.T, h *fcHost) {
				writeHostFile(t, h.kernel, []byte(oldKernel), 0o644)
				writeHostFile(t, h.config, []byte(oldConfig), 0o644)
			},
			want:    []string{kernelURL("x86_64"), kernelURL("x86_64") + ".config", useradd},
			wantOut: "Replacing the guest kernel at", wantRelease: true, wantKernel: true},
		{name: "an earlier release's kernel with no config is replaced", arch: "x86_64",
			env: previous(oldKernel, ""),
			setup: func(t *testing.T, h *fcHost) {
				writeHostFile(t, h.kernel, []byte(oldKernel), 0o644)
			},
			want:        []string{kernelURL("x86_64"), kernelURL("x86_64") + ".config"},
			wantRelease: true, wantKernel: true},
		{name: "an earlier release's kernel next to the node's own config stays: the two go together", arch: "x86_64",
			env: previous("operator kernel\n", oldConfig),
			setup: func(t *testing.T, h *fcHost) {
				writeHostFile(t, h.kernel, []byte("operator kernel\n"), 0o644)
				writeHostFile(t, h.config, []byte(ownConfig), 0o644)
			},
			never:   []string{kernelURL("x86_64")},
			wantOut: "AerolVM did not install it", wantRelease: true, keepsKernel: true},
		{name: "a link at the kernel path is the node's own, even to an earlier release's kernel", arch: "x86_64",
			env: previous("operator kernel\n", fcVMGenIDConfig),
			setup: func(t *testing.T, h *fcHost) {
				target := filepath.Join(h.root, "opt", "kernels", "vmlinux")
				writeHostFile(t, target, []byte("operator kernel\n"), 0o644)
				writeHostFile(t, h.config, []byte(fcVMGenIDConfig), 0o644)
				if err := os.Symlink(target, h.kernel); err != nil {
					t.Fatal(err)
				}
			},
			never:       []string{kernelURL("x86_64")},
			wantRelease: true, keepsKernel: true},
		{name: "an earlier release's kernel on the other CPU type's list is the node's own", arch: "aarch64",
			env: map[string]string{"FIRECRACKER_PREVIOUS_KERNEL_SHA256_X86_64": sha256Hex([]byte("operator kernel\n"))},
			setup: func(t *testing.T, h *fcHost) {
				writeHostFile(t, h.kernel, []byte("operator kernel\n"), 0o644)
				writeHostFile(t, h.config, []byte(fcVMGenIDConfig), 0o644)
			},
			never:       []string{kernelURL("aarch64")},
			wantRelease: true, keepsKernel: true},
		{name: "a replacement kernel that fails its checksum leaves the old one", arch: "x86_64",
			env: func() map[string]string {
				env := previous(oldKernel, oldConfig)
				env["FIRECRACKER_KERNEL_SHA256_X86_64"] = strings.Repeat("0", 64)
				return env
			}(),
			setup: func(t *testing.T, h *fcHost) {
				writeHostFile(t, h.kernel, []byte(oldKernel), 0o644)
				writeHostFile(t, h.config, []byte(oldConfig), 0o644)
			},
			want:    []string{kernelURL("x86_64")},
			never:   []string{"useradd"},
			wantErr: "checksum verification failed for vmlinux", wantRelease: true, keepsOld: oldKernel},
		{name: "CI bucket down: the kernel comes from the mirror, checked against the same pin", arch: "x86_64",
			env:         map[string]string{"FAKE_BUCKET_DOWN": "1", "DOWNLOAD_MIRROR": "https://mirror.test"},
			want:        []string{kernelURL("x86_64"), kernelMirrorURL("x86_64"), kernelURL("x86_64") + ".config", kernelMirrorURL("x86_64") + ".config", useradd},
			wantRelease: true, wantKernel: true},
		{name: "an operator's kernel without CONFIG_VMGENID=y is refused", arch: "x86_64",
			setup: func(t *testing.T, h *fcHost) {
				writeHostFile(t, h.kernel, []byte("operator kernel\n"), 0o644)
				writeHostFile(t, h.config, []byte("# CONFIG_VMGENID is not set\n"), 0o644)
			},
			never:   []string{kernelURL("x86_64"), "useradd"},
			wantErr: "does not set CONFIG_VMGENID=y", wantRelease: true, keepsKernel: true},
		{name: "an operator's kernel with no config next to it is refused", arch: "x86_64",
			setup: func(t *testing.T, h *fcHost) {
				writeHostFile(t, h.kernel, []byte("operator kernel\n"), 0o644)
			},
			never:   []string{kernelURL("x86_64"), "useradd"},
			wantErr: "has no build config", wantRelease: true, keepsKernel: true},
		{name: "split makes no folder of sandboxd's", arch: "x86_64",
			env:         map[string]string{"PRIVILEGE_MODE": "split"},
			want:        []string{releaseURL("x86_64"), kernelURL("x86_64"), useradd},
			wantRelease: true, wantKernel: true},
		{name: "a failed download stops the install", arch: "x86_64",
			env:     map[string]string{"FAKE_DOWNLOAD_OK": "0"},
			want:    []string{releaseURL("x86_64")},
			never:   []string{kernelURL("x86_64"), "useradd"},
			wantErr: "failed to download"},
		{name: "GitHub down: the release comes from the mirror, checked against the same pin", arch: "x86_64",
			env:         map[string]string{"FAKE_GITHUB_DOWN": "1", "DOWNLOAD_MIRROR": "https://mirror.test"},
			want:        []string{releaseURL("x86_64"), mirrorURL("x86_64"), kernelURL("x86_64"), useradd},
			wantRelease: true, wantKernel: true},
		{name: "the mirror's copy must match the pin too", arch: "aarch64",
			env: map[string]string{"FAKE_GITHUB_DOWN": "1", "DOWNLOAD_MIRROR": "https://mirror.test",
				"FIRECRACKER_SHA256_AARCH64": strings.Repeat("0", 64)},
			want:    []string{releaseURL("aarch64"), mirrorURL("aarch64")},
			never:   []string{kernelURL("aarch64"), "useradd"},
			wantErr: "checksum verification failed for firecracker-" + pin("FIRECRACKER_VERSION", "aarch64") + "-aarch64.tgz"},
		{name: "GitHub down and the mirror off: the install stops", arch: "x86_64",
			env:     map[string]string{"FAKE_GITHUB_DOWN": "1", "DOWNLOAD_MIRROR": "off"},
			want:    []string{releaseURL("x86_64")},
			never:   []string{"mirror.test", kernelURL("x86_64"), "useradd"},
			wantErr: "failed to download"},
		{name: "an unsupported architecture is refused before anything is installed", arch: "x86_64",
			env:     map[string]string{"FAKE_ARCH": "riscv64"},
			never:   []string{"apt-get", "curl_download"},
			wantErr: "unsupported architecture riscv64"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kernelConfig := tc.config
			if kernelConfig == "" {
				kernelConfig = fcVMGenIDConfig
			}
			h := newFCHost(t, src, tc.arch, kernelConfig)
			for k, v := range tc.env {
				h.env[k] = v
			}
			if tc.setup != nil {
				tc.setup(t, h)
			}
			calls, stdout, stderr, err := runInstallFunctions(t, fcStubs+funcs+"install_firecracker\necho DONE\n", h.env, installToolPath(t))
			if tc.wantErr != "" {
				if err == nil || strings.Contains(stdout, "DONE") {
					t.Fatalf("install succeeded, want %q\nstdout: %s\nstderr: %s", tc.wantErr, stdout, stderr)
				}
				if !strings.Contains(stderr, tc.wantErr) {
					t.Fatalf("stderr = %q, want %q", stderr, tc.wantErr)
				}
			} else if err != nil || !strings.Contains(stdout, "DONE") {
				t.Fatalf("install failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
			}
			checkCallsInOrder(t, calls, tc.want, tc.never)
			if !strings.Contains(stdout, tc.wantOut) {
				t.Errorf("stdout lacks %q:\n%s", tc.wantOut, stdout)
			}

			if tc.wantRelease {
				for path, want := range map[string]string{h.bin: "Firecracker " + h.version, h.jailer: "Jailer " + h.version} {
					got, err := exec.Command(path, "--version").Output()
					if err != nil || !strings.HasPrefix(string(got), want+"\n") {
						t.Errorf("%s --version = %q, %v; want %q", path, got, err, want)
					}
				}
			} else if _, err := os.Stat(h.bin); err == nil {
				t.Errorf("firecracker installed by a run that failed before it")
			}
			kernel, kernelErr := os.ReadFile(h.kernel)
			switch {
			case tc.wantKernel:
				if string(kernel) != "vmlinux "+tc.arch+"\n" {
					t.Errorf("installed kernel = %q, want the %s fixture", kernel, tc.arch)
				}
				if cfg, _ := os.ReadFile(h.config); string(cfg) != kernelConfig {
					t.Errorf("installed kernel config = %q, want %q", cfg, kernelConfig)
				}
			case tc.keepsKernel:
				if string(kernel) != "operator kernel\n" {
					t.Errorf("kernel = %q, want the operator's kernel kept", kernel)
				}
			case tc.keepsOld != "":
				if string(kernel) != tc.keepsOld {
					t.Errorf("kernel = %q, want %q kept", kernel, tc.keepsOld)
				}
			case !os.IsNotExist(kernelErr):
				t.Errorf("kernel installed by a failed run: %q, %v", kernel, kernelErr)
			}
			if tc.wantErr == "" {
				dirs := []string{h.chroot}
				if tc.env["PRIVILEGE_MODE"] == "split" {
					// sandboxd's user owns the templates folder's parent in
					// split; root makes nothing there.
					if _, err := os.Stat(h.templates); !os.IsNotExist(err) {
						t.Errorf("split: root made the templates folder %s: %v", h.templates, err)
					}
				} else {
					dirs = append(dirs, h.templates)
				}
				for _, dir := range dirs {
					if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
						t.Errorf("%s not created: %v", dir, err)
					}
				}
				// The download directory is removed when the install returns.
				if left, _ := os.ReadDir(h.tmp); len(left) != 0 {
					t.Errorf("temp dir left behind: %v", left)
				}
			}
		})
	}
}

func TestInstallShFirecrackerPreflight(t *testing.T) {
	src := installShSource(t)
	funcs := installShFunctions(t, src, "firecracker_preflight")
	cases := []struct {
		name, os, arch string
		kvm            bool
		wantErr        string
	}{
		{name: "x86_64 Linux with KVM", os: "Linux", arch: "x86_64", kvm: true},
		{name: "aarch64 Linux with KVM", os: "Linux", arch: "aarch64", kvm: true},
		{name: "no /dev/kvm: refused, with what to do about it", os: "Linux", arch: "x86_64",
			wantErr: "use a bare-metal instance type"},
		{name: "macOS", os: "Darwin", arch: "arm64", kvm: true, wantErr: "Firecracker runs on Linux only"},
		{name: "an architecture Firecracker does not support", os: "Linux", arch: "armv7l", kvm: true,
			wantErr: "unsupported architecture armv7l"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kvm := filepath.Join(t.TempDir(), "kvm")
			if tc.kvm {
				writeHostFile(t, kvm, nil, 0o600)
			}
			env := map[string]string{"FAKE_OS": tc.os, "FAKE_ARCH": tc.arch, "KVM_DEVICE": kvm}
			_, stdout, stderr, err := runInstallFunctions(t, fcStubs+funcs+"firecracker_preflight\necho DONE\n", env, t.TempDir())
			if tc.wantErr == "" {
				if err != nil || !strings.Contains(stdout, "DONE") {
					t.Fatalf("preflight refused: %v\nstderr: %s", err, stderr)
				}
				return
			}
			if err == nil || strings.Contains(stdout, "DONE") || !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("preflight = %v, stderr %q; want refusal with %q", err, stderr, tc.wantErr)
			}
		})
	}
}

// What install.sh writes to sandboxd.env must load into a config that runs
// this driver with the jailer user, and install.sh's install paths must be
// the daemon's defaults, since it writes no path settings.
func TestInstallShFirecrackerEnvironmentLoadsIntoTheDaemonConfig(t *testing.T) {
	src := installShSource(t)
	funcs := installShFunctions(t, src, "firecracker_environment")
	_, stdout, stderr, err := runInstallFunctions(t, fcStubs+funcs+"firecracker_environment\n",
		map[string]string{"JAILER_USER": "sandboxd-jailer"}, t.TempDir())
	if err != nil {
		t.Fatalf("firecracker_environment: %v\nstderr: %s", err, stderr)
	}
	want := "SB_ENABLE_FIRECRACKER=true\nSB_JAILER_UID=997\nSB_JAILER_GID=996\n"
	if stdout != want {
		t.Fatalf("firecracker_environment = %q, want %q", stdout, want)
	}
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		k, v, _ := strings.Cut(line, "=")
		t.Setenv(k, v)
	}
	for _, k := range []string{"SB_FIRECRACKER_BINARY", "SB_JAILER_BINARY", "SB_FIRECRACKER_KERNEL",
		"SB_FIRECRACKER_TEMPLATES_DIR", "SB_JAILER_CHROOT_BASE", "SB_FIRECRACKER_USE_JAILER",
		"SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL", "SB_FIRECRACKER_TEMPLATE_MAX_AGE"} {
		t.Setenv(k, "")
	}
	t.Setenv("SB_ENTERPRISE_MODE", "false")
	t.Setenv("SB_PAT_TOKEN", "pat-token")
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load with install.sh's Firecracker settings: %v", err)
	}
	if !cfg.EnableFirecracker || !cfg.UseJailer || cfg.JailerUID != 997 || cfg.JailerGID != 996 {
		t.Fatalf("EnableFirecracker=%v UseJailer=%v jailer=%d:%d, want true true 997:996",
			cfg.EnableFirecracker, cfg.UseJailer, cfg.JailerUID, cfg.JailerGID)
	}
	for _, p := range []struct{ shVar, daemon string }{
		{"FIRECRACKER_BIN", cfg.FirecrackerBinary},
		{"JAILER_BIN", cfg.JailerBinary},
		{"FIRECRACKER_KERNEL_PATH", cfg.FirecrackerKernelImage},
		{"FIRECRACKER_TEMPLATES_DIR", cfg.FirecrackerTemplatesDir},
		{"JAILER_CHROOT_BASE", cfg.JailerChrootBase},
	} {
		if got := installShVar(t, src, p.shVar); got != p.daemon {
			t.Errorf("install.sh %s=%q, but sandboxd looks in %q", p.shVar, got, p.daemon)
		}
	}

	// A node given its own paths (--firecracker-binary-path,
	// --firecracker-jailer-path, --firecracker-kernel-path) gets them
	// written, and sandboxd, and the upgrader (nodeupgrade.ResolvePaths),
	// read them from there.
	_, stdout, stderr, err = runInstallFunctions(t, fcStubs+funcs+"firecracker_environment\n", map[string]string{
		"JAILER_USER": "sandboxd-jailer", "FIRECRACKER_BINARY_PATH_FLAG": "/opt/fc/bin/firecracker",
		"FIRECRACKER_JAILER_PATH_FLAG": "/opt/fc/bin/jailer", "FIRECRACKER_KERNEL_PATH_FLAG": "/opt/fc/vmlinux",
	}, t.TempDir())
	if err != nil {
		t.Fatalf("firecracker_environment with paths: %v\nstderr: %s", err, stderr)
	}
	want += "SB_FIRECRACKER_BINARY=/opt/fc/bin/firecracker\nSB_JAILER_BINARY=/opt/fc/bin/jailer\nSB_FIRECRACKER_KERNEL=/opt/fc/vmlinux\n"
	if stdout != want {
		t.Fatalf("firecracker_environment with paths = %q, want %q", stdout, want)
	}
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		k, v, _ := strings.Cut(line, "=")
		t.Setenv(k, v)
	}
	cfg, err = config.Load()
	if err != nil {
		t.Fatalf("config.Load with the paths: %v", err)
	}
	if cfg.FirecrackerBinary != "/opt/fc/bin/firecracker" || cfg.JailerBinary != "/opt/fc/bin/jailer" || cfg.FirecrackerKernelImage != "/opt/fc/vmlinux" {
		t.Fatalf("sandboxd reads firecracker %q, jailer %q, kernel %q", cfg.FirecrackerBinary, cfg.JailerBinary, cfg.FirecrackerKernelImage)
	}
	if cfg.FirecrackerTemplateRotationInterval != 0 || cfg.FirecrackerTemplateMaxAge != 0 {
		t.Fatalf("a node with no rotation settings rotates: interval %v, max age %v",
			cfg.FirecrackerTemplateRotationInterval, cfg.FirecrackerTemplateMaxAge)
	}

	// A node's first Firecracker install (#148): the rotation settings
	// install.sh writes are ones sandboxd reads, not a typo it would read
	// as 0.
	_, stdout, stderr, err = runInstallFunctions(t, fcStubs+funcs+"firecracker_environment\n", map[string]string{
		"JAILER_USER": "sandboxd-jailer", "FIRECRACKER_TEMPLATE_ROTATION_INTERVAL": "24h", "FIRECRACKER_TEMPLATE_MAX_AGE": "720h",
	}, t.TempDir())
	if err != nil {
		t.Fatalf("firecracker_environment with rotation: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stdout, "\nSB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL=24h\nSB_FIRECRACKER_TEMPLATE_MAX_AGE=720h\n") {
		t.Fatalf("firecracker_environment with rotation = %q", stdout)
	}
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		k, v, _ := strings.Cut(line, "=")
		t.Setenv(k, v)
	}
	if cfg, err = config.Load(); err != nil {
		t.Fatalf("config.Load with rotation: %v", err)
	}
	if cfg.FirecrackerTemplateRotationInterval != 24*time.Hour || cfg.FirecrackerTemplateMaxAge != 720*time.Hour {
		t.Fatalf("sandboxd reads rotation interval %v, max age %v; want 24h, 720h",
			cfg.FirecrackerTemplateRotationInterval, cfg.FirecrackerTemplateMaxAge)
	}
}

// install.sh, the Kubernetes image (versions.env), Terraform and Ansible
// install the same Firecracker and kernel for each CPU type, so a node set
// up by hand runs what the cluster tooling is tested on
// (plans/firecracker-v1.18-kvm.md §4.7). Ansible keeps a copy of every pin
// per CPU type, and must equal install.sh's. Terraform keeps none (D11): its
// bootstrap hands the install to install.sh, so it must name no version,
// and a version set in its variable must fail.
func TestInstallShFirecrackerPinsMatchTerraformAndAnsible(t *testing.T) {
	src := installShSource(t)
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("../../..", rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// versions.env and Ansible, per CPU type.
	versions := map[string]string{}
	for _, line := range strings.Split(read("packaging/images/versions.env"), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(k, "#") {
			versions[k] = v
		}
	}
	var defaults struct {
		Pins map[string]struct {
			Version                    string   `yaml:"version"`
			SHA256                     string   `yaml:"sha256"`
			KernelCIVersion            string   `yaml:"kernel_ci_version"`
			KernelVersion              string   `yaml:"kernel_version"`
			KernelSHA256               string   `yaml:"kernel_sha256"`
			KernelConfigSHA256         string   `yaml:"kernel_config_sha256"`
			PreviousKernelSHA256       []string `yaml:"previous_kernel_sha256"`
			PreviousKernelConfigSHA256 []string `yaml:"previous_kernel_config_sha256"`
		} `yaml:"firecracker_pins"`
		Old map[string]any `yaml:",inline"`
	}
	if err := yaml.Unmarshal([]byte(read("Ansible/inventory/group_vars/all/defaults.yml")), &defaults); err != nil {
		t.Fatal(err)
	}
	if len(defaults.Pins) != 2 {
		t.Errorf("Ansible firecracker_pins has CPU types %v, want x86_64 and aarch64", slices.Sorted(maps.Keys(defaults.Pins)))
	}
	for _, old := range []string{"firecracker_version", "firecracker_kernel_ci_version", "firecracker_kernel_version"} {
		if _, ok := defaults.Old[old]; ok {
			t.Errorf("Ansible still sets the single %s for both CPU types", old)
		}
	}
	hexSHA := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, arch := range []struct{ sh, goarch string }{{"x86_64", "amd64"}, {"aarch64", "arm64"}} {
		sh, env := "_"+strings.ToUpper(arch.sh), "_"+strings.ToUpper(arch.goarch)
		pin, ok := defaults.Pins[arch.sh]
		if !ok {
			t.Errorf("Ansible firecracker_pins has no %s", arch.sh)
		}
		for _, p := range []struct {
			shVar, envKey, ansible string
			sha                    bool
		}{
			{"FIRECRACKER_VERSION", "FIRECRACKER_VERSION", pin.Version, false},
			{"FIRECRACKER_SHA256", "FIRECRACKER_SHA256", pin.SHA256, true},
			{"FIRECRACKER_KERNEL_CI_VERSION", "FIRECRACKER_KERNEL_CI_VERSION", pin.KernelCIVersion, false},
			{"FIRECRACKER_KERNEL_VERSION", "FIRECRACKER_KERNEL_VERSION", pin.KernelVersion, false},
			{"FIRECRACKER_KERNEL_SHA256", "FIRECRACKER_KERNEL_SHA256", pin.KernelSHA256, true},
			{"FIRECRACKER_KERNEL_CONFIG_SHA256", "FIRECRACKER_KERNEL_CONFIG_SHA256", pin.KernelConfigSHA256, true},
		} {
			want := installShVar(t, src, p.shVar+sh)
			if want == "" || (p.sha && !hexSHA.MatchString(want)) {
				t.Errorf("install.sh %s%s = %q", p.shVar, sh, want)
			}
			if got := versions[p.envKey+env]; got != want {
				t.Errorf("versions.env %s%s = %q, install.sh %s%s = %q", p.envKey, env, got, p.shVar, sh, want)
			}
			if p.ansible != want {
				t.Errorf("Ansible firecracker_pins.%s (%s) = %q, install.sh %s%s = %q", arch.sh, p.shVar, p.ansible, p.shVar, sh, want)
			}
		}
		// The kernels an earlier release installed: the same list, or
		// Ansible keeps a kernel install.sh replaces (or replaces one it
		// keeps).
		for _, p := range []struct {
			shVar   string
			ansible []string
		}{
			{"FIRECRACKER_PREVIOUS_KERNEL_SHA256", pin.PreviousKernelSHA256},
			{"FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256", pin.PreviousKernelConfigSHA256},
		} {
			want := strings.Fields(installShVar(t, src, p.shVar+sh))
			if !slices.Equal(p.ansible, want) && !(len(want) == 0 && len(p.ansible) == 0) {
				t.Errorf("Ansible firecracker_pins.%s previous list = %q, install.sh %s%s = %q", arch.sh, p.ansible, p.shVar, sh, want)
			}
		}
	}

	// Terraform carries no pin: the three fields have no default (a set one
	// fails validation, Terraform/variables.tf), and the bootstrap names no
	// version, hands the install to install.sh, and downloads no pinned file
	// itself. A pin bump in install.sh then changes no node's user data.
	for _, f := range []string{"Terraform/variables.tf", "Terraform/root/variables.tf"} {
		vars := read(f)
		for _, key := range []string{"version", "kernel_ci_version", "kernel_version"} {
			if m := regexp.MustCompile(`(?m)^\s+` + key + `\s+= optional\(string(, [^)]*)?\)$`).FindStringSubmatch(vars); m == nil || m[1] != "" {
				t.Errorf("%s: firecracker.%s = %q, want optional(string) with no default", f, key, m)
			}
		}
	}
	tpl := read("Terraform/templates/bootstrap.sh.tftpl")
	body := tpl[strings.Index(tpl, "\nset -euxo pipefail\n"):] // the header names the old variables, and stays as it is
	for _, gone := range []string{"${firecracker_version}", "${firecracker_upstream_arch}", "${firecracker_kernel_ci_version}",
		"${firecracker_kernel_version}", "spec.ccfc.min", "firecracker-ci/", ".sha256.txt"} {
		if strings.Contains(body, gone) {
			t.Errorf("bootstrap.sh.tftpl still has %q: Terraform carries a Firecracker pin of its own", gone)
		}
	}
	for _, v := range []string{"FIRECRACKER_VERSION_X86_64", "FIRECRACKER_VERSION_AARCH64", "FIRECRACKER_KERNEL_VERSION_X86_64", "FIRECRACKER_KERNEL_VERSION_AARCH64"} {
		if pin := installShVar(t, src, v); strings.Contains(body, pin) {
			t.Errorf("bootstrap.sh.tftpl names install.sh's %s (%s)", v, pin)
		}
	}
	if !strings.Contains(body, "  --with-firecracker\n  --firecracker-binary-path '${firecracker_binary_path}'\n") {
		t.Error("bootstrap.sh.tftpl does not hand Firecracker's files to install.sh --with-firecracker")
	}
	nodes := read("Terraform/nodes.tf")
	for _, gone := range []string{"firecracker_version", "firecracker_upstream_arch", "firecracker_kernel_ci_version", "firecracker_kernel_version"} {
		if strings.Contains(nodes, gone) {
			t.Errorf("Terraform/nodes.tf still passes %s", gone)
		}
	}
}

// --with-firecracker is wired into the install: the KVM check runs before any
// package is installed, the install after them, and its settings land in
// sandboxd.env. A --local or --cli-only run refuses it before doing anything.
func TestInstallShWiresWithFirecracker(t *testing.T) {
	src := installShSource(t)
	preflight := strings.Index(src, "\n\tfirecracker_preflight\nfi\n")
	packages := strings.Index(src, "\ninstall_packages\n")
	install := strings.Index(src, "\n\tinstall_firecracker\nfi\n")
	if preflight < 0 || packages < 0 || install < 0 || !(preflight < packages && packages < install) {
		t.Fatalf("want firecracker_preflight (%d) < install_packages (%d) < install_firecracker (%d) in the main flow",
			preflight, packages, install)
	}
	if env := installShFunctions(t, src, "write_environment"); !strings.Contains(env,
		"if [[ \"$WITH_FIRECRACKER\" == \"true\" ]]; then\n\t\tfirecracker_environment >> /etc/sandboxd/sandboxd.env\n") {
		t.Fatal("write_environment does not append firecracker_environment under --with-firecracker")
	}

	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	for _, args := range [][]string{{"--with-firecracker", "--local"}, {"--cli-only", "--with-firecracker"}} {
		cmd := exec.Command(bash, append([]string{mustAbs(t, installShPath)}, args...)...)
		cmd.Dir = t.TempDir()
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "--with-firecracker sets up a server node") {
			t.Fatalf("install.sh %s = %v:\n%s", strings.Join(args, " "), err, out)
		}
	}
}

func mustAbs(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// Before install.sh restarts sandboxd it moves the Firecracker VMs an older
// release started inside sandboxd's cgroup into the VMs' own, so the
// restart does not stop them. Nothing else in the unit moves.
func TestInstallShKeepsFirecrackerVMsThroughARestart(t *testing.T) {
	src := installShSource(t)
	fn := installShFunctions(t, src, "keep_firecracker_vms_running")
	root := t.TempDir()
	cgroups, procs := filepath.Join(root, "cgroup"), filepath.Join(root, "proc")
	unit := filepath.Join(cgroups, "system.slice", "sandboxd.service")
	for _, dir := range []string{unit, procs} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(cgroups, "cgroup.controllers"), "cpu memory\n")
	write(filepath.Join(unit, "cgroup.procs"), "100\n101\n102\n")
	write(filepath.Join(procs, "100", "cmdline"), "/usr/local/bin/sandboxd\x00")
	write(filepath.Join(procs, "101", "cmdline"), "/firecracker\x00--id\x00sb-a\x00--api-sock\x00api.socket\x00")
	write(filepath.Join(procs, "102", "cmdline"), "/usr/bin/rclone\x00mount\x00")
	run := func() string {
		t.Helper()
		script := "set -euo pipefail\nCGROUP_ROOT=" + cgroups + "\nPROC_ROOT=" + procs + "\n" +
			"systemctl() { echo /system.slice/sandboxd.service; }\n" + fn + "\nkeep_firecracker_vms_running\n"
		out, err := exec.Command("bash", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("keep_firecracker_vms_running: %v: %s", err, out)
		}
		moved, _ := os.ReadFile(filepath.Join(cgroups, "aerolvm-vmm", "cgroup.procs"))
		return string(moved)
	}
	if got := run(); got != "101\n" {
		t.Fatalf("moved %q, want only the VM (101)", got)
	}
	// A VM whose output is a pipe (an older release's) also gets a reader,
	// moved in after it. (Here the "pipe" is a dangling link, so the reader
	// exits at once; what is checked is that one was started and moved.)
	if err := os.MkdirAll(filepath.Join(procs, "101", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("pipe:[4242]", filepath.Join(procs, "101", "fd", "1")); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(run()); got == "101" || got == "" || strings.Trim(got, "0123456789") != "" {
		t.Fatalf("last moved %q, want the reader's pid after the VM", got)
	}
	// No cgroup v2, or no unit cgroup: nothing to do, and no error under
	// set -e.
	if err := os.Remove(filepath.Join(unit, "cgroup.procs")); err != nil {
		t.Fatal(err)
	}
	run()
	if err := os.Remove(filepath.Join(cgroups, "cgroup.controllers")); err != nil {
		t.Fatal(err)
	}
	run()
}

// D8 (plans/firecracker-v1.18-kvm.md): x86_64 moves to Firecracker v1.18.0
// and the 6.18.65 kernel from a dated CI folder; aarch64 stays on v1.15.1
// and 5.10.245, since no arm64 live run is possible. The values are written
// out, so a bump that moves aarch64 too is seen. An aarch64 install fetches
// exactly those, and x86_64's 5.10.245 kernel is one an earlier release
// installed, so a run replaces it.
func TestInstallShPinsFirecrackerPerCPUType(t *testing.T) {
	src := installShSource(t)
	for name, want := range map[string]string{
		"FIRECRACKER_VERSION_X86_64":                       "v1.18.0",
		"FIRECRACKER_KERNEL_CI_VERSION_X86_64":             "20261209-90f750c9a2cf-0",
		"FIRECRACKER_KERNEL_VERSION_X86_64":                "6.18.65",
		"FIRECRACKER_VERSION_AARCH64":                      "v1.15.1",
		"FIRECRACKER_KERNEL_CI_VERSION_AARCH64":            "v1.15",
		"FIRECRACKER_KERNEL_VERSION_AARCH64":               "5.10.245",
		"FIRECRACKER_SHA256_AARCH64":                       "00654ac1e702a22744121ea9f10a4f792ebd7c3a744cba587dfac9fcb79b41a5",
		"FIRECRACKER_KERNEL_SHA256_AARCH64":                "f88e4f934b8d9c3f3a58a4df24c3cef4e6d94976d34a9360525c008e7e5df0a7",
		"FIRECRACKER_KERNEL_CONFIG_SHA256_AARCH64":         "ecd245d7a011920456813472f5182db730884a3088dbe79aad4c1e7e23401656",
		"FIRECRACKER_PREVIOUS_KERNEL_SHA256_X86_64":        "c453f36520d2f2792ab8e4532a814e4a647a4a41a4c94d4e9083a502800159b1",
		"FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256_X86_64": "bccb4a2403d902e1e184e6281270b2b755c6ad6eff1a830c5b8bc788c7b205f8",
	} {
		if got := installShVar(t, src, name); got != want {
			t.Errorf("install.sh %s = %q, want %q", name, got, want)
		}
	}

	h := newFCHost(t, src, "aarch64", fcVMGenIDConfig)
	calls, stdout, stderr, err := runInstallFunctions(t, fcStubs+installShFirecrackerFunctions(t, src)+"install_firecracker\necho DONE\n", h.env, installToolPath(t))
	if err != nil || !strings.Contains(stdout, "DONE") {
		t.Fatalf("aarch64 install: %v\n%s\n%s", err, stdout, stderr)
	}
	checkCallsInOrder(t, calls, []string{
		"curl_download https://github.com/firecracker-microvm/firecracker/releases/download/v1.15.1/firecracker-v1.15.1-aarch64.tgz",
		"curl_download https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/aarch64/vmlinux-5.10.245",
	}, []string{"v1.18", "6.18", "x86_64"})
}

// fakeSandboxd is an installed sandboxd for firecracker_handoff_mode: with
// usage, it carries the upgrade command's usage text; with roles, its
// `upgrade node --help` names the kernel's release asset, as Release A's
// does; with helpFails, that help fails.
func fakeSandboxd(usage, roles, helpFails bool) []byte {
	s := "#!/bin/sh\n"
	if usage {
		s += "# usage: sandboxd upgrade node <version>\n"
	}
	if helpFails {
		return []byte(s + "exit 3\n")
	}
	help := "usage: sandboxd upgrade node <version>\n  (sandboxd_linux_amd64, toolboxd_linux_amd64)"
	if roles {
		help += "\n  firecracker_linux_amd64, jailer_linux_amd64,\n  firecracker-kernel_linux_amd64 and its .config"
	}
	return []byte(s + "[ \"$1 $2 $3\" = 'upgrade node --help' ] || exit 3\nprintf '%s\\n' '" + help + "'\n")
}

// How the Firecracker files reach a node (firecracker_handoff_mode): the
// upgrader installs them when the installed sandboxd's `upgrade node` knows
// them; an older one with the command gets them after its hand-off; any
// other node, and a switch back from split, gets them directly. An old
// sandboxd without the command is never run.
func TestInstallShFirecrackerHandoffMode(t *testing.T) {
	src := installShSource(t)
	funcs := installShFunctions(t, src, "firecracker_handoff_mode", "switching_back_to_single")
	for _, tc := range []struct {
		name     string
		bin      []byte
		env      map[string]string
		wantMode string
	}{
		{name: "no sandboxd yet", wantMode: "direct"},
		{name: "a sandboxd from before the command", bin: []byte("#!/bin/sh\necho RAN >>\"$LOG\"\n"), wantMode: "direct"},
		{name: "the command, but its help fails", bin: fakeSandboxd(true, true, true), wantMode: "direct"},
		{name: "the command without the Firecracker files", bin: fakeSandboxd(true, false, false), wantMode: "deferred"},
		{name: "the command with the Firecracker files", bin: fakeSandboxd(true, true, false), wantMode: "upgrader"},
		{name: "a build from source", bin: fakeSandboxd(true, true, false), env: map[string]string{"BUILD_FROM_SOURCE": "true"}, wantMode: "direct"},
		{name: "a switch back from split", bin: fakeSandboxd(true, true, false),
			env: map[string]string{"PREVIOUS_PRIVILEGE_MODE": "split"}, wantMode: "direct"},
		{name: "split to split", bin: fakeSandboxd(true, true, false),
			env: map[string]string{"PRIVILEGE_MODE": "split", "PREVIOUS_PRIVILEGE_MODE": "split"}, wantMode: "upgrader"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := t.TempDir()
			if tc.bin != nil {
				writeHostFile(t, filepath.Join(prefix, "sandboxd"), tc.bin, 0o755)
			}
			env := map[string]string{"INSTALL_PREFIX": prefix, "BUILD_FROM_SOURCE": "false", "PRIVILEGE_MODE": "single"}
			for k, v := range tc.env {
				env[k] = v
			}
			calls, stdout, stderr, err := runInstallFunctions(t, funcs+"firecracker_handoff_mode\n", env, installToolPath(t))
			if err != nil || strings.TrimSpace(stdout) != tc.wantMode {
				t.Fatalf("mode = %q, %v, want %q\n%s", stdout, err, tc.wantMode, stderr)
			}
			if len(calls) != 0 {
				t.Fatalf("ran the old sandboxd: %q", calls)
			}
		})
	}
}

// When the installed sandboxd's upgrader installs the Firecracker files,
// install_firecracker only downloads and checks them, into a stage, under
// their release asset names, and nothing at the install paths changes. With
// the hand-off on, place_firecracker_files hands them over with the hashes
// install.sh pins; with it off, it installs them. A deferred set (an older
// upgrader that has no Firecracker files) is installed only once the
// hand-off has succeeded (finish_firecracker_after_handoff), so a refused
// hand-off leaves the node's Firecracker as it was.
func TestInstallShHandsFirecrackerFilesToTheUpgrader(t *testing.T) {
	src := installShSource(t)
	funcs := installShFirecrackerFunctions(t, src)
	const oldKernel, oldConfig = "old kernel\n", "CONFIG_VMGENID=y\n# 5.10\n"
	assets := []string{"firecracker_linux_amd64", "jailer_linux_amd64", "firecracker-kernel_linux_amd64", "firecracker-kernel_linux_amd64.config"}
	for _, tc := range []struct {
		name      string
		roles     bool // the upgrader knows the Firecracker files
		handoff   bool // prepare_upgrader_handoff decided on a hand-off
		finish    bool // the hand-off succeeded
		ownKernel bool // the node's own kernel is installed
		env       map[string]string
		wantErr   string
		handed    []string // assets in the hand-off
		installed bool     // the new files are at the install paths
	}{
		{name: "upgrader: all four go to it, none is installed here", roles: true, handoff: true, finish: true, handed: assets},
		{name: "upgrader: the node's own kernel stays out of the hand-off", roles: true, handoff: true, finish: true, ownKernel: true,
			handed: assets[:2]},
		{name: "upgrader, but no hand-off after all: installed here", roles: true, installed: true},
		{name: "older upgrader: nothing changes before the hand-off", handoff: true},
		{name: "older upgrader: installed once the hand-off succeeded", handoff: true, finish: true, installed: true},
		{name: "a staged firecracker that fails its own pin stops the run", roles: true, handoff: true,
			env: map[string]string{"FIRECRACKER_BIN_SHA256_X86_64": strings.Repeat("0", 64)}, wantErr: "checksum verification failed for firecracker-"},
		{name: "a staged jailer that fails its own pin stops the run", roles: true, handoff: true,
			env: map[string]string{"JAILER_BIN_SHA256_X86_64": strings.Repeat("0", 64)}, wantErr: "checksum verification failed for jailer-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFCHost(t, src, "x86_64", fcVMGenIDConfig)
			// An earlier release's files: v1.15.1 and its kernel.
			writeHostFile(t, h.bin, fakeVersionBinary("Firecracker", "v1.15.1"), 0o755)
			writeHostFile(t, h.jailer, fakeVersionBinary("Jailer", "v1.15.1"), 0o755)
			kernel := oldKernel
			if tc.ownKernel {
				kernel = "operator kernel\n"
			}
			writeHostFile(t, h.kernel, []byte(kernel), 0o644)
			writeHostFile(t, h.config, []byte(oldConfig), 0o644)
			h.env["FIRECRACKER_PREVIOUS_KERNEL_SHA256_X86_64"] = sha256Hex([]byte(oldKernel))
			h.env["FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256_X86_64"] = sha256Hex([]byte(oldConfig))
			writeHostFile(t, filepath.Join(h.env["INSTALL_PREFIX"], "sandboxd"), fakeSandboxd(true, tc.roles, false), 0o755)
			handoffDir := filepath.Join(h.root, "handoff")
			if err := os.MkdirAll(handoffDir, 0o755); err != nil {
				t.Fatal(err)
			}
			h.env["HANDOFF_DIR"], h.env["HANDOFF_VERSION"] = handoffDir, "v9.9.9"
			h.env["UPGRADER_HANDOFF"] = map[bool]string{true: "true", false: "false"}[tc.handoff]
			h.env["FIRECRACKER_STAGE"], h.env["FIRECRACKER_CHANGED_AFTER_HANDOFF"] = "", "false"
			for k, v := range tc.env {
				h.env[k] = v
			}
			script := fcStubs + funcs + "install_firecracker\nplace_firecracker_files\necho PLACED\n"
			if tc.finish {
				script += "finish_firecracker_after_handoff\necho \"restart=$FIRECRACKER_CHANGED_AFTER_HANDOFF\"\n"
			}
			_, stdout, stderr, err := runInstallFunctions(t, script+"echo DONE\n", h.env, installToolPath(t))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(stderr, tc.wantErr) || strings.Contains(stdout, "PLACED") {
					t.Fatalf("want %q before anything is placed: %v\n%s\n%s", tc.wantErr, err, stdout, stderr)
				}
			} else if err != nil || !strings.Contains(stdout, "DONE") {
				t.Fatalf("run: %v\n%s\n%s", err, stdout, stderr)
			}

			// The hand-off holds exactly the assets named, each with the
			// hash install.sh pins for it.
			pinOf := map[string]string{
				assets[0]: h.env["FIRECRACKER_BIN_SHA256_X86_64"], assets[1]: h.env["JAILER_BIN_SHA256_X86_64"],
				assets[2]: h.env["FIRECRACKER_KERNEL_SHA256_X86_64"], assets[3]: h.env["FIRECRACKER_KERNEL_CONFIG_SHA256_X86_64"],
			}
			var wantLines []string
			for _, a := range tc.handed {
				wantLines = append(wantLines, pinOf[a]+" "+a)
				body, err := os.ReadFile(filepath.Join(handoffDir, a))
				if err != nil || sha256Hex(body) != pinOf[a] {
					t.Errorf("hand-off %s: %v, hash %s, want %s", a, err, sha256Hex(body), pinOf[a])
				}
			}
			lines, _ := os.ReadFile(filepath.Join(handoffDir, "handoff.sha256"))
			if got := strings.TrimSpace(string(lines)); got != strings.Join(wantLines, "\n") {
				t.Errorf("handoff.sha256 = %q, want %q", got, strings.Join(wantLines, "\n"))
			}

			wantFC, wantKernel := "Firecracker v1.15.1", kernel
			if tc.installed {
				wantFC, wantKernel = "Firecracker "+h.version, "vmlinux x86_64\n"
			}
			if got, _ := exec.Command(h.bin, "--version").Output(); !strings.HasPrefix(string(got), wantFC+"\n") {
				t.Errorf("firecracker --version = %q, want %q", got, wantFC)
			}
			if got, _ := os.ReadFile(h.kernel); string(got) != wantKernel {
				t.Errorf("kernel = %q, want %q", got, wantKernel)
			}
			if tc.installed && tc.finish && tc.handoff && !strings.Contains(stdout, "restart=true") {
				t.Errorf("a deferred install did not ask for sandboxd's restart:\n%s", stdout)
			}
			if tc.wantErr == "" {
				if left, _ := os.ReadDir(h.tmp); len(left) != 0 && (tc.finish || !tc.handoff || tc.roles) {
					t.Errorf("stage or download folder left behind: %v", left)
				}
				// The upgrader skips a file whose folder is missing.
				if fi, err := os.Stat(filepath.Dir(h.kernel)); err != nil || !fi.IsDir() {
					t.Errorf("kernel folder: %v", err)
				}
			}
		})
	}
}
