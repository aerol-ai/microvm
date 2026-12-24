package safety

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Caddy used to be built at different versions in different places. The
// release build named no version, so v0.6.12 shipped whatever Caddy was
// newest that day (v2.11.9). The reload e2e test built v2.11.7, the stock
// package was 2.11.7, and the build-service fallback, the integration
// harness and the caddyfx fixture took the newest Caddy and plugins. What
// shipped was never what was tested. scripts/install.sh now pins the Caddy
// release (CADDY_VERSION: the stock package and the build-service fallback),
// the core of every custom build (CADDY_BUILD_VERSION) and the plugin
// versions. These tests keep every other Caddy build in step with them.
//
// Every custom build also carries the patches in caddymod/patches: without
// them, some minutes to an hour after Caddy refuses a certificate reload,
// every TLS handshake hangs. So scripts/build-caddy.sh is the one place that
// builds Caddy, and every other build calls it; these tests check that, and
// that the patch manifest matches the patch files and the pins.

type caddyPins struct {
	version, buildVersion, l4, cloudflare, s3 string
}

// readCaddyPins reads the Caddy pins from install.sh's DOWNLOAD PINS block.
func readCaddyPins(t *testing.T) caddyPins {
	t.Helper()
	src := installShSource(t)
	get := func(name string) string {
		m := regexp.MustCompile(`(?m)^` + name + `="([^"]+)"$`).FindStringSubmatch(src)
		if m == nil {
			t.Fatalf("install.sh has no %s=\"...\" line", name)
		}
		return m[1]
	}
	p := caddyPins{
		version:      get("CADDY_VERSION"),
		buildVersion: get("CADDY_BUILD_VERSION"),
		l4:           get("CADDY_L4_MODULE"),
		cloudflare:   get("CADDY_DNS_CLOUDFLARE_MODULE"),
		s3:           get("CADDY_STORAGE_S3_MODULE"),
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(p.version) {
		t.Fatalf("CADDY_VERSION %q is not x.y.z", p.version)
	}
	// A release tag (vX.Y.Z) or a Go pseudo-version of a commit
	// (vX.Y.Z-0.yyyymmddhhmmss-abcdef123456): the build takes either.
	if !regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-0\.[0-9]{14}-[0-9a-f]{12})?$`).MatchString(p.buildVersion) {
		t.Fatalf("CADDY_BUILD_VERSION %q is neither vX.Y.Z nor a Go pseudo-version", p.buildVersion)
	}
	for _, m := range []string{p.l4, p.cloudflare, p.s3} {
		if !strings.Contains(m, "@v") {
			t.Fatalf("plugin %q has no @version", m)
		}
	}
	return p
}

// caddyPlugin is AerolVM's own Caddy plugin (the sandbox route's upstream
// lookup), built from the checkout. Not an install.sh pin: Caddy's build
// service cannot add it, so only our own builds carry it.
const caddyPlugin = "github.com/aerol-ai/microvm/caddymod"

// caddyBuildScript is the one place that builds Caddy. It reads the pins
// from install.sh and applies caddymod/patches (a refused certificate
// reload must not wedge TLS: caddymod/patches/README.md). Every other place
// that builds Caddy calls it, so none can drop a pin or a patch.
const caddyBuildScript = "scripts/build-caddy.sh"

// caddyBuildCall is how the others call it.
const caddyBuildCall = "bash scripts/build-caddy.sh build --output "

// caddyBuilders lists every file that builds Caddy, and what each must say.
func caddyBuilders(p caddyPins) map[string][]string {
	v := p.buildVersion
	return map[string][]string{
		caddyBuildScript: {
			`pin() { sed -n "s/^$1=\"\(.*\)\"$/\1/p" "$root/scripts/install.sh"; }`,
			`version="$(pin CADDY_BUILD_VERSION)"`,
			`l4="$(pin CADDY_L4_MODULE)"`,
			`cloudflare="$(pin CADDY_DNS_CLOUDFLARE_MODULE)"`,
			`s3="$(pin CADDY_STORAGE_S3_MODULE)"`,
			`plugin="` + caddyPlugin + `"`,
			`manifest="$patches/manifest.txt"`,
			// Every plugin is in the binary, at its pinned version.
			`printf '\t_ "%s"\n' "$plugin" "${l4%@*}" "${cloudflare%@*}" "${s3%@*}"`,
			`reqs=(-require="$caddy_module@$version" -require="$l4" -require="$cloudflare" -require="$s3")`,
			`reps=(-replace="$plugin=$root/caddymod")`,
			// The patched modules come by version from the local proxy,
			// and the build takes only go.sum's hashes for them. No
			// setting saved with go env -w (GOPRIVATE, GOFLAGS) applies.
			`reps+=(-replace="$mod=$mod@$pver")`,
			`go_settings=(GOENV=off GOWORK=off "GOPROXY=file://$work/proxy,$proxy"`,
			`build_go() { env -u GOFLAGS -u GOPRIVATE -u GONOPROXY "${go_settings[@]}" go "$@"; }`,
			`build -mod=readonly -trimpath`,
			`-tags nobadger,nomysql,nopgx`,
		},
		".github/workflows/release.yml": {
			caddyBuildCall + "dist/caddy_${{ matrix.suffix }}",
			"list-modules | grep -qx 'http.reverse_proxy.upstreams.aerolvm_route'",
			// sandboxd asks it before a certificate reload (pkg/caddy cert_reload.go).
			"list-modules | grep -qx 'admin.api.aerolvm_tls_pairs'",
			`version | grep -q '^` + strings.ReplaceAll(v, ".", `\.`) + ` '`,
		},
		"integration-tests/lib/build.sh": {
			caddyBuildCall + `"${out}/caddy_linux_${arch}"`,
		},
		// The edge image for kind (C25).
		"scripts/k8s-dev.sh": {
			caddyBuildCall + `"$dist/caddy_linux_$arch"`,
		},
		// The edge image for the EKS cell (cell.sh build, AEROL_BUILD_EDGE=1).
		"integration-tests/k8s/cell/build-job.yaml": {
			caddyBuildCall + `"$out/caddy"`,
		},
		"Makefile": {
			caddyBuildCall + "$(CADDY_E2E_BIN)",
			`CADDY_E2E_VERSION = $(shell sed -n 's/^CADDY_BUILD_VERSION="\(.*\)"$$/\1/p' scripts/install.sh)`,
			"CADDY_E2E_PATCHES = $(shell git hash-object caddymod/patches/manifest.txt",
		},
		// CI builds the release Caddy on every pull request that can change it.
		".github/workflows/test.yml": {
			caddyBuildCall + `"$RUNNER_TEMP/caddy"`,
		},
		"internal/service/testfixtures/caddyfx/xcaddy.go": {
			`const caddyVersion = "` + v + `"`,
			`exec.Command("bash", filepath.Join(root, "scripts", "build-caddy.sh"), "build", "--output", binPath)`,
			`"manifest.txt"`,
		},
	}
}

func TestCaddyBuildsUseThePinnedVersion(t *testing.T) {
	p := readCaddyPins(t)
	for file, wants := range caddyBuilders(p) {
		src := readRepoFile(t, strings.Split(file, "/")...)
		for _, want := range wants {
			if !strings.Contains(src, want) {
				t.Errorf("%s does not contain %q: it must build Caddy %s (install.sh's CADDY_BUILD_VERSION) with install.sh's plugin pins and caddymod/patches, through %s", file, want, p.buildVersion, caddyBuildScript)
			}
		}
	}
}

// The build writes into its own folder and moves the binary to --output
// only after the build-info check: callers skip a build when the output
// file exists, so a binary that failed the check must never be there.
func TestCaddyBuildChecksTheBinaryBeforeOutput(t *testing.T) {
	src := readRepoFile(t, "scripts", "build-caddy.sh")
	check := strings.Index(src, "\tcheck_build_info \"$work/caddy\"\n")
	move := strings.Index(src, "\tmv -f \"$work/caddy\" \"$out\"\n")
	if check < 0 || move < 0 || move < check {
		t.Errorf("%s must build to $work/caddy, run check_build_info on it, and only then move it to --output", caddyBuildScript)
	}
	if strings.Contains(src, `-o "$out"`) {
		t.Errorf("%s builds straight to --output", caddyBuildScript)
	}
}

// The plugin compiles against the Caddy core a release builds: a Caddy bump
// that breaks it fails the plugin's own tests, not the release build. Its
// go.mod also takes part in the release build's version choice, so a
// dependency it pins lower would not hold back the shipped Caddy, and one it
// pins higher would raise it.
func TestCaddyPluginUsesThePinnedVersion(t *testing.T) {
	p := readCaddyPins(t)
	src := readRepoFile(t, "caddymod", "go.mod")
	if want := "\tgithub.com/caddyserver/caddy/v2 " + p.buildVersion + "\n"; !strings.Contains(src, want) {
		t.Fatalf("caddymod/go.mod must require Caddy %s, install.sh's CADDY_BUILD_VERSION", p.buildVersion)
	}
}

// Nothing runs xcaddy: it replaces a patched module with a local folder,
// which leaves no version or hash in the binary for scanners to match, and
// it cannot pin the patched modules' hashes. Every place that calls the
// build script is in caddyBuilders: a new place that builds Caddy cannot
// skip a pin or a patch.
func TestEveryCaddyBuildUsesTheScript(t *testing.T) {
	builds := regexp.MustCompile(`xcaddy/cmd/xcaddy@|\bxcaddy"?\s+build\b`)
	calls := regexp.MustCompile(`build-caddy\.sh"?\)?,? "?build\b`)
	known := caddyBuilders(readCaddyPins(t))
	root := filepath.Join("..", "..")
	skipDirs := map[string]bool{".git": true, "node_modules": true, "docs": true, "bin": true, "vendor": true, ".claude": true, "safety": true}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".tf") {
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".sh", ".yml", ".yaml", ".go", ".py":
		default:
			if d.Name() != "Makefile" {
				return nil
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if builds.Match(raw) {
			t.Errorf("%s runs xcaddy; build Caddy with %s, which applies install.sh's pins and caddymod/patches and keeps the patched modules visible to scanners", rel, caddyBuildScript)
		}
		if calls.Match(raw) {
			if _, ok := known[rel]; !ok {
				t.Errorf("%s builds Caddy with %s but is not in caddyBuilders; add it there", rel, caddyBuildScript)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// caddyPatch is one line of caddymod/patches/manifest.txt.
type caddyPatch struct {
	module, version, moduleSum, file, sha256, patchedVersion, patchedSum string
}

func parseCaddyPatches(src string) ([]caddyPatch, error) {
	var out []caddyPatch
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 7 {
			return nil, fmt.Errorf("%q has %d fields, want 7", line, len(f))
		}
		out = append(out, caddyPatch{module: f[0], version: f[1], moduleSum: f[2], file: f[3], sha256: f[4], patchedVersion: f[5], patchedSum: f[6]})
	}
	return out, nil
}

// caddyPatchInputs is what the manifest must agree with.
type caddyPatchInputs struct {
	manifest, buildVersion, goMod, goSum, readme string
	files                                        map[string][]byte // every *.patch in caddymod/patches, by name
}

var (
	h1Hash        = regexp.MustCompile(`^h1:[A-Za-z0-9+/]{43}=$`)
	releaseTag    = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)\.([0-9]+)$`)
	pseudoVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+-0\.[0-9]{14}-[0-9a-f]{12}$`)
	patchNumber   = regexp.MustCompile(`^[1-9][0-9]*$`)
)

// patchedPrefix is what a patched version of version must start with; a
// number from 1 up follows it. It is scripts/build-caddy.sh's patched_prefix,
// which says why: the patched version sorts just after version (above it,
// below the next release and every later commit's pseudo-version), so the
// binary matches the same advisories as the upstream module.
func patchedPrefix(version string) (string, bool) {
	if m := releaseTag.FindStringSubmatch(version); m != nil {
		patch, err := strconv.Atoi(m[3])
		if err != nil {
			return "", false
		}
		return fmt.Sprintf("v%s.%s.%d-0.0.aerolvm.", m[1], m[2], patch+1), true
	}
	if pseudoVersion.MatchString(version) {
		return version + "-aerolvm.", true
	}
	return "", false
}

// caddyPatchProblems checks the manifest against the patch files byte for
// byte, the pins, and caddymod's go.mod and go.sum: the patch tests
// (scripts/build-caddy.sh test) compile against the versions caddymod
// requires, and go.sum's hashes are the checksum database's, so a manifest
// hash that differs is a module nobody verified. An empty manifest is fine:
// the checks must outlive the patches.
func caddyPatchProblems(in caddyPatchInputs) []string {
	patches, err := parseCaddyPatches(in.manifest)
	if err != nil {
		return []string{"caddymod/patches/manifest.txt: " + err.Error()}
	}
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	listed := map[string]bool{}
	served := map[string]string{}
	for _, cp := range patches {
		listed[cp.file] = true
		if raw, ok := in.files[cp.file]; !ok {
			bad("the manifest names %s, which is not in caddymod/patches", cp.file)
		} else if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != cp.sha256 {
			bad("%s has SHA-256 %s; the manifest says %s. Record the new hash only for a reviewed change to the patch.", cp.file, got, cp.sha256)
		}
		// A pin bump lands here first. The patch was written for one version
		// of its module, so the build must not quietly take another: drop
		// the patch if the new version has the fix, or rebase it.
		if cp.module == "github.com/caddyserver/caddy/v2" && cp.version != in.buildVersion {
			bad("%s patches Caddy %s, but install.sh's CADDY_BUILD_VERSION is %s. Drop the patch if that Caddy includes caddyserver/caddy#8406 (or another fix of #8231); otherwise rebase it. See caddymod/patches/README.md.", cp.file, cp.version, in.buildVersion)
		}
		if !regexp.MustCompile(`(?m)^\t` + regexp.QuoteMeta(cp.module+" "+cp.version) + `( // indirect)?$`).MatchString(in.goMod) {
			bad("caddymod/go.mod must require %s %s, the version %s patches. If a bump moved it, drop the patch if the new version has the fix (for certmagic: a release that includes caddyserver/certmagic#428); otherwise rebase it. See caddymod/patches/README.md.", cp.module, cp.version, cp.file)
		}
		if !strings.Contains(in.goSum, cp.module+" "+cp.version+" "+cp.moduleSum+"\n") {
			bad("caddymod/go.sum has no %s %s %s: the manifest's module hash must be the checksum database's", cp.module, cp.version, cp.moduleSum)
		}
		if !strings.Contains(in.readme, cp.file) {
			bad("caddymod/patches/README.md does not explain %s (why, and when to drop it)", cp.file)
		}
		// The binary names the patched module by this version, and every
		// advisory that matches cp.version must still match it.
		if prefix, ok := patchedPrefix(cp.version); !ok {
			bad("%s %s is neither a release (vX.Y.Z) nor a pseudo-version; there is no patched-version rule for it", cp.module, cp.version)
		} else if n, ok := strings.CutPrefix(cp.patchedVersion, prefix); !ok || !patchNumber.MatchString(n) {
			bad("%s is served as %s; it must be %s<n>, which sorts just after %s, so the binary matches the same advisories as %s", cp.module, cp.patchedVersion, prefix, cp.version, cp.version)
		}
		if !h1Hash.MatchString(cp.moduleSum) || !h1Hash.MatchString(cp.patchedSum) {
			bad("%s's manifest hashes must be h1: hashes, as go.sum writes them", cp.module)
		}
		key := cp.patchedVersion + " " + cp.patchedSum
		if prev, ok := served[cp.module]; ok && prev != key {
			bad("%s's manifest lines name two patched versions or hashes (%s and %s); a module is served once, with all its patches", cp.module, prev, key)
		}
		served[cp.module] = key
	}
	names := make([]string, 0, len(in.files))
	for name := range in.files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !listed[name] {
			bad("caddymod/patches/%s is not in manifest.txt, so no build applies it", name)
		}
	}
	return problems
}

func readCaddyPatchInputs(t *testing.T) caddyPatchInputs {
	t.Helper()
	in := caddyPatchInputs{
		manifest:     readRepoFile(t, "caddymod", "patches", "manifest.txt"),
		buildVersion: readCaddyPins(t).buildVersion,
		goMod:        readRepoFile(t, "caddymod", "go.mod"),
		goSum:        readRepoFile(t, "caddymod", "go.sum"),
		readme:       readRepoFile(t, "caddymod", "patches", "README.md"),
		files:        map[string][]byte{},
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "caddymod", "patches", "*.patch"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		in.files[filepath.Base(f)] = raw
	}
	return in
}

// The manifest is what every Caddy build applies.
func TestCaddyPatchManifest(t *testing.T) {
	for _, p := range caddyPatchProblems(readCaddyPatchInputs(t)) {
		t.Error(p)
	}
}

// Each manifest check fails on its own break, and passes with no patches.
func TestCaddyPatchManifestChecks(t *testing.T) {
	const (
		mod   = "github.com/caddyserver/certmagic"
		ver   = "v0.25.6"
		pver  = "v0.25.7-0.0.aerolvm.1"
		sum   = "h1:vHMtFSLKTa6kuZz6w0SnRMpQ388tSkww8ye355BgAM4="
		psum  = "h1:9UbPKtWByY2KhzminLLX8tzkX+FjsbsW5Jpi1pm8vYg="
		patch = "a.patch"
		// A pseudo-version base, as Caddy's is.
		pseudo = "v0.25.7-0.20261220093040-1055128d24dc"
	)
	body := []byte("--- a/x\n+++ b/x\n")
	line := func(f ...string) string { return strings.Join(f, " ") + "\n" }
	servedAs := func(v string) func(*caddyPatchInputs) {
		return func(in *caddyPatchInputs) { in.manifest = strings.Replace(in.manifest, " "+pver+" ", " "+v+" ", 1) }
	}
	// onBase moves the good manifest to another base version, served as
	// patched.
	onBase := func(base, patched string) func(*caddyPatchInputs) {
		return func(in *caddyPatchInputs) {
			in.manifest = strings.Replace(strings.Replace(in.manifest, " "+pver+" ", " "+patched+" ", 1), " "+ver+" ", " "+base+" ", 1)
			in.goMod = strings.Replace(in.goMod, ver, base, 1)
			in.goSum = strings.Replace(in.goSum, ver, base, 1)
		}
	}
	good := func() caddyPatchInputs {
		return caddyPatchInputs{
			manifest:     "# header\n" + line(mod, ver, sum, patch, fmt.Sprintf("%x", sha256.Sum256(body)), pver, psum),
			buildVersion: "v2.11.8",
			goMod:        "require (\n\t" + mod + " " + ver + "\n)\n",
			goSum:        mod + " " + ver + " " + sum + "\n",
			readme:       "| " + patch + " | why |\n",
			files:        map[string][]byte{patch: body},
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*caddyPatchInputs)
		want   string // "" for no problems
	}{
		{"the good manifest", func(*caddyPatchInputs) {}, ""},
		{"no patches at all", func(in *caddyPatchInputs) { in.manifest, in.files = "# header only\n", map[string][]byte{} }, ""},
		{"an empty manifest file", func(in *caddyPatchInputs) { in.manifest, in.files = "", nil }, ""},
		{"a patch file the manifest skips", func(in *caddyPatchInputs) { in.manifest = "" }, "not in manifest.txt"},
		{"a line with 5 fields", func(in *caddyPatchInputs) { in.manifest = line(mod, ver, sum, patch, "abc") }, "want 7"},
		{"a changed patch", func(in *caddyPatchInputs) { in.files[patch] = []byte("changed") }, "has SHA-256"},
		{"a missing patch file", func(in *caddyPatchInputs) { in.files = map[string][]byte{} }, "not in caddymod/patches"},
		{"a Caddy line off the pin", func(in *caddyPatchInputs) {
			in.manifest = strings.Replace(in.manifest, mod, "github.com/caddyserver/caddy/v2", 1)
		}, "CADDY_BUILD_VERSION"},
		{"caddymod requires another version", func(in *caddyPatchInputs) { in.goMod = "\t" + mod + " v0.25.7\n" }, "caddyserver/certmagic#428"},
		{"go.sum lacks the hash", func(in *caddyPatchInputs) { in.goSum = "" }, "checksum database's"},
		{"the README skips the patch", func(in *caddyPatchInputs) { in.readme = "" }, "does not explain"},
		// A pre-release of the base sorts below it: an advisory that
		// starts at the base would miss the binary.
		{"a pre-release of the base", servedAs(ver + "-aerolvm.1"), "sorts just after"},
		// Sorts above later commits' pseudo-versions: an advisory fixed
		// at one of them would miss the binary.
		{"the next release's pre-release 0", servedAs("v0.25.7-0.aerolvm.1"), "sorts just after"},
		{"a patched version that is a release", servedAs("v0.25.7"), "sorts just after"},
		{"a patched version of another base", servedAs("v0.25.8-0.0.aerolvm.1"), "sorts just after"},
		{"a patched version numbered 0", servedAs("v0.25.7-0.0.aerolvm.0"), "sorts just after"},
		{"a pseudo-version base", onBase(pseudo, pseudo+"-aerolvm.1"), ""},
		{"a pseudo-version base served like a release", onBase(pseudo, "v0.25.8-0.0.aerolvm.1"), "sorts just after"},
		{"a pre-release base", onBase("v0.25.7-rc.1", "v0.25.7-rc.1-aerolvm.1"), "no patched-version rule"},
		{"a patched hash that is not h1:", func(in *caddyPatchInputs) { in.manifest = strings.Replace(in.manifest, psum, "h1:unset", 1) }, "h1: hashes"},
		{"two patched hashes for one module", func(in *caddyPatchInputs) {
			b := []byte("second")
			in.files["b.patch"] = b
			in.readme += "b.patch\n"
			in.manifest += line(mod, ver, sum, "b.patch", fmt.Sprintf("%x", sha256.Sum256(b)), pver, "h1:"+strings.Repeat("A", 43)+"=")
		}, "two patched versions or hashes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := good()
			tc.change(&in)
			got := caddyPatchProblems(in)
			switch {
			case tc.want == "" && len(got) > 0:
				t.Errorf("want no problems, got %q", got)
			case tc.want != "" && !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, tc.want) }):
				t.Errorf("want a problem with %q, got %q", tc.want, got)
			}
		})
	}
}

// A pin bump must fail in CI, not in a release, when a patch stops applying
// or its test stops passing. The caddy-plugin-tests job applies the patches,
// runs their tests, scans caddymod's modules, builds the release Caddy and
// scans the modules in the binary;
// installer_harness runs the checks in this file. Both must start for every
// file that decides what the patched Caddy is. The release runs the patch
// tests and both scans again.
func TestCaddyPatchTestsRunInCI(t *testing.T) {
	const (
		scan       = "go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 -scan module"
		binaryScan = "go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 -mode=binary -scan module "
	)
	for file, wants := range map[string][]string{
		".github/workflows/test.yml":    {"bash scripts/build-caddy.sh test", caddyBuildCall + `"$RUNNER_TEMP/caddy"`, scan, binaryScan + `"$RUNNER_TEMP/caddy"`},
		".github/workflows/release.yml": {"bash scripts/build-caddy.sh test\n", scan, binaryScan + "dist/caddy_${{ matrix.suffix }}"},
	} {
		src := readRepoFile(t, strings.Split(file, "/")...)
		for _, want := range wants {
			if !strings.Contains(src, want) {
				t.Errorf("%s does not contain %q", file, want)
			}
		}
	}
	for _, c := range []struct{ filter, path string }{
		{"caddy_plugin", "caddymod/patches/manifest.txt"},
		{"caddy_plugin", "caddymod/patches/any.patch"},
		{"caddy_plugin", "caddymod/patches/modzip/main.go"},
		{"caddy_plugin", "caddymod/go.mod"},
		{"caddy_plugin", "scripts/build-caddy.sh"},
		{"caddy_plugin", "scripts/install.sh"},
		{"installer_harness", "caddymod/patches/manifest.txt"},
		{"installer_harness", "caddymod/patches/any.patch"},
		{"installer_harness", "caddymod/go.mod"},
		{"installer_harness", "caddymod/go.sum"},
		{"installer_harness", "scripts/build-caddy.sh"},
		{"installer_harness", "scripts/install.sh"},
		{"installer_harness", "Makefile"},
	} {
		if !slices.ContainsFunc(testYMLFilter(t, c.filter), func(p string) bool { return pathFilterMatch(p, c.path) }) {
			t.Errorf("test.yml's %s filter does not match %s, so a change to it skips the Caddy patch checks", c.filter, c.path)
		}
	}
}

// The build-service fallback asks for the pinned plugins, and checks the
// core after the download: the service ignores a requested Caddy version.
func TestBuildServiceFallbackUsesThePins(t *testing.T) {
	body := installShFunction(t, installShSource(t), "install_custom_caddy")
	for _, want := range []string{
		"&p=${CADDY_L4_MODULE}",
		"&p=${CADDY_DNS_CLOUDFLARE_MODULE}",
		"&p=${CADDY_STORAGE_S3_MODULE}",
		`check_caddy_core_version "$tmp_binary" "Caddy build server"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("install_custom_caddy does not contain %q", want)
		}
	}
}

func TestCheckCaddyCoreVersion(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	p := readCaddyPins(t)
	fn := installShFunction(t, installShSource(t), "check_caddy_core_version")
	cases := []struct {
		name    string
		prints  string
		ok      bool
		message string
	}{
		{name: "the pinned version", prints: "v" + p.version + " h1:bhZtcRKQ=", ok: true},
		{name: "a newer Caddy from the build service", prints: "v9.99.0 h1:abc=", message: "built Caddy v9.99.0, but this installer pins v" + p.version},
		{name: "a version that only starts the same", prints: "v" + p.version + "0 h1:abc=", message: "pins v" + p.version},
		{name: "no version at all", prints: "", message: "built Caddy of an unknown version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "caddy")
			script := "#!/bin/sh\n[ \"$1\" = version ] || exit 2\nprintf '%s\\n' '" + tc.prints + "'\n"
			if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-c", `CADDY_VERSION="$1"; `+fn+`
check_caddy_core_version "$2" "Caddy build server"`, "_", p.version, bin)
			out, err := cmd.CombinedOutput()
			if tc.ok {
				if err != nil {
					t.Fatalf("refused the pinned version: %v\n%s", err, out)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted %q, want a refusal", tc.prints)
			}
			if !strings.Contains(string(out), tc.message) {
				t.Fatalf("refusal %q does not say %q", out, tc.message)
			}
		})
	}
}
