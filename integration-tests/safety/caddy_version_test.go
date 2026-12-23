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
// them, an hour after Caddy refuses a certificate reload, every TLS
// handshake hangs. So scripts/build-caddy.sh is the one place that runs
// xcaddy, and every other build calls it; these tests check that, and that
// the patch manifest matches the patch files and the pins.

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
	// (vX.Y.Z-0.yyyymmddhhmmss-abcdef123456): xcaddy builds either.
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
const caddyPlugin = "github.com/aerol-ai/microvm/caddymod=./caddymod"

// caddyBuildScript is the one place that runs xcaddy. It reads the pins from
// install.sh and applies caddymod/patches (a refused certificate reload
// must not wedge TLS: caddymod/patches/README.md). Every other place that
// builds Caddy calls it, so none can drop a pin or a patch.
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
			`xcaddy_module="github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.6"`,
			`manifest="$patches/manifest.txt"`,
			`--with "$plugin"`, `--with "$l4"`, `--with "$cloudflare"`, `--with "$s3"`,
			`${replaces[@]+"${replaces[@]}"}`,
			`check_build_info "$out" "$work/src"`,
		},
		".github/workflows/release.yml": {
			caddyBuildCall + "dist/caddy_${{ matrix.suffix }}",
			"list-modules | grep -qx 'http.reverse_proxy.upstreams.aerolvm_route'",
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

// Only the build script runs xcaddy, and every place that calls it is in
// caddyBuilders: a new place that builds Caddy cannot skip a pin or a patch.
func TestEveryXcaddyBuildIsChecked(t *testing.T) {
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
		if builds.Match(raw) && rel != caddyBuildScript {
			t.Errorf("%s runs xcaddy itself; build Caddy with %s, which applies install.sh's pins and caddymod/patches", rel, caddyBuildScript)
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
	module, version, moduleSum, file, sha256 string
}

func readCaddyPatches(t *testing.T) []caddyPatch {
	t.Helper()
	var out []caddyPatch
	for _, line := range strings.Split(readRepoFile(t, "caddymod", "patches", "manifest.txt"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 5 {
			t.Fatalf("caddymod/patches/manifest.txt: %q has %d fields, want 5", line, len(f))
		}
		out = append(out, caddyPatch{module: f[0], version: f[1], moduleSum: f[2], file: f[3], sha256: f[4]})
	}
	return out
}

// The manifest is what every Caddy build applies, so it must agree with the
// patch files byte for byte, with the pins, and with caddymod's go.mod and
// go.sum: the patch tests (scripts/build-caddy.sh test) compile against the
// versions caddymod requires, and go.sum's hashes are the checksum
// database's, so a manifest hash that differs is a module nobody verified.
func TestCaddyPatchManifest(t *testing.T) {
	p := readCaddyPins(t)
	patches := readCaddyPatches(t)
	goMod := readRepoFile(t, "caddymod", "go.mod")
	goSum := readRepoFile(t, "caddymod", "go.sum")
	readme := readRepoFile(t, "caddymod", "patches", "README.md")
	listed := map[string]bool{}
	for _, cp := range patches {
		listed[cp.file] = true
		raw, err := os.ReadFile(filepath.Join("..", "..", "caddymod", "patches", cp.file))
		if err != nil {
			t.Errorf("the manifest names %s: %v", cp.file, err)
			continue
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != cp.sha256 {
			t.Errorf("%s has SHA-256 %s; the manifest says %s. Record the new hash only for a reviewed change to the patch.", cp.file, got, cp.sha256)
		}
		// A pin bump lands here first. The patch was written for one version
		// of its module, so the build must not quietly take another: drop
		// the patch if the new version has the fix, or rebase it.
		if cp.module == "github.com/caddyserver/caddy/v2" && cp.version != p.buildVersion {
			t.Errorf("%s patches Caddy %s, but install.sh's CADDY_BUILD_VERSION is %s. Drop the patch if that Caddy includes caddyserver/caddy#8406 (or another fix of #8231); otherwise rebase it. See caddymod/patches/README.md.", cp.file, cp.version, p.buildVersion)
		}
		if !regexp.MustCompile(`(?m)^\t` + regexp.QuoteMeta(cp.module+" "+cp.version) + `( // indirect)?$`).MatchString(goMod) {
			t.Errorf("caddymod/go.mod must require %s %s, the version %s patches. If a bump moved it, drop the patch if the new version has the fix (for certmagic: a release that includes caddyserver/certmagic#428); otherwise rebase it. See caddymod/patches/README.md.", cp.module, cp.version, cp.file)
		}
		if !strings.Contains(goSum, cp.module+" "+cp.version+" "+cp.moduleSum+"\n") {
			t.Errorf("caddymod/go.sum has no %s %s %s: the manifest's module hash must be the checksum database's", cp.module, cp.version, cp.moduleSum)
		}
		if !strings.Contains(readme, cp.file) {
			t.Errorf("caddymod/patches/README.md does not explain %s (why, and when to drop it)", cp.file)
		}
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "caddymod", "patches", "*.patch"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !listed[filepath.Base(f)] {
			t.Errorf("caddymod/patches/%s is not in manifest.txt, so no build applies it", filepath.Base(f))
		}
	}
}

// A pin bump must fail in CI, not in a release, when a patch stops applying
// or its test stops passing. The caddy-plugin-tests job applies the patches,
// runs their tests and builds the release Caddy; installer_harness runs the
// checks in this file. Both must start for every file that decides what the
// patched Caddy is.
func TestCaddyPatchTestsRunInCI(t *testing.T) {
	ci := readRepoFile(t, ".github", "workflows", "test.yml")
	for _, want := range []string{"bash scripts/build-caddy.sh test", caddyBuildCall + `"$RUNNER_TEMP/caddy"`} {
		if !strings.Contains(ci, want) {
			t.Errorf(".github/workflows/test.yml does not contain %q", want)
		}
	}
	for _, c := range []struct{ filter, path string }{
		{"caddy_plugin", "caddymod/patches/manifest.txt"},
		{"caddy_plugin", "caddymod/patches/" + readCaddyPatches(t)[0].file},
		{"caddy_plugin", "caddymod/go.mod"},
		{"caddy_plugin", "scripts/build-caddy.sh"},
		{"caddy_plugin", "scripts/install.sh"},
		{"installer_harness", "caddymod/patches/manifest.txt"},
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
