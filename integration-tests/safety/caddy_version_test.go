package safety

import (
	"cmp"
	"crypto/sha256"
	"errors"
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
			// install.sh's CADDY_EXTRA_REQUIRE minimums, checked and then
			// found in the binary.
			`extra="$(extra_requires "${l4%@*}" "${cloudflare%@*}" "${s3%@*}")"`,
			`reqs+=(-require="$entry")`,
			`check_extra_requires "$work/caddy" ${extras[@]+"${extras[@]}"}`,
			`reps=(-replace="$plugin=$root/caddymod")`,
			// The patched modules come by version from the local proxy,
			// and the build takes only go.sum's hashes for them. No
			// setting saved with go env -w (GOPRIVATE, GOFLAGS) applies.
			`reps+=(-replace="$mod=$mod@$pver")`,
			`go_settings=(GOENV=off GOWORK=off "GOPROXY=file://$work/proxy,$proxy"`,
			`build_go() { env -u GOFLAGS -u GOPRIVATE -u GONOPROXY "${go_settings[@]}" go "$@"; }`,
			`build -mod=readonly -trimpath`,
			`-tags nobadger,nomysql,nopgx`,
			// The Go: the build's go.mod takes the root go.mod's go and
			// toolchain lines, the Go that will run the build is checked
			// before any download, and the binary's Go after the build.
			`want_go="$(go_floor)"`,
			`write_build_mod "$build"`,
			`have_go="$(build_go_version "$build" "$want_go")"`,
			`check_go_version "$work/caddy" "$want_go"`,
			// git applies the patches; without it the failed apply would
			// read as a patch that needs a rebase.
			"\tneed_git\n\twork=\"$(mktemp -d",
		},
		".github/workflows/release.yml": {
			caddyBuildCall + "dist/caddy_${{ matrix.suffix }}",
			"list-modules | grep -qx 'http.reverse_proxy.upstreams.aerolvm_route'",
			// The gateways' SNI route (#1997).
			"list-modules | grep -qx 'layer4.handlers.aerolvm_route'",
			// sandboxd asks it before a certificate reload (pkg/caddy cert_reload.go).
			"list-modules | grep -qx 'admin.api.aerolvm_tls_pairs'",
			// The BYOC link routers' per-source limit (caddymod l4limit.go).
			"list-modules | grep -qx 'layer4.handlers.aerolvm_limit'",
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
		// CI builds the release Caddy on every pull request that can change it,
		// and checks the gateways' SNI route handler is in it (#1997).
		".github/workflows/test.yml": {
			caddyBuildCall + `"$RUNNER_TEMP/caddy"`,
			"list-modules | grep -qx 'layer4.handlers.aerolvm_route'",
			"list-modules | grep -qx 'layer4.handlers.aerolvm_limit'",
		},
		"internal/service/testfixtures/caddyfx/xcaddy.go": {
			`const caddyVersion = "` + v + `"`,
			`exec.Command("bash", filepath.Join(root, "scripts", "build-caddy.sh"), "build", "--output", binPath)`,
			`"manifest.txt"`,
		},
		// A source install (--build-from-source) builds the checkout's Caddy.
		"scripts/install.sh": {
			caddyBuildCall + `"$build_dir/caddy"`,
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
	move := strings.Index(src, "\tmv -f \"$work/caddy\" \"$out\"\n")
	for _, check := range []string{"\tcheck_build_info \"$work/caddy\"\n", "\tcheck_go_version \"$work/caddy\" \"$want_go\"\n"} {
		if at := strings.Index(src, check); at < 0 || move < 0 || move < at {
			t.Errorf("%s must build to $work/caddy, run %q on it, and only then move it to --output", caddyBuildScript, strings.TrimSpace(check))
		}
	}
	// The Go that will run the build is checked before the first module
	// download (prepare_sources), not after minutes of them.
	goCheck := strings.Index(src, "\thave_go=\"$(build_go_version \"$build\" \"$want_go\")\"\n")
	sources := strings.Index(src, "\tprepare_sources \"$work/src\"\n")
	if goCheck < 0 || sources < 0 || sources < goCheck {
		t.Errorf("%s must check the build's Go (build_go_version) before prepare_sources downloads anything", caddyBuildScript)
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
	// The plugin's layer4 handler (#1997) builds against caddy-l4, so the
	// same holds for that pin.
	if want := "\t" + strings.Replace(p.l4, "@", " ", 1) + "\n"; !strings.Contains(src, want) {
		t.Fatalf("caddymod/go.mod must require %s, install.sh's CADDY_L4_MODULE", p.l4)
	}
}

// Nothing runs xcaddy: it replaces a patched module with a local folder,
// which leaves no version or hash in the binary for scanners to match, and
// it cannot pin the patched modules' hashes. Nothing builds Caddy's own
// command package (caddy/v2/cmd, or its main package cmd/caddy) either: that
// is a Caddy without the patches or the pins. Every place that calls the
// build script is in caddyBuilders: a new place that builds Caddy cannot
// skip a pin or a patch.
func TestEveryCaddyBuildUsesTheScript(t *testing.T) {
	problems, err := caddyBuildProblems(filepath.Join("..", ".."), caddyBuilders(readCaddyPins(t)))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// caddyBuildProblems walks root for files that build Caddy (scripts,
// workflows, Go files, Makefiles, Dockerfiles) and reports each that does it
// another way than the build script, or calls the script without a
// caddyBuilders entry.
func caddyBuildProblems(root string, known map[string][]string) ([]string, error) {
	xcaddy := regexp.MustCompile(`xcaddy/cmd/xcaddy@|\bxcaddy"?\s+build\b`)
	// build-caddy.sh's own main.go names the package as $caddy_module/cmd.
	direct := regexp.MustCompile(`caddyserver/caddy/v2/cmd\b`)
	calls := regexp.MustCompile(`build-caddy\.sh"?\)?,? "?build\b`)
	skipDirs := map[string]bool{".git": true, "node_modules": true, "docs": true, "bin": true, "vendor": true, ".claude": true, "safety": true}
	var problems []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".tf")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !mayBuildCaddy(d.Name()) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if xcaddy.Match(raw) {
			problems = append(problems, fmt.Sprintf("%s runs xcaddy; build Caddy with %s, which applies install.sh's pins and caddymod/patches and keeps the patched modules visible to scanners", rel, caddyBuildScript))
		}
		if direct.Match(raw) {
			problems = append(problems, fmt.Sprintf("%s builds Caddy's own command package, without the patches or the pins; build Caddy with %s", rel, caddyBuildScript))
		}
		if calls.Match(raw) {
			if _, ok := known[rel]; !ok {
				problems = append(problems, fmt.Sprintf("%s builds Caddy with %s but is not in caddyBuilders; add it there", rel, caddyBuildScript))
			}
		}
		return nil
	})
	return problems, err
}

// mayBuildCaddy says whether a file of this name can build Caddy: a script,
// a workflow or job, Go, a Makefile, a template that renders a script
// (Terraform's .tftpl cloud-init, a chart's .tpl), or a container build file
// in any of its usual names and cases (Dockerfile, Dockerfile.edge,
// Dockerfile-edge, edge.Dockerfile, edge.dockerfile).
func mayBuildCaddy(name string) bool {
	switch filepath.Ext(name) {
	case ".sh", ".yml", ".yaml", ".go", ".py", ".tftpl", ".tpl":
		return true
	}
	if name == "Makefile" {
		return true
	}
	lower := strings.ToLower(name)
	for _, image := range []string{"dockerfile", "containerfile"} {
		if lower == image || strings.HasPrefix(lower, image+".") || strings.HasPrefix(lower, image+"-") ||
			strings.HasSuffix(lower, "."+image) {
			return true
		}
	}
	return false
}

func TestCaddyBuildProblems(t *testing.T) {
	known := map[string][]string{"scripts/known.sh": nil}
	cases := []struct {
		name, file, body string
		want             string // "" = no problem
	}{
		{name: "a Dockerfile that runs xcaddy", file: "packaging/images/rogue.Dockerfile",
			body: "FROM caddy:builder\nRUN xcaddy build --with github.com/mholt/caddy-l4\n", want: "runs xcaddy"},
		{name: "a plain Dockerfile that runs xcaddy", file: "images/rogue/Dockerfile",
			body: "RUN xcaddy build\n", want: "runs xcaddy"},
		{name: "a Dockerfile.<name> that installs xcaddy", file: "images/Dockerfile.edge",
			body: "RUN go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest\n", want: "runs xcaddy"},
		{name: "a script that builds Caddy's main package", file: "scripts/rogue-caddy.sh",
			body: "go build -o caddy github.com/caddyserver/caddy/v2/cmd/caddy\n", want: "Caddy's own command package"},
		{name: "a Dockerfile that installs Caddy's main package", file: "packaging/images/rogue2.Dockerfile",
			body: "RUN go install github.com/caddyserver/caddy/v2/cmd/caddy@v2.11.9\n", want: "Caddy's own command package"},
		{name: "a Go main around Caddy's command package", file: "cmd/mycaddy/main.go",
			body: "package main\n\nimport caddycmd \"github.com/caddyserver/caddy/v2/cmd\"\n\nfunc main() { caddycmd.Main() }\n", want: "Caddy's own command package"},
		{name: "a new caller of the script", file: "scripts/new-edge.sh",
			body: "bash scripts/build-caddy.sh build --output /tmp/caddy\n", want: "is not in caddyBuilders"},
		{name: "a known caller of the script", file: "scripts/known.sh",
			body: "bash scripts/build-caddy.sh build --output /tmp/caddy\n"},
		{name: "a Dockerfile that copies the built binary", file: "packaging/images/edge.Dockerfile",
			body: "COPY ${TARGETARCH}/caddy /usr/bin/caddy\n"},
		{name: "a Caddy module that imports the core, not the command", file: "caddymod/route.go",
			body: "import \"github.com/caddyserver/caddy/v2\"\nimport \"github.com/caddyserver/caddy/v2/modules/caddyhttp\"\n"},
		{name: "a text file is not a build", file: "notes/caddy.txt",
			body: "xcaddy build\n"},
		{name: "a Terraform cloud-init template that runs xcaddy", file: "Terraform/templates/rogue.sh.tftpl",
			body: "#!/bin/bash\nxcaddy build --output /usr/bin/caddy\n", want: "runs xcaddy"},
		{name: "a chart template that builds Caddy's main package", file: "charts/edge/templates/_build.tpl",
			body: "go install github.com/caddyserver/caddy/v2/cmd/caddy@latest\n", want: "Caddy's own command package"},
		{name: "a Dockerfile-<name> that runs xcaddy", file: "images/Dockerfile-edge",
			body: "RUN xcaddy build\n", want: "runs xcaddy"},
		{name: "a lowercase <name>.dockerfile that runs xcaddy", file: "images/edge.dockerfile",
			body: "RUN xcaddy build\n", want: "runs xcaddy"},
		{name: "a lowercase containerfile that runs xcaddy", file: "images/rogue/containerfile",
			body: "RUN xcaddy build\n", want: "runs xcaddy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, filepath.FromSlash(tc.file))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := caddyBuildProblems(root, known)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.want == "" && len(got) != 0:
				t.Fatalf("reported %q, want nothing", got)
			case tc.want != "" && (len(got) != 1 || !strings.Contains(got[0], tc.file) || !strings.Contains(got[0], tc.want)):
				t.Fatalf("reported %q, want one problem naming %s and saying %q", got, tc.file, tc.want)
			}
		})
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

// runBuildCaddyFuncs runs script after build-caddy.sh's functions and
// settings (the file up to its command dispatch), with root set to root.
// It returns the exit code and stderr.
func runBuildCaddyFuncs(t *testing.T, root, script string) (int, string) {
	t.Helper()
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	src := readRepoFile(t, "scripts", "build-caddy.sh")
	end := strings.Index(src, "\ncase \"${1:-}\" in\n")
	if end < 0 {
		t.Fatalf("%s has no command dispatch", caddyBuildScript)
	}
	funcs := filepath.Join(t.TempDir(), "build-caddy-funcs.sh")
	if err := os.WriteFile(funcs, []byte(src[:end+1]), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest, err := filepath.Abs(filepath.Join("..", "..", "caddymod", "patches", "manifest.txt"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bashPath, "-c", `source "$1"; root="$2"; manifest="$3"; `+script, "_", funcs, root, manifest)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	return code, stderr.String()
}

// CADDY_EXTRA_REQUIRE raises a module that only a plugin uses, when an
// advisory in it is fixed before the plugin requires the fix. It must not
// stand in for a pin that has its own place (the core, a plugin, a patched
// module), and every entry must be a plain <module>@<version>: the build
// passes it to go mod edit -require.
func TestCaddyExtraRequire(t *testing.T) {
	p := readCaddyPins(t)
	plugins := fmt.Sprintf("%q %q %q", strings.SplitN(p.l4, "@", 2)[0], strings.SplitN(p.cloudflare, "@", 2)[0], strings.SplitN(p.s3, "@", 2)[0])
	const minio = "github.com/minio/minio-go/v7@v7.0.95"
	patches, err := parseCaddyPatches(readCaddyPatchInputs(t).manifest)
	if err != nil || len(patches) == 0 {
		t.Fatalf("reading the patch manifest: %v", err)
	}
	patched := patches[0].module
	current, currentWant := caddyExtraRequire(t), ""
	for _, e := range strings.Fields(current) {
		currentWant += e + "\n"
	}
	cases := []struct {
		name, line string // line = install.sh's CADDY_EXTRA_REQUIRE line
		want       string // printed entries, or the refusal
		refused    bool
	}{
		{name: "this branch's list", line: `CADDY_EXTRA_REQUIRE="` + current + `"`, want: currentWant},
		{name: "empty", line: `CADDY_EXTRA_REQUIRE=""`},
		{name: "one module", line: `CADDY_EXTRA_REQUIRE="` + minio + `"`, want: minio + "\n"},
		{name: "two modules", line: `CADDY_EXTRA_REQUIRE="` + minio + ` golang.org/x/net@v0.47.0"`, want: minio + "\ngolang.org/x/net@v0.47.0\n"},
		{name: "a pseudo-version", line: `CADDY_EXTRA_REQUIRE="example.com/m@v0.0.0-20250922022452-8af482af5f39"`, want: "example.com/m@v0.0.0-20250922022452-8af482af5f39\n"},
		// Any module in the build, the Caddy core's own included: it can
		// only raise a version.
		{name: "a module the Caddy core uses", line: `CADDY_EXTRA_REQUIRE="golang.org/x/net@v0.65.0"`, want: "golang.org/x/net@v0.65.0\n"},
		{name: "no line", line: "", want: "must have one CADDY_EXTRA_REQUIRE line; it has 0", refused: true},
		{name: "a second line, which read would drop", line: `CADDY_EXTRA_REQUIRE=""` + "\n" + `CADDY_EXTRA_REQUIRE="` + minio + `"`,
			want: "must have one CADDY_EXTRA_REQUIRE line; it has 2", refused: true},
		{name: "single quotes", line: `CADDY_EXTRA_REQUIRE='` + minio + `'`, want: `line is not CADDY_EXTRA_REQUIRE="<module>@<version> ..."`, refused: true},
		{name: "a comment after the value", line: `CADDY_EXTRA_REQUIRE="` + minio + `" # for an advisory`, want: `line is not CADDY_EXTRA_REQUIRE="<module>@<version> ..."`, refused: true},
		{name: "no version", line: `CADDY_EXTRA_REQUIRE="github.com/minio/minio-go/v7"`, want: "is not <module>@<version>", refused: true},
		{name: "a query, not a version", line: `CADDY_EXTRA_REQUIRE="github.com/minio/minio-go/v7@latest"`, want: "is not <module>@<version>", refused: true},
		{name: "shell text", line: `CADDY_EXTRA_REQUIRE="example.com/m@v1.0.0;x"`, want: "is not <module>@<version>", refused: true},
		{name: "a glob", line: `CADDY_EXTRA_REQUIRE="*"`, want: "* is not <module>@<version>", refused: true},
		{name: "a module twice", line: `CADDY_EXTRA_REQUIRE="` + minio + ` github.com/minio/minio-go/v7@v7.0.96"`, want: "names github.com/minio/minio-go/v7 twice", refused: true},
		{name: "the Caddy core", line: `CADDY_EXTRA_REQUIRE="github.com/caddyserver/caddy/v2@v2.11.10"`, want: "has its own pin", refused: true},
		{name: "a plugin", line: `CADDY_EXTRA_REQUIRE="` + strings.SplitN(p.l4, "@", 2)[0] + `@v9.0.0"`, want: "has its own pin", refused: true},
		{name: "AerolVM's plugin", line: `CADDY_EXTRA_REQUIRE="` + caddyPlugin + `@v1.0.0"`, want: "has its own pin", refused: true},
		{name: "a patched module", line: `CADDY_EXTRA_REQUIRE="` + patched + `@v9.0.0"`, want: "has its own pin", refused: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "scripts"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "scripts", "install.sh"), []byte("X=1\n"+tc.line+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(root, "out")
			code, stderr := runBuildCaddyFuncs(t, root, `extra_requires `+plugins+` >"`+out+`"`)
			got, _ := os.ReadFile(out)
			if tc.refused {
				if code == 0 || !strings.Contains(stderr, tc.want) {
					t.Fatalf("exit %d, stderr %q: want a refusal saying %q", code, stderr, tc.want)
				}
				return
			}
			if code != 0 || string(got) != tc.want {
				t.Fatalf("exit %d, printed %q, stderr %q: want %q", code, got, stderr, tc.want)
			}
		})
	}
}

// caddyExtraRequire is install.sh's CADDY_EXTRA_REQUIRE value.
func caddyExtraRequire(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^CADDY_EXTRA_REQUIRE="([^"]*)"$`).FindStringSubmatch(installShSource(t))
	if m == nil {
		t.Fatal(`install.sh has no CADDY_EXTRA_REQUIRE="..." line`)
	}
	return m[1]
}

// After the build, every CADDY_EXTRA_REQUIRE module must be in the binary:
// an entry for a module the build no longer uses does nothing and must go.
func TestCaddyCheckExtraRequires(t *testing.T) {
	const info = "caddy: go1.26.12\n\tpath\tcaddy\n\tdep\tgithub.com/minio/minio-go/v7\tv7.0.96\th1:abc=\n\tdep\tgolang.org/x/net\tv0.47.0\th1:def=\n"
	cases := []struct {
		name    string
		entries string
		code    int
		stderr  string
	}{
		{name: "no entries, no go call", entries: "", stderr: ""},
		{name: "the version asked for", entries: "golang.org/x/net@v0.47.0", stderr: ""},
		{name: "a plugin moved past it", entries: "github.com/minio/minio-go/v7@v7.0.95",
			stderr: "selected github.com/minio/minio-go/v7 v7.0.96, above CADDY_EXTRA_REQUIRE's v7.0.95"},
		{name: "a module the build does not use", entries: "golang.org/x/net@v0.47.0 example.com/gone@v1.0.0", code: 1,
			stderr: "names example.com/gone, but /fake/caddy does not use it: drop the entry"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// host_go stands in for go version -m; with no entries it
			// must not run at all.
			script := `host_go() { [[ -n "` + tc.entries + `" ]] || { echo "go ran" >&2; return 1; }; printf '%b' "` + strings.ReplaceAll(info, "\t", `\t`) + `"; }
check_extra_requires /fake/caddy ` + tc.entries
			code, stderr := runBuildCaddyFuncs(t, t.TempDir(), script)
			if code != tc.code {
				t.Fatalf("exit %d, want %d; stderr %q", code, tc.code, stderr)
			}
			if tc.stderr == "" && stderr != "" || !strings.Contains(stderr, tc.stderr) {
				t.Fatalf("stderr %q, want %q", stderr, tc.stderr)
			}
		})
	}
}

// A Go toolchain that a GOTOOLCHAIN switch downloads into the build's
// private module cache is read-only even with -modcacherw. The exit trap
// must still clean the build folder up, and keep the script's exit code:
// a failing cleanup used to turn a good build's 0 into 1.
func TestCaddyBuildCleansUpReadOnlyFiles(t *testing.T) {
	for _, code := range []int{0, 3} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			parent := t.TempDir()
			work := filepath.Join(parent, "work")
			t.Cleanup(func() { makeWritable(work) })
			script := `work="$4"
mkdir -p "$work/modcache/golang.org/toolchain@v0.0.1-go1.26.10.linux-amd64/bin"
echo go >"$work/modcache/golang.org/toolchain@v0.0.1-go1.26.10.linux-amd64/bin/go"
chmod -R a-w "$work/modcache/golang.org"
exit ` + strconv.Itoa(code)
			got, stderr := runBuildCaddyFuncs(t, parent, strings.Replace(script, `"$4"`, `"`+work+`"`, 1))
			if got != code {
				t.Errorf("exit %d, want the script's own %d; stderr %q", got, code, stderr)
			}
			if _, err := os.Stat(work); !os.IsNotExist(err) {
				t.Errorf("the build folder is still there (%v); stderr %q", err, stderr)
			}
		})
	}
}

// makeWritable lets t.TempDir's cleanup take a tree a failed test left
// read-only.
func makeWritable(root string) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(path, 0o755)
		}
		return nil
	})
}

// goVersionKey runs build-caddy.sh's go_version_key; ok is false when it
// refuses the version.
func goVersionKey(t *testing.T, v string) (key int, ok bool) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "key")
	code, stderr := runBuildCaddyFuncs(t, t.TempDir(), `go_version_key '`+v+`' >"`+out+`"`)
	if code != 0 {
		return 0, false
	}
	raw, _ := os.ReadFile(out)
	key, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("go_version_key %s printed %q (%v); stderr %q", v, raw, err, stderr)
	}
	return key, true
}

// Go versions order by number, not as text (1.26.3 is older than 1.26.12),
// and a release candidate comes before its .0 release.
func TestCaddyGoVersionOrder(t *testing.T) {
	for _, tc := range []struct {
		a, b  string
		order int // the sign of a - b
	}{
		{"go1.26.12", "1.26.12", 0},
		{"go1.26.3", "1.26.12", -1},
		{"go1.26.0", "1.26.12", -1},
		{"go1.22.2", "1.26.12", -1},
		{"go1.26.13", "1.26.12", 1},
		{"go1.27rc1", "1.26.12", 1},
		{"go1.27rc1", "1.27.0", -1},
		{"go1.27beta1", "1.27.0", -1},
		{"1.27", "1.27.0", 0},
		{"go1.100.0", "1.99.9", 1},
		{"go2.0.0", "1.99.99", 1},
	} {
		t.Run(tc.a+" vs "+tc.b, func(t *testing.T) {
			a, okA := goVersionKey(t, tc.a)
			b, okB := goVersionKey(t, tc.b)
			if !okA || !okB {
				t.Fatalf("go_version_key refused %s (%v) or %s (%v)", tc.a, okA, tc.b, okB)
			}
			if got := cmp.Compare(a, b); got != tc.order {
				t.Fatalf("%s vs %s: order %d (keys %d, %d), want %d", tc.a, tc.b, got, a, b, tc.order)
			}
		})
	}
	for _, v := range []string{"", "devel go1.27-abcdef", "go1.26.x", "1.26.012", "go1", "1.26.12 X:boringcrypto"} {
		t.Run("refuses "+v, func(t *testing.T) {
			if key, ok := goVersionKey(t, v); ok {
				t.Fatalf("go_version_key %q = %d, want a refusal", v, key)
			}
		})
	}
}

// The build's go.mod takes the root go.mod's go and toolchain lines, so
// GOTOOLCHAIN=auto runs the build with the Go sandboxd and the release build
// with (R4-P2-1: before, go mod init and tidy left `go 1.26.0`, and a host
// Go 1.22 switched only to that). go_floor is the oldest Go the binary may
// carry.
func TestCaddyGoFloorAndBuildMod(t *testing.T) {
	rootLine := regexp.MustCompile(`(?m)^go (\S+)$`).FindStringSubmatch(readRepoFile(t, "go.mod"))
	if rootLine == nil {
		t.Fatal("the root go.mod has no go line")
	}
	cases := []struct {
		name, gomod string
		floor       string // or the refusal
		buildMod    string
		refused     bool
	}{
		{name: "this repo's go.mod", gomod: readRepoFile(t, "go.mod"), floor: rootLine[1],
			buildMod: "module caddy\n\ngo " + rootLine[1] + "\n"},
		{name: "a go line", gomod: "module m\n\ngo 1.26.12\n", floor: "1.26.12",
			buildMod: "module caddy\n\ngo 1.26.12\n"},
		{name: "a newer toolchain line", gomod: "module m\n\ngo 1.26.0\n\ntoolchain go1.26.12\n", floor: "1.26.12",
			buildMod: "module caddy\n\ngo 1.26.0\n\ntoolchain go1.26.12\n"},
		{name: "an older toolchain line", gomod: "module m\n\ngo 1.26.12\n\ntoolchain go1.26.3\n", floor: "1.26.12",
			buildMod: "module caddy\n\ngo 1.26.12\n\ntoolchain go1.26.3\n"},
		{name: "a require block does not count", gomod: "module m\n\ngo 1.26.12\n\nrequire (\n\tgo.example/x v1.0.0\n)\n", floor: "1.26.12",
			buildMod: "module caddy\n\ngo 1.26.12\n"},
		{name: "no go line", gomod: "module m\n", floor: "has no go line this script can read", refused: true},
		{name: "a go line it cannot read", gomod: "module m\n\ngo 1.26.x\n", floor: "has no go line this script can read (go 1.26.x)", refused: true},
		{name: "toolchain default", gomod: "module m\n\ngo 1.26.12\n\ntoolchain default\n", floor: "toolchain line (default) is not go<version>", refused: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(tc.gomod), 0o644); err != nil {
				t.Fatal(err)
			}
			build := filepath.Join(root, "build")
			if err := os.Mkdir(build, 0o755); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(root, "floor")
			code, stderr := runBuildCaddyFuncs(t, root, `floor="$(go_floor)"; echo "$floor" >"`+out+`"; write_build_mod "`+build+`"`)
			if tc.refused {
				if code == 0 || !strings.Contains(stderr, tc.floor) {
					t.Fatalf("exit %d, stderr %q: want a refusal saying %q", code, stderr, tc.floor)
				}
				return
			}
			floor, _ := os.ReadFile(out)
			mod, _ := os.ReadFile(filepath.Join(build, "go.mod"))
			if code != 0 || strings.TrimSpace(string(floor)) != tc.floor || string(mod) != tc.buildMod {
				t.Fatalf("exit %d, floor %q, go.mod %q, stderr %q: want floor %q, go.mod %q", code, floor, mod, stderr, tc.floor, tc.buildMod)
			}
		})
	}
}

// Before any module download, the build asks the go command in the build
// folder which Go it runs. GOTOOLCHAIN=auto switches to the go line's Go;
// GOTOOLCHAIN=local answers with the older Go, which must stop the build.
func TestCaddyBuildGoVersion(t *testing.T) {
	cases := []struct {
		name, goenv string // what go env GOVERSION prints; "fail" = it fails
		code        int
		stderr      string
	}{
		{name: "the go line's Go", goenv: "go1.26.12"},
		{name: "a newer Go", goenv: "go1.26.13"},
		{name: "an older Go that did not switch (GOTOOLCHAIN=local)", goenv: "go1.22.2", code: 1,
			stderr: "Go go1.22.2 cannot build Caddy: the build needs go 1.26.12 or newer"},
		{name: "a newer patch of an older minor", goenv: "go1.25.99", code: 1, stderr: "Go go1.25.99 cannot build Caddy"},
		{name: "go env fails", goenv: "fail", code: 1, stderr: "Go (go env failed) cannot build Caddy"},
		{name: "a devel Go", goenv: "devel go1.27-abcdef", code: 1, stderr: "Go devel go1.27-abcdef cannot build Caddy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module caddy\n\ngo 1.26.12\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "out")
			// host_build_go stands in for go env GOVERSION, and must run in
			// the build folder, whose go.mod picks the Go.
			script := `host_build_go() { [[ -f go.mod && "$*" == "env GOVERSION" ]] || { echo "go $* ran in $PWD" >&2; return 1; }; [[ '` + tc.goenv + `' != fail ]] && echo '` + tc.goenv + `'; }
build_go_version "` + dir + `" 1.26.12 >"` + out + `"`
			code, stderr := runBuildCaddyFuncs(t, dir, script)
			if code != tc.code || !strings.Contains(stderr, tc.stderr) {
				t.Fatalf("exit %d, stderr %q: want exit %d and %q", code, stderr, tc.code, tc.stderr)
			}
			if got, _ := os.ReadFile(out); tc.code == 0 && strings.TrimSpace(string(got)) != tc.goenv {
				t.Fatalf("printed %q, want %q", got, tc.goenv)
			}
		})
	}
}

// After the build, the binary's own record of its Go must be the root
// go.mod's Go or newer, or the binary does not reach --output.
func TestCaddyCheckGoVersion(t *testing.T) {
	cases := []struct {
		name, version string // the first line of go version /fake/caddy, after "/fake/caddy: "
		code          int
		stderr        string
	}{
		{name: "the root go.mod's Go", version: "go1.26.12"},
		{name: "a newer Go", version: "go1.26.13"},
		{name: "a newer release candidate", version: "go1.27rc1"},
		{name: "a GOEXPERIMENT build", version: "go1.26.12 X:nocoverageredesign"},
		{name: "a host Go 1.26.3 (R4-P2-1)", version: "go1.26.3", code: 1,
			stderr: "/fake/caddy was built with go1.26.3, older than go 1.26.12"},
		{name: "a host Go 1.22.2 switched to go 1.26.0 (R4-P2-1)", version: "go1.26.0", code: 1,
			stderr: "/fake/caddy was built with go1.26.0, older than go 1.26.12"},
		{name: "a devel Go", version: "devel go1.27-abcdef", code: 1, stderr: "not a Go release"},
		{name: "go version fails", version: "", code: 1, stderr: "go version /fake/caddy failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := `host_go() { [[ "$1" == version && "$2" == /fake/caddy ]] || return 1; [[ -n '` + tc.version + `' ]] || return 1; echo '/fake/caddy: ` + tc.version + `'; }
check_go_version /fake/caddy 1.26.12`
			code, stderr := runBuildCaddyFuncs(t, t.TempDir(), script)
			if code != tc.code || !strings.Contains(stderr, tc.stderr) || (tc.code == 0 && stderr != "") {
				t.Fatalf("exit %d, stderr %q: want exit %d and %q", code, stderr, tc.code, tc.stderr)
			}
		})
	}
}

// After the build, each patched module must be in the binary at the version
// the manifest names, replaced by its patched version and hash (#1958: the
// patches are what keep one refused certificate from wedging every
// gateway's TLS). check_build_info reads that from go version -m. A Caddy
// built from the unpatched module, or from a patched zip with other content,
// must not reach --output.
func TestCaddyCheckBuildInfo(t *testing.T) {
	type module struct{ path, ver, pver, psum string }
	var mods []module
	seen := map[string]bool{}
	for _, line := range strings.Split(readRepoFile(t, "caddymod", "patches", "manifest.txt"), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") || seen[f[0]] {
			continue
		}
		if len(f) != 7 {
			t.Fatalf("manifest line %q: want 7 fields", line)
		}
		seen[f[0]] = true
		mods = append(mods, module{f[0], f[1], f[5], f[6]})
	}
	if len(mods) < 2 {
		t.Fatalf("the manifest names %d patched modules; this test needs two to tell the first from the rest", len(mods))
	}
	first := mods[0]
	const build = "\tbuild\t-buildmode=exe\n"
	// info prints go version -m's answer for a binary built with every
	// patched module, after edit changes the first module's two lines.
	info := func(edit func(dep, rep string) string) string {
		var b strings.Builder
		b.WriteString("/fake/caddy: go1.26.12\n\tpath\tgithub.com/caddyserver/caddy/v2/cmd/caddy\n\tmod\tcaddy\t(devel)\t\n")
		b.WriteString("\tdep\tgithub.com/aerol-ai/microvm/caddymod\tv0.0.0\th1:AAAA=\n")
		for i, m := range mods {
			dep := "\tdep\t" + m.path + "\t" + m.ver + "\t\n"
			rep := "\t=>\t" + m.path + "\t" + m.pver + "\t" + m.psum + "\n"
			if i == 0 {
				b.WriteString(edit(dep, rep))
				continue
			}
			b.WriteString(dep + rep)
		}
		b.WriteString(build)
		return b.String()
	}
	patched := func(dep, rep string) string { return dep + rep }
	gone := func(dep, rep string) string { return "" }
	refusal := func(m module, problem string) string { return m.path + " in /fake/caddy: " + problem }
	notIt := "It is not " + first.path + " " + first.pver + " " + first.psum + "."
	otherVer := "the build selected " + first.ver + "9, not " + first.ver + "."
	cases := []struct {
		name, info string // info empty: go version -m fails
		stderr     string // empty: the binary passes
	}{
		{name: "every patched module at its patched version and hash", info: info(patched)},
		{name: "go version -m fails", stderr: "go version -m /fake/caddy failed"},
		{name: "a patched module is not in the binary", info: info(gone),
			stderr: refusal(first, "it is not in the binary")},
		{name: "the build selected another version", stderr: refusal(first, otherVer),
			info: info(func(dep, rep string) string { return strings.Replace(dep, first.ver, first.ver+"9", 1) + rep })},
		{name: "the unpatched module: no replace line", stderr: refusal(first, notIt),
			info: info(func(dep, rep string) string { return dep })},
		{name: "the unpatched module as the answer's last line", stderr: refusal(first, notIt),
			info: strings.TrimSuffix(info(gone), build) + "\tdep\t" + first.path + "\t" + first.ver + "\t\n"},
		{name: "a patched zip with other content", stderr: refusal(first, notIt),
			info: info(func(dep, rep string) string { return dep + strings.Replace(rep, first.psum, "h1:other=", 1) })},
		{name: "another patched version", stderr: refusal(first, notIt),
			info: info(func(dep, rep string) string { return dep + strings.Replace(rep, first.pver, first.pver+"0", 1) })},
		{name: "replaced by another module", stderr: refusal(first, notIt),
			info: info(func(dep, rep string) string { return dep + strings.Replace(rep, first.path, first.path+"x", 1) })},
		{name: "the next line names the patched version and hash but is not a replace", stderr: refusal(first, notIt),
			info: info(func(dep, rep string) string { return dep + strings.Replace(rep, "\t=>\t", "\tdep\t", 1) })},
		{name: "another version and no replace line: both said", stderr: refusal(first, otherVer+" "+notIt),
			info: info(func(dep, rep string) string { return strings.Replace(dep, first.ver, first.ver+"9", 1) })},
		{name: "a later module from a zip with other content",
			stderr: refusal(mods[1], "It is not "+mods[1].path+" "+mods[1].pver+" "+mods[1].psum+"."),
			info:   strings.Replace(info(patched), "\t"+mods[1].psum+"\n", "\th1:other=\n", 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			infoFile := filepath.Join(dir, "info")
			if err := os.WriteFile(infoFile, []byte(tc.info), 0o644); err != nil {
				t.Fatal(err)
			}
			script := `host_go() { [[ "$1" == version && "$2" == -m && "$3" == /fake/caddy && -s '` + infoFile + `' ]] || return 1; cat '` + infoFile + `'; }
check_build_info /fake/caddy`
			code, stderr := runBuildCaddyFuncs(t, dir, script)
			want := 0
			if tc.stderr != "" {
				want = 1
			}
			if code != want || !strings.Contains(stderr, tc.stderr) || (want == 0 && stderr != "") {
				t.Fatalf("exit %d, stderr %q: want exit %d and %q", code, stderr, want, tc.stderr)
			}
		})
	}
}

// Every command applies the patches with git apply. Without git, the build
// says so before it downloads anything (R4-P3-1), instead of reporting a
// patch that does not apply.
func TestCaddyBuildNeedsGit(t *testing.T) {
	withGit := t.TempDir()
	if err := os.WriteFile(filepath.Join(withGit, "git"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		code       int
		stderr     string
	}{
		{name: "git installed", path: withGit},
		{name: "no git", path: t.TempDir(), code: 1, stderr: "git is not installed, and the build applies caddymod/patches with git apply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stderr := runBuildCaddyFuncs(t, t.TempDir(), `PATH="`+tc.path+`"; need_git`)
			if code != tc.code || !strings.Contains(stderr, tc.stderr) {
				t.Fatalf("exit %d, stderr %q: want exit %d and %q", code, stderr, tc.code, tc.stderr)
			}
		})
	}
}

// A source install gets the tools the Caddy build needs: Go (with make) and
// git (R4-P3-1: a plain Ubuntu image has no git). A release install gets
// neither.
func TestInstallPackagesAddsGoAndGitForASourceInstall(t *testing.T) {
	src := installShSource(t)
	const (
		goPkgs  = "apt-get install -y golang-go make"
		gitPkgs = "apt-get install -y git"
	)
	cases := []struct {
		name        string
		source      bool
		has         string // stub functions for the programs the host has
		want, never []string
	}{
		{name: "a source install on a bare host", source: true, want: []string{goPkgs, gitPkgs}},
		{name: "a source install with Go", source: true, has: "go() { :; }\n", want: []string{gitPkgs}, never: []string{goPkgs}},
		{name: "a source install with Go and git", source: true, has: "go() { :; }\ngit() { :; }\n", never: []string{goPkgs, gitPkgs}},
		{name: "a release install", never: []string{goPkgs, gitPkgs}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := mountToolStubs + fakeAptGet + fakeRPCSystemctl + serverPathStubs + tc.has +
				mountToolFuncs(t, src) + installShFunction(t, src, "install_packages") + "install_packages\necho DONE\n"
			env := mountToolEnv()
			if tc.source {
				env["BUILD_FROM_SOURCE"] = "true"
			}
			calls, stdout, _ := runInstallSh(t, script, env)
			if !strings.Contains(stdout, "DONE") {
				t.Fatalf("install_packages did not finish; stdout: %s", stdout)
			}
			checkCalls(t, calls, append([]string{"ensure_docker"}, tc.want...), tc.never)
		})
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

// installCaddyStubs replaces every program and install.sh function that
// install_custom_caddy runs. Each logs its call to $LOG; FAKE_FETCH_OK,
// FAKE_BUILD_OK and FAKE_SERVICE_OK pick whether the release download,
// scripts/build-caddy.sh and Caddy's build service work.
const installCaddyStubs = `
uname() { echo x86_64; }
mktemp() { if [[ "${1:-}" == -d ]]; then echo /fake-tmp/dir; else echo /fake-tmp/file; fi; }
basename() { echo "${1##*/}"; }
rm() { :; }
systemctl() { echo "systemctl $*" >>"$LOG"; }
install() { echo "install $*" >>"$LOG"; }
release_mirror_path() { echo "aerolvm/v1.0.0/${1##*/}"; }
fetch_with_fallback() { echo "fetch_with_fallback $*" >>"$LOG"; [[ "$FAKE_FETCH_OK" == 1 ]]; }
verify_downloads() { echo "verify_downloads $*" >>"$LOG"; }
verify_custom_caddy_binary() { echo "verify_custom_caddy_binary $1" >>"$LOG"; }
check_caddy_core_version() { echo "check_caddy_core_version $1" >>"$LOG"; }
handoff_add() { echo "handoff_add $*" >>"$LOG"; }
bash() { echo "bash $*" >>"$LOG"; [[ "$FAKE_BUILD_OK" == 1 ]]; }
curl_download() { echo "curl_download $1" >>"$LOG"; [[ "$FAKE_SERVICE_OK" == 1 ]]; }
`

// Caddy's build service has neither the patches in caddymod/patches nor
// AerolVM's own plugin, so install.sh takes a Caddy from it only with
// --allow-unpatched-caddy, and says so loudly. A source install builds the
// checkout's Caddy with the build script instead.
func TestInstallCustomCaddyNeedsTheOptInForTheBuildService(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	src := installShSource(t)
	fn := installShFunction(t, src, "warn_unpatched_caddy", "install_custom_caddy")
	const (
		release = "https://github.com/aerol-ai/microvm/releases/download/v1.0.0/caddy_linux_amd64"
		service = "https://caddyserver.com/api/download?os=linux&arch=amd64"
		built   = "bash scripts/build-caddy.sh build --output /fake-tmp/dir/caddy"
	)
	cases := []struct {
		name                    string
		source, explicit, allow bool
		fetchOK, buildOK        bool
		wantCode                int
		want, never             []string // calls, in order
		wantErr                 string
		warns                   bool
	}{
		{name: "the release's Caddy", fetchOK: true,
			want:  []string{"fetch_with_fallback /fake-tmp/dir/caddy_linux_amd64 aerolvm/v1.0.0/caddy_linux_amd64 " + release, "install -m 0755 /fake-tmp/dir/caddy_linux_amd64 /usr/bin/caddy"},
			never: []string{"curl_download", "bash "}},
		{name: "no release Caddy: the install stops", wantCode: 1,
			want: []string{"fetch_with_fallback"}, never: []string{"curl_download", "install "},
			wantErr: "Cannot install AerolVM's Caddy: the release's Caddy (" + release + ") could not be downloaded from GitHub or the download mirror."},
		{name: "no release Caddy, with the opt-in: the build service, loudly", allow: true,
			want:  []string{"fetch_with_fallback", "curl_download " + service, "check_caddy_core_version /fake-tmp/file", "install -m 0755 /fake-tmp/file /usr/bin/caddy"},
			warns: true},
		{name: "an explicit URL that fails stops even with the opt-in", explicit: true, allow: true, wantCode: 1,
			want: []string{"fetch_with_fallback"}, never: []string{"curl_download"},
			wantErr: "explicit --caddy-binary-url"},
		{name: "a source install builds the checkout's Caddy", source: true, buildOK: true,
			want:  []string{built, "verify_custom_caddy_binary /fake-tmp/dir/caddy", "install -m 0755 /fake-tmp/dir/caddy /usr/bin/caddy"},
			never: []string{"fetch_with_fallback", "curl_download"}},
		{name: "a source install whose build fails stops", source: true, wantCode: 1,
			want: []string{built}, never: []string{"curl_download", "install "},
			wantErr: "Cannot install AerolVM's Caddy: scripts/build-caddy.sh could not build Caddy from this checkout"},
		{name: "a source install whose build fails, with the opt-in", source: true, allow: true,
			want:  []string{built, "curl_download " + service, "install -m 0755 /fake-tmp/file /usr/bin/caddy"},
			warns: true},
		{name: "a source install with an explicit URL takes the URL", source: true, explicit: true, fetchOK: true,
			want:  []string{"fetch_with_fallback", "install -m 0755 /fake-tmp/dir/caddy_linux_amd64 /usr/bin/caddy"},
			never: []string{"bash ", "curl_download"}},
	}
	yes := func(b bool) string {
		if b {
			return "true"
		}
		return "false"
	}
	one := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			empty := filepath.Join(dir, "empty-path")
			if err := os.Mkdir(empty, 0o755); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(dir, "calls.log")
			vars := map[string]string{
				"PATH": empty, "LOG": log, "CADDY_BINARY_URL": release, "CADDY_BINARY_URL_EXPLICIT": yes(tc.explicit),
				"BUILD_FROM_SOURCE": yes(tc.source), "ALLOW_UNPATCHED_CADDY": yes(tc.allow), "CADDY_STORAGE_S3": "false",
				"UPGRADER_HANDOFF": "false", "CADDY_BUILD_URL_BASE": "https://caddyserver.com/api/download",
				"CADDY_L4_MODULE": "l4@v1", "CADDY_DNS_CLOUDFLARE_MODULE": "cf@v1", "CADDY_STORAGE_S3_MODULE": "s3@v1",
				"FAKE_FETCH_OK": one(tc.fetchOK), "FAKE_BUILD_OK": one(tc.buildOK), "FAKE_SERVICE_OK": "1",
			}
			script := "set -euo pipefail\n"
			for k, v := range vars {
				script += k + "='" + v + "'\n"
			}
			script += installCaddyStubs + fn + "\ninstall_custom_caddy cloudflare\n"
			cmd := exec.Command(bashPath, "-c", script)
			var stderr strings.Builder
			cmd.Stderr = &stderr
			code := 0
			if err := cmd.Run(); err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				code = exit.ExitCode()
			}
			raw, _ := os.ReadFile(log)
			t.Logf("calls:\n%s\nstderr:\n%s", raw, stderr.String())
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d", code, tc.wantCode)
			}
			checkCalls(t, strings.Split(strings.TrimSpace(string(raw)), "\n"), tc.want, tc.never)
			if tc.wantErr != "" {
				if !strings.Contains(stderr.String(), tc.wantErr) {
					t.Errorf("stderr lacks %q", tc.wantErr)
				}
				if !strings.Contains(stderr.String(), "pass --allow-unpatched-caddy") && !tc.explicit {
					t.Errorf("the refusal does not name --allow-unpatched-caddy")
				}
			}
			if got := strings.Contains(stderr.String(), "WARNING: installing an UNPATCHED Caddy"); got != tc.warns {
				t.Errorf("warning printed = %v, want %v", got, tc.warns)
			}
		})
	}

	// The warning comes again at the end of the install, below the summary;
	// the flag is for one run (not saved in node.json) and in --help.
	end := strings.LastIndex(src, "\necho \"Health watchdog:")
	if end < 0 || !strings.Contains(src[end:], "\nif [[ -n \"$UNPATCHED_CADDY_REASON\" ]]; then\n\twarn_unpatched_caddy \"$UNPATCHED_CADDY_REASON\"\nfi\n") {
		t.Error("install.sh does not repeat the unpatched-Caddy warning after its summary")
	}
	for _, want := range []string{"\t\t--allow-unpatched-caddy)\n\t\t\tALLOW_UNPATCHED_CADDY=\"true\"\n", "\n  --allow-unpatched-caddy  ", "\nALLOW_UNPATCHED_CADDY=\"false\"\n"} {
		if !strings.Contains(src, want) {
			t.Errorf("install.sh lacks %q", want)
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
