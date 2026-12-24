//go:build e2e

// Package caddyfx is the test-side helper that builds the release Caddy
// (it carries the certmagic-s3 storage plugin, required to exercise the
// shared-storage cert reuse guarantee) and renders the boot JSON the e2e
// test feeds to it.
//
// We build it lazily into $TMPDIR and reuse the binary across runs: the
// first invocation pays the build cost, every later one reuses it.
package caddyfx

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"text/template"
)

// caddyVersion is the Caddy core the fixture builds: the one scripts/install.sh
// pins for custom builds (CADDY_BUILD_VERSION), so the e2e tests run the
// Caddy a release ships. It names the cached binary; the build itself reads
// the pin. integration-tests/safety/caddy_version_test.go keeps the two in
// step.
const caddyVersion = "v2.11.8-0.20261106223313-31f9f0cb9949"

//go:embed config.json.tmpl
var configTmpl string

// Config is the template input for the embedded Caddy JSON.
type Config struct {
	S3Endpoint   string // e.g. "localstack:4566"
	S3Bucket     string
	AKID, Secret string
	UpstreamAddr string // e.g. "127.0.0.1:8080" — the in-test backend
}

// Render expands the embedded template with cfg. Returned bytes are the JSON
// body to load via POST /load on Caddy's admin API.
func Render(t testing.TB, cfg Config) []byte {
	t.Helper()
	tmpl, err := template.New("caddy").Parse(configTmpl)
	if err != nil {
		t.Fatalf("caddyfx: parse template: %v", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, cfg); err != nil {
		t.Fatalf("caddyfx: execute template: %v", err)
	}
	return buf.Bytes()
}

// Build returns a path to a Linux release Caddy (scripts/build-caddy.sh:
// install.sh's pins, certmagic-s3 among them, and caddymod/patches), for
// HostMount: it always runs inside a Linux container, so it is built for
// linux whatever the host is, on the host's CPU (Docker on a Mac runs a Linux
// VM of the same architecture). The binary is cached in
// $TMPDIR/aerolvm-e2e-caddy-<version>-<patches>-linux-<arch>/caddy and only
// rebuilt on absence; the version and the patch manifest's hash in the path
// mean a bump or a patch change never reuses an old build. On any toolchain /
// network failure the test is skipped — this is an operator-runnable path,
// not a CI gate.
func Build(t testing.TB) string {
	t.Helper()
	root := repoRoot(t)
	manifest, err := os.ReadFile(filepath.Join(root, "caddymod", "patches", "manifest.txt"))
	if err != nil {
		t.Fatalf("caddyfx: %v", err)
	}
	sum := sha256.Sum256(manifest)
	cacheDir := filepath.Join(os.TempDir(), "aerolvm-e2e-caddy-"+caddyVersion+"-"+hex.EncodeToString(sum[:6])+"-linux-"+runtime.GOARCH)
	binPath := filepath.Join(cacheDir, "caddy")
	if _, err := os.Stat(binPath); err == nil {
		return binPath
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatalf("caddyfx: mkdir cache: %v", err)
	}
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "build-caddy.sh"), "build", "--output", binPath)
	cmd.Env = append(hostEnv(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("caddyfx: scripts/build-caddy.sh failed (%v); needs Go toolchain + network\n%s", err, out)
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Skipf("caddyfx: scripts/build-caddy.sh produced no binary at %s: %v\n%s", binPath, err, out)
	}
	return binPath
}

// repoRoot is the checkout this file is in.
func repoRoot(t testing.TB) string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caddyfx: cannot find its own source file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..")
}

// hostEnv is this process's environment without GOOS and GOARCH, so a
// caller's cross-compile settings cannot override the target set above.
func hostEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GOOS=") || strings.HasPrefix(kv, "GOARCH=") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// HostMount returns a docker bind spec (`hostPath:containerPath:ro`) that
// mounts the built Caddy binary into a busybox/alpine container at /usr/bin/caddy.
// The container's CMD is set to `/usr/bin/caddy run --resume`.
func HostMount(binPath string) string {
	return fmt.Sprintf("%s:/usr/bin/caddy:ro", binPath)
}
