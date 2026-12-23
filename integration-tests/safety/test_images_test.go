// Offline guard for #1793: the live runs never pull a test image from
// Docker Hub.
//
// Why it matters: Docker Hub caps anonymous pulls per IP address. On the
// paid live run for the Firecracker v1.18 releases, a benchmark and a check
// failed half way with `toomanyrequests` and had to be run again. The
// Docker official images are mirrored on ECR Public
// (public.ecr.aws/docker/library/<name>:<tag>, the same digests), which a
// run cannot hit that way. An image that is not an official one comes from
// its own project's registry (quay.io, mirror.gcr.io) instead.
//
// Runs in the normal `go test ./...` / `make test` flow (no build tag).
package safety

import (
	"bufio"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// hubHosts are Docker Hub's own registry names.
const hubHosts = `docker\.io|index\.docker\.io|registry-1\.docker\.io|registry\.hub\.docker\.com`

// hubOfficial are Docker official images (Docker Hub's library/), and
// hubOrgs Docker Hub organisations, that a test could name without a
// registry. A name not listed still fails when it comes after docker:// or
// FROM, or names a Docker Hub host.
const (
	hubOfficial = `alpine|busybox|debian|ubuntu|fedora|centos|rockylinux|almalinux|amazonlinux|oraclelinux|archlinux|` +
		`python|node|golang|rust|ruby|php|perl|openjdk|eclipse-temurin|amazoncorretto|gradle|maven|erlang|elixir|gcc|` +
		`nginx|httpd|caddy|traefik|haproxy|redis|valkey|postgres|mysql|mariadb|mongo|memcached|rabbitmq|` +
		`elasticsearch|registry|docker|hello-world|bash|tomcat|nats|zookeeper|cassandra|influxdb|telegraf`
	hubOrgs = `library|curlimages|jupyter|moby|bitnami|nicolaka|kindest|rancher|hashicorp|grafana|prom|minio|daytonaio|e2bdev`
)

var (
	// hubHostRef is an image on a Docker Hub host, named outright.
	hubHostRef = regexp.MustCompile(`(?:^|[^A-Za-z0-9.-])((?:` + hubHosts + `)/[A-Za-z0-9._/-]+)`)
	// transportRef is a ref after skopeo's docker:// transport.
	transportRef = regexp.MustCompile(`docker://([A-Za-z0-9$][^\s"'` + "`" + `,)\]}]*)`)
	// fromRef is a Dockerfile's base image.
	fromRef = regexp.MustCompile(`(?:^|[\s"'\\n])FROM\s+(?:--platform=\S+\s+)?([A-Za-z0-9$][^\s"'` + "`" + `\\]*)`)
	// bareRef is a listed official image or organisation with a tag or a
	// digest and no registry in front: not after a '/', '.', '@' or ':'
	// (public.ecr.aws/docker/library/alpine:3.20, quay.io/jupyter/...,
	// DNS:node:...), but after a shell default's ":-" (${3:-alpine:3.20}).
	// The tag starts with a digit, or is one of the words
	// official tags use; that tells python:3.12-slim from node:probe-x (an
	// id) and registry:5000 (an address, below).
	bareRef = regexp.MustCompile(`(?:^|[^A-Za-z0-9._/@:-]|:-)((?:(?:` + hubOrgs + `)/[a-z0-9._-]+|(?:` + hubOfficial + `))` +
		`(?::(?:[0-9][A-Za-z0-9._-]*|(?:latest|lts|current|stable|edge|mainline|slim|alpine|bookworm|bullseye|buster|trixie|jammy|noble|focal|jdk|jre|debug)(?:[A-Za-z0-9._-]*))(?:@sha256:[0-9a-f]{64})?|@sha256:[0-9a-f]{64}))` +
		`(?:[^A-Za-z0-9._-]|$)`)
	// portTag is a host:port, not an image tag: registry:5000, node:17003.
	portTag = regexp.MustCompile(`:[0-9]{4,5}$`)
	// hubHost is a registry name that is Docker Hub's.
	hubHost = regexp.MustCompile(`^(?:` + hubHosts + `)$`)
	// hubOfficialName is a listed official image's name alone.
	hubOfficialName = regexp.MustCompile(`^(?:` + hubOfficial + `)$`)
)

// isDockerHub reports whether ref, as written, is pulled from Docker Hub:
// a name with no registry in front (alpine:3.20, moby/buildkit:v0.22.0)
// or a Docker Hub host. A variable ($IMAGE, ${X}) is not judged.
func isDockerHub(ref string) bool {
	ref = strings.TrimPrefix(ref, "docker://")
	if ref == "" || ref == "scratch" || strings.ContainsAny(ref, "${}%<>") {
		return false
	}
	first, _, hasPath := strings.Cut(ref, "/")
	if !hasPath {
		return !portTag.MatchString(ref)
	}
	if hubHost.MatchString(first) {
		return true
	}
	return !strings.ContainsAny(first, ".:") && first != "localhost"
}

// dockerHubRefs lists the Docker Hub images text names.
func dockerHubRefs(text string) []string {
	var refs []string
	for _, m := range hubHostRef.FindAllStringSubmatch(text, -1) {
		refs = append(refs, m[1])
	}
	for _, m := range transportRef.FindAllStringSubmatch(text, -1) {
		if isDockerHub(m[1]) && !hubHostRef.MatchString(m[1]) {
			refs = append(refs, m[1])
		}
	}
	for _, m := range fromRef.FindAllStringSubmatch(text, -1) {
		// SQL has FROM too: a table name has no tag, digest or path.
		if isDockerHub(m[1]) && !hubHostRef.MatchString(m[1]) &&
			(strings.ContainsAny(m[1], ":@/") || hubOfficialName.MatchString(m[1])) {
			refs = append(refs, m[1])
		}
	}
	for _, m := range bareRef.FindAllStringSubmatch(text, -1) {
		if !portTag.MatchString(m[1]) {
			refs = append(refs, m[1])
		}
	}
	slices.Sort(refs)
	return slices.Compact(refs)
}

// hubAllowed are the Docker Hub images a live run names on purpose, by
// file (relative to integration-tests/, or the repo for scripts/) and a
// text its line holds. Each one says why.
var hubAllowed = map[string][]string{
	// The builtin:docker-hub egress profile's own check (UC-198): the
	// sandbox pulls from Docker Hub through it, so it must name Docker Hub.
	"suite/egress_phase2_test.go": {"crane pull alpine:3.20"},
	// Image name parsing: how containerd stores a short Docker Hub ref, to
	// remove it from a node. It names no image.
	"suite/cluster_chaos_support_test.go": {`"docker.io/"`},
	// Use-case titles say which image a check runs in, by its short name.
	// A title is report text; nothing pulls it.
	"suite/harness/usecases.go": {"Title: "},
}

// liveRunFile reports whether the walk reads path: the files a live run
// runs or renders. Docs (.md) describe; the safety tests and the reports
// are not run against a live node.
func liveRunFile(path string) bool {
	base := filepath.Base(path)
	if strings.HasPrefix(base, "Dockerfile") {
		return true
	}
	switch filepath.Ext(path) {
	case ".go", ".sh", ".py", ".mjs", ".js", ".ts", ".yaml", ".yml", ".tf", ".tfvars", ".tftpl", ".json", ".toml", ".env":
		return true
	}
	return false
}

// hubRefsIn lists every Docker Hub image the live-run files under root
// name, as file:line: ref, with file relative to rel. Go files are read by
// their strings only and other files skip their comment lines, so prose
// about Docker Hub is not counted.
func hubRefsIn(rel, root string, skipDirs ...string) ([]string, error) {
	var bad []string
	// report checks text; an allow entry is matched against the whole
	// source line it sits on (a Go string's line holds more than the string).
	report := func(path string, line int, text, sourceLine string) {
		name, _ := filepath.Rel(rel, path)
		name = filepath.ToSlash(name)
		for _, ref := range dockerHubRefs(text) {
			allowed := false
			for _, ok := range hubAllowed[name] {
				allowed = allowed || strings.Contains(sourceLine, ok)
			}
			if !allowed {
				bad = append(bad, name+":"+strconv.Itoa(line)+": "+ref)
			}
		}
	}
	skip := map[string]bool{"reports": true, "node_modules": true}
	for _, d := range skipDirs {
		skip[d] = true
	}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (skip[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !liveRunFile(path) {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.HasSuffix(path, ".go") {
			lines := strings.Split(string(src), "\n")
			fset := token.NewFileSet()
			var s scanner.Scanner
			s.Init(fset.AddFile(path, -1, len(src)), src, nil, 0) // mode 0 skips comments
			for {
				pos, tok, lit := s.Scan()
				if tok == token.EOF {
					return nil
				}
				if tok == token.STRING {
					n := fset.Position(pos).Line
					report(path, n, lit, lines[n-1])
				}
			}
		}
		sc := bufio.NewScanner(strings.NewReader(string(src)))
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for n := 1; sc.Scan(); n++ {
			code := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(code, "#") || strings.HasPrefix(code, "//") {
				continue
			}
			report(path, n, sc.Text(), sc.Text())
		}
		return sc.Err()
	})
	return bad, err
}

// TestLiveRunsPullNoDockerHubImage keeps every image a live run pulls off
// Docker Hub: the suite, the k8s kits, the scenarios, the gates, and the
// script the kind kits build sandboxd with.
func TestLiveRunsPullNoDockerHubImage(t *testing.T) {
	root := integrationDir(t)
	bad, err := hubRefsIn(root, root, "safety")
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "..")
	for _, script := range []string{"scripts/k8s-dev.sh"} {
		more, err := hubRefsIn(repo, filepath.Join(repo, script))
		if err != nil {
			t.Fatal(err)
		}
		bad = append(bad, more...)
	}
	if len(bad) > 0 {
		t.Fatalf("Docker Hub images in live-run files (Docker Hub limits anonymous pulls; use the ECR Public mirror, public.ecr.aws/docker/library/<name>:<tag>, or the image's own registry):\n  %s",
			strings.Join(bad, "\n  "))
	}
}

// TestLiveRunsShareOneTestImage: the suite's image (harness.DefaultImage),
// the scripts' (AEROL_TEST_IMAGE), the one each scenario pins its
// containerd pool to, and the one run.sh's overlay pins a pool that is on
// to are one image, off Docker Hub. A warm pool waits with one exact name:
// a create from another name misses it, and the pool's own pull goes where
// its name points. The M2 kit's parked pool and its checks share one too.
func TestLiveRunsShareOneTestImage(t *testing.T) {
	root := integrationDir(t)
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	goImage := regexp.MustCompile(`(?m)^const DefaultImage = "([^"]+)"$`).FindStringSubmatch(read("suite/harness/client.go"))
	shImage := regexp.MustCompile(`(?m)^AEROL_TEST_IMAGE=(\S+)$`).FindStringSubmatch(read("lib/common.sh"))
	if goImage == nil || shImage == nil {
		t.Fatalf("cannot find harness.DefaultImage (%v) or lib/common.sh AEROL_TEST_IMAGE (%v); update this test", goImage, shImage)
	}
	image := goImage[1]
	if shImage[1] != image {
		t.Errorf("lib/common.sh AEROL_TEST_IMAGE = %s, harness.DefaultImage = %s; they must be one image", shImage[1], image)
	}
	if !strings.HasPrefix(image, "public.ecr.aws/") {
		t.Errorf("the test image %s is not on ECR Public", image)
	}

	scenarios, err := filepath.Glob(filepath.Join(root, "scenarios", "*.tfvars"))
	if err != nil {
		t.Fatal(err)
	}
	pinned := 0
	for _, f := range scenarios {
		rel, _ := filepath.Rel(root, f)
		for _, m := range regexp.MustCompile(`SB_CONTAINERD_POOL_IMAGES=([^'"\s]+)`).FindAllStringSubmatch(read(rel), -1) {
			pinned++
			if m[1] != image {
				t.Errorf("%s pins the containerd pool to %s, want the suite's %s", rel, m[1], image)
			}
		}
	}
	if pinned == 0 {
		t.Fatal("no scenario names SB_CONTAINERD_POOL_IMAGES any more; update this test")
	}

	checks := regexp.MustCompile(`(?m)^IMAGE = "([^"]+)"$`).FindStringSubmatch(read("k8s/m2/spb_sandboxd.py"))
	parked := regexp.MustCompile(`parked='\[\{"image":"([^"]+)"`).FindStringSubmatch(read("k8s/m2/spb-sandboxd.sh"))
	if checks == nil || parked == nil {
		t.Fatalf("cannot find the M2 kit's IMAGE (%v) or parked pool (%v); update this test", checks, parked)
	}
	if checks[1] != parked[1] || isDockerHub(checks[1]) {
		t.Errorf("M2 kit: checks create %s, the parked pool waits with %s; want one image, off Docker Hub", checks[1], parked[1])
	}

	shipped := readRepoFile(t, "config", "cluster.yml")
	on := runOverlay(t, shipped, runOverlayVars+" caps_docker_pool=true caps_containerd_pool=true")
	off := runOverlay(t, shipped, runOverlayVars)
	for _, engine := range []string{"docker", "containerd"} {
		images := func(got map[string]any) []any {
			t.Helper()
			l, _ := got[engine].(map[string]any)["pool"].(map[string]any)["images"].([]any)
			return l
		}
		if got := images(on); len(got) != 1 || got[0] != image {
			t.Errorf("run.sh: the %s pool, on, waits with %v; want [%s]", engine, got, image)
		}
		if got := images(off); len(got) != 0 {
			t.Errorf("run.sh: the %s pool, off, got images %v; want the config's own (none), so the nodes' user data stays the same", engine, got)
		}
	}
}

// Every way a live-run file can name a Docker Hub image is caught, in a Go
// string and in a script line; a mirror, another registry, a variable, an
// id that looks like name:tag, a host:port and a comment pass.
func TestDockerHubGuardCatchesEveryForm(t *testing.T) {
	check := func(t *testing.T, line string) (sh, goStr []string) {
		t.Helper()
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "kit.sh"), []byte("#!/usr/bin/env bash\n"+line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var err error
		if sh, err = hubRefsIn(root, root); err != nil {
			t.Fatal(err)
		}
		goRoot := t.TempDir()
		if err := os.WriteFile(filepath.Join(goRoot, "case_test.go"), []byte("package suite\n\nvar planted = "+strconv.Quote(line)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if goStr, err = hubRefsIn(goRoot, goRoot); err != nil {
			t.Fatal(err)
		}
		return sh, goStr
	}
	for _, line := range []string{
		`alpine:3.20`,
		`{"image":"alpine:3.20","runtime":"gvisor"}`,
		`docker://alpine:3.20`,
		`docker://library/alpine:3.20`,
		`docker run --rm python:3.12-slim true`,
		`kc run t --image=nginx:1.27-alpine`,
		`image: busybox:1.36.1`,
		`FROM golang:1.26 AS build`,
		`FROM alpine`,
		`FROM someorg/tool:1`,
		`docker.io/library/alpine:3.20`,
		`docker.io/moby/buildkit:v0.22.0`,
		`index.docker.io/library/redis:7`,
		`registry-1.docker.io/library/registry:2`,
		`library/alpine:3.20`,
		`curlimages/curl:8.11.1`,
		`jupyter/minimal-notebook:latest`,
		`debian:trixie-slim@sha256:` + strings.Repeat("a", 64),
		`alpine@sha256:` + strings.Repeat("b", 64),
		`node:22-slim`,
		`eclipse-temurin:21-jdk`,
		`python:latest`,
		`IMAGES=(python:3.12-slim node:22-alpine)`,
		`image="${3:-alpine:3.20}"`,
		`go_image="${AEROL_K8S_GO_IMAGE:-golang:1.26}"`,
		`SB_CONTAINERD_POOL_IMAGES=alpine:3.20`,
	} {
		t.Run("caught "+line, func(t *testing.T) {
			sh, goStr := check(t, line)
			if len(sh) == 0 || len(goStr) == 0 {
				t.Fatalf("not caught: script %v, Go string %v", sh, goStr)
			}
		})
	}
	for _, line := range []string{
		`public.ecr.aws/docker/library/alpine:3.20`,
		`docker://public.ecr.aws/docker/library/python:3.12-alpine`,
		`FROM public.ecr.aws/docker/library/golang:1.26`,
		`public.ecr.aws/docker/library/debian@sha256:` + strings.Repeat("a", 64),
		`public.ecr.aws/amazonlinux/amazonlinux:2023`,
		`quay.io/jupyter/minimal-notebook:latest`,
		`quay.io/curl/curl:8.11.1`,
		`mirror.gcr.io/moby/buildkit:v0.22.0`,
		`ghcr.io/aerol-ai/aerolvm:v0.7.13`,
		`gcr.io/go-containerregistry/crane:debug`,
		`localhost:5000/alpine:3.20`,
		`docker://localhost:5000/x:1`,
		`image="${3:-public.ecr.aws/docker/library/alpine:3.20}"`,
		`docker://$IMAGE`,
		`docker://${IMAGE}`,
		`FROM ${BASE}`,
		`FROM scratch`,
		`SELECT count(*) FROM sandboxes WHERE state='running';`,
		`SELECT name FROM pragma_table_info('sandbox_snapshots');`,
		`registry:5000`,
		`node:17003`,
		`uris: ["node:probe-no-role"]`,
		`DNS:node:aerolvm-itest-1-node1`,
		`ALPINE="${ALPINE:-3.20}"`,
		`wasm_ref="python"`,
		`"image": "alpine"`,
		`# a comment about alpine:3.20 on Docker Hub`,
	} {
		t.Run("passes "+line, func(t *testing.T) {
			sh, goStr := check(t, line)
			if strings.HasPrefix(line, "#") {
				goStr = nil // a Go string is not a comment
			}
			if len(sh) != 0 || len(goStr) != 0 {
				t.Fatalf("flagged: script %v, Go string %v", sh, goStr)
			}
		})
	}
	// An allowed line passes only in its own file.
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "suite"), 0o755); err != nil {
		t.Fatal(err)
	}
	line := "package suite\n\nfunc f() { run(\"gcr.io/go-containerregistry/crane:debug\", \"crane pull alpine:3.20 /tmp/alpine.tar\") }\n"
	for _, name := range []string{"egress_phase2_test.go", "other_test.go"} {
		if err := os.WriteFile(filepath.Join(root, "suite", name), []byte(line), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bad, err := hubRefsIn(root, root)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"suite/other_test.go:3: alpine:3.20"}; !slices.Equal(bad, want) {
		t.Fatalf("the allowed line: %v, want %v", bad, want)
	}
}
