package safety

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The release's CLI pins its own release's toolboxd for linux/amd64 (owner
// decision D4): `aerolvm k8s verify --sealed-probe` then checks the agent
// a confidential guest runs itself. The cli job must wait for build (which
// makes that toolboxd), take its SHA-256 from build's own artifact (the
// same file the aerolvm image and install.sh ship), set it with -X on the
// variable the CLI declares, and check every binary carries it: -X with a
// name that does not exist changes nothing and says nothing.
func TestReleaseCLIPinsTheReleaseAgent(t *testing.T) {
	root := repoRoot(t)
	read := func(parts ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{root}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	wf := read(".github", "workflows", "release.yml")
	cli := job(wf, "cli")
	if cli == "" {
		t.Fatal("release.yml has no cli job")
	}
	steps := []string{
		"needs: [test, build]\n",
		"name: dist-linux_amd64\n",
		`sha256sum "$RUNNER_TEMP/agent/toolboxd_linux_amd64"`,
		`echo "LDFLAGS=$LDFLAGS -X main.k8sReleaseAgentSHA256=sha256:$sum" >> "$GITHUB_ENV"`,
		`go build -trimpath -ldflags "$LDFLAGS" -o "dist/aerolvm_${goos}_${goarch}${ext}" ./cmd/aerolvm`,
		`grep -qaF "sha256:$AGENT_SHA256" "$f"`,
	}
	at := 0
	for _, s := range steps {
		i := strings.Index(cli[at:], s)
		if i < 0 {
			t.Fatalf("release.yml's cli job lacks %q, or has it out of order (pin, build, check)", s)
		}
		at += i + len(s)
	}
	// The pin's source: build makes toolboxd_linux_amd64 and uploads it as
	// dist-linux_amd64; the aerolvm image installs it as it is.
	build := job(wf, "build")
	for _, want := range []string{
		"suffix: linux_amd64\n",
		"-o dist/toolboxd_${{ matrix.suffix }} ./cmd/toolboxd",
		"name: dist-${{ matrix.suffix }}\n",
	} {
		if !strings.Contains(build, want) {
			t.Errorf("release.yml's build job lacks %q", want)
		}
	}
	if script := read("scripts", "build-images.sh"); !strings.Contains(script, `bins="sandboxd toolboxd aerolvm-supervisor"`) ||
		!strings.Contains(script, `install -m 0755 "$src" "$ctx/$arch/$bin"`) {
		t.Error("build-images.sh no longer installs the build's toolboxd as it is")
	}
	// The variable -X sets, in package main.
	if src := read("cmd", "aerolvm", "k8s_sealedprobe.go"); !strings.Contains(src, "\nvar k8sReleaseAgentSHA256 = \"\"\n") || !strings.HasPrefix(src, "package main\n") {
		t.Error("cmd/aerolvm declares no var k8sReleaseAgentSHA256 in package main: the release's -X would set nothing")
	}
	// The release still waits for the CLI.
	if !strings.Contains(wf, "\n    needs: [hold-latest, build, cli, sign-rootd, guest-kernel]\n") {
		t.Error("the release job no longer waits for build, cli, sign-rootd and guest-kernel")
	}
}
