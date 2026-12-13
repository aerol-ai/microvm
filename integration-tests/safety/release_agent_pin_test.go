package safety

import (
	"os"
	"path/filepath"
	"regexp"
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
		"needs: [test, safety, build]\n",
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

	// Each check stops the release: it ends in exit 1, and no step of the
	// cli job (nor the release job's own check) may carry on after one.
	pin := releaseStep(cli, "Pin the release's toolboxd in the CLI")
	check := releaseStep(cli, "Check every build carries the toolboxd pin")
	// Under jobs: the workflow's trigger is "on: release:" too.
	release := job(wf[strings.Index(wf, "\njobs:\n"):], "release")
	last := releaseStep(release, "Refuse a CLI that pins another toolboxd")
	// Every error line is followed by exit 1: one each in the pin and the
	// cli job's check, three in the release job's (no toolboxd, a CLI
	// without the pin, no CLI at all).
	for _, s := range []struct {
		name, step string
		exits      int
	}{{"the pin", pin, 1}, {"the cli job's check", check, 1}, {"the release job's check", last, 3}} {
		if s.step == "" {
			t.Fatalf("release.yml has no step for %s", s.name)
		}
		errs := regexp.MustCompile(`(?m)^\s*echo "::error::[^\n]*\n\s*exit 1$`).FindAllString(s.step, -1)
		if len(errs) != s.exits || strings.Count(s.step, "::error::") != s.exits {
			t.Errorf("%s has %d errors followed by exit 1 (of %d errors), want %d:\n%s", s.name, len(errs), strings.Count(s.step, "::error::"), s.exits, s.step)
		}
	}
	if strings.Contains(cli, "continue-on-error") || strings.Contains(last, "continue-on-error") {
		t.Error("a step of the pin carries on after a failure (continue-on-error)")
	}
	// The release job publishes only CLIs that pin the toolboxd it
	// publishes: checked after its own download, before anything is
	// packaged, summed or published.
	for _, want := range []string{
		`sum="$(sha256sum dist/toolboxd_linux_amd64 | cut -d' ' -f1)"`,
		`for f in dist/aerolvm_*; do`,
		`if ! grep -qaF "sha256:$sum" "$f"; then`,
		`if [[ "$n" -eq 0 ]]; then`,
	} {
		if !strings.Contains(last, want) {
			t.Errorf("the release job's check lacks %q", want)
		}
	}
	order := []string{"- name: Download all build artifacts", "- name: Refuse a CLI that pins another toolboxd",
		"- name: Package aerolvm for Krew and Homebrew", "- name: Generate checksums", "- name: Publish GitHub release assets"}
	at = 0
	for _, s := range order {
		i := strings.Index(release[at:], s)
		if i < 0 {
			t.Fatalf("the release job lacks %q, or has it out of order (download, check, package, sum, publish)", s)
		}
		at += i + len(s)
	}
}

// releaseStep is one step of a job: from its "- name: <name>" line to the
// next step's, or "" when the job has none by that name.
func releaseStep(job, name string) string {
	start := strings.Index(job, "      - name: "+name+"\n")
	if start < 0 {
		return ""
	}
	rest := job[start:]
	if next := strings.Index(rest[1:], "\n      - name: "); next >= 0 {
		return rest[:next+2]
	}
	return rest
}
