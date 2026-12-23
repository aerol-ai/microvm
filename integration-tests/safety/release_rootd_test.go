package safety

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The root helper on VMs (plans/security-gaps-m1-m4.md M1 PR 10): every
// release builds aerolvm-rootd for the Linux platforms install.sh
// --privilege-mode split installs on, and signs it in a job of its own
// that alone reads the private key, from the `release` environment. The
// signing step is skipped, not failed, when the secret is absent (a fork,
// or before the owner sets it up), and the signature is checked against
// the public keys in this tree before the release ships it.
func TestReleaseWorkflowSignsTheRootHelper(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	for _, want := range []string{
		"-o dist/aerolvm-rootd_${{ matrix.suffix }} ./cmd/aerolvm-rootd",
		"  sign-rootd:\n",
		"    environment: release\n",
		"      HAVE_ROOTD_SIGNING_KEY: ${{ secrets.AEROLVM_ROOTD_SIGNING_KEY != '' }}\n",
		"        if: env.HAVE_ROOTD_SIGNING_KEY == 'true'\n",
		`"$RUNNER_TEMP/aerolvm-rootd-sign" -check-version "$VERSION" dist/aerolvm-rootd_linux_amd64 dist/aerolvm-rootd_linux_arm64`,
		`"$RUNNER_TEMP/aerolvm-rootd-sign" -key "$key" -version "$VERSION" -no-exec dist/aerolvm-rootd_linux_amd64 dist/aerolvm-rootd_linux_arm64`,
		`"$RUNNER_TEMP/aerolvm-rootd-sign" -verify internal/rootswap/release-keys.pub dist/aerolvm-rootd_linux_amd64 dist/aerolvm-rootd_linux_arm64`,
		"name: dist-rootd-signatures",
		"needs: [hold-latest, build, cli, sign-rootd, guest-kernel]",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("release.yml lacks %q", want)
		}
	}
	// The key's value reaches one step's environment alone (the job's
	// environment only says whether it is set), that step runs no built
	// binary, the version is checked before it, and the key file is
	// removed whatever happens.
	value := "ROOTD_SIGNING_KEY: ${{ secrets.AEROLVM_ROOTD_SIGNING_KEY }}"
	if n := strings.Count(wf, value); n != 1 || !strings.Contains(wf, "        env:\n          "+value+"\n") {
		t.Errorf("the signing key's value appears %d times, or not as one step's env", n)
	}
	// sign-release reads the same key, under the same rules
	// (TestReleaseWorkflowSignsChecksumsAndImages); no other job names it.
	const secret = "secrets.AEROLVM_ROOTD_SIGNING_KEY"
	if n, inRootd, inRelease := strings.Count(wf, secret), strings.Count(job(wf, "sign-rootd"), secret), strings.Count(job(wf, "sign-release"), secret); n != 4 || inRootd != 2 || inRelease != 2 {
		t.Errorf("release.yml names the signing key %d times (sign-rootd %d, sign-release %d); want twice in each of those jobs and nowhere else", n, inRootd, inRelease)
	}
	sign := regexp.MustCompile(`(?s)- name: Sign aerolvm-rootd\n.*?\n\n`).FindString(wf)
	if sign == "" || !strings.Contains(sign, "-no-exec") || strings.Contains(sign, "go run") || strings.Contains(sign, "go build") {
		t.Errorf("the signing step must run only the signer, with -no-exec:\n%s", sign)
	}
	signAt := strings.Index(wf, "- name: Sign aerolvm-rootd")
	cleanup := strings.Index(wf, "- name: Remove the signing key file\n        if: always()\n")
	if signAt < 0 || cleanup < 0 || cleanup < signAt {
		t.Errorf("want an always() key removal (%d) after the signing step (%d)", cleanup, signAt)
	}
	// The helper runs (its --version) only in check-rootd, a job with no
	// environment and no secret, on a runner of its own. sign-rootd waits
	// for it, runs no helper, and builds the signer with no restored cache.
	checkJob := job(wf, "check-rootd")
	signJob := job(wf, "sign-rootd")
	if !strings.Contains(checkJob, "-check-version") || strings.Contains(checkJob, "environment:") || strings.Contains(checkJob, "secrets.") {
		t.Errorf("check-rootd must run -check-version with no environment and no secret:\n%s", checkJob)
	}
	// A downloaded artifact loses its execute bit (v0.7.8's first runs:
	// "fork/exec dist/aerolvm-rootd_linux_amd64: permission denied"), so the
	// job must make the helper it runs executable first.
	chmodAt := strings.Index(checkJob, "chmod 0755 dist/aerolvm-rootd_linux_amd64")
	runAt := strings.Index(checkJob, "-check-version")
	if chmodAt < 0 || runAt < 0 || chmodAt > runAt {
		t.Errorf("check-rootd must chmod 0755 dist/aerolvm-rootd_linux_amd64 (%d) before it runs -check-version (%d)", chmodAt, runAt)
	}
	for _, bad := range []string{"-check-version", "--version", "cache: true"} {
		if strings.Contains(signJob, bad) {
			t.Errorf("sign-rootd has %q: it must run no helper and restore no cache", bad)
		}
	}
	for _, want := range []string{"needs: [build, check-rootd]\n", "cache: false\n"} {
		if !strings.Contains(signJob, want) {
			t.Errorf("sign-rootd lacks %q", want)
		}
	}
	// The helper is built for the platforms the release signs.
	build := regexp.MustCompile(`(?s)- name: Build aerolvm-rootd \(Linux amd64 and arm64\)\n\s+if: (matrix\.goos == 'linux' && \(matrix\.goarch == 'amd64' \|\| matrix\.goarch == 'arm64'\))`)
	if !build.MatchString(wf) {
		t.Error("release.yml no longer builds aerolvm-rootd for exactly linux amd64 and arm64, the builds sign-rootd signs")
	}
	// The release downloads every dist-* artifact, signatures included.
	if !strings.Contains(wf, "pattern: dist-*") {
		t.Error("the publish job no longer downloads dist-*, so the signatures would not ship")
	}

	// install.sh looks for the helper and its signed manifest beside
	// sandboxd, under the names the release gives them.
	script, err := os.ReadFile(filepath.Join(root, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`ROOTD_URL="${ROOTD_URL:-${SANDBOXD_URL%/*}/aerolvm-rootd_${platform}}"`,
		`rootd_assets+=("${rootd_assets[0]}.manifest" "${rootd_assets[0]}.sig")`,
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("install.sh lacks %q", want)
		}
	}
}

// Split is the default for a new node from 0.7.9 (T4), and a Terraform
// cluster that names split passes --privilege-mode split, which skips
// install.sh's fall-back to single when a release has no signature. So a
// release of aerol-ai/microvm itself must not ship an unsigned helper:
// sign-rootd fails there, before anything else, when the signing key is
// not set. A fork has no key of AerolVM's and keeps the warning; its
// chart's default falls back to single (TestReleaseChartKeepsSingleForAnUnsignedHelper).
func TestReleaseRefusesAnUnsignedHelperUpstream(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	repo := strings.TrimPrefix(strings.Fields(string(mod))[1], "github.com/")
	if repo != "aerol-ai/microvm" {
		t.Fatalf("go.mod names %q; the upstream check below names aerol-ai/microvm", repo)
	}
	sign := job(string(raw), "sign-rootd")
	refuse := regexp.MustCompile(`(?s)      - name: Refuse an unsigned root helper upstream\n        if: env\.HAVE_ROOTD_SIGNING_KEY != 'true' && github\.repository == '` + repo + `'\n        run: \|\n(.*?)\n\n`).FindStringSubmatchIndex(sign)
	if refuse == nil {
		t.Fatalf("sign-rootd has no step that refuses a missing signing key on %s:\n%s", repo, sign)
	}
	if body := sign[refuse[2]:refuse[3]]; !strings.Contains(body, "::error::") || !strings.Contains(body, "exit 1") {
		t.Errorf("the refusal must print an error and exit 1:\n%s", body)
	}
	// First after the tag check: nothing is built for a release that stops.
	tag, build := strings.Index(sign, "- name: Reject a release tag that is not a version"), strings.Index(sign, "- name: Check out repository")
	if tag < 0 || build < 0 || refuse[0] < tag || refuse[0] > build {
		t.Errorf("the refusal (at %d) must come after the tag check (%d) and before the checkout (%d)", refuse[0], tag, build)
	}
	if !strings.Contains(sign, "      - name: Say the root helper is unsigned\n        if: env.HAVE_ROOTD_SIGNING_KEY != 'true' && github.repository != '"+repo+"'\n") {
		t.Error("the unsigned-helper warning must be for forks alone")
	}
}

// job returns one job of a workflow: from its "  <name>:" line to the next
// job's.
func job(wf, name string) string {
	start := strings.Index(wf, "\n  "+name+":\n")
	if start < 0 {
		return ""
	}
	rest := wf[start+1:]
	if next := regexp.MustCompile(`\n  [a-z0-9-]+:\n`).FindStringIndex(rest[1:]); next != nil {
		return rest[:next[0]+1]
	}
	return rest
}
