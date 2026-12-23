package safety

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The release publishes the Helm chart to oci://ghcr.io/aerol-ai/charts/aerolvm
// (release.yml, job "chart"), and the Kubernetes guide tells readers to
// install from there. These keep the two in step, and keep the job's
// guarantees: it runs after the images (a chart naming unpushed images
// installs pods stuck pulling), it stamps appVersion from the release tag (so
// the published chart runs its own release's images even when Chart.yaml
// lags, as v0.7.2 and v0.7.3 did), and it signs and attests the chart.

func TestReleaseWorkflowPublishesHelmChart(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf workflowFile
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	job, ok := wf.Jobs["chart"]
	if !ok {
		t.Fatal("release.yml has no chart job")
	}
	// The images, sign-rootd's word on whether the helper is signed
	// (TestReleaseChartKeepsSingleForAnUnsignedHelper), and the release
	// key's signatures, which the operator it installs checks first
	// (TestReleaseMarksLatestAfterTheSignatures).
	if needs, ok := job.Needs.([]any); !ok || len(needs) != 3 || needs[0] != "images" || needs[1] != "sign-rootd" || needs[2] != "attach-release-signatures" {
		t.Errorf("the chart job needs %v; it must wait for the images, sign-rootd and attach-release-signatures jobs", job.Needs)
	}
	for _, perm := range []string{"packages", "id-token", "attestations"} {
		if job.Permissions[perm] != "write" {
			t.Errorf("the chart job's %s permission is %q, want write", perm, job.Permissions[perm])
		}
	}
	if job.Env["CHART_REPO"] != "ghcr.io/aerol-ai/charts" {
		t.Errorf("the chart job publishes to %q, want ghcr.io/aerol-ai/charts", job.Env["CHART_REPO"])
	}

	var runs strings.Builder
	attested := false
	// cosign and the attest step push to ghcr.io with Docker's credentials,
	// never Helm's: v0.7.4's chart job logged in only with helm registry
	// login, so its signature upload was refused. A Docker login to ghcr.io
	// must come before the first step that signs or attests.
	dockerLogin, firstSigner := -1, -1
	for i, s := range job.Steps {
		runs.WriteString(s.Run + "\n")
		if strings.HasPrefix(s.Uses, "actions/attest-build-provenance@") && s.With["subject-name"] == "ghcr.io/aerol-ai/charts/aerolvm" {
			attested = true
		}
		if strings.HasPrefix(s.Uses, "docker/login-action@") && s.With["registry"] == "ghcr.io" && dockerLogin < 0 {
			dockerLogin = i
		}
		if (strings.Contains(s.Run, "cosign sign") || strings.HasPrefix(s.Uses, "actions/attest-build-provenance@")) && firstSigner < 0 {
			firstSigner = i
		}
	}
	if dockerLogin < 0 || (firstSigner >= 0 && dockerLogin > firstSigner) {
		t.Error("the chart job must log in to ghcr.io with docker/login-action before it signs or attests: cosign does not read helm registry login's credentials")
	}
	for _, want := range []string{
		`helm package charts/aerolvm --version "$chart_version" --app-version "$VERSION"`,
		`helm push "chart-dist/aerolvm-$chart_version.tgz" "oci://$CHART_REPO"`,
		`cosign sign --yes "$CHART_REPO/aerolvm@$CHART_DIGEST"`,
	} {
		if !strings.Contains(runs.String(), want) {
			t.Errorf("the chart job does not run %q", want)
		}
	}
	if !attested {
		t.Error("the chart job does not attest ghcr.io/aerol-ai/charts/aerolvm")
	}

	// The same Helm the chart's CI checks run (test.yml), so the release
	// never packages with a Helm the chart was not tested with.
	ci, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "test.yml"))
	if err != nil {
		t.Fatal(err)
	}
	pin := regexp.MustCompile(`https://get\.helm\.sh/helm-(v[0-9.]+)-linux-amd64\.tar\.gz\n\s*echo "([0-9a-f]{64})  helm\.tgz"`)
	rel, test := pin.FindStringSubmatch(runs.String()), pin.FindStringSubmatch(string(ci))
	switch {
	case rel == nil:
		t.Error("the chart job does not install a checksum-pinned Helm")
	case test == nil:
		t.Error("test.yml no longer installs a checksum-pinned Helm")
	case rel[1] != test[1] || rel[2] != test[2]:
		t.Errorf("release.yml packages with Helm %s (%s), test.yml checks the chart with %s (%s)", rel[1], rel[2], test[1], test[2])
	}

	// The guide's chart reference is the one the job publishes.
	guide, err := os.ReadFile(filepath.Join(root, "docs", "src", "content", "docs", "kubernetes", "index.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(guide), "oci://ghcr.io/aerol-ai/charts/aerolvm") {
		t.Error("the Kubernetes guide does not name oci://ghcr.io/aerol-ai/charts/aerolvm, where release.yml publishes the chart")
	}
}

// The chart's default, privilegeMode auto, makes a new install split (T4,
// plans/security-gaps-m1-m4.md), and a split worker runs only a root
// helper a release key signed. A release whose helper is unsigned (a
// fork's, with no key of AerolVM's; TestReleaseRefusesAnUnsignedHelperUpstream
// stops AerolVM's own) publishes its chart with single as the default,
// so a default install still starts. sign-rootd
// says which, after its signatures checked out; the chart job edits
// values.yaml before it packages, and the edit must match the line the
// chart ships.
func TestReleaseChartKeepsSingleForAnUnsignedHelper(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	sign := job(wf, "sign-rootd")
	if !strings.Contains(sign, "    outputs:\n      signed: ${{ steps.signed.outputs.signed }}\n") {
		t.Error("sign-rootd does not output signed from its step signed")
	}
	say := regexp.MustCompile(`(?s)- name: Say whether the root helper is signed\n\s+id: signed\n\s+run: echo "signed=\$HAVE_ROOTD_SIGNING_KEY" >> "\$GITHUB_OUTPUT"\n`).FindStringIndex(sign)
	upload := strings.Index(sign, "- name: Upload the signatures")
	check := strings.Index(sign, "- name: Check the signatures")
	if say == nil || upload < 0 || check < 0 || say[0] < upload || say[0] < check {
		t.Error("sign-rootd must say whether the helper is signed in its last step, after the signatures are checked and uploaded")
	}

	var wfy workflowFile
	if err := yaml.Unmarshal(raw, &wfy); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	keep, pack := -1, -1
	var keepStep workflowStep
	for i, s := range wfy.Jobs["chart"].Steps {
		switch {
		case s.Name == "Keep single the default when the root helper is unsigned":
			keep, keepStep = i, s
		case strings.Contains(s.Run, "helm package charts/aerolvm"):
			pack = i
		}
	}
	if keep < 0 || pack < 0 || keep > pack {
		t.Fatalf("the chart job must keep single the default (step %d) before it packages (step %d)", keep, pack)
	}
	keepIf := regexp.MustCompile(`(?m)^      - name: Keep single the default when the root helper is unsigned\n        if: needs\.sign-rootd\.outputs\.signed != 'true'\n`)
	if !keepIf.MatchString(wf) {
		t.Error("the keep-single step must run only when sign-rootd's signed output is not true")
	}
	const edit = `sed -i 's/^privilegeMode: auto$/privilegeMode: single/' charts/aerolvm/values.yaml`
	if !strings.Contains(keepStep.Run, edit) || !strings.Contains(keepStep.Run, `grep -qx 'privilegeMode: single' charts/aerolvm/values.yaml`) {
		t.Errorf("the keep-single step must run %q and check the result:\n%s", edit, keepStep.Run)
	}
	values, err := os.ReadFile(filepath.Join(root, "charts", "aerolvm", "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(regexp.MustCompile(`(?m)^privilegeMode: auto$`).FindAll(values, -1)); n != 1 {
		t.Errorf("charts/aerolvm/values.yaml has %d lines \"privilegeMode: auto\"; the release's edit needs exactly one", n)
	}
}
