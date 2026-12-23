package safety

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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

// The published chart runs its release's images by digest, the operator's
// above all, which nothing else pins (review P2-7): the chart job writes
// the images job's digests into values.yaml image.digests before it
// packages. This runs that step on a copy of the chart, then renders it:
// the operator and its CRD upgrade Job name the digest, and a mirror or a
// tag of the user's keeps tags.
func TestReleaseChartNamesTheImagesByDigest(t *testing.T) {
	jobs, _ := readSigJobs(t)
	chart := jobs["chart"]
	stamp := stepAt(chart.Steps, func(s sigStep) bool { return s.Name == "Write the image digests into the chart" })
	pack := stepAt(chart.Steps, func(s sigStep) bool { return strings.Contains(s.Run, "helm package charts/aerolvm") })
	if stamp < 0 || pack < 0 || stamp > pack {
		t.Fatalf("the chart job must write the digests (step %d) before it packages (step %d)", stamp, pack)
	}
	for name, env := range releaseImages(t, jobs["images"]) {
		if got, want := chart.Steps[stamp].Env[env], "${{ needs.images.outputs."+name+" }}"; got != want {
			t.Errorf("the digest step's %s = %q, want %q", env, got, want)
		}
	}
	values := readRepoFile(t, "charts", "aerolvm", "values.yaml")
	if n := strings.Count(values, "\n  digests: {}\n"); n != 1 {
		t.Fatalf("charts/aerolvm/values.yaml has %d lines \"  digests: {}\"; the release's step fills exactly one", n)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	digest := func(n string) string { return "sha256:" + strings.Repeat(n, 64) }
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "charts", "aerolvm"), os.DirFS(filepath.Join(repoRoot(t), "charts", "aerolvm"))); err != nil {
		t.Fatal(err)
	}
	run := func(env ...string) ([]byte, error) {
		cmd := exec.Command(bash, "-e", "-c", chart.Steps[stamp].Run)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), env...)
		return cmd.CombinedOutput()
	}
	ok := []string{"AEROLVM_DIGEST=" + digest("a"), "RUNTIME_DIGEST=" + digest("b"), "EDGE_DIGEST=" + digest("c"),
		"OPERATOR_DIGEST=" + digest("d"), "NETPROBE_DIGEST=" + digest("e")}
	if out, err := run(append(slices.Clone(ok), "EDGE_DIGEST=sha256:short")...); err == nil || !strings.Contains(string(out), "is not sha256:<64 hex>") {
		t.Fatalf("a bad digest: err %v\n%s", err, out)
	}
	if out, err := run(ok...); err != nil {
		t.Fatalf("the digest step: %v\n%s", err, out)
	}
	var got struct {
		Image struct {
			Digests map[string]string `yaml:"digests"`
		} `yaml:"image"`
	}
	stamped, err := os.ReadFile(filepath.Join(dir, "charts", "aerolvm", "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(stamped, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"aerolvm": digest("a"), "aerolvm-runtime": digest("b"), "aerolvm-edge": digest("c"), "aerolvm-operator": digest("d"), "aerolvm-netprobe": digest("e")}
	if !maps.Equal(got.Image.Digests, want) {
		t.Fatalf("image.digests = %v, want %v", got.Image.Digests, want)
	}
	// A second run finds nothing to fill and says so.
	if out, err := run(ok...); err == nil || !strings.Contains(string(out), "exactly one line") {
		t.Fatalf("a second run: err %v\n%s", err, out)
	}

	helm := realHelm(t)
	cluster := []string{"--set", "mode=cluster", "--set", "cluster.zones={z-a,z-b,z-c}", "--set", "cluster.workerPools[0].name=general",
		"--set", "cluster.workerPools[0].machine.cpu=8", "--set", "cluster.workerPools[0].machine.memoryGiB=32",
		"--set", "cluster.workerPools[0].minWorkers=3", "--set", "cluster.workerPools[0].maxWorkers=9"}
	operatorImages := func(args ...string) []string {
		t.Helper()
		out, err := exec.Command(helm, append([]string{"template", "t", filepath.Join(dir, "charts", "aerolvm"), "--namespace", "aerolvm-system"}, append(cluster, args...)...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("helm template: %v\n%s", err, out)
		}
		return regexp.MustCompile(`image: (\S*/aerolvm-operator:\S*)`).FindAllString(string(out), -1)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"the release's own", nil, "/aerolvm-operator:v"},
		{"a mirror", []string{"--set", "image.registry=mirror.example/aerol"}, "mirror.example/aerol/aerolvm-operator:v"},
		{"a tag of the user's", []string{"--set", "image.tag=v9.9.9"}, "ghcr.io/aerol-ai/aerolvm-operator:v9.9.9"},
	} {
		imgs := operatorImages(tc.args...)
		if len(imgs) != 2 {
			t.Fatalf("%s: operator images %v, want the Deployment's and the CRD upgrade Job's", tc.name, imgs)
		}
		for _, img := range imgs {
			pinned := strings.HasSuffix(img, "@"+digest("d"))
			if !strings.Contains(img, tc.want) || pinned != (tc.args == nil) {
				t.Errorf("%s: %s, want %s with the digest only for the release's own", tc.name, img, tc.want)
			}
		}
	}
}
