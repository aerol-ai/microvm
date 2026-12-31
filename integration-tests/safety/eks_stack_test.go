package safety

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// packaging/eks/aerolvm-eks.yaml is the one-click EKS stack. Its installer
// is a bash script in a CodeBuild project's environment variable inside the
// template (INSTALLER_SCRIPT; the buildspec runs it), and
// nothing runs it until someone launches the stack, 30 minutes and real AWS
// money later. A typo in a variable name only shows there, as set -u
// stopping the install. These keep the script, its inputs and its pins
// honest in between.

func eksStack(t *testing.T) *yaml.Node {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "packaging", "eks", "aerolvm-eks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("aerolvm-eks.yaml: %v", err)
	}
	return &doc
}

// node walks mapping keys; CloudFormation's short tags (!Ref, !Sub) stay on
// the nodes and do not get in the way.
func node(n *yaml.Node, path ...string) *yaml.Node {
	if n != nil && n.Kind == yaml.DocumentNode {
		n = n.Content[0]
	}
	for _, key := range path {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				next = n.Content[i+1]
				break
			}
		}
		n = next
	}
	return n
}

func mappingKeys(n *yaml.Node) []string {
	var keys []string
	if n != nil && n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			keys = append(keys, n.Content[i].Value)
		}
	}
	return keys
}

func eksInstallerScript(t *testing.T, stack *yaml.Node) string {
	t.Helper()
	vars := node(stack, "Resources", "Installer", "Properties", "Environment", "EnvironmentVariables")
	if vars != nil {
		for _, v := range vars.Content {
			if name := node(v, "Name"); name != nil && name.Value == "INSTALLER_SCRIPT" {
				if value := node(v, "Value"); value != nil && value.Tag == "!!str" {
					return value.Value
				}
				t.Fatal("INSTALLER_SCRIPT's value is not a plain string")
			}
		}
	}
	t.Fatal("the Installer project has no INSTALLER_SCRIPT environment variable")
	return ""
}

// The installer must fit CodeBuild. A buildspec may be at most 25,600 bytes,
// in a project and in a build's override alike: CreateProject refused the
// 43,008-byte one that every stack from v0.7.8 to v0.7.12 carried, so none
// of them could be made (live, 2026-12-16). So the script rides in a
// project environment variable, which carried 127,886 bytes whole in a live
// probe; Linux caps one environment string at 128 KiB, so it stays under
// 120,000 bytes. The buildspec only writes it to a file and runs it.
func TestEKSStackFitsCodeBuild(t *testing.T) {
	stack := eksStack(t)
	bs := node(stack, "Resources", "Installer", "Properties", "Source", "BuildSpec")
	if bs == nil {
		t.Fatal("the Installer project has no BuildSpec")
	}
	if n := len(bs.Value); n > 25600 {
		t.Errorf("the Installer's BuildSpec is %d bytes; CodeBuild takes at most 25,600", n)
	}
	var spec struct {
		Phases struct {
			Build struct {
				Commands []string `yaml:"commands"`
			} `yaml:"build"`
		} `yaml:"phases"`
	}
	if err := yaml.Unmarshal([]byte(bs.Value), &spec); err != nil {
		t.Fatalf("the BuildSpec is not YAML: %v", err)
	}
	want := []string{
		`printf '%s' "$INSTALLER_SCRIPT" >/tmp/aerolvm-installer.sh`,
		`env -u INSTALLER_SCRIPT bash /tmp/aerolvm-installer.sh`,
	}
	if !slices.Equal(spec.Phases.Build.Commands, want) {
		t.Errorf("the BuildSpec runs %q, want only %q: the installer belongs in INSTALLER_SCRIPT", spec.Phases.Build.Commands, want)
	}
	script := eksInstallerScript(t, stack)
	if n := len(script); n > 120000 {
		t.Errorf("INSTALLER_SCRIPT is %d bytes; keep it under 120,000 (Linux caps one environment string at 128 KiB)", n)
	}
	if !strings.HasPrefix(script, "set -Eeuo pipefail\n") {
		t.Errorf("INSTALLER_SCRIPT starts %q, want set -Eeuo pipefail first", script[:min(len(script), 40)])
	}
}

// withoutQuotedHeredocs drops the body of every <<'WORD' heredoc.
func withoutQuotedHeredocs(script string) string {
	var out []string
	end := ""
	for _, line := range strings.Split(script, "\n") {
		if end != "" {
			if line == end {
				end = ""
			}
			continue
		}
		out = append(out, line)
		if m := regexp.MustCompile(`<<'([A-Za-z_]+)'`).FindStringSubmatch(line); m != nil {
			end = m[1]
		}
	}
	return strings.Join(out, "\n")
}

func TestEKSStackInstallerIsValidBash(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	path := filepath.Join(t.TempDir(), "installer.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("bash", "-n", path).CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v\n%s", err, out)
	}
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Log("shellcheck is not installed; only bash -n ran")
		return
	}
	if out, err := exec.Command("shellcheck", "-s", "bash", path).CombinedOutput(); err != nil {
		t.Fatalf("shellcheck: %v\n%s", err, out)
	}
}

func TestEKSStackHelperIsValidPython(t *testing.T) {
	code := node(eksStack(t), "Resources", "Helper", "Properties", "Code", "ZipFile")
	if code == nil {
		t.Fatal("the Helper Lambda has no inline code")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	path := filepath.Join(t.TempDir(), "index.py")
	if err := os.WriteFile(path, []byte(code.Value), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("python3", "-c", "import ast, sys; ast.parse(open(sys.argv[1]).read())", path).CombinedOutput(); err != nil {
		t.Fatalf("the Helper Lambda is not valid Python: %v\n%s", err, out)
	}
}

// Every upper-case variable the installer reads must be set by the script,
// the Install custom resource, the CodeBuild project, the Helper Lambda or
// CodeBuild itself. The script runs under set -u, so a missing one stops a
// live install halfway. A quoted heredoc's body (the Nitro machines' own
// script) is text the installer never expands, so it is left out.
func TestEKSStackInstallerInputsAreAllProvided(t *testing.T) {
	stack := eksStack(t)
	script := withoutQuotedHeredocs(eksInstallerScript(t, stack))

	have := map[string]bool{
		// Set by CodeBuild in every build.
		"AWS_REGION": true, "CODEBUILD_BUILD_ID": true, "CODEBUILD_START_TIME": true,
		// Set by bash after each pipe.
		"PIPESTATUS": true,
	}
	for _, k := range mappingKeys(node(stack, "Resources", "Install", "Properties")) {
		have[k] = true
	}
	if env := node(stack, "Resources", "Installer", "Properties", "Environment", "EnvironmentVariables"); env != nil {
		for _, v := range env.Content {
			if n := node(v, "Name"); n != nil {
				have[n.Value] = true
			}
		}
	}
	helper := node(stack, "Resources", "Helper", "Properties", "Code", "ZipFile").Value
	for _, m := range regexp.MustCompile(`\b([A-Z][A-Z_]+)=(?:event|physical_id)\b`).FindAllStringSubmatch(helper, -1) {
		have[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`(?m)(?:^|[\s;(])([A-Z][A-Z0-9_]*)=`).FindAllStringSubmatch(script, -1) {
		have[m[1]] = true
	}

	var missing []string
	for _, m := range regexp.MustCompile(`\$\{?([A-Z][A-Z0-9_]*)`).FindAllStringSubmatch(script, -1) {
		if !have[m[1]] && !slices.Contains(missing, m[1]) {
			missing = append(missing, m[1])
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("the installer reads %v, which nothing sets", missing)
	}
}

// The installer's Karpenter and cert-manager are the ones the live EKS runs
// proved (integration-tests/k8s). Bump them there first.
func TestEKSStackPinsMatchTheLiveHarness(t *testing.T) {
	root := repoRoot(t)
	script := eksInstallerScript(t, eksStack(t))
	for _, pin := range []struct{ name, harness string }{
		{"KARPENTER_VERSION", filepath.Join("integration-tests", "k8s", "cluster.sh")},
		{"CERT_MANAGER_VERSION", filepath.Join("integration-tests", "k8s", "cell.sh")},
	} {
		re := regexp.MustCompile(`(?m)^\s*` + pin.name + `=(\S+)\s*$`)
		raw, err := os.ReadFile(filepath.Join(root, pin.harness))
		if err != nil {
			t.Fatal(err)
		}
		want := re.FindStringSubmatch(string(raw))
		got := re.FindStringSubmatch(script)
		if want == nil || got == nil {
			t.Fatalf("%s: harness %v, installer %v", pin.name, want, got)
		}
		if got[1] != want[1] {
			t.Errorf("the installer pins %s=%s; the live harness (%s) proved %s", pin.name, got[1], pin.harness, want[1])
		}
	}
}

// The stack installs the chart's release unless the person changes it, and
// the release workflow stamps the shipped copy with the release's own tag.
func TestEKSStackVersionDefault(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "packaging", "eks", "aerolvm-eks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	marked := regexp.MustCompile(`(?m)^    Default: "([^"]+)" # release-version$`).FindAllStringSubmatch(string(raw), -1)
	if len(marked) != 1 {
		t.Fatalf("want one `    Default: \"X.Y.Z\" # release-version` line for release.yml to stamp, found %d", len(marked))
	}
	if d := node(eksStack(t), "Parameters", "AerolvmVersion", "Default"); d == nil || d.Value != marked[0][1] {
		t.Errorf("the release-version line is not AerolvmVersion's default")
	}
	chart, err := os.ReadFile(filepath.Join(root, "charts", "aerolvm", "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	app := regexp.MustCompile(`(?m)^appVersion:\s*"?v([^"\s]+)"?\s*$`).FindSubmatch(chart)
	if app == nil || string(app[1]) != marked[0][1] {
		t.Errorf("AerolvmVersion defaults to %s; the chart's appVersion is %s. Bump them together.", marked[0][1], app)
	}

	wf, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"packaging/eks/aerolvm-eks.yaml", "# release-version", "dist/aerolvm-eks.yaml"} {
		if !strings.Contains(string(wf), want) {
			t.Errorf("release.yml does not mention %s: the stack must ship with each release", want)
		}
	}
}

// TestEKSStackLaunchCopyWaitsForTheChart pins the job that moves the
// Launch Stack button's copy (aerolvm/latest/aerolvm-eks.yaml). That stack
// installs the release's Helm chart, and the release job does not wait for
// the chart job, so a copy made any earlier would point every new stack at
// a chart that may never be published.
func TestEKSStackLaunchCopyWaitsForTheChart(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf workflowFile
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	const dest = `"s3://${MIRROR_BUCKET}/aerolvm/latest/aerolvm-eks.yaml"`
	for name, job := range wf.Jobs {
		for _, s := range job.Steps {
			if strings.Contains(s.Run, "aerolvm/latest/aerolvm-eks.yaml") && name != "eks-launch-stack" {
				t.Errorf("job %s writes the Launch Stack copy; only eks-launch-stack may, after the chart job", name)
			}
		}
	}
	job, ok := wf.Jobs["eks-launch-stack"]
	if !ok {
		t.Fatal("release.yml has no eks-launch-stack job")
	}
	var needs []string
	switch n := job.Needs.(type) {
	case string:
		needs = []string{n}
	case []any:
		for _, v := range n {
			needs = append(needs, fmt.Sprint(v))
		}
	}
	for _, want := range []string{"chart", "mirror"} {
		if !slices.Contains(needs, want) {
			t.Errorf("eks-launch-stack needs %v; it must need %s", needs, want)
		}
	}
	if !strings.Contains(job.If, "vars.AEROLVM_MIRROR_ROLE_ARN") {
		t.Errorf("eks-launch-stack if = %q; it must be skipped when the mirror role is unset", job.If)
	}
	if len(job.Permissions) != 2 || job.Permissions["contents"] != "read" || job.Permissions["id-token"] != "write" {
		t.Errorf("eks-launch-stack permissions = %v, want exactly contents: read, id-token: write", job.Permissions)
	}
	check := slices.IndexFunc(job.Steps, func(s workflowStep) bool {
		return strings.Contains(s.Run, "checksums.txt") && strings.Contains(s.Run, "sha256sum --check --strict")
	})
	copyStep := slices.IndexFunc(job.Steps, func(s workflowStep) bool { return strings.Contains(s.Run, dest) })
	if check < 0 || copyStep < 0 || check > copyStep {
		t.Fatalf("eks-launch-stack must check the stack against checksums.txt (step %d) before copying it to %s (step %d)", check, dest, copyStep)
	}
	if run := job.Steps[copyStep].Run; !strings.Contains(run, `gh release view --json tagName`) || !strings.Contains(run, `"$latest" != "$VERSION"`) {
		t.Errorf("the copy step does not check that this release is GitHub's latest:\n%s", run)
	}
}

// The values the installer writes name only settings the chart has, so a
// renamed chart setting fails here and not in a customer's install. All
// three files: the stack's own, the one RaftLogDisk adds and the one
// NitroSandboxes adds.
func TestEKSStackValuesNameChartSettings(t *testing.T) {
	root := repoRoot(t)
	script := eksInstallerScript(t, eksStack(t))
	found := regexp.MustCompile(`(?s)cat > /tmp/(values(?:-raft-log|-nitro|-managed)?\.yaml) <<EOF\n(.*?)\nEOF\n`).FindAllStringSubmatch(script, -1)
	var names []string
	for _, m := range found {
		names = append(names, m[1])
	}
	if want := []string{"values.yaml", "values-raft-log.yaml", "values-nitro.yaml"}; !slices.Equal(names, want) {
		t.Fatalf("the installer writes the values files %v, want %v", names, want)
	}
	chart, err := os.ReadFile(filepath.Join(root, "charts", "aerolvm", "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range found {
		checkValuesNameChartSettings(t, m[1], m[2], chart)
	}
	// A managed stack's remote-cell values come from aerolvm k8s install.
	run, _ := managedRun(t, eksManagedInstallerEnv(), nil)
	checkValuesNameChartSettings(t, "values-managed.yaml (aerolvm k8s install)", managedValuesFile(t, run.log), chart)
}

func checkValuesNameChartSettings(t *testing.T, file, raw string, chart []byte) {
	t.Helper()
	body := regexp.MustCompile(`\$\{[A-Za-z0-9_]+\}`).ReplaceAllString(raw, "x")
	var values yaml.Node
	if err := yaml.Unmarshal([]byte(body), &values); err != nil {
		t.Fatalf("the installer's %s is not YAML: %v", file, err)
	}
	// Settings whose keys the chart gives only in a comment, as an example
	// ({} there): their own keys are not checked.
	opaque := []string{"audit.credentials.serviceAccount.annotations", "cluster.externalCA.issuerRef",
		"cluster.externalCA.rolePins", "cluster.orchestrator.remote.subCAIssuerRef"}
	var walk func(n *yaml.Node, path []string)
	walk = func(n *yaml.Node, path []string) {
		if n.Kind != yaml.MappingNode || slices.Contains(opaque, strings.Join(path, ".")) {
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			p := append(slices.Clone(path), n.Content[i].Value)
			indent := strings.Repeat("  ", len(p)-1)
			if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(indent+p[len(p)-1]) + `:`).Match(chart) {
				t.Errorf("the installer's %s sets %s, which charts/aerolvm/values.yaml does not have", file, strings.Join(p, "."))
			}
			walk(n.Content[i+1], p)
		}
	}
	walk(values.Content[0], nil)
}

// CloudFormation deletes a resource as soon as nothing that depends on it
// remains, so a resource nothing depends on goes in the first seconds of a
// stack delete, while the installer is still removing AerolVM. The first
// live delete lost PublicDefaultRoute that way: the NAT gateway had no way
// out, and the installer's delete path hung with no network. Every resource
// but the Install custom resource (the last thing made, the first deleted)
// must have a dependent. AdminAccess is the one other: no part of the
// delete needs a person's access.
func TestEKSStackEveryResourceOutlivesTheInstaller(t *testing.T) {
	names, dependents := eksDependents(eksStack(t))
	for _, name := range names {
		if name == "Install" || name == "AdminAccess" {
			continue
		}
		if len(dependents[name]) == 0 {
			t.Errorf("nothing depends on %s, so a stack delete removes it while the installer still runs; add it to a DependsOn (NetworkCleanup's, for network parts)", name)
		}
	}
	if len(dependents["Install"]) != 0 {
		t.Errorf("%v depend on Install; it must be the first thing a delete removes", dependents["Install"])
	}
}

// eksDependents gives the stack's resources and, for each, the resources
// that depend on it: through DependsOn, !Ref, !GetAtt or a ${Name} in a
// !Sub.
func eksDependents(stack *yaml.Node) ([]string, map[string][]string) {
	resources := node(stack, "Resources")
	names := mappingKeys(resources)
	dependents := map[string][]string{}
	subRef := regexp.MustCompile(`\$\{([A-Za-z0-9]+)(?:\.[A-Za-z0-9.]+)?\}`)
	var refs func(n *yaml.Node, add func(string))
	refs = func(n *yaml.Node, add func(string)) {
		switch n.Tag {
		case "!Ref":
			add(n.Value)
		case "!GetAtt":
			add(strings.SplitN(n.Value, ".", 2)[0])
		case "!Sub":
			s := n.Value
			if n.Kind == yaml.SequenceNode && len(n.Content) > 0 {
				s = n.Content[0].Value
			}
			for _, m := range subRef.FindAllStringSubmatch(s, -1) {
				add(m[1])
			}
		}
		for _, c := range n.Content {
			refs(c, add)
		}
	}
	for i := 0; i+1 < len(resources.Content); i += 2 {
		from, body := resources.Content[i].Value, resources.Content[i+1]
		add := func(to string) {
			if to != from && slices.Contains(names, to) && !slices.Contains(dependents[to], from) {
				dependents[to] = append(dependents[to], from)
			}
		}
		refs(body, add)
		if d := node(body, "DependsOn"); d != nil {
			if d.Kind == yaml.ScalarNode {
				add(d.Value)
			}
			for _, c := range d.Content {
				add(c.Value)
			}
		}
	}
	return names, dependents
}

// The chart is told each worker type's size; a type with no size would
// stop the stack at FindInMap.
func TestEKSStackWorkerTypesHaveSizes(t *testing.T) {
	stack := eksStack(t)
	allowed := node(stack, "Parameters", "WorkerInstanceType", "AllowedValues")
	sizes := mappingKeys(node(stack, "Mappings", "WorkerMachine"))
	if allowed == nil || len(allowed.Content) == 0 {
		t.Fatal("WorkerInstanceType has no AllowedValues")
	}
	for _, v := range allowed.Content {
		if !slices.Contains(sizes, v.Value) {
			t.Errorf("worker type %s has no WorkerMachine size", v.Value)
		}
	}
	if d := node(stack, "Parameters", "WorkerInstanceType", "Default"); d == nil || !slices.Contains(sizes, d.Value) {
		t.Errorf("the default worker type has no size")
	}
}

// TestEKSStackWorkerAllocatable: each worker type's AllocMiB, and
// NestedAllocMiB for the m8i of its size, is what Karpenter, as the
// installer sets it up, plans a new machine of that type to offer: its
// memory, less the installer's vmMemoryOverheadPercent, less the EKS
// AL2023 kubelet's reserve (11 MiB a pod plus 255 MiB, and 100 MiB for
// the eviction threshold). The pods are nodeadm's max pods
// (awslabs/amazon-eks-ami, nodeadm/internal/kubelet/instance-info.jsonl:
// ENIs x (IPv4 addresses per ENI - 1) + 2). The worker pod asks for it
// less 1 GiB, so Karpenter buys the machine and the pod fits there.
func TestEKSStackWorkerAllocatable(t *testing.T) {
	stack := eksStack(t)
	pods := map[string]int{
		"m7i.xlarge": 58, "m7i.2xlarge": 58, "m7i.4xlarge": 234, "m7i.8xlarge": 234,
		"m8i.xlarge": 118, "m8i.2xlarge": 118, "m8i.4xlarge": 394, "m8i.8xlarge": 492,
	}
	m := regexp.MustCompile(`--set settings\.vmMemoryOverheadPercent=([0-9.]+) `).FindStringSubmatch(eksInstallerScript(t, stack))
	if m == nil {
		t.Fatal("the installer does not set Karpenter's vmMemoryOverheadPercent")
	}
	overhead, _ := strconv.ParseFloat(m[1], 64)
	types := node(stack, "Mappings", "WorkerMachine")
	for _, name := range mappingKeys(types) {
		gib, _ := strconv.Atoi(node(types, name, "MemoryGiB").Value)
		total := gib * 1024
		for col, typ := range map[string]string{"AllocMiB": name, "NestedAllocMiB": "m8i." + strings.SplitN(name, ".", 2)[1]} {
			if _, ok := pods[typ]; !ok {
				t.Errorf("%s: no max pods for %s; add them from nodeadm's instance-info.jsonl", name, typ)
				continue
			}
			want := total - int(math.Ceil(float64(total)*overhead)) - (11*pods[typ] + 255) - 100
			if got := node(types, name, col); got == nil || got.Value != strconv.Itoa(want) {
				t.Errorf("%s: %s is %v, want %d (Karpenter's plan for a new %s)", name, col, got, want, typ)
			}
		}
	}
	// The docs' table (kubernetes/node-pools.mdx, "How big each worker is")
	// says the same: Karpenter's default plan (7.5%) and the stack's.
	docs := readRepoFile(t, "docs", "src", "content", "docs", "kubernetes", "node-pools.mdx")
	rows := regexp.MustCompile("(?m)^\\| `(m[78]i\\.[0-9]*xlarge)` \\| ([0-9]+) \\| ([0-9]+) \\|$").FindAllStringSubmatch(docs, -1)
	if len(rows) != 8 {
		t.Fatalf("node-pools.mdx has %d machine rows in its worker size table, want 8", len(rows))
	}
	for _, r := range rows {
		gib, _ := strconv.Atoi(node(types, "m7i."+strings.SplitN(r[1], ".", 2)[1], "MemoryGiB").Value)
		total := gib * 1024
		col := map[bool]string{true: "AllocMiB", false: "NestedAllocMiB"}[strings.HasPrefix(r[1], "m7i.")]
		if def := total - (total*75+999)/1000 - (11*pods[r[1]] + 255) - 100; r[2] != strconv.Itoa(def) {
			t.Errorf("node-pools.mdx: %s with Karpenter's default settings is %s, want %d", r[1], r[2], def)
		}
		if stack := node(types, "m7i."+strings.SplitN(r[1], ".", 2)[1], col).Value; r[3] != stack {
			t.Errorf("node-pools.mdx: %s at 4%% is %s; the stack has %s", r[1], r[3], stack)
		}
	}
	// Live run m2e-1206a: a new m8i.xlarge offered 14052 MiB, and the
	// worker pod, sized at 92% of the machine less 1 GiB (14049 MiB), left
	// 3 MiB for the DaemonSets, too little. Now it leaves nearly all of
	// the 1 GiB kept for them.
	nested, _ := strconv.Atoi(node(types, "m7i.xlarge", "NestedAllocMiB").Value)
	if room := 14052 - (nested - 1024); room < 900 {
		t.Errorf("on m2e-1206a's m8i.xlarge (14052 MiB) the nested worker pod leaves %d MiB for the DaemonSets, want 900 or more", room)
	}
	props := node(stack, "Resources", "Install", "Properties")
	for env, col := range map[string]string{"WORKER_ALLOC_MIB": "AllocMiB", "NESTED_ALLOC_MIB": "NestedAllocMiB"} {
		p := node(props, env)
		if p == nil || p.Tag != "!FindInMap" || len(p.Content) != 3 || p.Content[0].Value != "WorkerMachine" ||
			p.Content[1].Value != "WorkerInstanceType" || p.Content[2].Value != col {
			t.Errorf("the Install resource does not pass the worker type's %s as %s", col, env)
		}
	}
	// The installer tests run as a stack of the default type.
	env := eksInstallerEnv()
	if env["WORKER_ALLOC_MIB"] != node(types, "m7i.xlarge", "AllocMiB").Value || env["NESTED_ALLOC_MIB"] != node(types, "m7i.xlarge", "NestedAllocMiB").Value {
		t.Errorf("eksInstallerEnv's WORKER_ALLOC_MIB %s and NESTED_ALLOC_MIB %s are not the m7i.xlarge row's", env["WORKER_ALLOC_MIB"], env["NESTED_ALLOC_MIB"])
	}
}

// TestEKSStackKarpenterRoleIsScoped keeps Karpenter's role to its reference
// policy's limits. Karpenter's service account is a pod's credential, so an
// unscoped write there reaches the whole account: CreateTags on any
// instance let it tag a stranger's machine as this cluster's and then
// terminate it, instance-profile writes on any profile could strip the IAM
// role from unrelated machines, and ssm:GetParameter on "*" reads
// SecureString secrets.
func TestEKSStackKarpenterRoleIsScoped(t *testing.T) {
	policies := node(eksStack(t), "Resources", "KarpenterRole", "Properties", "Policies")
	if policies == nil || policies.Kind != yaml.SequenceNode || len(policies.Content) == 0 {
		t.Fatal("KarpenterRole has no inline policies")
	}
	type statement struct {
		Sid       string
		Effect    string
		Action    any
		Resource  any
		Condition map[string]any
	}
	list := func(v any) []string {
		switch v := v.(type) {
		case string:
			return []string{v}
		case []any:
			out := make([]string, 0, len(v))
			for _, s := range v {
				out = append(out, fmt.Sprint(s))
			}
			return out
		}
		return nil
	}
	readOnly := regexp.MustCompile(`^[a-z0-9-]+:(Describe|Get|List)[A-Za-z]*$`)
	mustBeConditioned := regexp.MustCompile(`^(ec2:(CreateTags|TerminateInstances|DeleteLaunchTemplate)|iam:(Create|Tag|AddRoleTo|RemoveRoleFrom|Delete)InstanceProfile)$`)
	seen := 0
	for _, p := range policies.Content {
		doc := node(p, "PolicyDocument")
		if doc == nil {
			t.Fatal("a KarpenterRole policy has no PolicyDocument")
		}
		var body struct{ Statement []statement }
		if err := json.Unmarshal([]byte(doc.Value), &body); err != nil {
			t.Fatalf("KarpenterRole policy is not JSON: %v", err)
		}
		for _, s := range body.Statement {
			seen++
			actions, resources := list(s.Action), list(s.Resource)
			if s.Effect != "Allow" {
				continue
			}
			for _, a := range actions {
				if slices.Contains(resources, "*") && !readOnly.MatchString(a) && len(s.Condition) == 0 {
					t.Errorf("%s: %s on every resource with no condition", s.Sid, a)
				}
				if mustBeConditioned.MatchString(a) && len(s.Condition) == 0 {
					t.Errorf("%s: %s has no condition; limit it to this cluster's tags", s.Sid, a)
				}
				if a == "ssm:GetParameter" {
					for _, r := range resources {
						if !strings.HasSuffix(r, ":parameter/aws/service/*") {
							t.Errorf("%s: ssm:GetParameter on %s; Karpenter needs only parameter/aws/service/*", s.Sid, r)
						}
					}
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("KarpenterRole's policies have no statements")
	}
}
