package safety

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The M4 pod-mode kit (k8s/m4: m4-eks.sh, cost.py, n1-stats.py) and what it
// adds to the EKS harness: cluster.sh up --auto-mode, the Terraform's
// auto_mode, the teardown Lambda on an Auto Mode cluster, the leak check,
// podmode-cluster.sh's EKS opt-in and bench.sh's pm-* phases. The kit
// spends real AWS money when it runs. These run it offline, around fake
// aws, terraform, kubectl and Helm that fail and record every call: a dry
// run prints the plan, the cost and every call and makes none; up refuses
// past the cost ceiling; a bad setting runs nothing. No AWS, no network.

// bash4 is a bash of version 4 or newer (m4-eks.sh needs one), or a skip.
func bash4(t *testing.T) string {
	t.Helper()
	for _, b := range []string{"bash", "/opt/homebrew/bin/bash", "/usr/local/bin/bash"} {
		p, err := exec.LookPath(b)
		if err != nil {
			continue
		}
		out, err := exec.Command(p, "-c", `echo "${BASH_VERSINFO[0]}"`).Output()
		if v, _ := strconv.Atoi(strings.TrimSpace(string(out))); err == nil && v >= 4 {
			return p
		}
	}
	t.Skip("m4-eks.sh needs bash 4 or newer")
	return ""
}

// m4Environ is os.Environ() without the kit's own settings, so a value the
// caller exported does not change what a test runs.
func m4Environ() []string {
	var env []string
	for _, e := range os.Environ() {
		skip := false
		for _, p := range []string{"M4_", "M1_", "M1LIB_", "DRY_RUN=", "AEROL_", "HELM=", "KUBECONFIG="} {
			if strings.HasPrefix(e, p) {
				skip = true
			}
		}
		if !skip {
			env = append(env, e)
		}
	}
	return env
}

// m4Kit is a git repository of the test's own holding the kit (m4/ and
// m1/m1-lib.sh, as in the checkout), so a run's state folder and the
// commit it builds are the test's. It returns the repository's root.
func m4Kit(t *testing.T) string {
	t.Helper()
	needTools(t, "git", "python3", "jq", "awk")
	root := t.TempDir()
	k8s := filepath.Join(root, "integration-tests", "k8s")
	copyIn := func(rel string) {
		raw, err := os.ReadFile(k8sFile(t, rel))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(k8s, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, raw, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ents, err := os.ReadDir(k8sFile(t, "m4"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		// Files only: a __pycache__ left by an earlier python3 run is no
		// part of the kit.
		if e.Type().IsRegular() {
			copyIn(filepath.Join("m4", e.Name()))
		}
	}
	copyIn(filepath.Join("m1", "m1-lib.sh"))
	// up asks it whether this AWS CLI can see Auto Mode's machines.
	copyIn(filepath.Join("m1", "leak-check.sh"))
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.com",
			"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "kit")
	return root
}

// fakeTools is a folder of aws, terraform, kubectl, helm, eksctl, kind,
// docker and curl that each record the call in calls and exit 99.
func fakeTools(t *testing.T) (bin, calls string) {
	t.Helper()
	bin = t.TempDir()
	calls = filepath.Join(t.TempDir(), "calls")
	for _, n := range []string{"aws", "terraform", "kubectl", "helm", "eksctl", "kind", "docker", "curl"} {
		body := fmt.Sprintf("#!/bin/sh\necho \"%s $*\" >> %q\nexit 99\n", n, calls)
		if err := os.WriteFile(filepath.Join(bin, n), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return bin, calls
}

// m4Run runs the kit's m4-eks.sh in root with the fake tools first on
// PATH. It returns the combined output, the exit code and every call the
// fake tools received.
func m4Run(t *testing.T, root string, env []string, args ...string) (string, int, string) {
	t.Helper()
	return m4RunWith(t, root, nil, env, args...)
}

// m4RunWith is m4Run with more fake tools (name to script) next to the
// others.
func m4RunWith(t *testing.T, root string, tools map[string]string, env []string, args ...string) (string, int, string) {
	t.Helper()
	bash := bash4(t)
	bin, calls := fakeTools(t)
	for n, body := range tools {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, append([]string{filepath.Join(root, "integration-tests", "k8s", "m4", "m4-eks.sh")}, args...)...)
	cmd.Env = append(m4Environ(), append([]string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}, env...)...)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("m4-eks.sh %v: %v\n%s", args, err, out)
	}
	return string(out), code, readLog(t, calls)
}

func TestM4KitDryRunPrintsEveryCallAndMakesNone(t *testing.T) {
	root := m4Kit(t)
	out, code, calls := m4Run(t, root, []string{"DRY_RUN=1"}, "m4t-1", "all")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if calls != "" {
		t.Fatalf("a dry run called a tool:\n%s", calls)
	}
	sha, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		// The plan and the cost table first.
		"PLAN m4 run m4t-1: steps up nodes build install verify n1 proof final down",
		"PLAN machines: EKS Auto Mode, NodePool of m7i.xlarge,m6i.xlarge,m5.xlarge, at most 16 CPUs at once",
		"Auto Mode fee 12%", "TOTAL 151 min", "ceiling $8.00",
		// Every step's calls.
		"cluster.sh up m4t-1 --auto-mode --ttl 4h --zones 2 --type m7i.xlarge --ecr aerolvm\\,aerolvm-operator --teardown",
		"kind: NodeClass", "kind: NodePool", `- id: "subnet-dry-a"`, `cpu: "16"`, `"aerol:run": "m4t-1"`,
		`enable-network-policy-controller: "true"`, "provisioner: ebs.csi.eks.amazonaws.com",
		"(wait up to 300s) RuntimeClass isolated-sandbox",
		// nodes waits for one machine, tagged with the run, Ready.
		"terminationGracePeriod: 10m", "name: m4-first-machine", "nodeSelector: { karpenter.sh/nodepool: aerolvm }",
		"(wait up to 480s) a machine of NodePool aerolvm Ready, tagged aerol:run=m4t-1",
		"delete pod m4-first-machine",
		"k8s-m4/" + strings.TrimSpace(string(sha)) + ".tar.gz",
		"name: images-" + string(sha[:8]),
		"cert-manager/releases/download/v1.21.3/cert-manager.yaml",
		"upgrade --install aerolvm", "aerolvm k8s verify (pod)",
		"bash /bench/n1-run.sh pm-cold 30", "bash /bench/n1-run.sh pm-warm 30",
		"bash /bench/n1-run.sh pm-burst 10", "bash /bench/n1-run.sh pm-exec 20",
		// Every N1 phase must keep half its count.
		"--need pm-cold=30,pm-warm=30,pm-burst=10,pm-exec=20",
		"API POST /v1/cluster/nodes/aerolvm-worker-b/cordon", "API POST /v1/cluster/nodes/aerolvm-worker-b/uncordon",
		"AEROL_PODCLUSTER_EKS=1 AEROL_PODCLUSTER_EKS_CLUSTER=m4t-1", "AEROL_PODCLUSTER_RUNTIME=gvisor",
		"uninstall aerolvm",
		// The kept worker namespace goes before the NodePool does.
		"delete namespace aerolvm-workers aerolvm-sandboxes m4-bench aerolvm-build --ignore-not-found --wait=true --timeout=10m",
		"cluster.sh down m4t-1",
		// The leak check asks EC2 for each ID the run recorded, too.
		"m1/leak-check.sh --ids ", "/.state/m4t-1/aws-ids.txt m4t-1",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("the dry run lacks %q", w)
		}
	}
	if strings.Index(out, "delete namespace aerolvm-workers") > strings.Index(out, "cluster.sh down m4t-1") {
		t.Error("the worker namespace is deleted after cluster.sh down")
	}
	// The IDs are recorded after each of the eight steps before down, then
	// twice in down: before the chart goes and right before cluster.sh down.
	rec := "(record the run's machine, volume and network interface IDs in "
	if n := strings.Count(out, rec); n != 10 {
		t.Errorf("the IDs are recorded %d times, want 10", n)
	}
	if strings.LastIndex(out, rec) > strings.Index(out, "cluster.sh down m4t-1") ||
		strings.LastIndex(out, rec) < strings.Index(out, "delete namespace aerolvm-workers") {
		t.Error("the last record is not between the namespaces' delete and cluster.sh down")
	}
	// The cost table comes before the first call that would make anything.
	if strings.Index(out, "TOTAL 151 min") > strings.Index(out, "cluster.sh up m4t-1") {
		t.Error("cluster.sh up is printed before the cost table")
	}
	// A dry run asks AWS for no ECR token; the Secret holds a placeholder.
	if strings.Contains(out, "get-login-password") {
		t.Error("the dry run asked for the ECR password")
	}
	// Every placeholder in the kit's manifests is filled.
	sd := filepath.Join(root, "integration-tests", "k8s", ".state", "m4t-1")
	for f, wants := range map[string][]string{
		"values.yaml":    {"mode: pod", `gvisor: "isolated-sandbox"`, `tag: "v0.0.0-m4pod.1"`, "zones: [us-east-1a, us-east-1b]", "registry: \"111122223333.dkr.ecr.us-east-1.amazonaws.com/m4t-1\""},
		"nodes.yaml":     {`role: "dry-node_role_name"`, `- id: "subnet-dry-b"`, `size: "60Gi"`, "values: [m7i.xlarge, m6i.xlarge, m5.xlarge]"},
		"build-job.yaml": {"aerolvm-operator:v0.0.0-m4pod.1", "X-Amz-Signature=dry&X-Amz-Expires=21600"},
	} {
		raw, err := os.ReadFile(filepath.Join(sd, f))
		if err != nil {
			t.Fatal(err)
		}
		if regexp.MustCompile(`@@[A-Z0-9_]+@@`).Match(raw) {
			t.Errorf("%s keeps a placeholder:\n%s", f, raw)
		}
		for _, w := range wants {
			if !strings.Contains(string(raw), w) {
				t.Errorf("%s lacks %q", f, w)
			}
		}
	}
	// The copy that a teardown on exit runs.
	for _, f := range []string{"m4-eks.sh", "m1-lib.sh"} {
		if _, err := os.Stat(filepath.Join(sd, f)); err != nil {
			t.Errorf("no copy of %s in the state folder: %v", f, err)
		}
	}
	// Owner only: the folder holds the kubeconfig, the admin token and the
	// Terraform state; build-job.yaml a presigned URL with a session token.
	for f, want := range map[string]os.FileMode{sd: 0o700, filepath.Join(sd, "build-job.yaml"): 0o600} {
		st, err := os.Stat(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
		} else if st.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", f, st.Mode().Perm(), want)
		}
	}
}

// down fails the run when the leak check finds something of the run left
// in AWS: a FAIL line in m4.txt and exit 6, after the teardown (not before
// it, and with no second teardown). A check that could not run at all
// (exit 2: here an old AWS CLI) fails it too, with a line that gives the
// check's own reason, once, rather than one that names nothing as left.
// That reason, and all the check says on stderr (leaks.err), is masked; if
// the mask does not work, only the check's own line about perl is kept. A
// clean check passes. Fakes only: cluster.sh and leak-check.sh are
// stand-ins, aws and the rest fail, and perl's mask (-pe) is broken where a
// case says.
func TestM4DownFailsOnALeak(t *testing.T) {
	realPerl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("no perl")
	}
	root := m4Kit(t)
	k8s := filepath.Join(root, "integration-tests", "k8s")
	log := filepath.Join(t.TempDir(), "fake.log")
	for f, body := range map[string]string{
		"cluster.sh": `echo "cluster.sh $*" >> "$FAKE_LOG"; exit 0`,
		filepath.Join("m1", "leak-check.sh"): `echo "leak-check.sh $*" >> "$FAKE_LOG"
case "$FAKE_LEAK" in
  2) echo "leak-check: needs AWS CLI 2.34.35 or newer to see EKS Auto Mode's machines (this is: aws-cli/2.27.35); nothing was checked" >&2
     exit 2 ;;
  named) echo "leak-check: cannot read /home/u/111122223333/aws-ids.txt" >&2
     echo "and AWS said: arn:aws:iam::111122223333:role/x" >&2
     exit 2 ;;
  perl) echo "leak-check: needs a working perl, to mask the account ID in what it prints; nothing was checked" >&2
     echo "and AWS said: arn:aws:iam::111122223333:role/x" >&2
     exit 2 ;;
esac
echo "EKS cluster: none"
if [ "$FAKE_LEAK" = 1 ]; then
  echo "instance profiles (holding the run's roles): eks-m4t-8-profile"
  echo "leak-check: something of $1 or $1-vm is left (above)"
  exit 1
fi
echo "leak-check: nothing of $1 or $1-vm is left"`,
	} {
		if err := os.WriteFile(filepath.Join(k8s, f), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A perl whose mask (-pe) fails or prints nothing; the rest is the real
	// one, for m1-lib.sh's other uses.
	perl := `#!/bin/sh
if [ "$1" = -pe ]; then
  case "$PERL_BAD" in fail) echo "perl: broken" >&2; exit 1 ;; silent) cat >/dev/null; exit 0 ;; esac
fi
exec "$REAL_PERL" "$@"
`
	const heldBack = "leak-check: what it said is held back: it could not be masked (perl does not work here)\n"
	perlLine := "leak-check: needs a working perl, to mask the account ID in what it prints; nothing was checked\n"
	for _, c := range []struct {
		name, leak, perl string
		code             int
		fail             string // the FAIL line in m4.txt, if any
		errs             string // leaks.err, if not ""
	}{
		{"a leak", "1", "", 6, "FAIL leak-check something of m4t-8 is left in AWS: instance profiles (holding the run's roles): eks-m4t-8-profile;", ""},
		{"the check could not run", "2", "", 6, "FAIL leak-check the leak check could not run: " +
			"needs AWS CLI 2.34.35 or newer to see EKS Auto Mode's machines (this is: aws-cli/2.27.35); nothing was checked\n", ""},
		{"its reason names the account", "named", "", 6, "FAIL leak-check the leak check could not run: " +
			"cannot read /home/u/<account>/aws-ids.txt; nothing was checked\n",
			"leak-check: cannot read /home/u/<account>/aws-ids.txt\nand AWS said: arn:aws:iam::<account>:role/x\n"},
		{"perl's mask fails", "perl", "fail", 6, "FAIL leak-check the leak check could not run: " +
			"needs a working perl, to mask the account ID in what it prints; nothing was checked\n", perlLine + heldBack},
		{"perl's mask prints nothing", "perl", "silent", 6, "FAIL leak-check the leak check could not run: " +
			"needs a working perl, to mask the account ID in what it prints; nothing was checked\n", perlLine + heldBack},
		{"nothing left", "0", "", 0, "", ""},
	} {
		sd := filepath.Join(k8s, ".state", "m4t-8")
		_ = os.Remove(filepath.Join(sd, "m4.txt"))
		_ = os.WriteFile(log, nil, 0o644)
		var tools map[string]string
		if c.perl != "" {
			tools = map[string]string{"perl": perl}
		}
		out, code, calls := m4RunWith(t, root, tools, []string{"FAKE_LOG=" + log, "FAKE_LEAK=" + c.leak,
			"REAL_PERL=" + realPerl, "PERL_BAD=" + c.perl}, "m4t-8", "down")
		errs, _ := os.ReadFile(filepath.Join(sd, "leaks.err"))
		if c.errs != "" && string(errs) != c.errs {
			t.Errorf("%s: leaks.err:\n%s\nwant:\n%s", c.name, errs, c.errs)
		}
		if _, err := os.Stat(filepath.Join(sd, "leaks.err.raw")); !os.IsNotExist(err) {
			t.Errorf("%s: leaks.err.raw is left: %v", c.name, err)
		}
		if strings.Contains(out, "111122223333") || strings.Contains(string(errs), "111122223333") {
			t.Errorf("%s: the account ID shows:\n%s\n%s", c.name, errs, out)
		}
		if code != c.code {
			t.Errorf("%s: exit %d, want %d\n%s", c.name, code, c.code, out)
		}
		// The teardown ran first, then the check, and nothing ran twice.
		// The check gets the run's recorded IDs: a file that is there,
		// empty here (no kubeconfig, so nothing was read).
		got := readLog(t, log)
		ids := filepath.Join(sd, "aws-ids.txt")
		if strings.Count(got, "cluster.sh down m4t-8") != 1 || strings.Count(got, "leak-check.sh --ids "+ids+" m4t-8") != 1 ||
			strings.Index(got, "cluster.sh down") > strings.Index(got, "leak-check.sh") {
			t.Errorf("%s: the calls:\n%s", c.name, got)
		}
		if st, err := os.Stat(ids); err != nil || st.Size() != 0 {
			t.Errorf("%s: %s: %v", c.name, ids, err)
		}
		if calls != "" {
			t.Errorf("%s: a real tool was called:\n%s", c.name, calls)
		}
		res, _ := os.ReadFile(filepath.Join(sd, "m4.txt"))
		if c.fail != "" && !strings.Contains(string(res), c.fail) || strings.Count(string(res), "FAIL leak-check") != strings.Count(c.fail, "FAIL leak-check") {
			t.Errorf("%s: m4.txt:\n%s\n%s", c.name, res, out)
		}
		if strings.Count(string(res), "nothing was checked") > 1 || strings.Contains(string(res), "111122223333") {
			t.Errorf("%s: m4.txt says nothing was checked twice, or shows the account ID:\n%s", c.name, res)
		}
		if strings.Contains(string(res), "leak-check: ") || strings.Contains(string(res), "EKS cluster: none") {
			t.Errorf("%s: the FAIL line carries the check's own summary or its clean lines:\n%s", c.name, res)
		}
	}
}

// The cost: about $1 an hour, about $3 for the planned run, and a worst
// case (AWS's timer at the 4 h TTL) inside the $8 ceiling and the $5.50
// running limit. up refuses past the ceiling, and for a machine type the
// kit has no price for, before anything is made.
func TestM4KitCostGuards(t *testing.T) {
	root := m4Kit(t)
	out, code, calls := m4Run(t, root, nil, "m4t-2", "estimate")
	if code != 0 || calls != "" || strings.Contains(out, "REFUSED") {
		t.Fatalf("estimate: exit %d, calls %q\n%s", code, calls, out)
	}
	raw, err := os.ReadFile(filepath.Join(root, "integration-tests", "k8s", ".state", "m4t-2", "estimate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var est struct {
		PerHour  float64 `json:"per_hour"`
		Machines int     `json:"machines"`
		Planned  float64 `json:"planned"`
		Margin   float64 `json:"margin"`
		Worst    float64 `json:"worst"`
		Ceiling  float64 `json:"ceiling"`
	}
	if err := json.Unmarshal(raw, &est); err != nil {
		t.Fatal(err)
	}
	if est.PerHour < 1.0 || est.PerHour > 1.2 || est.Machines != 4 || est.Planned > 4 || est.Margin > 4 || est.Worst > 5.5 || est.Ceiling != 8 {
		t.Errorf("the estimate left its budget: %+v", est)
	}

	for _, c := range []struct {
		name string
		env  []string
		args []string
		want string
	}{
		{"past the ceiling", []string{"DRY_RUN=1", "M4_CEILING=5"}, []string{"m4t-3", "all"}, "REFUSED: the worst case $5.24 passes the ceiling $5.00"},
		{"more machines", []string{"DRY_RUN=1", "M4_MAX_CPU=64"}, []string{"m4t-4", "up"}, "REFUSED: the worst case"},
		{"a longer TTL", []string{"DRY_RUN=1", "M4_TTL_HOURS=12"}, []string{"m4t-5", "up"}, "REFUSED: the worst case"},
		{"a type with no price", []string{"DRY_RUN=1", "M4_TYPES=m7i.xlarge,z9.xlarge"}, []string{"m4t-6", "all"}, "REFUSED: no price for z9.xlarge"},
	} {
		out, code, calls := m4Run(t, root, c.env, c.args...)
		if code != 3 || !strings.Contains(out, c.want) || calls != "" {
			t.Errorf("%s: exit %d (want 3), calls %q, want %q\n%s", c.name, code, calls, c.want, out)
		}
		if strings.Contains(out, "cluster.sh up m4t-") {
			t.Errorf("%s: up went on past the refusal:\n%s", c.name, out)
		}
	}
	// A price given for the type is used.
	if out, code, _ := m4Run(t, root, []string{"M4_TYPES=m7i.xlarge,z9.xlarge", "M4_PRICE_Z9_XLARGE=0.2"}, "m4t-7", "estimate"); code != 0 {
		t.Errorf("a type with a price given: exit %d\n%s", code, out)
	}
}

// A check that FAILs makes the run exit 7 once every step asked for has
// run: here verify, which the gate refuses (no cluster state for the
// name), so it calls no tool at all. Only this run's FAIL lines count: a
// later estimate, with that FAIL still in m4.txt, exits 0. A dry run
// writes no verdict, and exits 0.
func TestM4FailedCheckExits7(t *testing.T) {
	root := m4Kit(t)
	res := filepath.Join(root, "integration-tests", "k8s", ".state", "m4t-10", "m4.txt")
	out, code, calls := m4Run(t, root, nil, "m4t-10", "verify")
	got, _ := os.ReadFile(res)
	if code != 7 || !strings.Contains(out, "the run fails (exit 7)") || !strings.Contains(string(got), "FAIL verify refused by the gate") {
		t.Errorf("a refused check: exit %d (want 7)\n%s\nm4.txt:\n%s", code, out, got)
	}
	if calls != "" {
		t.Errorf("a refused check called a tool:\n%s", calls)
	}
	if out, code, _ := m4Run(t, root, nil, "m4t-10", "estimate"); code != 0 {
		t.Errorf("an earlier run's FAIL decided this run's exit: %d\n%s", code, out)
	}
	if out, code, calls := m4Run(t, root, []string{"DRY_RUN=1"}, "m4t-10", "verify"); code != 0 || calls != "" {
		t.Errorf("a dry run: exit %d, calls %q\n%s", code, calls, out)
	}
}

// Each setting goes into a manifest, a request or a flag as it is: a bad
// one is refused before anything runs.
func TestM4KitRefusesBadSettings(t *testing.T) {
	root := m4Kit(t)
	for _, c := range []struct {
		env  []string
		args []string
		want string
	}{
		{nil, []string{"Bad_Name", "all"}, "is not a cluster.sh run name"},
		{nil, []string{"m4t-1", "nope"}, "unknown step nope"},
		{[]string{"DRY_RUN=yes"}, []string{"m4t-1", "all"}, "DRY_RUN must be 0 or 1"},
		{[]string{"M4_TYPES=m7i.xlarge;x"}, []string{"m4t-1", "all"}, "M4_TYPES is machine types"},
		{[]string{"M4_RUNTIME_CLASS=a b"}, []string{"m4t-1", "all"}, "is not a RuntimeClass name"},
		{[]string{"M4_MAX_CPU=0"}, []string{"m4t-1", "all"}, "whole numbers above 0"},
		{[]string{"M4_TTL_HOURS=100"}, []string{"m4t-1", "all"}, "whole numbers above 0"},
		{[]string{"M4_N1_COLD=ten"}, []string{"m4t-1", "all"}, "M4_N1_COLD is a whole number"},
		{[]string{"M4_N1_COLD_CPU=1;x"}, []string{"m4t-1", "all"}, "M4_N1_COLD_CPU is a number"},
		{[]string{"M4_CEILING=1e9"}, []string{"m4t-1", "all"}, "M4_CEILING is a number"},
		{[]string{"M4_KEEP=yes"}, []string{"m4t-1", "all"}, "M4_KEEP must be 0 or 1"},
	} {
		out, code, calls := m4Run(t, root, append([]string{"DRY_RUN=1"}, c.env...), c.args...)
		if code != 2 || !strings.Contains(out, c.want) || !strings.Contains(out, "nothing ran") || calls != "" {
			t.Errorf("%v %v: exit %d (want 2), calls %q, want %q\n%s", c.env, c.args, code, calls, c.want, out)
		}
		if strings.Contains(out, "PLAN ") {
			t.Errorf("%v %v: the plan was printed after a refusal", c.env, c.args)
		}
	}
}

// cost.py --running: the run's spend so far and its projection, after
// every step. Past the limit it exits 4, and m4-eks.sh stops and tears
// down.
func TestM4CostRunningLimit(t *testing.T) {
	needTools(t, "python3")
	run := func(args ...string) (string, int) {
		cmd := exec.Command("python3", append([]string{"-I", k8sFile(t, "m4", "cost.py"), "--running"}, args...)...)
		cmd.Env = m4Environ()
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}
	now := time.Now().Unix()
	if out, code := run("--cell-start", fmt.Sprint(now-600), "--done", "up", "--limit", "5.5"); code != 0 || !strings.Contains(out, "COST spent $0.1") {
		t.Errorf("ten minutes in: exit %d\n%s", code, out)
	}
	// Four hours in with most steps still to go: past $5.50.
	if out, code := run("--cell-start", fmt.Sprint(now-4*3600), "--done", "up,nodes", "--limit", "5.5"); code != 4 || !strings.Contains(out, "COST STOP") {
		t.Errorf("four hours in: exit %d, want 4\n%s", code, out)
	}
	// Once down, only the time the cluster lived counts.
	if out, code := run("--cell-start", fmt.Sprint(now-3*3600), "--cell-end", fmt.Sprint(now-3600), "--limit", "5.5"); code != 0 || !strings.Contains(out, "with 0 planned min left") {
		t.Errorf("after down: exit %d\n%s", code, out)
	}
}

// n1-stats.py: N1's table from the bench's lines, and a verdict that
// fails a phase whose log was lost or whose creates mostly failed.
func TestM4N1Stats(t *testing.T) {
	needTools(t, "python3")
	var b strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&b, "N1 pm-cold %d: %d ms\n", i, 900+i)
	}
	fmt.Fprintf(&b, "N1 pm-cold writes total: 300\n")
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&b, "N1 pm-warm %d: %d ms\n", i, 40+i)
	}
	b.WriteString("N1 pm-warm-miss 21: 950 ms\nN1 pm-warm-miss 22: -1 ms\nN1 pm-warm writes total: 220\n")
	b.WriteString("N1 pm-warm-rounds 22 creates, 20 from the pool\nN1 pm-burst-total 10 of 10 created in 2500 ms; per create ms: min 900 p50 1200 max 2400\n")
	b.WriteString("N1T pm-cold 1 code=201 id=sb-1 pool=none t0=1764910000000 t1=1764910005491\n")
	// pm_writes' split, and its per-pod and event lines (not counted).
	b.WriteString("N1 pm-cold writes by aerolvm: 60 (pod creates 30, pod deletes 30)\n")
	b.WriteString("N1 pm-cold writes by kubernetes: 240 (scheduler binds 30, other pod writes 90, events 120)\n")
	b.WriteString("N1 pm-cold event writes by reason: default-scheduler/Scheduled=30 kubelet/Pulled=30\n")
	b.WriteString("N1P pm-cold sb-1 created=2026-12-05T05:00:00Z scheduled=2026-12-05T05:00:01Z ready=2026-12-05T05:00:05Z node=i-1\n")
	log := filepath.Join(t.TempDir(), "bench.log")
	if err := os.WriteFile(log, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, int) {
		out, err := exec.Command("python3", append([]string{"-I", k8sFile(t, "m4", "n1-stats.py")}, args...)...).CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}
	out, code := run(log, "--need", "pm-cold=30,pm-warm=30")
	for _, w := range []string{"pm-cold: n=30 failed=0 p50=915 p90=927 p99=930", "pm-warm: n=20 failed=0 p50=51 p90=58",
		"pm-warm-miss: n=2 failed=1", "pm-cold writes: 300 in 30 creates (10.0 per create",
		"pm-warm writes: 220 in 22 creates (10.0 per create", "pm-warm-rounds 22 creates, 20 from the pool",
		"pm-cold writes by aerolvm: 60 in 30 creates (2.0 per create; pod creates 30, pod deletes 30)",
		"pm-cold writes by kubernetes: 240 in 30 creates (8.0 per create; scheduler binds 30, other pod writes 90, events 120)",
		"pm-cold event writes by reason: default-scheduler/Scheduled=30 kubelet/Pulled=30",
		"pm-burst-total 10 of 10", "VERDICT ok"} {
		if !strings.Contains(out, w) {
			t.Errorf("lacks %q:\n%s", w, out)
		}
	}
	if code != 0 {
		t.Errorf("exit %d\n%s", code, out)
	}
	// 20 warm hits of 50 asked is under half: short.
	if out, code := run(log, "--need", "pm-cold=30,pm-warm=50"); code != 1 || !strings.Contains(out, "VERDICT short: pm-warm has 20 of 50") {
		t.Errorf("short: exit %d\n%s", code, out)
	}
	// A phase that left no line at all is short too.
	if out, code := run(log, "--need", "pm-exec=20"); code != 1 || !strings.Contains(out, "pm-exec has 0 of 20") {
		t.Errorf("missing phase: exit %d\n%s", code, out)
	}
	empty := filepath.Join(t.TempDir(), "empty.log")
	if err := os.WriteFile(empty, []byte("N1 done pm-cold\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := run(empty); code != 1 || !strings.Contains(out, "NO DATA") {
		t.Errorf("no data: exit %d\n%s", code, out)
	}
}

// bench.sh pm_one, around a fake curl: each create's line (its time, or -1
// when it failed), the pool's word from the worker's Server-Timing, a
// warm-pool create the pool did not serve counted apart, and the delete
// after it unless kept. pm_body: a cold create carries a command (so the
// warm pool skips it), a warm one none.
func TestM4BenchPodModeCreate(t *testing.T) {
	needTools(t, "python3", "jq")
	dir := t.TempDir()
	curl := `#!/bin/sh
hdr=""; body=""
while [ $# -gt 0 ]; do
  case "$1" in -D) hdr="$2"; shift ;; -d) body="$2"; shift ;; esac
  shift
done
echo "$body" >> "$OUT/bodies"
[ -n "$STUB_ST" ] && printf 'HTTP/1.1 %s\r\nServer-Timing: %s\r\n\r\n' "$STUB_CODE" "$STUB_ST" > "$hdr"
[ -z "$STUB_ST" ] && printf 'HTTP/1.1 %s\r\n\r\n' "$STUB_CODE" > "$hdr"
if [ -n "$STUB_ID" ]; then printf '{"id":"%s"}\n%s' "$STUB_ID" "$STUB_CODE"; else printf '{"error":"x"}\n%s' "$STUB_CODE"; fi
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(curl), 0o755); err != nil {
		t.Fatal(err)
	}
	harness := `set -uo pipefail
image=alpine:3.20
now() { python3 -c 'import time; print(int(time.time()*1000))'; }
av() { echo "av $*" >> "$OUT/calls"; }
` + shellFunc(t, "n1/bench.sh", "pm_body") + shellFunc(t, "n1/bench.sh", "pm_one") + `
pm_last="" pm_id=""
case "$1" in
  cold) pm_one pm-cold 1 "$(pm_body 1 512 '["sleep","infinity"]')" ;;
  warm) pm_one pm-warm 1 "$(pm_body 0.25 256)" ;;
  keep) pm_one pm-exec-sandbox 0 "$(pm_body 0.25 256)" keep ;;
esac
`
	hp := filepath.Join(dir, "harness.sh")
	if err := os.WriteFile(hp, []byte(harness), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, how, st, code, id string
		want                    []string
		deletes                 bool
		body                    string
	}{
		{"a warm-pool hit", "warm", "sandbox;dur=40, kubepod_pool;dur=2.5;desc=hit", "201", "sb-1",
			[]string{"N1 pm-warm 1: ", "N1T pm-warm 1 code=201 id=sb-1 pool=hit"}, true,
			`{"image":"alpine:3.20","runtime":"gvisor","cpu":0.25,"memory_mb":256}`},
		{"a warm-pool miss", "warm", "kubepod_pool;desc=miss", "201", "sb-2",
			[]string{"N1 pm-warm-miss 1: ", "pool=miss"}, true, ""},
		{"no word from the pool", "warm", "", "201", "sb-3",
			[]string{"N1 pm-warm-miss 1: ", "pool=none"}, true, ""},
		{"a cold create", "cold", "kubepod_pool;desc=hit", "201", "sb-4",
			[]string{"N1 pm-cold 1: "}, true,
			`{"image":"alpine:3.20","runtime":"gvisor","cpu":1,"memory_mb":512,"container_command":["sleep","infinity"]}`},
		{"a failed create", "cold", "", "500", "",
			[]string{"N1 pm-cold 1: -1 ms", "code=500 id=none"}, false, ""},
		{"kept", "keep", "", "201", "sb-5",
			[]string{"N1 pm-exec-sandbox 0: "}, false, ""},
	} {
		out := t.TempDir()
		cmd := exec.Command("bash", hp, c.how)
		cmd.Env = append(m4Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "OUT="+out,
			"STUB_ST="+c.st, "STUB_CODE="+c.code, "STUB_ID="+c.id, "AV_URL=http://av.invalid", "AV_TOKEN=t")
		got, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", c.name, err, got)
		}
		for _, w := range c.want {
			if !strings.Contains(string(got), w) {
				t.Errorf("%s: lacks %q:\n%s", c.name, w, got)
			}
		}
		if c.code == "201" && !regexp.MustCompile(`(?m)^N1 \S+ \d+: \d+ ms$`).Match(got) {
			t.Errorf("%s: no time for a create that worked:\n%s", c.name, got)
		}
		calls := readLog(t, filepath.Join(out, "calls"))
		if del := strings.Contains(calls, "av /v1/sandboxes/"+c.id+" -X DELETE"); del != c.deletes || (!c.deletes && calls != "") {
			t.Errorf("%s: deletes %q, want a delete: %v", c.name, calls, c.deletes)
		}
		if c.body != "" {
			if b := strings.TrimSpace(readLog(t, filepath.Join(out, "bodies"))); b != c.body {
				t.Errorf("%s: body %s, want %s", c.name, b, c.body)
			}
		}
		// When it was asked for and answered, in Unix ms, for the pods' and
		// machines' own times.
		if !regexp.MustCompile(`(?m)^N1T \S+ \d+ code=\d+ id=\S+ pool=\S+ t0=\d{13} t1=\d{13}`).Match(got) {
			t.Errorf("%s: no t0 and t1 on the N1T line:\n%s", c.name, got)
		}
	}
}

// bench.sh pm_writes, on a watch's events: AerolVM's own writes (each pod
// it made, each pod whose delete it asked for, once) apart from
// Kubernetes' (the scheduler's binding of a pod made in the phase, the
// rest of the pod writes, every event); a pod that was there before the
// phase is no bind of it. Each new pod's times (N1P), and each unusual
// event once, with its count (N1E). A BOOKMARK and a line cut short by the
// watch's end are no write.
func TestM4BenchPodModeWrites(t *testing.T) {
	needTools(t, "jq")
	dir := t.TempDir()
	pods := strings.Join([]string{
		`{"type":"ADDED","object":{"metadata":{"name":"sb-1","uid":"u1","creationTimestamp":"2026-12-05T05:00:00Z"},"spec":{},"status":{"phase":"Pending"}}}`,
		`{"type":"MODIFIED","object":{"metadata":{"name":"sb-1","uid":"u1","creationTimestamp":"2026-12-05T05:00:00Z"},"spec":{"nodeName":"i-1"},"status":{"conditions":[{"type":"PodScheduled","status":"True","lastTransitionTime":"2026-12-05T05:00:40Z"}]}}}`,
		`{"type":"MODIFIED","object":{"metadata":{"name":"sb-1","uid":"u1","creationTimestamp":"2026-12-05T05:00:00Z"},"spec":{"nodeName":"i-1"},"status":{"conditions":[{"type":"PodScheduled","status":"True","lastTransitionTime":"2026-12-05T05:00:40Z"},{"type":"Ready","status":"True","lastTransitionTime":"2026-12-05T05:00:46Z"}]}}}`,
		`{"type":"MODIFIED","object":{"metadata":{"name":"sb-1","uid":"u1","creationTimestamp":"2026-12-05T05:00:00Z","deletionTimestamp":"2026-12-05T05:01:00Z"},"spec":{"nodeName":"i-1"},"status":{}}}`,
		`{"type":"DELETED","object":{"metadata":{"name":"sb-1","uid":"u1","creationTimestamp":"2026-12-05T05:00:00Z","deletionTimestamp":"2026-12-05T05:01:00Z"},"spec":{"nodeName":"i-1"},"status":{}}}`,
		`{"type":"MODIFIED","object":{"metadata":{"name":"old","uid":"u0","creationTimestamp":"2026-12-05T04:00:00Z"},"spec":{"nodeName":"i-0"},"status":{}}}`,
		`{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"9"}}}`,
		`{"type":"MODIF`,
	}, "\n")
	events := strings.Join([]string{
		`{"type":"ADDED","object":{"metadata":{"uid":"e1"},"reason":"FailedScheduling","source":{"component":"default-scheduler"},"involvedObject":{"name":"sb-1"},"eventTime":"2026-12-05T05:00:01.000000Z","message":"0/4 nodes are available:\n insufficient cpu"}}`,
		`{"type":"ADDED","object":{"metadata":{"uid":"e2"},"reason":"Nominated","reportingComponent":"karpenter","involvedObject":{"name":"sb-1"},"firstTimestamp":"2026-12-05T05:00:02Z","lastTimestamp":"2026-12-05T05:00:02Z","count":1,"message":"Pod should schedule on: nodeclaim/aerolvm-x"}}`,
		`{"type":"ADDED","object":{"metadata":{"uid":"e3"},"reason":"Scheduled","source":{"component":"default-scheduler"},"involvedObject":{"name":"sb-1"},"message":"ok"}}`,
		`{"type":"MODIFIED","object":{"metadata":{"uid":"e1"},"reason":"FailedScheduling","source":{"component":"default-scheduler"},"involvedObject":{"name":"sb-1"},"eventTime":"2026-12-05T05:00:01.000000Z","series":{"count":3,"lastObservedTime":"2026-12-05T05:00:30Z"},"message":"0/4 nodes are available"}}`,
	}, "\n")
	pf, ef := filepath.Join(dir, "pods"), filepath.Join(dir, "events")
	if err := os.WriteFile(pf, []byte(pods+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ef, []byte(events+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hp := filepath.Join(dir, "harness.sh")
	if err := os.WriteFile(hp, []byte("phase=pm-burst\n"+shellFunc(t, "n1/bench.sh", "pm_writes")+`pm_writes "$1" "$2"`+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	want := `N1 pm-burst writes pods: 6
N1 pm-burst writes events: 4
N1 pm-burst writes total: 10
N1 pm-burst writes by aerolvm: 2 (pod creates 1, pod deletes 1)
N1 pm-burst writes by kubernetes: 8 (scheduler binds 1, other pod writes 3, events 4)
N1P pm-burst sb-1 created=2026-12-05T05:00:00Z scheduled=2026-12-05T05:00:40Z ready=2026-12-05T05:00:46Z node=i-1
N1 pm-burst event writes by reason: default-scheduler/FailedScheduling=2 default-scheduler/Scheduled=1 karpenter/Nominated=1
N1E pm-burst FailedScheduling sb-1 first=2026-12-05T05:00:01.000000Z last=2026-12-05T05:00:30Z count=3 0/4 nodes are available
N1E pm-burst Nominated sb-1 first=2026-12-05T05:00:02Z last=2026-12-05T05:00:02Z count=1 Pod should schedule on: nodeclaim/aerolvm-x
`
	for _, c := range []struct{ name, pods, events, want string }{
		{"a burst", pf, ef, want},
		// A watch that never started (no file): nothing counted, no error.
		{"no watch", filepath.Join(dir, "none"), filepath.Join(dir, "none"), `N1 pm-burst writes pods: 0
N1 pm-burst writes events: 0
N1 pm-burst writes total: 0
N1 pm-burst writes by aerolvm: 0 (pod creates 0, pod deletes 0)
N1 pm-burst writes by kubernetes: 0 (scheduler binds 0, other pod writes 0, events 0)
N1 pm-burst event writes by reason: none
`},
	} {
		out, err := exec.Command("bash", hp, c.pods, c.events).CombinedOutput()
		if err != nil || string(out) != c.want {
			t.Errorf("%s: %v\n%s\nwant:\n%s", c.name, err, out, c.want)
		}
	}
}

// cluster.sh up --auto-mode: an Auto Mode cluster with no node group, and
// a refusal, before anything is read or made, of every flag that adds
// machines or add-ons of its own beside it.
func TestClusterUpAutoMode(t *testing.T) {
	world := apiProbe{dns: "1 192.0.2.10", tcp: "192.0.2.10 1", api: "192.0.2.10 1", wait: "60"}
	tfvars := func(r apiProbeResult) map[string]any {
		t.Helper()
		var v map[string]any
		if err := json.Unmarshal([]byte(r.tfvars), &v); err != nil {
			t.Fatalf("run.tfvars.json: %v\n%s", err, r.out)
		}
		return v
	}
	for _, base := range [][]string{{"--auto-mode"}, {"--auto-mode", "--workers", "0"}} {
		w := world
		w.base = base
		r := runClusterUp(t, w)
		if r.code != 0 {
			t.Fatalf("%v: exit %d\n%s\n%s", base, r.code, r.out, r.log)
		}
		v := tfvars(r)
		if v["auto_mode"] != true || v["worker_count"] != float64(0) || v["karpenter"] != false || v["ebs_csi"] != false ||
			v["network_policy"] != false || v["nitro_count"] != float64(0) {
			t.Errorf("%v: tfvars %v", base, v)
		}
		if strings.Contains(r.log, "helm ") {
			t.Errorf("%v: up installed a chart:\n%s", base, r.log)
		}
	}
	// Today's runs: auto_mode false.
	if v := tfvars(runClusterUp(t, world)); v["auto_mode"] != false {
		t.Errorf("without --auto-mode: auto_mode %v", v["auto_mode"])
	}
	for _, extra := range [][]string{{"--karpenter"}, {"--workers", "2"}, {"--system", "1"}, {"--nitro", "1"},
		{"--ebs-csi"}, {"--network-policy"}, {"--bank-drills"}} {
		w := world
		w.base = append([]string{"--auto-mode"}, extra...)
		r := runClusterUp(t, w)
		if r.code == 0 || !strings.Contains(r.out, "--auto-mode takes no "+extra[0]) || r.tfvars != "" {
			t.Errorf("--auto-mode %v: exit %d, tfvars %q\n%s", extra, r.code, r.tfvars, r.out)
		}
		if strings.Contains(r.log, "aws ") || strings.Contains(r.log, "terraform ") {
			t.Errorf("--auto-mode %v: a call ran before the refusal:\n%s", extra, r.log)
		}
	}
}

// The Terraform's auto_mode: off by default and, when on, an Auto Mode
// cluster with no built-in node pools and no node group, the node role's
// access entry for the run's NodeClass, a refusal of every option that
// adds machines or add-ons of its own, and a teardown timer that deletes
// the cluster at the TTL. terraform validate needs the AWS provider, which
// a plain test does not download; these read the files.
func TestHarnessAutoModeTerraform(t *testing.T) {
	tf := func(f string) string { return readRepoFile(t, "integration-tests", "k8s", "terraform", f) }
	vars, main, teardown, outputs := tf("variables.tf"), tf("main.tf"), tf("teardown.tf"), tf("outputs.tf")
	if !regexp.MustCompile(`(?s)variable "auto_mode" \{.*?type\s+= bool\s+default\s+= false\n`).MatchString(vars) {
		t.Error("auto_mode does not default to false")
	}
	blocks := tfBlocks(main)
	cluster := blocks["resource.aws_eks_cluster.this"]
	if cluster == "" {
		t.Fatal("main.tf has no aws_eks_cluster.this")
	}
	if !strings.Contains(cluster, "bootstrap_self_managed_addons = !var.auto_mode") {
		t.Error("the cluster keeps EKS's own add-ons on with auto_mode")
	}
	for _, d := range []string{"compute_config", "kubernetes_network_config", "storage_config"} {
		if !regexp.MustCompile(`dynamic "` + d + `" \{\s*for_each = var\.auto_mode \? \[1\] : \[\]`).MatchString(cluster) {
			t.Errorf("%s is not set only with auto_mode", d)
		}
	}
	// No built-in node pools, and so no node role there (EKS refuses a
	// role with none).
	if !regexp.MustCompile(`(?s)content \{\s*enabled\s+= true\s+node_pools = \[\]\s*\}`).MatchString(cluster) || strings.Contains(cluster, "node_role_arn") {
		t.Error("compute_config does not turn the built-in node pools off")
	}
	cond := regexp.MustCompile(`condition\s+= (.*)`).FindStringSubmatch(cluster)
	if cond == nil || !strings.HasPrefix(cond[1], "!var.auto_mode || (") {
		t.Fatalf("no auto_mode precondition on the cluster")
	}
	for _, w := range []string{"var.worker_count == 0", "!var.karpenter", "var.nitro_count == 0", "!var.ebs_csi", "!var.network_policy", "!var.bank_drills"} {
		if !strings.Contains(cond[1], w) {
			t.Errorf("the precondition does not hold %s", w)
		}
	}
	if !regexp.MustCompile(`(?m)^\s+count\s+= var\.auto_mode \? 0 : 1$`).MatchString(blocks["resource.aws_eks_node_group.system"]) {
		t.Error("the system node group is made with auto_mode")
	}
	// The node group the state already holds keeps its address.
	if !regexp.MustCompile(`moved \{\s*from = aws_eks_node_group\.system\s+to\s+= aws_eks_node_group\.system\[0\]\s*\}`).MatchString(main) {
		t.Error("no moved block for the system node group")
	}
	entry, assoc := blocks["resource.aws_eks_access_entry.auto_node"], blocks["resource.aws_eks_access_policy_association.auto_node"]
	onlyAuto := regexp.MustCompile(`(?m)^\s+count\s+= var\.auto_mode \? 1 : 0$`)
	if !onlyAuto.MatchString(entry) || !regexp.MustCompile(`type\s+= "EC2"`).MatchString(entry) ||
		!strings.Contains(entry, "aws_iam_role.node.arn") {
		t.Errorf("the node role's EC2 access entry is wrong:\n%s", entry)
	}
	if !onlyAuto.MatchString(assoc) || !strings.Contains(assoc, "cluster-access-policy/AmazonEKSAutoNodePolicy") {
		t.Errorf("the node role's access policy is wrong:\n%s", assoc)
	}
	for _, r := range []string{"resource.aws_iam_role_policy_attachment.cluster_auto", "resource.aws_iam_role_policy_attachment.node_auto"} {
		if !regexp.MustCompile(`for_each = var\.auto_mode \? toset\(\[`).MatchString(blocks[r]) || !strings.Contains(blocks[r], ": toset([])") {
			t.Errorf("%s is not made only with auto_mode", r)
		}
	}
	if !strings.Contains(blocks["resource.aws_iam_role_policy_attachment.cluster_auto"], `"arn:aws:iam::aws:policy/AmazonEKSBlockStoragePolicyV2"`) {
		t.Error("the cluster role does not get AmazonEKSBlockStoragePolicyV2")
	}
	// The run's own tags on what Auto Mode makes (nodes.yaml's NodeClass
	// and gp3 class): the managed policies allow only EKS's tag keys, so
	// without these rights no machine or volume is ever made. Each
	// statement is held to this cluster by EKS's cluster-name tag.
	tags, tagsDoc := blocks["resource.aws_iam_role_policy.cluster_auto_tags"], blocks["data.aws_iam_policy_document.cluster_auto_tags"]
	if !onlyAuto.MatchString(tags) || !strings.Contains(tags, "role   = aws_iam_role.cluster.id") ||
		!strings.Contains(tags, "data.aws_iam_policy_document.cluster_auto_tags[0].json") {
		t.Errorf("the custom-tags policy is not the cluster role's, made only with auto_mode:\n%s", tags)
	}
	if !onlyAuto.MatchString(tagsDoc) {
		t.Errorf("the custom-tags policy document is made without auto_mode:\n%s", tagsDoc)
	}
	stmts := regexp.MustCompile(`(?s)statement \{\s*sid\s+= "([A-Za-z]+)"\s*actions\s+= \[([^\]]*)\]\s*resources\s+= \[[^\]]*\](.*?)\n  \}`).FindAllStringSubmatch(tagsDoc, -1)
	want := map[string][]string{
		"Compute":                      {`"ec2:CreateFleet"`, `"ec2:RunInstances"`, `"ec2:CreateLaunchTemplate"`},
		"Storage":                      {`"ec2:CreateVolume"`, `"ec2:CreateSnapshot"`},
		"Networking":                   {`"ec2:CreateNetworkInterface"`},
		"ModifyTagsOnClusterResources": {`"ec2:CreateTags"`, `"ec2:DeleteTags"`},
	}
	if len(stmts) != len(want) {
		t.Errorf("the custom-tags policy has %d statements, want %d:\n%s", len(stmts), len(want), tagsDoc)
	}
	tagKey := map[bool]string{true: "aws:ResourceTag/eks:eks-cluster-name", false: "aws:RequestTag/eks:eks-cluster-name"}
	for _, s := range stmts {
		acts, ok := want[s[1]]
		if !ok {
			t.Errorf("an unexpected statement %s in the custom-tags policy", s[1])
			continue
		}
		for _, a := range acts {
			if !strings.Contains(s[2], a) {
				t.Errorf("statement %s lacks %s", s[1], a)
			}
		}
		held := regexp.MustCompile(`condition \{\s*test\s+= "StringEquals"\s*variable = "` + regexp.QuoteMeta(tagKey[s[1] == "ModifyTagsOnClusterResources"]) + `"\s*values\s+= \[var\.name\]\s*\}`)
		if !held.MatchString(s[3]) {
			t.Errorf("statement %s is not held to this cluster's eks:eks-cluster-name:\n%s", s[1], s[3])
		}
	}
	if !strings.Contains(cluster, "aws_iam_role_policy.cluster_auto_tags,") {
		t.Error("the cluster does not wait for the custom-tags policy (and outlives it on a destroy)")
	}
	if !strings.Contains(teardown, `AUTO_MODE = var.auto_mode ? "1" : ""`) {
		t.Error("the teardown Lambda is not told the cluster is Auto Mode")
	}
	for _, o := range []string{`output "subnet_ids"`, `output "cluster_security_group_id"`} {
		if !strings.Contains(outputs, o) {
			t.Errorf("no %s (nodes.yaml needs it)", o)
		}
	}
}

// The teardown Lambda on an Auto Mode cluster: no node group, and only
// deleting the cluster ends its machines, so the compute phase (at the
// TTL) deletes it. Without AUTO_MODE compute still leaves the cluster.
func TestTeardownLambdaAutoModeDeletesTheClusterAtCompute(t *testing.T) {
	needTools(t, "python3")
	fake := t.TempDir()
	if err := os.WriteFile(filepath.Join(fake, "boto3.py"), []byte(fakeBoto3), 0o644); err != nil {
		t.Fatal(err)
	}
	lambdaDir := filepath.Join(integrationDir(t), "k8s", "terraform", "lambda")
	call := func(auto string, nodegroups []string) string {
		t.Helper()
		log := filepath.Join(t.TempDir(), "calls.jsonl")
		raw, _ := json.Marshal(map[string]any{"instances": []string{}, "volumes": []string{"vol-1"}, "nodegroups": nodegroups,
			"lbs": map[string]map[string]string{}})
		cmd := exec.Command("python3", "-I", "-c",
			"import sys; sys.path[:0] = sys.argv[1:3]; import teardown; print(teardown.handler({'phase': 'compute'}, None))",
			fake, lambdaDir)
		cmd.Env = append(cleanEnviron(), "CLUSTER=m4t-1", "FAKE_LOG="+log, "FAKE_STATE="+string(raw),
			"SECOND_SWEEP_DELAY=0", "TTL=2026-12-04T00:00:00Z", "AUTO_MODE="+auto)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("AUTO_MODE=%q: %v\n%s", auto, err, out)
		}
		return readLog(t, log)
	}
	if c := call("1", []string{}); !strings.Contains(c, `["delete_cluster", "m4t-1"]`) || !strings.Contains(c, `["delete_volume", "vol-1"]`) {
		t.Errorf("Auto Mode compute did not delete the cluster and the run's volumes:\n%s", c)
	}
	if c := call("1", []string{"system"}); strings.Contains(c, "delete_cluster") {
		t.Errorf("Auto Mode compute deleted the cluster while a node group was left:\n%s", c)
	}
	if c := call("", []string{}); strings.Contains(c, "delete_cluster") {
		t.Errorf("compute deleted the cluster without AUTO_MODE:\n%s", c)
	}
}

// leak-check.sh's dry run (the M4 run's down runs it): it reads Auto
// Mode's machines, network interfaces, load balancers and security groups
// by EKS's own tag too, the instance profiles that hold the run's roles,
// and the M4 kit's artifacts, and calls nothing.
func TestM4LeakCheckDryRun(t *testing.T) {
	needTools(t, "jq")
	bin, calls := fakeTools(t)
	cmd := exec.Command("bash", k8sFile(t, "m1", "leak-check.sh"), "m4t-1")
	cmd.Env = append(m4Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "DRY_RUN=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if c := readLog(t, calls); c != "" {
		t.Fatalf("the dry run called a tool:\n%s", c)
	}
	lines := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if what, call, ok := strings.Cut(strings.TrimPrefix(l, "dry-run: "), ": "); ok {
			lines[what] = call
		}
	}
	for what, w := range map[string]string{
		"instances (run, cluster, VM)":                "Key=='eks:eks-cluster-name'",
		"network interfaces (VPC CNI, Auto Mode)":     "tag:eks:eks-cluster-name,Values=m4t-1",
		"security groups":                             "tag:eks:eks-cluster-name,Values=m4t-1",
		"load balancers":                              "Key=='eks:eks-cluster-name'",
		"instance profiles (holding the run's roles)": "aws iam list-instance-profiles --query \"InstanceProfiles[?Roles[?starts_with(RoleName, 'm4t-1-')]].InstanceProfileName\"",
	} {
		if !strings.Contains(lines[what], w) {
			t.Errorf("%s lacks %q:\n%s", what, w, out)
		}
	}
	if !strings.Contains(string(out), "k8s-m4/") {
		t.Errorf("lacks the M4 artifacts:\n%s", out)
	}
}

// cluster.sh down on an Auto Mode run whose destroy fails because an
// instance profile still holds the node role: the retry removes the role
// from that profile and deletes it, then destroys again. Only profiles the
// list call returns for the run's own node role are touched.
func TestClusterDownAutoModeRemovesAProfileHoldingTheNodeRole(t *testing.T) {
	needTools(t, "jq", "python3")
	root := t.TempDir()
	for _, f := range []string{"k8s/cluster.sh", "k8s/helm-fetch.sh", "lib/common.sh", "lib/stage.sh"} {
		raw, err := os.ReadFile(filepath.Join(integrationDir(t), f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, f), raw, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(root, "k8s", ".state", "m4t-9")
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	for f, body := range map[string]string{"terraform.tfstate": "{}", "run.tfvars.json": `{"name": "m4t-9", "auto_mode": true, "karpenter": false}`} {
		if err := os.WriteFile(filepath.Join(state, f), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "calls.log")
	stubs := map[string]string{
		"aws": `echo "aws $*" >> "$STUB_LOG"
case "$*" in
  *list-instance-profiles-for-role*) echo "eks-m4t-9-profile" ;;
esac
exit 0`,
		// The full destroy fails once (the role is held), then passes.
		"terraform": `echo "terraform $*" >> "$STUB_LOG"
case "$*" in
  *output*region*) echo us-east-1 ;;
  *destroy*-target=*) ;;
  *destroy*) if [ ! -f "$STUB_LOG.failed" ]; then : > "$STUB_LOG.failed"; exit 1; fi ;;
esac
exit 0`,
		"kubectl": `echo "kubectl $*" >> "$STUB_LOG"; exit 0`,
	}
	for n, b := range stubs {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"+b+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", filepath.Join(root, "k8s", "cluster.sh"), "down", "m4t-9")
	cmd.Env = append(cleanEnviron(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+log)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cluster.sh down: %v\n%s", err, out)
	}
	calls := readLog(t, log)
	order := []string{
		"kubectl delete nodepools.karpenter.sh --all",
		"kubectl delete nodeclasses.eks.amazonaws.com --all",
		"aws iam list-instance-profiles-for-role --role-name m4t-9-node",
		"aws iam remove-role-from-instance-profile --instance-profile-name eks-m4t-9-profile --role-name m4t-9-node",
		"aws iam delete-instance-profile --instance-profile-name eks-m4t-9-profile",
	}
	at := -1
	for _, w := range order {
		i := strings.Index(calls, w)
		if i < 0 || i < at {
			t.Fatalf("%q missing or out of order:\n%s", w, calls)
		}
		at = i
	}
	// The profile goes only on the retry: after the first full destroy (the
	// one that failed), and before the second.
	var full []int
	list := -1
	for i, l := range strings.Split(calls, "\n") {
		if strings.HasPrefix(l, "terraform ") && strings.Contains(l, " destroy ") && !strings.Contains(l, "-target=") {
			full = append(full, i)
		}
		if strings.Contains(l, "list-instance-profiles-for-role") {
			if list >= 0 {
				t.Errorf("the profiles were listed twice:\n%s", calls)
			}
			list = i
		}
	}
	if len(full) != 2 || list < full[0] || list > full[1] {
		t.Errorf("the profile was not removed between the failed destroy and the retry:\n%s", calls)
	}
	if !strings.Contains(string(out), "down: removed instance profile eks-m4t-9-profile, which held the node role m4t-9-node") {
		t.Errorf("the removal is not reported:\n%s", out)
	}
}

// podmode-cluster.sh runs on EKS only when asked by name, through one
// kubeconfig file whose context is that cluster's; then it never calls
// kind or docker, and names that context on every kubectl call. Without
// the opt-in it is the kind proof it was. The fake kubectl answers the
// context; any other call ends the run's whole process group, so the test
// sees the gate and the first call after it.
func TestPodmodeClusterEKSOptIn(t *testing.T) {
	needTools(t, "python3")
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	kubectl := fmt.Sprintf(`#!/bin/sh
echo "kubectl $*" >> %q
case "$*" in *"config current-context"*) echo "$STUB_CTX"; exit 0 ;; esac
kill -s KILL 0
`, calls)
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(kubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"kind", "docker", "curl", "aws"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(fmt.Sprintf("#!/bin/sh\necho \"%s $*\" >> %q\nexit 1\n", n, calls)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	kc := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kc, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const ours = "arn:aws:eks:us-east-1:111122223333:cluster/m4t-1"
	run := func(env ...string) (string, int, string) {
		t.Helper()
		if err := os.WriteFile(calls, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", k8sFile(t, "podmode-cluster.sh"))
		cmd.Env = append(m4Environ(), append([]string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "KUBECONFIG=" + kc}, env...)...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.WaitDelay = 5 * time.Second
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode(), readLog(t, calls)
	}
	for _, c := range []struct {
		name string
		env  []string
		want string
	}{
		{"a bad opt-in", []string{"AEROL_PODCLUSTER_EKS=yes", "STUB_CTX=" + ours}, "AEROL_PODCLUSTER_EKS must be 0 or 1"},
		{"no cluster name", []string{"AEROL_PODCLUSTER_EKS=1", "STUB_CTX=" + ours}, "needs AEROL_PODCLUSTER_EKS_CLUSTER"},
		{"a kubeconfig list", []string{"AEROL_PODCLUSTER_EKS=1", "AEROL_PODCLUSTER_EKS_CLUSTER=m4t-1", "KUBECONFIG=" + kc + ":" + kc, "STUB_CTX=" + ours}, "KUBECONFIG must be one kubeconfig file"},
		{"a kind context", []string{"AEROL_PODCLUSTER_EKS=1", "AEROL_PODCLUSTER_EKS_CLUSTER=m4t-1", "STUB_CTX=kind-aerolvm-podcluster"}, "not EKS cluster m4t-1's"},
		{"another EKS cluster", []string{"AEROL_PODCLUSTER_EKS=1", "AEROL_PODCLUSTER_EKS_CLUSTER=m4t-1", "STUB_CTX=" + ours + "0"}, "not EKS cluster m4t-1's"},
		{"a bad runtime", []string{"AEROL_PODCLUSTER_EKS=1", "AEROL_PODCLUSTER_EKS_CLUSTER=m4t-1", "AEROL_PODCLUSTER_RUNTIME=runc", "STUB_CTX=" + ours}, "AEROL_PODCLUSTER_RUNTIME is docker or gvisor"},
	} {
		out, code, got := run(c.env...)
		if code != 2 || !strings.Contains(out, c.want) || !strings.Contains(out, "nothing ran") {
			t.Errorf("%s: exit %d (want 2), want %q\n%s", c.name, code, c.want, out)
		}
		for _, l := range strings.Split(strings.TrimSpace(got), "\n") {
			if l != "" && !strings.HasSuffix(l, "config current-context") {
				t.Errorf("%s: a call past the gate: %s", c.name, l)
			}
		}
	}

	// Asked for by name, with that cluster's context: past the gate, no kind
	// or docker, and the first cluster call names the context.
	out, _, got := run("AEROL_PODCLUSTER_EKS=1", "AEROL_PODCLUSTER_EKS_CLUSTER=m4t-1", "STUB_CTX="+ours)
	if !strings.Contains(out, "EKS cluster m4t-1: its machines pull") {
		t.Errorf("the EKS run did not pass the gate:\n%s", out)
	}
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "config current-context") ||
		!strings.Contains(lines[1], "kubectl --kubeconfig "+kc+" --context "+ours+" -n aerolvm-system get aerolcluster aerolvm") {
		t.Errorf("the EKS run's calls:\n%s", got)
	}

	// The default is the kind proof: it asks kind, and refuses with no kind
	// cluster of that name.
	out, code, got := run("STUB_CTX=" + ours)
	if code != 2 || !strings.Contains(out, "no kind cluster named aerolvm-podcluster") || !strings.Contains(got, "kind get clusters") ||
		strings.Contains(got, "kubectl") {
		t.Errorf("the kind default: exit %d, calls %q\n%s", code, got, out)
	}
}
