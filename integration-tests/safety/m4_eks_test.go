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

// bash4 is a bash of version 4 or newer (m1-eks.sh and m4-eks.sh need
// one), or a skip.
func bash4(t *testing.T) string {
	t.Helper()
	for _, b := range []string{"bash", "/opt/homebrew/bin/bash", "/usr/local/bin/bash"} {
		if bashMajor(b) >= 4 {
			p, _ := exec.LookPath(b)
			return p
		}
	}
	t.Skip("the M1 and M4 kits need bash 4 or newer")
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
		"PLAN machines: EKS Auto Mode, NodePool of m7i.xlarge,m6i.xlarge,m5.xlarge, at most 20 CPUs at once",
		"Auto Mode fee 12%", "TOTAL 151 min", "ceiling $8.00",
		// up says it applies once more on a network error (cluster_up).
		"dry-run: (cluster.sh up runs terraform apply once more, 30s later, if an AWS request got no answer for a network error",
		// Every step's calls.
		"cluster.sh up m4t-1 --auto-mode --ttl 4h --zones 2 --type m7i.xlarge --ecr aerolvm\\,aerolvm-operator --teardown",
		"kind: NodeClass", "kind: NodePool", `- id: "subnet-dry-a"`, `cpu: "20"`, `"aerol:run": "m4t-1"`,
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
		// n1-stats.py ran for real on the preflight's sample, stages and all.
		"preflight: n1-stats.py read the sample: pm-cold stages p50 ms (n=2): create=5490.0 svc_validate=0.2",
		"API POST /v1/cluster/nodes/aerolvm-worker-b/cordon", "API POST /v1/cluster/nodes/aerolvm-worker-b/uncordon",
		// Before the proof: what N1 left is freed, then room is waited for.
		"API GET /v1/sandboxes", "-n m4-bench delete pod m4-bench --ignore-not-found --wait=false",
		"(wait up to 600s) room for a proof sandbox in every zone",
		"AEROL_PODCLUSTER_EKS=1 AEROL_PODCLUSTER_EKS_CLUSTER=m4t-1", "AEROL_PODCLUSTER_RUNTIME=gvisor",
		"AEROL_PODCLUSTER_CPU=0.25 AEROL_PODCLUSTER_MEMORY_MB=512",
		// The proof keeps the PolicyEndpoints at each gateway check.
		"AEROL_PODCLUSTER_MEMORY_MB=512 AEROL_PODCLUSTER_POLICY_FILE=", "/.state/m4t-1/evidence/policyendpoints.txt AEROL_PODCLUSTER_PORT=21421",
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
	// N1 ends, then its sandboxes and bench pod go, then the wait, then the proof.
	if i, j, k, l := strings.Index(out, "pm-exec 20"), strings.Index(out, "API GET /v1/sandboxes"),
		strings.Index(out, "(wait up to 600s) room"), strings.Index(out, "AEROL_PODCLUSTER_EKS=1"); !(i < j && j < k && k < l) {
		t.Errorf("not N1, the release, the room wait, then the proof: %d %d %d %d", i, j, k, l)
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
		"nodes.yaml":     {`role: "dry-node_role_name"`, `- id: "subnet-dry-b"`, `size: "200Gi"`, "values: [m7i.xlarge, m6i.xlarge, m5.xlarge]"},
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
	// Five machines: the NodePool's 20 CPUs leave room for the proof's
	// machine with N1's four still up (run m4p-1205b had 16 and none).
	// A run whose steps all take 1.25 times as long (Margin) must stay
	// under M4_COST_LIMIT ($5.50), or the cost guard would stop it.
	if est.PerHour < 1.2 || est.PerHour > 1.4 || est.Machines != 5 || est.Planned > 4 || est.Margin >= 5.5 || est.Worst > 7 || est.Ceiling != 8 {
		t.Errorf("the estimate left its budget: %+v", est)
	}
	for _, c := range []struct {
		name string
		env  []string
		args []string
		want string
	}{
		{"past the ceiling", []string{"DRY_RUN=1", "M4_CEILING=5"}, []string{"m4t-3", "all"}, "REFUSED: the worst case $6.65 passes the ceiling $5.00"},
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
		{[]string{"M4_ROOM_WAIT=10m"}, []string{"m4t-1", "all"}, "M4_ROOM_WAIT is a whole number"},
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
	if out, code := run("--cell-start", fmt.Sprint(now-600), "--done", "up", "--limit", "5.5"); code != 0 || !strings.Contains(out, "COST spent $0.2") {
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
	// A phase whose watch could not start: said as it is, never as 0.
	b.WriteString("N1 pm-burst writes not counted: no watch of pods and events (see the warning above)\n")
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
		"pm-burst writes not counted: no watch of pods and events",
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
		// A watch that never started (no file): not counted, and no 0s.
		{"no watch", filepath.Join(dir, "none"), filepath.Join(dir, "none"),
			"N1 pm-burst writes not counted: no watch of pods and events (see the warning above)\n"},
	} {
		out, err := exec.Command("bash", hp, c.pods, c.events).CombinedOutput()
		if err != nil || string(out) != c.want {
			t.Errorf("%s: %v\n%s\nwant:\n%s", c.name, err, out, c.want)
		}
	}
	// Review of #1612: Failed and BackOff events name the toolbox image,
	// and its ECR address starts with the account ID. Each N1E line is
	// masked, before its message is cut, so the raw ID never reaches the
	// bench log.
	pull := strings.Join([]string{
		`{"type":"ADDED","object":{"metadata":{"uid":"e4"},"reason":"Failed","source":{"component":"kubelet"},"involvedObject":{"name":"sb-2"},"firstTimestamp":"2026-12-05T05:00:03Z","lastTimestamp":"2026-12-05T05:00:03Z","count":1,"message":"Failed to pull image \"111122223333.dkr.ecr.us-east-1.amazonaws.com/aerolvm/toolbox:0.7.7\": not found"}}`,
		`{"type":"ADDED","object":{"metadata":{"uid":"e5"},"reason":"BackOff","source":{"component":"kubelet"},"involvedObject":{"name":"sb-2"},"firstTimestamp":"2026-12-05T05:00:04Z","lastTimestamp":"2026-12-05T05:00:09Z","count":3,"message":"Back-off pulling image \"111122223333.dkr.ecr.us-east-1.amazonaws.com/aerolvm/toolbox:0.7.7\""}}`,
		`{"type":"ADDED","object":{"metadata":{"uid":"e6"},"reason":"Failed","source":{"component":"kubelet"},"involvedObject":{"name":"sb-3"},"message":"` + strings.Repeat("x", 152) + `111122223333.dkr.ecr"}}`,
	}, "\n")
	ef2 := filepath.Join(dir, "pull-events")
	if err := os.WriteFile(ef2, []byte(pull+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("bash", hp, pf, ef2).CombinedOutput()
	for _, w := range []string{
		`N1E pm-burst Failed sb-2 first=2026-12-05T05:00:03Z last=2026-12-05T05:00:03Z count=1 Failed to pull image "<account>.dkr.ecr.us-east-1.amazonaws.com/aerolvm/toolbox:0.7.7": not found`,
		`N1E pm-burst BackOff sb-2 first=2026-12-05T05:00:04Z last=2026-12-05T05:00:09Z count=3 Back-off pulling image "<account>.dkr.ecr.us-east-1.amazonaws.com/aerolvm/toolbox:0.7.7"`,
		"N1E pm-burst Failed sb-3 first=- last=- count=1 " + strings.Repeat("x", 152) + "<account\n",
	} {
		if err != nil || !strings.Contains(string(out), w) {
			t.Errorf("Failed and BackOff events: %v, lacks %q:\n%s", err, w, out)
		}
	}
	if strings.Contains(string(out), "111122223333") || strings.Contains(string(out), "11112222") {
		t.Errorf("the account ID, or part of it, is in the N1E lines:\n%s", out)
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

// m4FuncHarness is a bash script: pre, then m1-lib.sh's functions libFns
// and m4-eks.sh's functions fns, then body. It returns the script's path.
func m4FuncHarness(t *testing.T, pre string, libFns, fns []string, body string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(pre + "\n")
	for _, fn := range libFns {
		b.WriteString(shellFunc(t, "m1/m1-lib.sh", fn))
	}
	for _, fn := range fns {
		b.WriteString(shellFunc(t, "m4/m4-eks.sh", fn))
	}
	b.WriteString(body + "\n")
	p := filepath.Join(t.TempDir(), "harness.sh")
	if err := os.WriteFile(p, []byte(b.String()), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func runM4Func(t *testing.T, script string, env ...string) string {
	t.Helper()
	cmd := exec.Command(bash4(t), script)
	cmd.Env = append(m4Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

// record_machines keeps the NodeClaims with their times, the nodes and the
// events, masked: an event or a providerID can name the account.
func TestM4RecordMachinesMasks(t *testing.T) {
	needTools(t, "python3", "perl")
	out := t.TempDir()
	script := m4FuncHarness(t, `dry=0 sns=aerolvm-sandboxes
ctx_ok() { :; }
kr() {
  case "$*" in
    *"nodeclaims.karpenter.sh -o json"*) echo '{"items":[{"metadata":{"name":"nc-1","creationTimestamp":"2026-12-05T05:00:00Z","labels":{"node.kubernetes.io/instance-type":"m6i.xlarge","topology.kubernetes.io/zone":"us-east-1b"}},"status":{"nodeName":"i-1","conditions":[{"type":"Launched","status":"True","lastTransitionTime":"2026-12-05T05:00:30Z"}]}}]}' ;;
    *) echo "kr $*: Failed to pull image 111122223333.dkr.ecr.us-east-1.amazonaws.com/t:1" ;;
  esac
}`, []string{"masked"}, []string{"record_machines"}, `record_machines "$OUT/m.txt"`)
	runM4Func(t, script, "OUT="+out)
	got := readLog(t, filepath.Join(out, "m.txt"))
	for _, w := range []string{
		"nc-1 created=2026-12-05T05:00:00Z Launched=2026-12-05T05:00:30Z Registered=- Initialized=- Ready=- node=i-1 m6i.xlarge us-east-1b",
		"== events in aerolvm-sandboxes, oldest first", "<account>.dkr.ecr.us-east-1.amazonaws.com/t:1",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("lacks %q:\n%s", w, got)
		}
	}
	if strings.Contains(got, "111122223333") {
		t.Errorf("the account ID is on disk:\n%s", got)
	}
}

// masked (m1-lib.sh, used for proof.txt and bench.log) writes each line as
// it comes. Into a file, perl would hold up to about 8 KB until its input
// ends, and a run stopped meanwhile would lose that much of proof.txt.
func TestM4MaskedWritesEachLine(t *testing.T) {
	needTools(t, "perl")
	dir := t.TempDir()
	p := filepath.Join(dir, "m.sh")
	if err := os.WriteFile(p, []byte(shellFunc(t, "m1/m1-lib.sh", "masked")+`masked > "$OUT/out"`+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", p)
	cmd.Env = append(m4Environ(), "OUT="+dir)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// The input stays open while the file is read: only a flush puts the
	// line there before the end.
	defer func() { _ = in.Close(); _ = cmd.Wait() }()
	if _, err := in.Write([]byte("PASS a 111122223333\n")); err != nil {
		t.Fatal(err)
	}
	want := "PASS a <account>\n"
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		got, _ := os.ReadFile(filepath.Join(dir, "out"))
		if string(got) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after 10 s the file has %q, want %q: the line is held, not written", got, want)
		}
	}
}

// step_proof masks podmode-cluster.sh's output as it writes proof.txt;
// writes a line for each FAIL and each NOT PROVEN (as NOT-PROVEN, never
// FAIL) and each NOTE (as INFO), then the counts with the SKIPs; fails a
// run that exited 0 with a SKIP, or with no PASS; and keeps nothing when
// the mask fails or gives nothing. It first waits for room (proof_room)
// with the proof's own sandbox size; with no room, podmode-cluster.sh does
// not run, and a SKIP line says so (run m4p-1205d: the create waited out
// its 300 s and read as AerolVM's FAIL).
func TestM4StepProofLines(t *testing.T) {
	needTools(t, "perl")
	for _, c := range []struct {
		name, lines, rc, maskFails string
		want                       func(proof string) string // m4.txt
		kept                       bool                      // proof.txt has the lines
		noRoom                     bool
	}{
		{"no room for its sandboxes", "PASS a\n", "0", "",
			func(string) string {
				return "SKIP proof podmode-cluster.sh did not run: no room for its sandboxes (the room line above says why)\n"
			}, false, true},
		{"a FAIL that names the account", "== the install\nPASS the AerolCluster is Ready\n" +
			"FAIL the cut-off worker: Error from server (Forbidden): User \"arn:aws:sts::111122223333:assumed-role/x/y\" cannot list\n" +
			"SKIP 90 s cut off: no state\nNOT PROVEN the cut-off worker is seen as not serving: on EKS it was Serving\n", "1", "",
			func(p string) string {
				return "FAIL proof the cut-off worker: Error from server (Forbidden): User \"arn:aws:sts::<account>:assumed-role/x/y\" cannot list\n" +
					"NOT-PROVEN proof the cut-off worker is seen as not serving: on EKS it was Serving\n" +
					"FAIL proof podmode-cluster.sh exited 1: 1 FAIL, 1 PASS, 1 SKIP, 1 NOT PROVEN (each FAIL above; " + p + ")\n"
			}, true, false},
		{"passed, one NOT PROVEN", "PASS a\nNOT PROVEN b: c\n", "0", "",
			func(string) string {
				return "NOT-PROVEN proof b: c\nPASS proof podmode-cluster.sh on EKS: 1 steps passed, 0 skipped, 1 not proven\n"
			}, true, false},
		// Review of #1618: the NOTE that the cut reached another worker was
		// only in proof.txt. It is an INFO line now, and decides nothing.
		{"passed, with a NOTE", "PASS a\nNOTE the cut (ClusterNetworkPolicy) also reaches aerolvm-general-qafyx: same node\nPASS b\n", "0", "",
			func(string) string {
				return "INFO proof the cut (ClusterNetworkPolicy) also reaches aerolvm-general-qafyx: same node\n" +
					"PASS proof podmode-cluster.sh on EKS: 2 steps passed, 0 skipped, 0 not proven\n"
			}, true, false},
		{"a SKIP in a run that exited 0", "PASS a\nSKIP b: c\n", "0", "",
			func(p string) string {
				return "FAIL proof podmode-cluster.sh exited 0: 0 FAIL, 1 PASS, 1 SKIP, 0 NOT PROVEN (each FAIL above; " + p + ")\n"
			}, true, false},
		{"the mask fails", "FAIL a: 111122223333\n", "1", "1",
			func(string) string {
				return "FAIL proof podmode-cluster.sh exited 1, and its output could not be masked, so none of it is kept\n"
			}, false, false},
		// A perl that exits 0 but writes nothing: "0 steps passed" must not pass.
		{"the mask gives nothing", "PASS a\nPASS b\n", "0", "silent",
			func(string) string {
				return "FAIL proof podmode-cluster.sh exited 0, and nothing came out of the mask, so there is nothing to check\n"
			}, false, false},
		{"exited 0, and no PASS", "== the install\n", "0", "",
			func(p string) string {
				return "FAIL proof podmode-cluster.sh exited 0: 0 FAIL, 0 PASS, 0 SKIP, 0 NOT PROVEN (each FAIL above; " + p + ")\n"
			}, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			k8s := filepath.Join(out, "k8s")
			if err := os.MkdirAll(k8s, 0o755); err != nil {
				t.Fatal(err)
			}
			stub := "echo \"podmode-cluster.sh ran: cpu=$AEROL_PODCLUSTER_CPU memory=$AEROL_PODCLUSTER_MEMORY_MB\" >> \"$OUT/calls\"\n" +
				"cat \"$STUB_LINES\"\nexit \"$STUB_RC\"\n"
			if err := os.WriteFile(filepath.Join(k8s, "podmode-cluster.sh"), []byte(stub), 0o644); err != nil {
				t.Fatal(err)
			}
			lines := filepath.Join(out, "lines")
			if err := os.WriteFile(lines, []byte(c.lines), 0o644); err != nil {
				t.Fatal(err)
			}
			script := m4FuncHarness(t, `set -euo pipefail
sd="$OUT" dry=0 name=m4t-1 ns=aerolvm-system K8S="$OUT/k8s"
gate() { :; }
record_machines() { echo "machines $1" >> "$OUT/calls"; }
proof_room() { echo "proof_room $*" >> "$OUT/calls"; [[ -z "${NO_ROOM:-}" ]]; }
x() { echo "x $*" >> "$OUT/calls"; }
result() { echo "$1 $2 ${3:-}" >> "$sd/m4.txt"; }`, []string{"masked"}, []string{"step_proof"},
				`case "${MASK_FAILS:-}" in
  "") ;;
  silent) masked() { cat > /dev/null; } ;;
  *) masked() { cat > /dev/null; return 1; } ;;
esac
mkdir -p "$sd/evidence"
step_proof`)
			noRoom := ""
			if c.noRoom {
				noRoom = "1"
			}
			runM4Func(t, script, "OUT="+out, "STUB_LINES="+lines, "STUB_RC="+c.rc, "MASK_FAILS="+c.maskFails, "NO_ROOM="+noRoom)
			calls := readLog(t, filepath.Join(out, "calls"))
			if !strings.Contains(calls, "proof_room 0.25 512 10\n") {
				t.Errorf("no wait for room for a 0.25 CPU, 512 MB, 10 GB sandbox:\n%s", calls)
			}
			if ran := strings.Contains(calls, "podmode-cluster.sh ran: cpu=0.25 memory=512\n"); ran == c.noRoom {
				t.Errorf("podmode-cluster.sh ran (with the room's size): %v, want %v:\n%s", ran, !c.noRoom, calls)
			}
			proof := filepath.Join(out, "evidence", "proof.txt")
			if got, want := readLog(t, filepath.Join(out, "m4.txt")), c.want(proof); got != want {
				t.Errorf("m4.txt:\n%s\nwant:\n%s", got, want)
			}
			p := readLog(t, proof)
			if strings.Contains(p, "111122223333") {
				t.Errorf("proof.txt has the account ID:\n%s", p)
			}
			if (p != "") != c.kept {
				t.Errorf("proof.txt kept: %v, want %v:\n%s", p != "", c.kept, p)
			}
			if !strings.Contains(calls, "machines "+filepath.Join(out, "evidence", "proof-machines.txt")) {
				t.Errorf("no machines record")
			}
		})
	}
}

// step_n1 masks each phase's log as it copies it out of the bench pod:
// bench.sh masks its N1E lines too, but a line it does not know can still
// name the account (an ECR image address starts with it). A mask that
// gives nothing leaves no N1 line, and N1 FAILs (NO DATA), never passes.
func TestM4N1CopyIsMasked(t *testing.T) {
	needTools(t, "python3", "perl")
	for _, c := range []struct{ name, silent, result string }{
		{"masked", "", "PASS n1 pm-cold: n=1 failed=0 p50=900"},
		{"the mask gives nothing", "1", "FAIL n1 NO DATA: no N1 line in "},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			script := m4FuncHarness(t, `set -euo pipefail
sd="$OUT" dry=0 HERE="$M4_DIR"
gate() { :; }; bench_up() { :; }; worker_pods() { echo w1; }; api_cordon() { :; }; api_uncordon() { :; }
machine_of() { echo m1; }; k() { :; }; wait_until() { return 0; }; bench_done() { :; }; bench_stop() { :; }
say() { :; }; record_machines() { :; }
result() { echo "$1 $2 ${3:-}" >> "$sd/m4.txt"; }
kubectl() {
  case "$*" in *"cat /tmp/n1-"*)
    local p="$*"; p="${p##*/tmp/n1-}"; p="${p%.log}"
    echo "N1 $p 1: 900 ms"
    echo "N1 $p warning: image 111122223333.dkr.ecr.us-east-1.amazonaws.com/aerolvm/toolbox:1 not found" ;;
  esac
}`, []string{"masked"}, []string{"step_n1"}, `[ -z "${SILENT:-}" ] || masked() { cat > /dev/null; }
step_n1`)
			runM4Func(t, script, "OUT="+out, "M4_DIR="+k8sFile(t, "m4"), "SILENT="+c.silent,
				"M4_N1_COLD=1", "M4_N1_WARM=1", "M4_N1_BURST=1", "M4_N1_EXEC=1")
			got := readLog(t, filepath.Join(out, "evidence", "n1", "bench.log"))
			if strings.Contains(got, "111122223333") || (c.silent == "" && !strings.Contains(got, "N1 pm-exec warning: image <account>.dkr.ecr.us-east-1.amazonaws.com/aerolvm/toolbox:1")) {
				t.Errorf("bench.log is not masked:\n%s", got)
			}
			if m4 := readLog(t, filepath.Join(out, "m4.txt")); !strings.HasPrefix(m4, c.result) || strings.Count(m4, "\n") != 1 {
				t.Errorf("m4.txt: %q, want one line that starts %q", m4, c.result)
			}
		})
	}
}

// pm_watch_start watches from a list's resourceVersion, and starts no
// watch without one: a watch from none replays every pod and event
// already there as ADDED, and pm_writes would count them as the phase's.
func TestM4BenchPodModeWatchStart(t *testing.T) {
	needTools(t, "jq")
	fn := strings.ReplaceAll(shellFunc(t, "n1/bench.sh", "pm_watch_start"), "/tmp/pw.", "$OUT/pw.")
	for _, c := range []struct {
		name, list, want string
		watches          int
	}{
		{"a resourceVersion", `{"metadata":{"resourceVersion":"42"}}`, "", 2},
		{"none", `{"metadata":{}}`, "N1 pm-cold warning: no resourceVersion for pods, so no watch of them\nN1 pm-cold warning: no resourceVersion for events, so no watch of them\n", 0},
		{"the list failed", "", "N1 pm-cold warning: no resourceVersion for pods, so no watch of them\nN1 pm-cold warning: no resourceVersion for events, so no watch of them\n", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			hp := filepath.Join(out, "harness.sh")
			pre := `phase=pm-cold WATCH_NS=aerolvm-sandboxes
sleep() { :; }
kubectl() { echo "kubectl $*" >> "$OUT/calls"; case "$*" in *limit=1*) printf '%s' "$STUB_LIST" ;; esac; }
`
			if err := os.WriteFile(hp, []byte(pre+fn+"pm_watch_start\nwait\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", hp)
			cmd.Env = append(m4Environ(), "OUT="+out, "STUB_LIST="+c.list)
			got, err := cmd.CombinedOutput()
			if err != nil || string(got) != c.want {
				t.Errorf("%v: got %q, want %q", err, got, c.want)
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			if n := strings.Count(calls, "watch=true&resourceVersion=42"); n != c.watches {
				t.Errorf("%d watches from resourceVersion 42, want %d:\n%s", n, c.watches, calls)
			}
			if strings.Contains(calls, "resourceVersion=\n") || strings.Contains(calls, "resourceVersion=null") {
				t.Errorf("a watch from no resourceVersion:\n%s", calls)
			}
			for _, r := range []string{"pods", "events"} {
				if _, err := os.Stat(filepath.Join(out, "pw."+r)); (err == nil) != (c.watches > 0) {
					t.Errorf("pw.%s there: %v, want %v", r, err == nil, c.watches > 0)
				}
			}
		})
	}
}

// m4ExitHarness is a bash script holding m4-eks.sh's real stop_run and its
// whole "running steps" section (run_check, stop_check, on_exit, the
// traps, the step loop and the exit codes), around stubs that log to
// $OUT/log. Each step logs "start <step>", and the one FAIL_STEP names
// runs a command that fails. step_down sets down_failed for DOWN_FAILS=1.
// on_exit's teardown (teardown_detached) runs step_down here, so a
// teardown shows as a second "down-done".
func m4ExitHarness(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile(k8sFile(t, "m4/m4-eks.sh"))
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(src), "\n# --- running steps")
	if i < 0 {
		t.Fatal(`m4-eks.sh has no "# --- running steps" section`)
	}
	var b strings.Builder
	b.WriteString(`set -euo pipefail
SELF="$0"
sd="$OUT"; dry=0; name=m4t-1; HERE="$OUT"; K8S="$OUT/k8s"; refused=0; gated=0; made_here=0
log() { echo "$*" >> "$OUT/log"; }
say() { log "say $*"; }
result() { log "result $1 $2"; echo "$1 $2 ${3:-}" >> "$sd/m4.txt"; }
m4_diag() { log "diag $1"; }
lift_cordons() { :; }
gw_keeper_start() { :; }
gw_keeper_stop() { :; }
gate() { :; }
cost_check() { :; }
record_ids() { :; }
refresh_credentials() { :; }
teardown_detached() { log "teardown $*"; step_down; }
bad() { echo "bad: $*" >&2; exit 2; }
plan() { :; }
n1_preflight() { :; }
behave() { log "start $1"; if [[ "${FAIL_STEP:-}" == "$1" ]]; then false; fi; log "end $1"; }
step_down() { log down-start; [[ -z "${DOWN_FAILS:-}" ]] || down_failed=1; log down-done; }
# up makes the cluster: on_exit tears down only what this process made.
step_up() { made_here=1; behave up; }
`)
	for _, s := range []string{"estimate", "nodes", "build", "install", "verify", "n1", "proof", "final"} {
		b.WriteString("step_" + s + "() { behave " + s + "; }\n")
	}
	b.WriteString(shellFunc(t, "m4/m4-eks.sh", "stop_run"))
	// child_pids: kill_tree's child lookup (in the running steps below).
	b.WriteString(shellFunc(t, "m1/m1-lib.sh", "child_pids"))
	b.WriteString(string(src[i:]))
	return b.String()
}

// A run with a FAIL line of its own exits 7 once its steps are done, and
// exit 7 never tears it down (review of #1612: with the verdict latch gone,
// checks run with M4_TEARDOWN_ON_EXIT=1 were torn down). An earlier run's
// FAIL lines do not count; a leak (6) wins over 7; a core step that fails
// in `all` still tears the run down.
func TestM4FailedCheckFailsTheRun(t *testing.T) {
	bash := bash4(t)
	for _, tc := range []struct {
		desc  string
		steps []string
		env   []string
		old   string // m4.txt before the run
		code  int
		downs int // "down-done" lines: step_down runs
	}{
		{desc: "all, a check fails", steps: []string{"all"}, env: []string{"FAIL_STEP=proof"}, code: 7, downs: 1},
		{desc: "checks alone, teardown on exit asked", steps: []string{"verify", "proof"},
			env: []string{"FAIL_STEP=proof", "M4_TEARDOWN_ON_EXIT=1"}, code: 7},
		{desc: "an earlier run's FAIL", steps: []string{"verify"}, old: "FAIL proof an earlier run\n", code: 0},
		{desc: "a leak and a FAIL", steps: []string{"proof", "down"}, env: []string{"FAIL_STEP=proof", "DOWN_FAILS=1"}, code: 6, downs: 1},
		{desc: "all, a core step fails", steps: []string{"all"}, env: []string{"FAIL_STEP=build"}, code: 1, downs: 1},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "terraform.tfstate"), []byte(`{"resources": [{"type": "aws_eks_cluster"}]}`+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.old != "" {
				if err := os.WriteFile(filepath.Join(dir, "m4.txt"), []byte(tc.old), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			// The leak check's CLI gate, which a run with up asks first.
			if err := os.MkdirAll(filepath.Join(dir, "k8s", "m1"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "k8s", "m1", "leak-check.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			harness := writeHarness(t, dir, "m4-eks.sh", m4ExitHarness(t))
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bash, append([]string{harness}, tc.steps...)...)
			cmd.Env = append(m4Environ(), append([]string{"OUT=" + dir}, tc.env...)...)
			out, err := cmd.CombinedOutput()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			log := readLog(t, filepath.Join(dir, "log"))
			if code != tc.code {
				t.Errorf("exit %d, want %d:\n%s\n%s", code, tc.code, log, out)
			}
			if n := strings.Count(log, "down-done"); n != tc.downs {
				t.Errorf("down ran %d times, want %d:\n%s", n, tc.downs, log)
			}
		})
	}
}
