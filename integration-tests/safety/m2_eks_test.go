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

	"github.com/aerol-ai/microvm/pkg/models"
)

// The M2-on-EKS kit (k8s/m2-eks: m2-eks.sh, proof.sh, cost.py,
// vm-bench.sh, the NodeClass and values files). It spends real AWS money
// when it runs, so these run it offline, around fake aws, terraform,
// kubectl and Helm that fail and record every call: a dry run of each phase
// prints the plan, the cost and every call and makes none; the phases are
// separable; up refuses past the ceiling; a bad setting runs nothing; the
// KMS keys are scheduled for deletion before the cluster goes and the leak
// checks run after it; and the proof's verdicts pass only on what they
// check. No AWS, no network.

// m2eEnviron is os.Environ() without the kit's own settings.
func m2eEnviron() []string {
	var env []string
	for _, e := range os.Environ() {
		skip := false
		for _, p := range []string{"M2E_", "M1_", "M1LIB_", "M2_", "DRY_RUN=", "AEROL_", "HELM=", "KUBECONFIG="} {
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

// m2eKit is a git repository of the test's own holding the kit and what it
// reads from the checkout, so a run's state folder and the commit it builds
// are the test's. It returns the repository's root.
func m2eKit(t *testing.T) string {
	t.Helper()
	needTools(t, "git", "python3", "jq", "awk", "perl")
	root := t.TempDir()
	put := func(src, rel string) {
		raw, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, raw, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ents, err := os.ReadDir(k8sFile(t, "m2-eks"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Type().IsRegular() {
			put(k8sFile(t, "m2-eks", e.Name()), filepath.Join("integration-tests", "k8s", "m2-eks", e.Name()))
		}
	}
	for _, rel := range []string{"m1/m1-lib.sh", "m1/leak-check.sh", "m2/spb_kms_aws.py", "m2/leak-check.sh", "m2/lib.sh",
		"m2/spa-pod.sh", "m2/spa-bench.py", "m4/n1-stats.py", "cluster.sh", "lib.sh"} {
		put(k8sFile(t, rel), filepath.Join("integration-tests", "k8s", rel))
	}
	for _, rel := range []string{"packaging/eks/nitro-node.sh", "packaging/guest-initrd/nitro.env", "packaging/guest-kernel/nitro.env",
		"packaging/guest-initrd/build.sh", "packaging/guest-kernel/build.sh"} {
		put(filepath.Join(repoRoot(t), rel), rel)
	}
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

// m2eRun runs the kit's m2-eks.sh in root with fake tools first on PATH
// (each records its call and exits 99, unless tools gives a script). It
// returns the combined output, the exit code and every recorded call.
func m2eRun(t *testing.T, root string, tools map[string]string, env []string, args ...string) (string, int, string) {
	t.Helper()
	bash := bash4(t)
	bin, calls := fakeTools(t)
	for n, body := range tools {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, append([]string{filepath.Join(root, "integration-tests", "k8s", "m2-eks", "m2-eks.sh")}, args...)...)
	// The local preflight's seam (m2ePreflightEnv), before env: a test's own
	// settings win.
	cmd.Env = append(m2eEnviron(), append(append([]string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "CALLS=" + calls},
		m2ePreflightEnv(t, env)...), env...)...)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("m2-eks.sh %v: %v\n%s", args, err, out)
	}
	return string(out), code, readLog(t, calls)
}

// inOrder fails unless each string is in out after the one before it.
func inOrder(t *testing.T, out string, want ...string) {
	t.Helper()
	at := 0
	for _, w := range want {
		i := strings.Index(out[at:], w)
		if i < 0 {
			t.Errorf("%q is not in the output after %d (or not at all)", w, at)
			return
		}
		at += i + len(w)
	}
}

var twelveDigits = regexp.MustCompile(`(^|[^0-9])[0-9]{12}([^0-9]|$)`)

func TestM2EKSDryRunAllPrintsEveryCallAndMakesNone(t *testing.T) {
	root := m2eKit(t)
	out, code, calls := m2eRun(t, root, nil, []string{"DRY_RUN=1"}, "m2t-1", "all")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if calls != "" {
		t.Fatalf("a dry run called a tool:\n%s", calls)
	}
	for _, w := range []string{
		"PLAN m2 run m2t-1: phases kvm,nitro,confidential, scope all; steps up build base kvm-nodes kvm-install kvm-verify kvm-n1 kvm-features kvm-cluster kvm-off nitro-nodes nitro-install nitro-verify nitro-n1 nitro-features nitro-cluster nitro-off kms-up conf-install conf-verify conf-proof conf-off kms-down final down",
		"TOTAL 366 min", "worst $11.83", "stop $10.50", "ceiling $12.00",
		// up says it applies once more on a network error (cluster_up).
		"dry-run: (cluster.sh up runs terraform apply once more, 30s later, if an AWS request got no answer for a network error",
		"cluster.sh up m2t-1 --karpenter --workers 0 --system 2 --system-type m7i.xlarge --type m8i.xlarge --zones 2 --ttl 9h --ebs-csi --network-policy --ecr aerolvm\\,aerolvm-runtime\\,aerolvm-operator\\,aerolvm-netprobe --teardown",
		// The pools: nested virtualization, then Nitro Enclaves with the pool.
		"cpuOptions: { nestedVirtualization: enabled }", "enclaveOptions: { enabled: true }", "pool='6G@0'",
		`"aerol:run": "m2t-1"`, `cpu: "12"`, "values: [us-east-1a, us-east-1b]",
		"(wait up to 900s) a machine of the firecracker-kvm pool Ready, tagged aerol:run=m2t-1",
		// verify probes from a VM of each runtime.
		"aerolvm k8s verify (kvm), --skip-signatures (dev images), --probe-runtimes gvisor,firecracker",
		"aerolvm k8s verify (nitro), --skip-signatures (dev images), --probe-runtimes gvisor,firecracker-nitro",
		// The confidential pool probes from gVisor only: the host can run no
		// probe in a sealed sandbox.
		"aerolvm k8s verify (conf), --skip-signatures (dev images), --probe-runtimes gvisor\n",
		// The local preflight, for real (the binaries from M2E_PREBUILT).
		"preflight: local commands: ok", "preflight: cost.py, as the cost check after each step runs it: ok", "preflight: n1-stats.py: ok",
		"preflight: the aerolvm CLI (verify, conf-proof): ok", "preflight: envbox-seal (conf-proof's sealed env): ok (sealed a test env to a throwaway P-256 key and opened it again)",
		"preflight: aerolvm-netprobe (conf-wall's probe): ok (one run on loopback: a listener answered, port 1 refused, a silent UDP port timed out, no NSM here (no document); the program exited after its run)",
		// conf-wall: verify's sealed probe with the run's own probe image, by
		// its digest, and the run's role tag.
		"dry-run: aerolvm k8s verify --namespace aerolvm-system --worker-namespace aerolvm-workers --release aerolvm --cluster aerolvm --skip-signatures --probe-runtimes gvisor --probe-image public.ecr.aws/docker/library/alpine:3.20 --sealed-probe --sealed-probe-image 111122223333.dkr.ecr.us-east-1.amazonaws.com/m2t-1/aerolvm-netprobe@sha256:0000000000000000000000000000000000000000000000000000000000000000 --sealed-probe-registry-auth-file ",
		"/ecr-auth.json --role-tag kms --aws-role-arn ",
		"preflight: a SigV4 PUT link (conf-proof's presign): ok", "preflight: AWS credentials that outlast the run: ok (dry-run:",
		"m2/spa-pod.sh --api http://aerolvm-gateway.aerolvm-system:21212 --token aerolvm-system/aerolvm-admin/token",
		// Around SP-A's bench, each worker's CPU counters and, after it, its
		// cgroup setup: said, not read.
		"dry-run: kubectl exec aerolvm-worker-a -c agent -- sh: its cgroup's cpu.max and cpu.stat",
		"dry-run: kubectl exec aerolvm-worker-c -c runtime -- sh: its cgroup's cpu.max and cpu.stat",
		"dry-run: kubectl exec aerolvm-worker-b -c agent -- its cgroup2 mount and the VMs' cgroup",
		"bash /bench/vm-bench.sh warm 20",
		// The failover and the drain go through the worker's delete guard
		// and the machine's cordon.
		"annotate pod aerolvm-worker-a aerolvm.io/force-delete=true --overwrite",
		"\"failover\":{\"policy\":\"recreate\"}", "\"network_block_all\":true",
		// The KMS pieces, the role tag the role trusts, the sealed creates.
		"kms.create_key", "API PUT /v1/identity/roles/kms", "--confidential=sealed --sealed-env M2E_CANARY_A",
		"--role-tag kms", "kms.schedule_key_deletion", `"PendingWindowInDays": 7`,
		"m1/leak-check.sh --ids ", "m2/leak-check.sh m2t-1",
		// The Nitro machine's boots, read for the evidence.
		"grubby --info=ALL", "journalctl -b \"$b\" -u cloud-final -u nodeadm-config -u nodeadm-run",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("the dry run lacks %q", w)
		}
	}
	// The order that keeps the run cheap and safe: the cost first; the KVM
	// pool gone before any Nitro machine; the KMS pieces before the
	// confidential install; their deletion and every chart off before the
	// cluster goes; the leak checks after.
	inOrder(t, out, "preflight: envbox-seal", "TOTAL 366 min", "cluster.sh up m2t-1", "cpuOptions: { nestedVirtualization: enabled }",
		"upgrade --install aerolvm", "delete nodepools.karpenter.sh m2e-kvm", "no machine of the KVM pool left",
		"enclaveOptions: { enabled: true }", "upgrade --install aerolvm", "kms.create_key", "values-confidential.yaml",
		"kms.schedule_key_deletion", "cluster.sh down m2t-1", "m1/leak-check.sh --ids", "m2/leak-check.sh m2t-1")
	if strings.Contains(out, "get-login-password") {
		t.Error("the dry run asked for the ECR password")
	}
	sd := filepath.Join(root, "integration-tests", "k8s", ".state", "m2t-1")
	for f, wants := range map[string][]string{
		"nodes-kvm.yaml":           {`role: "dry-node_role_name"`, `values: ["m8i.xlarge"]`, `volumeSize: "60Gi"`, "taints: [{ key: aerolvm.io/pool, value: firecracker-kvm"},
		"nodes-nitro.yaml":         {`values: ["m7i.xlarge"]`, "pool='6G@0'", "    #!/bin/bash", "taints: [{ key: aerolvm.io/pool, value: firecracker-nitro"},
		"values.yaml":              {"mode: cluster", `tag: "v0.0.0-m2eks.1"`, "zones: [us-east-1a, us-east-1b]", "defaultRuntime: gvisor"},
		"values-kvm.yaml":          {"backend: kvm", "warmPool: { depth: 4 }", "machine: { cpu: 4, memoryGiB: 16, allocatableMemoryMiB: 13590 }", "minWorkers: 3"},
		"values-nitro.yaml":        {"backend: nitro", "nitroMode: direct", `image: "public.ecr.aws/docker/library/alpine:3.20", vcpus: 1, memoryMB: 512`, "machine: { cpu: 4, memoryGiB: 16, allocatableMemoryMiB: 7446 }"},
		"values-confidential.yaml": {"nitroMode: confidential", "SB_FIRECRACKER_NITRO_PROFILE: sealed", `issuerURL: "https://aerol-itest-issuer-m2t-1.s3.us-east-1.amazonaws.com"`},
		"build-job.yaml":           {"aerolvm-runtime:v0.0.0-m2eks.1", "X-Amz-Signature=dry&X-Amz-Expires=21600", `GUEST_URL, value: "none"`},
	} {
		raw, err := os.ReadFile(filepath.Join(sd, f))
		if err != nil {
			t.Fatal(err)
		}
		body := regexp.MustCompile(`(?m)^#.*$`).ReplaceAllString(string(raw), "")
		if regexp.MustCompile(`@@[A-Z0-9_]+@@`).MatchString(body) {
			t.Errorf("%s keeps a placeholder:\n%s", f, raw)
		}
		for _, w := range wants {
			if !strings.Contains(string(raw), w) {
				t.Errorf("%s lacks %q", f, w)
			}
		}
	}
	// Owner only: the folder (kubeconfig, token, Terraform state), the
	// presigned links (build-job.yaml, kms.env) and the KMS values.
	for f, want := range map[string]os.FileMode{sd: 0o700, filepath.Join(sd, "build-job.yaml"): 0o600,
		filepath.Join(sd, "kms", "kms.env"): 0o600, filepath.Join(sd, "values-confidential.yaml"): 0o600, filepath.Join(sd, "kms"): 0o700} {
		st, err := os.Stat(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
		} else if st.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", f, st.Mode().Perm(), want)
		}
	}
	// Each phase that makes a Firecracker VM checks its /dev/shm: KVM and
	// Nitro direct by an exec (the probe goes through the API), the sealed
	// guest by its program. (A dry run writes no verdict, only where one
	// would be.)
	for _, item := range []string{"kvm-devshm", "nitro-devshm", "conf-devshm"} {
		if w := "dry-run: (a result line for " + item + "; no verdict in a dry run)"; !strings.Contains(out, w) {
			t.Errorf("the dry run lacks %q", w)
		}
	}
	probes := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "toolbox/process/execute") && strings.Contains(l, "/dev/shm/m2e-probe") {
			probes++
		}
	}
	if probes != 2 {
		t.Errorf("the /dev/shm probe went through the API %d times, want 2 (kvm, nitro)", probes)
	}
	// The copy that a teardown on exit runs.
	for _, f := range []string{"m2-eks.sh", "proof.sh", "m1-lib.sh"} {
		if _, err := os.Stat(filepath.Join(sd, f)); err != nil {
			t.Errorf("no copy of %s in the state folder: %v", f, err)
		}
	}
	// The run's own log and the KMS log keep no account ID.
	for _, f := range []string{"m2.log", "kms.log"} {
		raw, _ := os.ReadFile(filepath.Join(sd, f))
		if twelveDigits.Match(raw) {
			t.Errorf("%s has a 12-digit number:\n%s", f, raw)
		}
	}
}

// Each phase runs alone, with its own steps only, its own cluster.sh up
// type and TTL, and its own cost.
func TestM2EKSPhasesAreSeparable(t *testing.T) {
	root := m2eKit(t)
	for _, tc := range []struct {
		phase, steps, up string
		has, hasNot      []string
	}{
		{"kvm", "up build base kvm-nodes kvm-install kvm-verify kvm-n1 kvm-features kvm-cluster kvm-off final down",
			"--type m8i.xlarge --zones 2 --ttl 5h", []string{"nestedVirtualization: enabled", "TOTAL 199 min", "LOST mounts=", "frozen=", "--cycles 40 --idle-cycles 20"},
			[]string{"enclaveOptions", "kms.create_key", "m2/leak-check.sh", "k8s-m2e/m2t-kvm/guest.tgz"}},
		{"nitro", "up build base nitro-nodes nitro-install nitro-verify nitro-n1 nitro-features nitro-cluster nitro-off final down",
			"--type m7i.xlarge --zones 2 --ttl 5h", []string{"enclaveOptions: { enabled: true }", "TOTAL 189 min", "k8s-m2e/m2t-nitro/guest.tgz"},
			[]string{"nestedVirtualization", "kms.create_key", "m2/leak-check.sh"}},
		{"confidential", "up build base nitro-nodes kms-up conf-install conf-verify conf-proof conf-off kms-down final down",
			"--type m7i.xlarge --zones 2 --ttl 4h", []string{"enclaveOptions: { enabled: true }", "kms.create_key", "kms.schedule_key_deletion", "m2/leak-check.sh m2t-confidential", "TOTAL 165 min"},
			[]string{"nestedVirtualization", "vm-bench.sh"}},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			name := "m2t-" + tc.phase
			out, code, calls := m2eRun(t, root, nil, []string{"DRY_RUN=1"}, name, tc.phase)
			if code != 0 || calls != "" {
				t.Fatalf("exit %d, calls %q\n%s", code, calls, out)
			}
			if !strings.Contains(out, "; steps "+tc.steps+"\n") {
				t.Errorf("steps are not %q:\n%s", tc.steps, firstLines(out, 3))
			}
			if !strings.Contains(out, "cluster.sh up "+name+" --karpenter --workers 0 --system 2 --system-type m7i.xlarge "+tc.up) {
				t.Errorf("cluster.sh up is not with %q", tc.up)
			}
			for _, w := range tc.has {
				if !strings.Contains(out, w) {
					t.Errorf("lacks %q", w)
				}
			}
			for _, w := range tc.hasNot {
				if strings.Contains(out, w) {
					t.Errorf("has %q, which is another phase's", w)
				}
			}
		})
	}
	// Two phases given out of order still run kvm, then nitro, then
	// confidential, with the Nitro pool made once.
	out, code, _ := m2eRun(t, root, nil, []string{"DRY_RUN=1"}, "m2t-two", "confidential", "nitro")
	if code != 0 || !strings.Contains(out, "steps up build base nitro-nodes nitro-install nitro-verify nitro-n1 nitro-features nitro-cluster nitro-off kms-up conf-install") {
		t.Errorf("exit %d; nitro then confidential not in order:\n%s", code, firstLines(out, 3))
	}
	if n := strings.Count(out, "enclaveOptions: { enabled: true }"); n != 1 {
		t.Errorf("the Nitro pool is applied %d times, want once", n)
	}
	// scope must: the should scenarios are skipped, the run is shorter.
	out, code, _ = m2eRun(t, root, nil, []string{"DRY_RUN=1", "M2E_SCOPE=must"}, "m2t-must", "kvm")
	if code != 0 || !strings.Contains(out, "TOTAL 168 min") {
		t.Errorf("exit %d; scope must is not 168 min", code)
	}
	if strings.Contains(out, "LOST mounts=") || strings.Contains(out, "frozen=") || !strings.Contains(out, "--cycles 20 --idle-cycles 10") {
		t.Error("scope must still runs the lost-worker or lease checks, or the full SP-A cycles")
	}
}

func firstLines(s string, n int) string {
	l := strings.SplitN(s, "\n", n+1)
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, "\n")
}

// estimate makes nothing; past the ceiling it refuses (exit 3), and a live
// up refuses before cluster.sh up is ever called.
func TestM2EKSCeiling(t *testing.T) {
	root := m2eKit(t)
	out, code, calls := m2eRun(t, root, nil, nil, "m2t-est", "estimate", "kvm")
	if code != 0 || calls != "" || !strings.Contains(out, "TOTAL 199 min") {
		t.Fatalf("estimate kvm: exit %d, calls %q\n%s", code, calls, out)
	}
	out, code, calls = m2eRun(t, root, nil, []string{"M2E_CEILING=5"}, "m2t-est", "estimate", "kvm")
	if code != 3 || calls != "" || !strings.Contains(out, "REFUSED: the stop $5.50 passes the ceiling $5.00") {
		t.Fatalf("estimate past the ceiling: exit %d, calls %q\n%s", code, calls, out)
	}
	// A live run: the AWS CLI is new enough for the leak check, every other
	// call fails and is recorded. up runs the estimate first and stops.
	aws := m2eNewAWS
	out, code, calls = m2eRun(t, root, map[string]string{"aws": aws}, []string{"M2E_CEILING=6"}, "m2t-live", "kvm")
	if code != 3 || !strings.Contains(out, "REFUSED: the worst case $6.55 passes the ceiling $6.00") {
		t.Fatalf("a live kvm run past the ceiling: exit %d\n%s", code, out)
	}
	if calls != "" {
		t.Fatalf("a refused run called a tool:\n%s", calls)
	}
	if _, err := os.Stat(filepath.Join(root, "integration-tests", "k8s", ".state", "m2t-live", "cost-start")); err == nil {
		t.Error("a refused run started its cost clock")
	}
}

// A bad setting, phase or step, or a Nitro run without the guest files,
// runs nothing: exit 2, before any tool.
func TestM2EKSRejectsBadInput(t *testing.T) {
	root := m2eKit(t)
	for _, tc := range []struct {
		env  []string
		args []string
		says string
	}{
		{[]string{"DRY_RUN=2"}, []string{"m2t-bad", "kvm"}, "DRY_RUN must be 0 or 1"},
		{nil, []string{"M2T-bad", "kvm"}, "is not a run name"},
		{nil, []string{"m2t-bad-", "kvm"}, "is not a run name"},
		{nil, []string{"m2t-bad", "kvm", "gpu"}, "unknown phase gpu"},
		{nil, []string{"m2t-bad", "kvm-n2"}, "unknown step kvm-n2"},
		{[]string{"M2E_WORKERS=1"}, []string{"m2t-bad", "kvm"}, "M2E_WORKERS is 2 to 6"},
		{[]string{"M2E_SCOPE=some"}, []string{"m2t-bad", "kvm"}, "M2E_SCOPE is all or must"},
		{[]string{"M2E_KVM_TYPE=m6i.xlarge"}, []string{"m2t-bad", "kvm"}, "has no nested virtualization"},
		{[]string{"M2E_KVM_TYPE=m8i-flex.xlarge"}, []string{"m2t-bad", "kvm"}, "has no nested virtualization"},
		{[]string{"M2E_NITRO_TYPE=m7i-flex.xlarge"}, []string{"m2t-bad", "nitro"}, "cannot run Nitro Sandboxes"},
		{[]string{"M2E_NITRO_TYPE=m7i.large"}, []string{"m2t-bad", "nitro"}, "cannot run Nitro Sandboxes"},
		{[]string{"M2E_NITRO_POOL=6GB"}, []string{"m2t-bad", "nitro"}, "M2E_NITRO_POOL is <size>G@0"},
		{[]string{"M2E_CEILING=lots"}, []string{"m2t-bad", "kvm"}, "M2E_CEILING is a number"},
		{[]string{"M2E_TTL_HOURS=24"}, []string{"m2t-bad", "kvm"}, "M2E_TTL_HOURS is at most 12"},
		{[]string{"M2E_CREDS_SOURCE=ec2"}, []string{"m2t-bad", "kvm"}, "M2E_CREDS_SOURCE must be imds or unset"},
		{[]string{"M2E_SPA_DIAG=yes"}, []string{"m2t-bad", "kvm"}, "M2E_SPA_DIAG must be 0 or 1"},
		{[]string{"M2E_SPA_WAL_WARM=2"}, []string{"m2t-bad", "kvm"}, "M2E_SPA_WAL_WARM must be 0 or 1"},
		{nil, []string{"m2t-bad", "nitro"}, "set M2E_GUEST_DIR"},
		{nil, []string{"m2t-bad", "confidential"}, "set M2E_GUEST_DIR"},
	} {
		t.Run(strings.Join(append(tc.env, tc.args...), " "), func(t *testing.T) {
			out, code, calls := m2eRun(t, root, nil, tc.env, tc.args...)
			if code != 2 || !strings.Contains(out, tc.says) || !strings.Contains(out, "nothing ran") {
				t.Errorf("exit %d, want 2 and %q:\n%s", code, tc.says, out)
			}
			if calls != "" {
				t.Errorf("it called tools:\n%s", calls)
			}
		})
	}
	// Guest files that are not the commit's are refused before any AWS call.
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "nitro-guest-kernel_x86_64.bzImage"), "not a kernel")
	out, code, calls := m2eRun(t, root, map[string]string{"aws": m2eNewAWS}, []string{"M2E_GUEST_DIR=" + dir}, "m2t-guest", "nitro")
	if code != 2 || !strings.Contains(out, "are not the ones commit") || calls != "" {
		t.Errorf("bad guest files: exit %d, calls %q\n%s", code, calls, out)
	}
}

// The kit's shell is valid bash (bash 5 and macOS's 3.2 parse it; the pod
// script runs on bash 5) and shellcheck-clean at warning level when
// shellcheck is installed.
func TestM2EKSScriptsAreValid(t *testing.T) {
	scripts := []string{k8sFile(t, "m2-eks", "m2-eks.sh"), k8sFile(t, "m2-eks", "proof.sh"), k8sFile(t, "m2-eks", "vm-bench.sh")}
	bashes := []string{bash4(t)}
	if v := bashMajor("/bin/bash"); v > 0 && v < 4 {
		bashes = append(bashes, "/bin/bash")
	}
	for _, b := range bashes {
		for _, s := range scripts {
			if out, err := exec.Command(b, "-n", s).CombinedOutput(); err != nil {
				t.Errorf("%s -n %s: %v\n%s", b, s, err, out)
			}
		}
	}
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Log("shellcheck is not installed; only bash -n ran")
		return
	}
	cmd := exec.Command("shellcheck", append([]string{"-S", "warning", "-x", "-P", "SCRIPTDIR"}, scripts...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("shellcheck: %v\n%s", err, out)
	}
}

// The NodeClasses use only the fields Karpenter 1.15.1's EC2NodeClass has
// for each pool, and never both on one machine.
func TestM2EKSNodeClasses(t *testing.T) {
	kvm, err := os.ReadFile(k8sFile(t, "m2-eks", "nodes-kvm.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	nitro, err := os.ReadFile(k8sFile(t, "m2-eks", "nodes-nitro.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	strip := func(b []byte) string { return regexp.MustCompile(`(?m)^#.*\n`).ReplaceAllString(string(b), "") }
	k, n := strip(kvm), strip(nitro)
	for _, tc := range []struct {
		doc, want string
	}{
		{k, "  cpuOptions: { nestedVirtualization: enabled }\n"},
		{n, "  enclaveOptions: { enabled: true }\n"},
		{n, "\n@@USERDATA@@\n"},
	} {
		if !strings.Contains(tc.doc, tc.want) {
			t.Errorf("lacks %q", tc.want)
		}
	}
	if strings.Contains(k, "enclaveOptions") || strings.Contains(n, "cpuOptions") {
		t.Error("a pool asks for both nested virtualization and Nitro Enclaves (AWS allows one per machine)")
	}
	for name, doc := range map[string]string{"kvm": k, "nitro": n} {
		for _, w := range []string{
			"apiVersion: karpenter.k8s.aws/v1\nkind: EC2NodeClass", "apiVersion: karpenter.sh/v1\nkind: NodePool",
			"httpTokens: required, httpPutResponseHopLimit: 1", `"aerol:run": "@@NAME@@"`, `"aerol:ttl": "@@TTL@@"`,
			"values: [on-demand]", `cpu: "@@MAX_CPU@@"`, "consolidationPolicy: WhenEmpty", "terminationGracePeriod: 10m",
			"encrypted: true", "values: [@@ZONES@@]",
		} {
			if !strings.Contains(doc, w) {
				t.Errorf("nodes-%s.yaml lacks %q", name, w)
			}
		}
	}
}

// The chart renders with each phase's values (helm template, offline), and
// the workers run the preflight and settings the phase needs.
func TestM2EKSValuesRenderTheChart(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	root := m2eKit(t)
	if out, code, _ := m2eRun(t, root, nil, []string{"DRY_RUN=1"}, "m2t-chart", "all"); code != 0 {
		t.Fatalf("dry run: exit %d\n%s", code, out)
	}
	sd := filepath.Join(root, "integration-tests", "k8s", ".state", "m2t-chart")
	chart := filepath.Join(repoRoot(t), "charts", "aerolvm")
	for _, tc := range []struct {
		files []string
		want  []string
	}{
		{[]string{"values.yaml", "values-kvm.yaml"}, []string{`"preflight", "--pod", "--kvm"`, `SB_HOST_RUNTIMES, value: "docker,gvisor,firecracker"`, "SB_FIRECRACKER_VMM_POOL_ENABLED", "name: firecracker-kvm"}},
		{[]string{"values.yaml", "values-nitro.yaml"}, []string{`"preflight", "--pod", "--nitro"`, `SB_HOST_RUNTIMES, value: "docker,gvisor,firecracker-nitro"`, "SB_FIRECRACKER_NITRO_PARKED_POOL", "name: firecracker-nitro"}},
		{[]string{"values.yaml", "values-nitro.yaml", "values-confidential.yaml"}, []string{`SB_FIRECRACKER_NITRO_MODE, value: "confidential"`, `SB_FIRECRACKER_NITRO_PROFILE, value: "sealed"`, "SB_CONFIDENTIAL_KMS_KEY_ARN", "SB_IDENTITY_ISSUER_URL"}},
	} {
		args := []string{"template", "aerolvm", chart, "-n", "aerolvm-system"}
		for _, f := range tc.files {
			args = append(args, "-f", filepath.Join(sd, f))
		}
		out, err := exec.Command(helm, args...).CombinedOutput()
		if err != nil {
			t.Errorf("helm template with %v: %v\n%s", tc.files, err, firstLines(string(out), 20))
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(string(out), w) {
				t.Errorf("the chart with %v lacks %q", tc.files, w)
			}
		}
	}
}

// --- cost.py ---------------------------------------------------------------

func m2eCost(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("python3", append([]string{"-I", k8sFile(t, "m2-eks", "cost.py")}, args...)...)
	cmd.Env = append(m2eEnviron(), env...)
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

func TestM2EKSCostModel(t *testing.T) {
	needTools(t, "python3")
	// The one list of steps: kvm, nitro, confidential, whatever the order
	// given; confidential alone brings the Nitro pool.
	out, _ := m2eCost(t, nil, "--phases", "confidential,kvm", "--list-steps")
	if got := strings.Join(strings.Fields(out), " "); got != "up build base kvm-nodes kvm-install kvm-verify kvm-n1 kvm-features kvm-cluster kvm-off nitro-nodes kms-up conf-install conf-verify conf-proof conf-off kms-down final down" {
		t.Errorf("steps: %s", got)
	}
	// Each run's planned, margin, worst, TTL and stop.
	for _, tc := range []struct {
		phases, scope string
		want          map[string]float64
		ttl           int
	}{
		{"kvm", "all", map[string]float64{"planned": 3.80, "margin": 4.63, "worst": 6.55, "limit": 5.50}, 5},
		{"nitro", "all", map[string]float64{"planned": 3.54, "margin": 4.30, "worst": 6.40, "limit": 5.00}, 5},
		{"confidential", "all", map[string]float64{"planned": 3.13, "margin": 3.77, "worst": 5.76, "limit": 4.50}, 4},
		{"kvm,nitro,confidential", "all", map[string]float64{"planned": 7.08, "margin": 8.72, "worst": 11.83, "limit": 10.50}, 9},
		{"kvm,nitro,confidential", "must", map[string]float64{"planned": 5.83, "margin": 7.15, "worst": 9.45, "limit": 8.50}, 7},
	} {
		js := filepath.Join(t.TempDir(), "e.json")
		if out, code := m2eCost(t, nil, "--phases", tc.phases, "--scope", tc.scope, "--json", js); code != 0 {
			t.Fatalf("%s: exit %d\n%s", tc.phases, code, out)
		}
		var got map[string]any
		raw, _ := os.ReadFile(js)
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		for k, v := range tc.want {
			if g, _ := got[k].(float64); fmt.Sprintf("%.2f", g) != fmt.Sprintf("%.2f", v) {
				t.Errorf("%s %s: %s %.2f, want %.2f", tc.phases, tc.scope, k, g, v)
			}
		}
		if g, _ := got["ttl_hours"].(float64); int(g) != tc.ttl {
			t.Errorf("%s: TTL %v h, want %d", tc.phases, got["ttl_hours"], tc.ttl)
		}
	}
	// The worst case counts the KMS keys' 7-day wait; the planned cost only
	// their hours.
	out, _ = m2eCost(t, nil, "--phases", "confidential")
	if !strings.Contains(out, "worst counts 7 days each: $0.47") {
		t.Errorf("no KMS wait in the worst case:\n%s", out)
	}
	// A price can be set; a type with none is refused (3); bad input is 2.
	if out, code := m2eCost(t, []string{"M2E_PRICE_M8I_XLARGE=0.5"}, "--phases", "kvm"); code != 0 || !strings.Contains(out, "with the kvm pool 2.056") {
		t.Errorf("M2E_PRICE_ not used: exit %d\n%s", code, out)
	}
	if out, code := m2eCost(t, nil, "--phases", "kvm", "--kvm-type", "m8i.8xlarge"); code != 3 || !strings.Contains(out, "REFUSED: no price for m8i.8xlarge") {
		t.Errorf("no price: exit %d\n%s", code, out)
	}
	for _, args := range [][]string{{"--phases", "gpu"}, {"--phases", "kvm", "--workers", "1"}, {"--phases", "kvm", "--kvm-type", "m8i"}} {
		if out, code := m2eCost(t, nil, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2\n%s", args, code, out)
		}
	}
	// --running: each finished step at its own machines, the rest planned;
	// past the stop, exit 4.
	now := time.Now().Unix()
	times := filepath.Join(t.TempDir(), "times")
	mustWrite(t, times, fmt.Sprintf("up %d %d\nbuild %d %d\nbogus 1 2\n", now-3600, now-2400, now-2400, now-1200))
	out, code := m2eCost(t, nil, "--phases", "kvm", "--running", "--cell-start", fmt.Sprint(now-3600), "--times", times, "--limit", "5.5")
	if code != 0 || !strings.Contains(out, "with 10 steps left") {
		t.Errorf("running: exit %d\n%s", code, out)
	}
	out, code = m2eCost(t, nil, "--phases", "kvm", "--running", "--cell-start", fmt.Sprint(now-3600), "--times", times, "--limit", "3")
	if code != 4 || !strings.Contains(out, "COST STOP") {
		t.Errorf("past the stop: exit %d, want 4\n%s", code, out)
	}
	// The gap after the last step is priced at the biggest pool.
	m := regexp.MustCompile(`COST spent \$([0-9.]+)`).FindStringSubmatch(out)
	if v, err := strconv.ParseFloat(m1(m), 64); err != nil || v < 0.60 {
		t.Errorf("an hour with 20 minutes not in a step should cost at least $0.60 here:\n%s", out)
	}
}

// --- the proof's verdicts ---------------------------------------------------

// m2eProof runs body with m1-lib.sh and proof.sh sourced, the API and
// kubectl replaced by the case's functions, and result writing to a file.
// It returns the result lines and the output.
func m2eProof(t *testing.T, body string) (string, string) {
	t.Helper()
	bash := bash4(t)
	needTools(t, "jq")
	dir := t.TempDir()
	sd := filepath.Join(dir, "sd")
	if err := os.MkdirAll(filepath.Join(sd, "evidence"), 0o700); err != nil {
		t.Fatal(err)
	}
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	script := "set -euo pipefail\nsd=" + q(sd) + "\ndry=0\nname=m2t\nsha=0\nREGION=us-east-1\nK8S=" + q(k8sFile(t)) + "\nM1LIB_KIT=m2\n" +
		"source " + q(k8sFile(t, "m1", "m1-lib.sh")) + "\nsource " + q(k8sFile(t, "m2-eks", "proof.sh")) + "\n" +
		"result() { echo \"$1 $2 $3\" >> \"$sd/results\"; }\nsay() { :; }\nsleep() { :; }\n" + body
	p := filepath.Join(dir, "case.sh")
	mustWrite(t, p, script)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, p)
	cmd.Env = m2eEnviron()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("case: %v\n%s", err, out)
	}
	return readLog(t, filepath.Join(sd, "results")), string(out)
}

func TestM2EKSProofVerdicts(t *testing.T) {
	runtimes := `{"runtimes":[{"name":"firecracker","available":true,"features":{"snapshots":true,"pause":true,"moves":"memory","warm_pool":"snapshot","confidential":false}},
{"name":"firecracker-nitro","available":true,"features":{"snapshots":false,"pause":false,"moves":"none","warm_pool":"parked","confidential":true}}]}`
	audit := func(att, rel int, otherReason bool) string {
		var ev []string
		for i := 0; i < att; i++ {
			ev = append(ev, fmt.Sprintf(`{"event_id":"a%d","kind":"guest_attestation","reason":"verified","result":"success"}`, i))
		}
		for i := 0; i < rel; i++ {
			r := "release=attested profile=sealed"
			if otherReason {
				r = "release=plain"
			}
			ev = append(ev, fmt.Sprintf(`{"event_id":"r%d","kind":"identity.token_issued","reason":"%s","result":"success"}`, i, r))
		}
		ev = append(ev, `{"kind":"guest_attestation","reason":"guest_failed","result":"failure"}`)
		return `{"events":[` + strings.Join(ev, ",") + `]}`
	}
	for _, tc := range []struct {
		name, body, want string
	}{
		{"wants passes on the value", `wants x REACHED REACHED d`, "PASS x d"},
		{"wants fails on another", `wants x REACHED BLOCKED d`, "FAIL x d: got REACHED, want BLOCKED"},
		{"wants says not proven on no answer", `wants x "" BLOCKED d`, "NOT-PROVEN x the check could not run"},
		{"refused: a listed code with an error", `api() { echo 409; echo '{"error":"pause_unsupported"}'; }; refused r "400 409" POST /x`, "PASS r refused with 409: pause_unsupported"},
		{"refused: a 200 is no refusal", `api() { echo 200; echo '{"id":"x"}'; }; refused r "400 409" POST /x`, "FAIL r want one of 400 409"},
		{"refused: a code with no error body", `api() { echo 409; echo '{}'; }; refused r "400 409" POST /x`, "FAIL r want one of 400 409"},
		{"runtimes table: KVM", `api() { echo 200; echo ` + "'" + runtimes + "'" + `; }; f_runtimes kvm firecracker true true memory snapshot`, "PASS kvm-runtimes-table"},
		{"runtimes table: Nitro says no pause", `api() { echo 200; echo ` + "'" + runtimes + "'" + `; }; f_runtimes nitro firecracker-nitro false false none parked`, "PASS nitro-runtimes-table"},
		{"runtimes table: a wrong feature", `api() { echo 200; echo ` + "'" + runtimes + "'" + `; }; f_runtimes nitro firecracker-nitro false true none parked`, "FAIL nitro-runtimes-table"},
		{"runtimes table: confidential", `api() { echo 200; echo ` + "'" + runtimes + "'" + `; }; f_runtimes conf firecracker-nitro false false none parked true`, "PASS conf-runtimes-table"},
		{"audited: enough of both", `api() { echo 200; echo '` + audit(2, 2, false) + `'; }; audited a sb 2`, "PASS a sb: 2 verified attestations, 2 tokens"},
		{"audited: one release short", `api() { echo 200; echo '` + audit(2, 1, false) + `'; }; audited a sb 2`, "FAIL a sb: 2 verified attestations, 1 tokens"},
		{"audited: a release not after an attestation", `api() { echo 200; echo '` + audit(1, 1, true) + `'; }; audited a sb 1`, "FAIL a sb: 1 verified attestations, 0 tokens"},
		{"kept counting", `t0=$(( $(date +%s) - 20 )); kept_counting 30 10 "$t0" && result PASS k ok || result FAIL k no`, "PASS k ok"},
		{"stopped counting", `t0=$(( $(date +%s) - 20 )); kept_counting 12 10 "$t0" && result PASS k ok || result FAIL k no`, "FAIL k no"},
		{"canary: the right SHA and a new boot", `aws() { echo "abc boot-2"; }; b="$(canary_put bkt key abc boot-1)"; result INFO c "$b"`, "INFO c boot-2"},
		{"canary: the same boot is not a new run", `aws() { echo "abc boot-1"; }; b="$(canary_put bkt key abc boot-1)"; result INFO c "[$b]"`, "INFO c []"},
		{"canary: another SHA is not the sealed value", `aws() { echo "zzz boot-2"; }; b="$(canary_put bkt key abc "")"; result INFO c "[$b]"`, "INFO c []"},
		{"canary: the /dev/shm answer is kept apart", `aws() { echo "abc boot-2 boot-1 shm:1:tmpfs:rw:1:1"; }; b="$(canary_put bkt key abc boot-1)"; result INFO c "[$b] [$(cat "$sd/conf-shm.txt")]"`, "INFO c [boot-2 boot-1] [shm:1:tmpfs:rw:1:1]"},
		{"idpat does not match itself", `result INFO idp "$(idpat sb-1)"`, "INFO idp [s]b-1"},
		{"default runtime gvisor", `api() { case "$1 $2" in "POST /v1/sandboxes") echo 200; echo '{"id":"sb1"}';; "GET /v1/sandboxes/sb1") echo 200; echo '{"runtime":"gvisor"}';; *) echo 200; echo '{}';; esac; }; c_default_runtime kvm`, "PASS kvm-default-runtime"},
		{"default runtime a VM", `api() { case "$1 $2" in "POST /v1/sandboxes") echo 200; echo '{"id":"sb1"}';; "GET /v1/sandboxes/sb1") echo 200; echo '{"runtime":"firecracker"}';; *) echo 200; echo '{}';; esac; }; c_default_runtime kvm`, "FAIL kvm-default-runtime"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, out := m2eProof(t, tc.body)
			if !strings.Contains(got, tc.want) {
				t.Errorf("results %q, want a line with %q\n%s", got, tc.want, out)
			}
		})
	}
}

// The egress check: a failed control makes the blocks NOT-PROVEN, never a
// PASS; with the control up, a VM that reaches the metadata service fails.
func TestM2EKSEgressNeedsItsControl(t *testing.T) {
	stub := `worker_pods() { echo w1 w2; }; serving() { return 0; }; kr() { echo 10.0.0.9; }; api_cordon() { :; }; api_uncordon() { :; }
create() { echo "sb$RANDOM"; }
api() { case "$1" in DELETE) echo 200; echo '{}';; *) echo 200; echo '{}';; esac; }
`
	got, _ := m2eProof(t, stub+`sh_in() { case "$2" in *example.com*) echo BLOCKED;; *) echo BLOCKED;; esac; }; c_egress kvm firecracker`)
	if !strings.Contains(got, "NOT-PROVEN kvm-egress the control failed") || strings.Contains(got, "PASS") {
		t.Errorf("a failed control: %q", got)
	}
	// IMDSv2 answers a token-less GET with 401: wget fails, but the VM reached
	// it. The probe is a TCP connection, so that is a FAIL.
	got, _ = m2eProof(t, stub+`sh_in() { case "$2" in "wget"*169.254.169.254*) echo BLOCKED;; *"nc -w 5 169.254.169.254 80"*) echo REACHED;; *127.0.0.1*) echo REACHED;; *"ip -4"*) echo 172.16.0.3;; *example.com*) echo REACHED;; *) echo BLOCKED;; esac; }; c_egress kvm firecracker`)
	for _, w := range []string{"PASS kvm-egress-control", "FAIL kvm-egress-imds", "PASS kvm-egress-kubeapi", "PASS kvm-egress-other-worker", "PASS kvm-isolation-vm-to-vm"} {
		if !strings.Contains(got, w) {
			t.Errorf("lacks %q in %q", w, got)
		}
	}
	// No TCP connection to the metadata service: a PASS.
	got, _ = m2eProof(t, stub+`sh_in() { case "$2" in *169.254.169.254*) echo BLOCKED;; *example.com*) echo REACHED;; *) echo BLOCKED;; esac; }; c_egress kvm firecracker`)
	if !strings.Contains(got, "PASS kvm-egress-imds") {
		t.Errorf("a blocked metadata service is not a PASS: %q", got)
	}
}

// m1 is a regexp match's first group, or "" when there is no match.
func m1(m []string) string {
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// m2eNewAWS is a fake aws new enough for the leak check (its --version),
// that records every other call and fails it.
const m2eNewAWS = "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'aws-cli/2.35.0 Python/3.13'; exit 0; fi\necho \"aws $*\" >> \"$CALLS\"\nexit 99\n"

// m2eFuncs runs body after the named functions of m2-eks.sh, with the
// stubs in pre, under errexit; it returns the output and the exit code.
func m2eFuncs(t *testing.T, pre string, fns []string, body string) (string, int) {
	t.Helper()
	bash := bash4(t)
	var b strings.Builder
	b.WriteString("set -euo pipefail\n" + pre + "\n")
	for _, fn := range fns {
		b.WriteString(shellFunc(t, "m2-eks/m2-eks.sh", fn))
	}
	b.WriteString(body + "\n")
	p := filepath.Join(t.TempDir(), "case.sh")
	mustWrite(t, p, b.String())
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, p)
	cmd.Env = m2eEnviron()
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

// nitro-nodes makes no Nitro machine while a machine of the KVM pool is
// left (AWS allows nested virtualization or Nitro Enclaves on a machine,
// never both, and the cost counts one pool at a time).
func TestM2EKSNitroWaitsForKVM(t *testing.T) {
	sd := t.TempDir()
	pre := "sd=" + sd + "\ndry=0\nname=m2t\nnworkers=3\nkvm_type=m8i.xlarge\nnitro_type=m7i.xlarge\nnitro_pool=6G@0\ndisk=60\n" +
		"HERE=" + k8sFile(t, "m2-eks") + "\nREPO=" + repoRoot(t) + "\nALPINE=alpine\n" +
		`gate() { :; }
say() { echo "SAY $*"; }
result() { echo "RESULT $*"; }
kr() { case "$*" in *firecracker-kvm*) echo node/ip-10-0-0-9 ;; esac; }
k() { echo "K $*"; cat > /dev/null 2>&1 || true; }
tfout() { echo '["us-east-1a","us-east-1b"]'; }
wait_until() { return 1; }
node_sh() { :; }`
	// The one-line helpers come from the script by their line.
	for _, fn := range []string{"pool_label", "pool_type", "cpus_of", "no_pool_nodes"} {
		pre += "\n" + m2eLine(t, fn)
	}
	out, code := m2eFuncs(t, pre, []string{"pool_nodes"}, `pool_nodes nitro`)
	if code == 0 || !strings.Contains(out, "SAY nitro-nodes: machines of the KVM pool are still there") {
		t.Errorf("exit %d, want a refusal:\n%s", code, out)
	}
	if strings.Contains(out, "K apply") {
		t.Errorf("it applied a Nitro NodePool while a KVM machine was left:\n%s", out)
	}
}

// The KMS pieces are never left behind by a stop: kms-up writes kms-made
// before it makes anything, and down runs kms-down whenever kms-made is
// there and kms-done is not, whatever phases the run names; then the KMS
// leak check runs after cluster.sh down.
func TestM2EKSDownCleansKMS(t *testing.T) {
	sd := t.TempDir()
	k8s := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	if err := os.MkdirAll(filepath.Join(k8s, "m2"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(k8s, "m2", "leak-check.sh"), "#!/bin/sh\necho \"m2-leak-check $* M2_STATE=$M2_STATE\" >> "+calls+"\n")
	if err := os.Chmod(filepath.Join(k8s, "m2", "leak-check.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	pre := "sd=" + sd + "\ndry=0\nname=m2t\nphases=kvm\nK8S=" + k8s + "\nREGION=us-east-1\nrelease=aerolvm\nns=aerolvm-system\nworkers=aerolvm-workers\ndown_failed=0\nCALLS=" + calls + `
same_account() { :; }; gw_keeper_stop() { :; }; record_ids() { :; }; ctx_ok() { return 1; }
say() { :; }; result() { echo "RESULT $*" >> "$CALLS"; }; masked() { cat; }
x() { echo "x $*" >> "$CALLS"; }
kms_aws() { [ -f "$sd/kms-made" ] && echo "kms_aws $1 (kms-made there)" >> "$CALLS" || echo "kms_aws $1 (no kms-made)" >> "$CALLS"; }
run_leak_check() { echo "m1-leak-check $*" >> "$CALLS"; }
cost_check() { return 0; }; bucket_name() { echo bucket; }; gate() { :; }; kms_pcrs() { echo /dev/null; }`
	pre += "\n" + m2eLine(t, "has")
	fns := []string{"step_kms_up", "step_kms_down", "down_kms", "step_down"}
	// kms-up: the marker first.
	if out, code := m2eFuncs(t, pre, fns, `step_kms_up`); code != 0 {
		t.Fatalf("kms-up: exit %d\n%s", code, out)
	}
	if got := readLog(t, calls); !strings.Contains(got, "kms_aws up (kms-made there)") {
		t.Fatalf("kms-up called AWS before it wrote kms-made:\n%s", got)
	}
	// down after a stop between kms-up and kms-down, in a run whose phases
	// say kvm (a run resumed by hand): kms-down runs, before cluster.sh down;
	// the KMS leak check after it.
	if err := os.Remove(calls); err != nil {
		t.Fatal(err)
	}
	if out, code := m2eFuncs(t, pre, fns, `step_down`); code != 0 {
		t.Fatalf("down: exit %d\n%s", code, out)
	}
	got := readLog(t, calls)
	inOrder(t, got, "kms_aws down", "x "+k8s+"/cluster.sh down m2t", "m1-leak-check", "m2-leak-check m2t M2_STATE="+sd)
	if _, err := os.Stat(filepath.Join(sd, "kms-done")); err != nil {
		t.Errorf("kms-done not written after kms-down: %v", err)
	}
	// A second down does not ask KMS again.
	if err := os.Remove(calls); err != nil {
		t.Fatal(err)
	}
	if out, code := m2eFuncs(t, pre, fns, `step_down`); code != 0 {
		t.Fatalf("second down: exit %d\n%s", code, out)
	}
	if got := readLog(t, calls); strings.Contains(got, "kms_aws") || !strings.Contains(got, "m2-leak-check") {
		t.Errorf("second down:\n%s", got)
	}
}

// m2eLine is a one-line function of m2-eks.sh ("name() { ...; }"), which
// shellFunc cannot cut out.
func m2eLine(t *testing.T, name string) string {
	t.Helper()
	src, err := os.ReadFile(k8sFile(t, "m2-eks", "m2-eks.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `\(\) \{ .*\}$`).Find(src)
	if m == nil {
		t.Fatalf("no one-line %s() in m2-eks.sh", name)
	}
	return string(m)
}

// m2eNodeJSON is a pool machine as `kubectl get node -o json` gives it:
// Karpenter's instance-memory label, the kubelet's pod capacity, the
// memory it offers to pods, and any hugepages it has (which the kubelet
// leaves out of what it offers).
func m2eNodeJSON(memMiB, pods, alloc string, hugepages ...string) string {
	labels := `{}`
	if memMiB != "" {
		labels = `{"karpenter.k8s.aws/instance-memory": "` + memMiB + `"}`
	}
	capacity := `"pods": "` + pods + `"`
	for _, h := range hugepages {
		capacity += `, ` + h
	}
	return `{"metadata": {"labels": ` + labels + `}, "status": {"capacity": {` + capacity + `}, "allocatable": {"memory": "` + alloc + `"}}}`
}

// m2eDaemonPods are the pods on a pool machine: DaemonSet pods asking for
// the memory given (aws-node's init container asks for more than its
// containers), and pods that do not count: one that is not a DaemonSet's
// (the probe pod), a finished debug pod, and an evicted DaemonSet pod.
func m2eDaemonPods(mem string) string {
	ds := `"ownerReferences": [{"kind": "DaemonSet"}]`
	return `{"items": [
  {"metadata": {"name": "aws-node-a", ` + ds + `}, "status": {"phase": "Running"}, "spec": {"containers": [{"resources": {"requests": {"cpu": "25m"}}}, {"resources": {"requests": {"memory": "64Mi"}}}], "initContainers": [{"resources": {"requests": {"memory": "100M"}}}]}},
  {"metadata": {"name": "ebs-csi-node-a", ` + ds + `}, "status": {"phase": "Running"}, "spec": {"containers": [{"resources": {"requests": {"memory": "` + mem + `"}}}, {"resources": {"requests": {"memory": "40Mi"}}}]}},
  {"metadata": {"name": "kube-proxy-a", ` + ds + `}, "status": {"phase": "Running"}, "spec": {"containers": [{"resources": {}}]}},
  {"metadata": {"name": "ebs-csi-node-evicted", ` + ds + `}, "status": {"phase": "Failed", "reason": "Evicted"}, "spec": {"containers": [{"resources": {"requests": {"memory": "4Gi"}}}]}},
  {"metadata": {"name": "m2e-first-kvm"}, "status": {"phase": "Running"}, "spec": {"containers": [{"resources": {"requests": {"memory": "64Mi"}}}]}},
  {"metadata": {"name": "node-debugger-a", "ownerReferences": []}, "status": {"phase": "Succeeded"}, "spec": {"containers": [{"resources": {"requests": {"memory": "8Gi"}}}]}}
]}`
}

// The worker pod's size and room, from the pool's first machine
// (pool_room). Live run m2e-1206a's m8i.xlarge offered 14052 MiB
// (14389248Ki) with 118 pods; the worker pod then asked for 14049 MiB and
// left 3 MiB for the DaemonSets. Now allocatableMemoryMiB is the smaller
// of what the machine offers and what Karpenter plans a new one to offer
// (13502 MiB there), less a Nitro machine's pool unless the kubelet
// already left it out (hugepages), and the worker pod asks for that less
// 1 GiB: at least a quarter of the machine, and it must fit with the
// DaemonSets, or the run stops before any install.
func TestM2EKSNodeRoom(t *testing.T) {
	for _, tc := range []struct {
		name, pool, typ, node, dsMem, nitroPool string
		pass                                    bool
		machine, want, stack                    string
	}{
		{name: "m2e-1206a's m8i.xlarge", pool: "kvm", typ: "m8i.xlarge", node: m2eNodeJSON("16384", "118", "14389248Ki"), dsMem: "40Mi", pass: true,
			machine: "4 16 13502", want: "allocatable 14052 MiB (Karpenter plans 13502; pool 0 off, hugepages 0 MiB), DaemonSets 176 MiB; the worker pod asks for 12478 MiB (allocatableMemoryMiB 13502)",
			stack: "asks for 13051 MiB (allocatableMemoryMiB 14075); with the DaemonSets' 176 MiB and 14052 MiB here: fits"},
		{name: "DaemonSets past the 1 GiB", pool: "kvm", typ: "m8i.xlarge", node: m2eNodeJSON("16384", "118", "14389248Ki"), dsMem: "1500Mi", pass: false,
			machine: "4 16 13502", want: "worker pod 12478 MiB (floor 4096) and DaemonSets 1636 MiB; allocatable 14052 MiB less the pool's 0 (hugepages 0 MiB)",
			stack: "with the DaemonSets' 1636 MiB and 14052 MiB here: does not fit"},
		{name: "a machine offering less than Karpenter plans", pool: "kvm", typ: "m8i.xlarge", node: m2eNodeJSON("16384", "118", "13000Mi"), dsMem: "40Mi", pass: true,
			machine: "4 16 13000", want: "allocatable 13000 MiB (Karpenter plans 13502; pool 0 off, hugepages 0 MiB), DaemonSets 176 MiB; the worker pod asks for 11976 MiB (allocatableMemoryMiB 13000)",
			stack: "and 13000 MiB here: does not fit"},
		{name: "a type the stack does not offer", pool: "kvm", typ: "c8i.2xlarge", node: m2eNodeJSON("16384", "118", "14389248Ki"), dsMem: "40Mi", pass: true,
			machine: "8 16 13502", stack: "the one-click stack does not offer c8i.2xlarge"},
		// 64 GiB: memoryGiB is the MiB label over 1024. An m8i.4xlarge (394
		// pods) that offers about 58553 MiB; Karpenter plans 55931.
		{name: "an m8i.4xlarge", pool: "kvm", typ: "m8i.4xlarge", node: m2eNodeJSON("65536", "394", "59958272Ki"), dsMem: "40Mi", pass: true,
			machine: "16 64 55931", want: "allocatable 58553 MiB (Karpenter plans 55931; pool 0 off, hugepages 0 MiB), DaemonSets 176 MiB; the worker pod asks for 54907 MiB (allocatableMemoryMiB 55931)",
			stack: "asks for 57201 MiB (allocatableMemoryMiB 58225); with the DaemonSets' 176 MiB and 58553 MiB here: fits"},
		// The 6 GiB pool counted by the kernel, offered by the kubelet: it
		// comes off the 14712 MiB an m7i.xlarge offers.
		{name: "an m7i.xlarge with a 6 GiB Nitro pool", pool: "nitro", typ: "m7i.xlarge", node: m2eNodeJSON("16384", "58", "15065088Ki"), dsMem: "40Mi", pass: true,
			machine: "4 16 8018", want: "allocatable 14712 MiB (Karpenter plans 14162; pool 6144 off, hugepages 0 MiB), DaemonSets 176 MiB; the worker pod asks for 6994 MiB (allocatableMemoryMiB 8018)",
			stack: "asks for 7567 MiB (allocatableMemoryMiB 8591); with the DaemonSets' 176 MiB and 8568 MiB here: fits"},
		// The same pool as hugepages: the kubelet already left it out of the
		// 8568 MiB it offers, so it does not come off again (which would
		// leave a worker pod of 1400 MiB).
		{name: "a 6 GiB Nitro pool in hugepages", pool: "nitro", typ: "m7i.xlarge", node: m2eNodeJSON("16384", "58", "8773632Ki", `"hugepages-2Mi": "6Gi"`, `"hugepages-1Gi": "0"`), dsMem: "40Mi", pass: true,
			machine: "4 16 8568", want: "allocatable 8568 MiB (Karpenter plans 14162; pool 0 off, hugepages 6144 MiB), DaemonSets 176 MiB; the worker pod asks for 7544 MiB (allocatableMemoryMiB 8568)",
			stack: "asks for 7567 MiB (allocatableMemoryMiB 8591); with the DaemonSets' 176 MiB and 8568 MiB here: fits"},
		// A 12 GiB pool on 16 GiB: a worker pod of 850 MiB, under a quarter
		// of the machine. It would fit, but hold next to nothing.
		{name: "a Nitro pool that leaves a tiny worker", pool: "nitro", nitroPool: "12G@0", typ: "m7i.xlarge", node: m2eNodeJSON("16384", "58", "15065088Ki"), dsMem: "40Mi", pass: false,
			machine: "4 16 1874", want: "worker pod 850 MiB (floor 4096) and DaemonSets 176 MiB; allocatable 14712 MiB less the pool's 12288 (hugepages 0 MiB)"},
		// A pool bigger than what the machine offers leaves no worker pod.
		{name: "a Nitro pool past what the machine offers", pool: "nitro", typ: "m7i.xlarge", node: m2eNodeJSON("16384", "58", "5000Mi"), dsMem: "40Mi", pass: false,
			machine: "4 16 -1144", want: "worker pod -2168 MiB (floor 4096) and DaemonSets 176 MiB; allocatable 5000 MiB less the pool's 6144 (hugepages 0 MiB)",
			stack: "and -1144 MiB here: does not fit"},
		{name: "no instance-memory label", pool: "kvm", typ: "m8i.xlarge", node: m2eNodeJSON("", "118", "14389248Ki"), dsMem: "40Mi", pass: false,
			want: `machine ip-10-0-0-9: memory "", pods "118", allocatable 14052 MiB`},
		{name: "a request in units the kit cannot read", pool: "kvm", typ: "m8i.xlarge", node: m2eNodeJSON("16384", "118", "14389248Ki"), dsMem: "1Ti", pass: false,
			want: "machine ip-10-0-0-9: the DaemonSets' memory requests unread"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			nodeF, podsF := filepath.Join(sd, "node.json"), filepath.Join(sd, "pods.json")
			mustWrite(t, nodeF, tc.node)
			mustWrite(t, podsF, m2eDaemonPods(tc.dsMem))
			pool := tc.nitroPool
			if pool == "" {
				pool = "6G@0"
			}
			pre := "sd=" + sd + "\ndry=0\nkvm_type=" + tc.typ + "\nnitro_type=" + tc.typ + "\nnitro_pool=" + pool + "\nREPO=" + repoRoot(t) + "\n" +
				`say() { echo "SAY $*"; }
result() { echo "RESULT $*"; }
kr() { case "$*" in "get node ip-10-0-0-9 -o json") cat ` + nodeF + ` ;; "get pods -A --field-selector spec.nodeName=ip-10-0-0-9 -o json") cat ` + podsF + ` ;; *) echo "kr $*" >&2; return 1 ;; esac; }`
			for _, fn := range []string{"pool_type", "cpus_of", "karpenter_plan_mib"} {
				pre += "\n" + m2eLine(t, fn)
			}
			out, code := m2eFuncs(t, pre, []string{"mib_of", "stack_alloc_mib", "daemonset_mib", "pool_room"}, `pool_room `+tc.pool+` ip-10-0-0-9`)
			verdict := map[bool]string{true: "RESULT PASS " + tc.pool + "-node-room ", false: "RESULT FAIL " + tc.pool + "-node-room "}[tc.pass]
			if (code == 0) != tc.pass || !strings.Contains(out, verdict+tc.want) {
				t.Errorf("exit %d, want %q:\n%s", code, verdict+tc.want, out)
			}
			got, _ := os.ReadFile(filepath.Join(sd, "machine-"+tc.pool))
			if strings.TrimSpace(string(got)) != tc.machine {
				t.Errorf("machine-%s is %q, want %q", tc.pool, got, tc.machine)
			}
			if tc.stack != "" && (!strings.Contains(out, "RESULT INFO "+tc.pool+"-node-room-stack ") || !strings.Contains(out, tc.stack)) {
				t.Errorf("the stack's line, want %q:\n%s", tc.stack, out)
			}
		})
	}
}

// The one-click stack's figure for a pool, read from its WorkerMachine
// map: the m8i's for KVM, the m7i's less this run's pool for Nitro (the
// pool the machine has; 6 GiB here), and nothing for a type the stack does
// not offer that way.
func TestM2EKSStackAllocMiB(t *testing.T) {
	pre := "nitro_pool=6G@0\nREPO=" + repoRoot(t)
	for call, want := range map[string]string{
		"kvm m8i.xlarge": "14075", "kvm m8i.4xlarge": "58225", "nitro m7i.xlarge": "8591", "nitro m7i.8xlarge": "116756",
		"kvm m7i.xlarge": "", "nitro m8i.xlarge": "", "kvm m8i.large": "",
	} {
		out, code := m2eFuncs(t, pre, []string{"stack_alloc_mib"}, `echo "[$(stack_alloc_mib `+call+`)]"`)
		if code != 0 || strings.TrimSpace(out) != "["+want+"]" {
			t.Errorf("stack_alloc_mib %s = exit %d %q, want [%s]", call, code, out, want)
		}
	}
}

// install takes the worker pod's size from the nodes step; without it,
// it says so before anything is installed.
func TestM2EKSInstallNeedsTheNodesStep(t *testing.T) {
	sd := t.TempDir()
	pre := "sd=" + sd + "\n" + `gate() { :; }
say() { echo "SAY $*"; }
tfout() { echo "tfout $*" >&2; exit 9; }`
	for _, body := range []string{"", "4 16\n", "4 16 x\n"} {
		if body != "" {
			mustWrite(t, filepath.Join(sd, "machine-nitro"), body)
		}
		out, code := m2eFuncs(t, pre, []string{"install"}, `install confidential`)
		if code != 1 || !strings.Contains(out, "SAY install: no worker size in "+sd+"/machine-nitro; run nitro-nodes first") {
			t.Errorf("machine-nitro %q: exit %d\n%s", body, code, out)
		}
	}
}

// The nc checks need nc: with no TCP connection to a public site, the
// Kubernetes API and other-worker checks say NOT-PROVEN, never PASS.
func TestM2EKSEgressNeedsWorkingNC(t *testing.T) {
	stub := `worker_pods() { echo w1 w2; }; serving() { return 0; }; kr() { echo 10.0.0.9; }; api_cordon() { :; }; api_uncordon() { :; }
create() { echo "sb$RANDOM"; }
api() { echo 200; echo '{}'; }
sh_in() { case "$2" in "wget"*example.com*) echo REACHED;; *) echo BLOCKED;; esac; }
`
	got, _ := m2eProof(t, stub+`c_egress kvm firecracker`)
	for _, w := range []string{"PASS kvm-egress-control", "NOT-PROVEN kvm-egress-imds", "NOT-PROVEN kvm-egress-kubeapi", "NOT-PROVEN kvm-egress-other-worker"} {
		if !strings.Contains(got, w) {
			t.Errorf("lacks %q in %q", w, got)
		}
	}
	if strings.Contains(got, "PASS kvm-egress-imds") || strings.Contains(got, "PASS kvm-egress-kubeapi") || strings.Contains(got, "PASS kvm-egress-other-worker") {
		t.Errorf("an nc check passed with no working nc: %q", got)
	}
}

// m2eStopStub is a stand-in sandbox for f_stop_start: the stop answers
// STOP_CODE and, unless NOOP is set, makes the status "stopped" (on a 2xx,
// or on any code with STOPPED_ANYWAY set: a stop that timed out but
// happened); the start answers START_CODE and makes it "started"; the boot
// ID is BOOT_AFTER after the start, and the file on its disk FILE_AFTER
// (m2e-disk); the counter answers each read from $sd/counts in turn; now
// and sleep run a clock in $sd/clock.
const m2eStopStub = `echo 1000 > "$sd/clock"; echo started > "$sd/status"; printf '%s\n' $COUNTS > "$sd/counts"
now() { cat "$sd/clock"; }
sleep() { echo $(( $(cat "$sd/clock") + ${1%.*} )) > "$sd/clock"; }
create() { echo sb1; }
api() {
  case "$1 $2" in
    "POST /v1/sandboxes/sb1/stop") echo "$STOP_CODE"; echo '{}'; [[ ( "$STOP_CODE" =~ ^2 || -n "${STOPPED_ANYWAY:-}" ) && -z "${NOOP:-}" ]] && echo stopped > "$sd/status"; true ;;
    "POST /v1/sandboxes/sb1/start") echo "${START_CODE:-200}"; echo '{}'; echo started > "$sd/status"; : > "$sd/started" ;;
    "GET /v1/sandboxes/sb1") echo 200; echo "{\"status\":\"$(cat "$sd/status")\"}" ;;
    *) echo 200; echo '{}' ;;
  esac
}
sh_in() {
  case "$2" in
    "echo ok") echo ok ;;
    *setsid*) echo "${COUNTER_START-started /tmp 1}" ;;
    *boot_id*) if [[ -f "$sd/started" ]]; then echo "${BOOT_AFTER:-b1}"; else echo b1; fi ;;
    *"/dev/shm/count"*) head -1 "$sd/counts"; tail -n +2 "$sd/counts" > "$sd/counts.new"; mv -f "$sd/counts.new" "$sd/counts" ;;
    *"cat /root/marker"*) echo "${FILE_AFTER-m2e-disk}" ;;
    *) echo ;;
  esac
}
`

// A stop and a start pass only when both answer 2xx, the sandbox is
// stopped between them, and (KVM) the memory came back: the same boot ID,
// a counter that went on but missed the pause; (Nitro) a new boot from the
// kept disk. A stop that is refused or does nothing never passes.
func TestM2EKSStopStartMustPause(t *testing.T) {
	for _, tc := range []struct {
		name, vars, mode, want string
	}{
		{"KVM: paused and resumed", "STOP_CODE=200 COUNTS='10 13'", "kept", "PASS kvm-pause-resume"},
		{"KVM: the counter went on by one", "STOP_CODE=200 COUNTS='10 11'", "kept", "PASS kvm-pause-resume stop/start kept the memory: counter 10 -> 11 over 20s"},
		// A counter that ran before the stop and does not count after the
		// start, with the same boot ID, is a FAIL, not NOT-PROVEN: the
		// counter did run, so what the check is for (the VM's processes go
		// on after a resume) is shown not to hold. A count that has not
		// moved is read again 2 s later (22 s in the slow case, not 20).
		{"KVM: the counter died in the stop", "STOP_CODE=200 COUNTS='10 10 10'", "kept", "FAIL kvm-pause-resume stop 200; status after it stopped; start 200; counter 10 -> 10"},
		{"KVM: the counter was slow to run again", "STOP_CODE=200 COUNTS='10 10 11'", "kept", "PASS kvm-pause-resume stop/start kept the memory: counter 10 -> 11 over 22s"},
		// No counter could run (run m2e-1207a: no /dev/shm in the VM): the memory
		// is not proven either way, and the line says why.
		{"KVM: no counter ran", "STOP_CODE=200 COUNTER_START='no tmpfs on /dev/shm or /tmp: ' COUNTS=''", "kept", "NOT-PROVEN kvm-pause-resume stop/start answered 2xx and kept the boot ID, but no counter ran"},
		{"KVM: no counter ran, and the stop was refused", "STOP_CODE=409 COUNTER_START='no tmpfs on /dev/shm or /tmp: ' COUNTS=''", "kept", "FAIL kvm-pause-resume"},
		{"KVM: no counter ran, and the stop answered 504 but stopped", "STOP_CODE=504 STOPPED_ANYWAY=1 COUNTER_START='no tmpfs on /dev/shm or /tmp: ' COUNTS=''", "kept", "FAIL kvm-pause-resume"},
		{"KVM: no counter ran, and the start was refused", "STOP_CODE=200 START_CODE=503 COUNTER_START='no tmpfs on /dev/shm or /tmp: ' COUNTS=''", "kept", "FAIL kvm-pause-resume"},
		{"KVM: no counter ran, and the stop did nothing", "STOP_CODE=200 NOOP=1 COUNTER_START='no tmpfs on /dev/shm or /tmp: ' COUNTS=''", "kept", "FAIL kvm-pause-resume"},
		{"KVM: no counter ran, and a new boot", "STOP_CODE=200 BOOT_AFTER=b2 COUNTER_START='no tmpfs on /dev/shm or /tmp: ' COUNTS=''", "kept", "FAIL kvm-pause-resume"},
		{"KVM: the stop does nothing", "STOP_CODE=200 NOOP=1 COUNTS='10 13'", "kept", "FAIL kvm-pause-resume"},
		{"KVM: the stop is refused", "STOP_CODE=409 COUNTS='10 13'", "kept", "FAIL kvm-pause-resume"},
		{"KVM: the stop answered 504 but stopped", "STOP_CODE=504 STOPPED_ANYWAY=1 COUNTS='10 13'", "kept", "FAIL kvm-pause-resume"},
		{"KVM: the start is refused", "STOP_CODE=200 START_CODE=503 COUNTS='10 13'", "kept", "FAIL kvm-pause-resume"},
		{"KVM: a new boot ID", "STOP_CODE=200 BOOT_AFTER=b2 COUNTS='10 13'", "kept", "FAIL kvm-pause-resume"},
		{"KVM: the counter never stopped", "STOP_CODE=200 COUNTS='10 31'", "kept", "FAIL kvm-pause-resume"},
		{"KVM: the counter started over", "STOP_CODE=200 COUNTS='10 2'", "kept", "FAIL kvm-pause-resume"},
		{"Nitro: a new boot from the kept disk", "STOP_CODE=200 BOOT_AFTER=b2 COUNTS='10 1'", "lost", "PASS nitro-stop-start-disk"},
		{"Nitro: the stop does nothing", "STOP_CODE=200 NOOP=1 BOOT_AFTER=b2 COUNTS='10 1'", "lost", "FAIL nitro-stop-start-disk"},
		{"Nitro: the same boot", "STOP_CODE=200 COUNTS='10 1'", "lost", "FAIL nitro-stop-start-disk"},
		{"Nitro: a new boot without the file", "STOP_CODE=200 BOOT_AFTER=b2 FILE_AFTER= COUNTS='10 1'", "lost", "FAIL nitro-stop-start-disk"},
		{"Nitro: the stop answered 504 but stopped", "STOP_CODE=504 STOPPED_ANYWAY=1 BOOT_AFTER=b2 COUNTS='10 1'", "lost", "FAIL nitro-stop-start-disk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := map[string]string{"kept": "kvm firecracker kept", "lost": "nitro firecracker-nitro lost"}[tc.mode]
			got, out := m2eProof(t, tc.vars+"\n"+m2eStopStub+"f_stop_start "+p)
			if !strings.Contains(got, tc.want) {
				t.Errorf("results %q, want %q\n%s", got, tc.want, out)
			}
		})
	}
}

// switch_machine (the M2-on-EKS kit's, and M1's that it copies) waits for
// the worker that replaces the decommissioned one. Run m2e-1207b's KVM
// drain: after the uncordon, Karpenter removed the empty machine and the
// new worker came up on a new one, so a wait for a worker on the old
// machine ran its whole 900 s. Now, once the machine's Node is gone or
// being deleted (or its NodeClaim is), a new Serving worker anywhere, with
// the pool back to size, ends the wait, and the line names its machine. A
// fake clock (sleep moves it) shows how long each waited: never past the
// cap, and minutes, not 900 s, when the worker comes back elsewhere.
func TestSwitchMachineFollowsARemovedMachine(t *testing.T) {
	// Worker w-old on m1, w-b and w-c Serving elsewhere. After the cordon,
	// w-old goes. After the uncordon, NODE says what happens to m1 (kept,
	// gone, deleting, claim-deleting, error: a read that fails without
	// NotFound) and NEW where the new worker w-new comes up (m1, m9 or
	// none): its pod is there at the uncordon, Serving 60 s later. DOWN is a
	// worker that stops Serving at the uncordon; OLD_DOWN=1 has w-old not
	// Serving from the start; BEFORE_FAIL=1 makes the worker list read
	// before the switch come back empty.
	stub := `echo 1000 > "$sd/clock"
now() { cat "$sd/clock"; }
sleep() { echo $(( $(cat "$sd/clock") + ${1%.*} )) > "$sd/clock"; }
up() { [[ -f "$sd/uncordoned" ]]; }
late() { up && (( $(now) >= $(cat "$sd/uncordoned") + 60 )); }
node_cordon() { : > "$sd/cordoned"; }
node_uncordon() { now > "$sd/uncordoned"; [[ "$NODE" != gone ]]; }
pod_gone() { [[ -f "$sd/cordoned" ]]; }
worker_on() { if ! up; then echo w-old; elif [[ "$NEW" == m1 ]]; then echo w-new; fi; }
worker_pods() { if ! up; then [[ -n "${BEFORE_FAIL:-}" ]] || echo w-old w-b w-c; elif [[ "$NEW" != none ]]; then echo w-b w-c w-new; else echo w-b w-c; fi; }
serving() { case "$1" in w-old) [[ -z "${OLD_DOWN:-}" ]] ;; "${DOWN:-none}") ! up ;; w-new) late ;; *) true ;; esac; }
machine_of() { case "$1" in w-new) echo "$NEW" ;; *) echo m2 ;; esac; }
mode_of() { echo single; }
diag() { :; }
say() { echo "SAY $*" >> "$sd/said"; }
kr() {
  case "$*" in
    "get node m1 -o jsonpath={.metadata.deletionTimestamp}")
      up || return 0
      case "$NODE" in
        gone) echo 'Error from server (NotFound): nodes "m1" not found' >&2; return 1 ;;
        error) echo 'Unable to connect to the server: dial tcp 10.0.0.1:443: i/o timeout' >&2; return 1 ;;
        ctx) echo 'error: context "m2t" not found' >&2; return 1 ;;
        deleting) echo 2026-12-07T05:16:00Z ;;
      esac ;;
    get\ nodeclaims.karpenter.sh*) up && [[ "$NODE" == claim-deleting ]] && echo 2026-12-07T05:16:00Z; return 0 ;;
  esac
}
`
	for _, kit := range []string{"m2-eks/proof.sh", "m1/m1-eks.sh"} {
		for _, tc := range []struct {
			name, node, new, env string
			ok                   bool
			say                  string
			maxWait              int
		}{
			{"kept, worker back on it", "kept", "m1", "", true, "w-new Serving on m1", 120},
			{"removed, worker on a new machine", "gone", "m9", "", true, "w-new Serving on m9", 120},
			{"being deleted, worker on a new machine", "deleting", "m9", "", true, "w-new Serving on m9", 120},
			{"its NodeClaim deleting, worker on a new machine", "claim-deleting", "m9", "", true, "w-new Serving on m9", 120},
			{"kept, but the worker went elsewhere", "kept", "m9", "", false, "", 905},
			{"removed, and no new worker", "gone", "none", "", false, "", 905},
			{"removed, the new worker up but another one down", "gone", "m9", "DOWN=w-c", false, "", 905},
			{"removed, no new worker, the old one was not Serving", "gone", "none", "OLD_DOWN=1", false, "", 905},
			// The reads before the switch failed: no new worker elsewhere can
			// be told from an old one, so only one on m1 ends the wait.
			{"removed, the workers before unread, worker on a new machine", "gone", "m9", "BEFORE_FAIL=1", false, "", 905},
			{"kept, the workers before unread, worker back on it", "kept", "m1", "BEFORE_FAIL=1", true, "w-new Serving on m1", 120},
			// A Node read that fails without NotFound is not "gone".
			{"a Node read error, worker on a new machine", "error", "m9", "", false, "", 905},
			// kubectl's own "not found" (a kubeconfig whose context is
			// missing) is not the API's NotFound.
			{"a kubeconfig error says not found, worker on a new machine", "ctx", "m9", "", false, "", 905},
		} {
			t.Run(kit+": "+tc.name, func(t *testing.T) {
				fn := ""
				if kit == "m1/m1-eks.sh" {
					fn = shellFunc(t, kit, "switch_machine")
				}
				body := "NODE=" + tc.node + " NEW=" + tc.new + " " + tc.env + "\n" + stub + fn + `
if out="$(switch_machine m1 t1)"; then rc=0; else rc=$?; fi
result INFO switch "rc=$rc out=[$out] waited=$(( $(now) - $(cat "$sd/uncordoned") ))"
result INFO said "$(tr '\n' '|' < "$sd/said")"`
				got, out := m2eProof(t, body)
				m := regexp.MustCompile(`INFO switch rc=(\d+) out=\[([^\]]*)\] waited=(\d+)`).FindStringSubmatch(got)
				if m == nil {
					t.Fatalf("no result: %q\n%s", got, out)
				}
				if ok := m[1] == "0"; ok != tc.ok {
					t.Errorf("switch_machine returned %s, want ok=%v\n%s", m[1], tc.ok, got)
				}
				w, _ := strconv.Atoi(m[3])
				if w > tc.maxWait {
					t.Errorf("it waited %d s after the uncordon, want at most %d", w, tc.maxWait)
				}
				// The new pod is there from the uncordon, Serving 60 s later:
				// the wait ends only once it is Serving.
				if tc.ok && w < 60 {
					t.Errorf("it ended %d s after the uncordon, before the new worker was Serving (60 s)", w)
				}
				if tc.ok {
					if !strings.Contains(got, tc.say) && !strings.Contains(got, strings.Replace(tc.say, " Serving on ", " serving on ", 1)) {
						t.Errorf("no line naming the new worker and its machine (%q):\n%s", tc.say, got)
					}
					if kit == "m1/m1-eks.sh" && m[2] != "w-new" {
						t.Errorf("m1's switch_machine printed %q, want w-new", m[2])
					}
				}
			})
		}
	}
}

// A KVM VM moved by a drain must keep its boot ID (its memory came with
// it), not only answer on another worker with a counter that went on.
func TestM2EKSMoveMemoryNeedsTheSameBoot(t *testing.T) {
	stub := `echo 1000 > "$sd/clock"; printf '%s\n' ${COUNTS-10 40} > "$sd/counts"
now() { cat "$sd/clock"; }
sleep() { echo $(( $(cat "$sd/clock") + ${1%.*} )) > "$sd/clock"; }
first_worker() { echo w1; }; machine_of() { echo m1; }; api_cordon() { :; }; api_uncordon() { :; }; worker_pods() { echo w1 w2; }
create() { echo sb1; }; api() { echo 200; echo '{}'; }
switch_machine() { : > "$sd/moved"; echo $(( $(cat "$sd/clock") + 30 )) > "$sd/clock"; }
owner() { if [[ -f "$sd/moved" ]]; then echo "${OWNER_AFTER-w2}"; else echo w1; fi; }
sh_in() {
  case "$2" in
    *setsid*) echo "${COUNTER_START-started /tmp 1}" ;;
    *boot_id*) if [[ -f "$sd/moved" ]]; then echo "$BOOT_AFTER"; else echo b1; fi ;;
    *"/dev/shm/count"*) head -1 "$sd/counts"; tail -n +2 "$sd/counts" > "$sd/counts.new"; mv -f "$sd/counts.new" "$sd/counts" ;;
  esac
}
`
	if got, out := m2eProof(t, "BOOT_AFTER=b1\n"+stub+"c_drain kvm firecracker"); !strings.Contains(got, "PASS kvm-move-memory") {
		t.Errorf("a move with its memory: %q\n%s", got, out)
	}
	if got, out := m2eProof(t, "BOOT_AFTER=b2\n"+stub+"c_drain kvm firecracker"); !strings.Contains(got, "FAIL kvm-move-memory") {
		t.Errorf("a move that booted again passed: %q\n%s", got, out)
	}
	// No counter could run: not proven, and why; with a new boot as well, a FAIL.
	none := "COUNTER_START='no tmpfs on /dev/shm or /tmp: tmp /tmp ext4 rw 0 0;' COUNTS=''\n"
	if got, out := m2eProof(t, none+"BOOT_AFTER=b1\n"+stub+"c_drain kvm firecracker"); !strings.Contains(got, "NOT-PROVEN kvm-move-memory sb1 moved w1 -> w2 and kept its boot ID, but no counter ran, so the memory is not proven: no tmpfs on /dev/shm or /tmp: tmp /tmp ext4") {
		t.Errorf("a move with no counter: %q\n%s", got, out)
	}
	if got, out := m2eProof(t, none+"BOOT_AFTER=b2\n"+stub+"c_drain kvm firecracker"); !strings.Contains(got, "FAIL kvm-move-memory") {
		t.Errorf("a move with no counter that booted again: %q\n%s", got, out)
	}
	// It must really have moved: the same boot ID on the same worker (the
	// drain moved nothing), or on no known worker, is a FAIL, counter or
	// not.
	for _, tc := range []struct{ name, vars string }{
		{"no counter, the same worker", none + "OWNER_AFTER=w1\n"},
		{"no counter, no owner", none + "OWNER_AFTER=\n"},
		{"a counter, the same worker", "OWNER_AFTER=w1\n"},
	} {
		if got, out := m2eProof(t, tc.vars+"BOOT_AFTER=b1\n"+stub+"c_drain kvm firecracker"); !strings.Contains(got, "FAIL kvm-move-memory sb1: owner w1 -> ") {
			t.Errorf("%s: %q\n%s", tc.name, got, out)
		}
	}
}

// The confidential start and move must show the first boot's disk: the
// program sends the marker it wrote at first boot. A recreate on a fresh
// disk sends its own boot ID and fails; so does a run that did not
// happen, and a move that kept its owner.
func TestM2EKSConfidentialKeepsItsDisk(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"start on the old disk", `aws() { echo "abc b2 b1"; }; disk_kept conf-stop-start "$(canary_put bkt key abc b1)" b1 E`, "PASS conf-stop-start"},
		{"recreated on a fresh disk", `aws() { echo "abc b2 b2"; }; disk_kept conf-stop-start "$(canary_put bkt key abc b1)" b1 E`, "FAIL conf-stop-start E: boot b1 -> b2, disk marker b2"},
		{"did not run again", `aws() { echo "abc b1 b1"; }; disk_kept conf-stop-start "$(canary_put bkt key abc b1)" b1 E`, "FAIL conf-stop-start E: the program did not run again"},
		{"another program's SHA", `aws() { echo "zzz b2 b1"; }; disk_kept conf-stop-start "$(canary_put bkt key abc b1)" b1 E`, "FAIL conf-stop-start E: the program did not run again"},
		{"moved with its disk", `aws() { echo "abc b3 b1"; }; disk_kept conf-move-disk "$(canary_put bkt key abc b2)" b1 E 1`, "PASS conf-move-disk"},
		{"moved to a fresh disk", `aws() { echo "abc b3 b3"; }; disk_kept conf-move-disk "$(canary_put bkt key abc b2)" b1 E 1`, "FAIL conf-move-disk"},
		{"not moved", `aws() { echo "abc b3 b1"; }; disk_kept conf-move-disk "$(canary_put bkt key abc b2)" b1 E 0`, "FAIL conf-move-disk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, out := m2eProof(t, tc.body); !strings.Contains(got, tc.want) {
				t.Errorf("results %q, want %q\n%s", got, tc.want, out)
			}
		})
	}
	// The program: valid Python, it writes and syncs the marker on first
	// boot only, sends four fields (the last its /dev/shm answer), and its
	// command passes the create's own check, models.FirecrackerCommandJSON
	// (at most 768 bytes of JSON: it rides the guest's boot line).
	got, out := m2eProof(t, `p="$(conf_program)"; cmd="$(jq -cn --arg p "$p" '["python3","-c",$p]')"
result INFO cmd "$cmd"
printf '%s' "$p" | python3 -I -c 'import sys; compile(sys.stdin.read(), "conf_program", "exec")' && result INFO compiles yes
if [[ "$p" == *"if not os.path.exists(f):"* && "$p" == *"os.sync()"* && "$p" == *"+' '+b+' '+open(f).read()+' '+h)"* ]]; then result INFO marker yes; else result INFO marker no; fi`)
	if !strings.Contains(got, "INFO compiles yes") || !strings.Contains(got, "INFO marker yes") {
		t.Errorf("the program: %q\n%s", got, out)
	}
	var argv []string
	if m := regexp.MustCompile(`(?m)^INFO cmd (.*)$`).FindStringSubmatch(got); m == nil {
		t.Errorf("no command: %q", got)
	} else if err := json.Unmarshal([]byte(m[1]), &argv); err != nil {
		t.Errorf("the command is not a JSON list: %v: %s", err, m[1])
	} else {
		size := len(m[1])
		left := models.MaxFirecrackerCommandJSONBytes - size
		if _, err := models.FirecrackerCommandJSON(argv); err != nil {
			t.Errorf("a create refuses the program's command (%d bytes of JSON, %d bytes left of %d): %v", size, left, models.MaxFirecrackerCommandJSONBytes, err)
		} else {
			t.Logf("the program's command is %d bytes of JSON: %d bytes left of %d", size, left, models.MaxFirecrackerCommandJSONBytes)
		}
	}
}

// m2eConfStub is the world conf_proof runs in: the run's KMS settings, the
// CLI's create, a Serving worker that moves E to w2, an audit log with
// three attestations and releases, the exec answer EXEC_CODE / EXEC_BODY,
// and the program's PUTs: "<boot> <marker>" after each boot (B0, then B1
// and B2 on the first boot's disk), the first one's marker MARK0 (B0, its
// own boot ID on a fresh disk), and the /dev/shm answer SHM it sent at
// first boot (a good one; none kept with SHM_NONE).
const m2eConfStub = `mkdir -p "$sd/kms"
kms_env() { echo "kms-$1"; }
pinned_image() { echo "public.ecr.aws/docker/library/python@sha256:$(printf '%064d' 0)"; }
probe_image() { [[ -z "${NO_PROBE_IMAGE:-}" ]] || return 1; echo "reg.example/m2t/aerolvm-netprobe@sha256:$(printf '%064d' 1)"; }
ecr_auth_file() {
  [[ -z "${NO_ECR_LOGIN:-}" ]] || return 1
  ( umask 077; echo '{"server":"reg.example","username":"AWS","password":"ECR-PASS-NEVER-PRINTED"}' > "$1" )
}
# verify as conf_wall runs it: its JSON on stdout, exit 1 on a failed rule
# (as the CLI does), and its stderr note once it made a sandbox. The lines
# are verify's own shapes (k8sSealedProbe): every one after a create names
# the sandbox. WALL=none plays a verify that died after its create: no
# line, only the note. WALL=dead died before it: no line, no note. WALL=long
# is a FAIL whose line is longer than a pipe holds. WALL_ID is the
# sandbox's ID (sb-w, or sb-v for the note): one with 12 digits in a row
# is what the mask would change. The note goes to the masked evidence and,
# as the real cli writes it, to $cli_raw_err when the caller asks for it.
cli() {
  if [[ "$1 $2" == "k8s verify" ]]; then
    printf '%s\n' "$*" > "$sd/wall-args"
    local a prev=""
    for a in "$@"; do
      if [[ "$prev" == --sealed-probe-registry-auth-file ]]; then cp "$a" "$sd/wall-auth"; { stat -c %a "$a" 2>/dev/null || stat -f %Lp "$a"; } > "$sd/wall-auth-mode"; fi
      prev="$a"
    done
    # The files conf_wall keeps verify's output in, before the mask: their
    # modes while verify runs.
    for a in "$sd/conf-wall.raw.json" "${cli_raw_err:-/nonexistent}"; do
      { stat -c %a "$a" 2>/dev/null || stat -f %Lp "$a" 2>/dev/null || echo none; } | tr -d '\n'
      printf ' '
    done > "$sd/wall-raw-modes"
    case "${WALL:-pass}" in
      none) note="aerolvm: sealed probe: sandbox ${WALL_ID:-sb-v} made; it deletes itself within 20m0s if this run stops"
        [[ -z "${cli_raw_err:-}" ]] || echo "$note" >> "$cli_raw_err"
        masked <<<"$note" >> "$sd/evidence/cli.err"
        echo '{"ok":false,"checks":[]}'; return 1 ;;
      dead) echo '{"ok":false,"checks":[]}'; return 1 ;;
      long) wall_line fail "reached 10.0.1.5:8080/tcp (took the connection), $(head -c 100000 /dev/zero | tr '\0' x)"; return 1 ;;
      pass) wall_line pass "no answer from the worker (12 timed out), another pod (2 timed out); the control sts.us-east-1.amazonaws.com:443 answered; attested (PCR0, 16 to 20); a server checked the guest's agent before KMS gave it its disk key" ;;
      skip) wall_line skip "not proven: this server's toolbox port proxy did not reach the probe's port 8790 (403 port not exposed): it needs a server that pushes a Firecracker sandbox's exposed ports to its agent" ;;
      fail) wall_line fail "reached 10.0.1.5:8080/tcp (took the connection); attested (PCR0, 16 to 20); a server checked the guest's agent before KMS gave it its disk key"; return 1 ;;
    esac
    return 0
  fi
  echo '{"id":"sb-a","confidential":{"profile":"sealed"}}'
}
wall_line() {
  jq -cn --arg r "$1" --arg d "the probe sandbox ${WALL_ID:-sb-w}, on worker aerolvm-worker-a (pool conf): $2" --arg n "$conf_wall_rule" \
    '{ok: ($r != "fail"), checks: [{name: "a gvisor sandbox cannot reach the worker, another pod or the Kubernetes API", result: "pass"}, {name: $n, result: $r, detail: $d}]}'
}
presign_put() { echo "https://bkt.s3.amazonaws.com/k?X-Amz-Signature=t"; }
seal_env() { cat > /dev/null; echo Ym94; }
publish_issuer() { [[ -z "${ISSUER_FAILS:-}" ]]; }
wait_until() { shift 2; "$@"; }
link_works() { [[ -z "${LINK_FAILS:-}" ]] || { echo "PUT refused: HTTP Error 403: Forbidden" > "$sd/evidence/conf-link.txt"; return 1; }; }
first_worker() { echo w1; }
pin_to() { echo sb-e; }
machine_of() { echo m1; }
switch_machine() { : > "$sd/moved"; }
owner() { echo w2; }
canary_put() {
  [[ -n "$4" || -n "${SHM_NONE:-}" ]] || printf '%s\n' "${SHM-shm:1:tmpfs:rw,nosuid,nodev,noexec,relatime,size=65536k,mode=1777:1:1}" > "$sd/conf-shm.txt"
  case "$4" in "") echo "B0 ${MARK0:-B0}" ;; B0) echo "B1 B0" ;; B1) echo "B2 B0" ;; esac
}
api() {
  local n="${AUDIT_NODE-w2}" a r
  a='"kind":"guest_attestation","reason":"verified","result":"success","node_id":"w1"'
  r='"kind":"identity.token_issued","reason":"release=attested profile=sealed","result":"success","node_id":"w1"'
  case "$1 $2" in
    "POST /v1/sandboxes/sb-a/toolbox/process/execute") echo "$EXEC_CODE"; echo "$EXEC_BODY" ;;
    "GET /v1/confidential") echo 200; echo '{"owner":"o1"}' ;;
    "DELETE /v1/sandboxes/"*) echo "${2##*/}" >> "$sd/deleted"; echo 404; echo '{"error":"not found"}' ;;
    "POST /v1/sandboxes/sb-e/stop") echo "${STOP_CODE:-200}"; echo '{}' ;;
    "POST /v1/sandboxes/sb-e/start") echo "${START_CODE:-200}"; echo '{}' ;;
    "GET /v1/sandboxes/sb-e") echo 200; echo "{\"status\":\"${E_STATUS:-stopped}\"}" ;;
    # Before the move, w1's records: three of each. After it, the drained
    # worker (w1) is gone, so its records are coverage.missing and only
    # the target's come back.
    *"/audit"*) echo 200
      if [[ ! -e "$sd/moved" ]]; then echo "{\"events\":[{\"event_id\":\"e1\",$a},{\"event_id\":\"e2\",$a},{\"event_id\":\"e3\",$a},{\"event_id\":\"e4\",$r},{\"event_id\":\"e5\",$r},{\"event_id\":\"e6\",$r}],\"coverage\":{\"answered\":[\"w1\",\"w2\"],\"missing\":[],\"partial\":false}}"
      else echo "{\"events\":[{\"kind\":\"guest_attestation\",\"reason\":\"verified\",\"result\":\"success\",\"node_id\":\"$n\"},{\"kind\":\"identity.token_issued\",\"reason\":\"release=attested profile=sealed\",\"result\":\"success\",\"node_id\":\"$n\"}],\"coverage\":{\"answered\":[\"w2\"],\"missing\":[\"w1\"],\"partial\":true}}"; fi ;;
    *) echo 200; echo '{}' ;;
  esac
}
`

// conf_proof end to end against a stand-in cluster: every item passes in
// a good run; an exec refused for another reason than the sealed profile
// fails conf-no-exec (a 409 is also "not running"); a first boot whose
// disk marker is not its own boot ID (not a fresh disk) fails
// conf-sealed-env; a sealed guest without its /dev/shm fails
// conf-devshm, and one that sent none is NOT-PROVEN, even with an older
// run's answer left in the state folder. The stop and the start are judged
// as f_stop_start judges them (both 2xx, stopped between); after the move
// only the target's audit records count (the drained worker's are
// coverage.missing); the issuer is published again first, and a PUT link
// S3 refuses stops the proof before E is made. The canary file goes on
// every way out.
func TestM2EKSConfProof(t *testing.T) {
	sealed := `EXEC_CODE=403 EXEC_BODY='{"error":"refused: this confidential sandbox'"'"'s profile is sealed; the host cannot run commands in it or read its files"}'`
	good := []string{"PASS conf-issuer", "PASS conf-create-cli", "PASS conf-attest-release", "PASS conf-no-exec", "PASS conf-sealed-env", "PASS conf-sealed-env-release",
		"PASS conf-stop-start ", "PASS conf-stop-start-release", "PASS conf-move-disk",
		`PASS conf-move-release sb-e on the target w2: 1 verified attestations, 1 tokens released after one there (want at least 1 of each; the read's coverage {"answered":["w2"],"missing":["w1"],"partial":true})`,
		"PASS conf-devshm the sealed program in sb-e: one /dev/shm",
		"PASS conf-wall the probe sandbox sb-w, on worker aerolvm-worker-a (pool conf): no answer from the worker (12 timed out), another pod (2 timed out); the control sts.us-east-1.amazonaws.com:443 answered"}
	for _, tc := range []struct {
		name, vars string
		want       []string
	}{
		{"a good run", sealed, good},
		{"the exec refused as not running", `EXEC_CODE=409 EXEC_BODY='{"error":"sandbox is not running"}'`, []string{"FAIL conf-no-exec want one of 403 409 with an error saying \"profile is sealed\""}},
		{"a first boot on a disk it did not mark", sealed + " MARK0=B9", []string{"FAIL conf-sealed-env", "PASS conf-stop-start "}},
		{"no /dev/shm in the sealed guest", sealed + " SHM=shm:0:none:none:0:0", []string{"FAIL conf-devshm the sealed program in sb-e: no /dev/shm in /proc/mounts; a write to /dev/shm did not read back; no mqueue mount on /dev/mqueue (shm:0:none:none:0:0)", "PASS conf-sealed-env "}},
		{"no /dev/shm answer", sealed + " SHM=", []string{"NOT-PROVEN conf-devshm the sealed program in sb-e: the guest gave no answer", "PASS conf-sealed-env "}},
		{"an older run's answer is not read", sealed + " SHM_NONE=1\nprintf '%s\\n' shm:1:tmpfs:rw,nosuid,nodev,noexec,size=65536k:1:1 > \"$sd/conf-shm.txt\"", []string{"NOT-PROVEN conf-devshm the sealed program in sb-e: the guest gave no answer"}},
		{"the stop refused", sealed + " STOP_CODE=409", []string{"FAIL conf-stop-start sb-e: the stop answered 409, its status then stopped, the start answered 200 (want 2xx, stopped, 2xx)",
			"FAIL conf-stop-start-release sb-e: not read, the stop or the start failed", "PASS conf-move-disk"}},
		{"never stopped", sealed + " E_STATUS=running", []string{"FAIL conf-stop-start sb-e: the stop answered 200, its status then running, the start answered 200"}},
		{"the start refused", sealed + " START_CODE=500", []string{"FAIL conf-stop-start sb-e: the stop answered 200, its status then stopped, the start answered 500"}},
		{"no records on the target", sealed + " AUDIT_NODE=w1", []string{"FAIL conf-move-release sb-e on the target w2: 0 verified attestations, 0 tokens released after one there"}},
		{"the issuer not published again", sealed + " ISSUER_FAILS=1", []string{"FAIL conf-issuer the issuer documents did not publish again"}},
		{"a PUT link S3 refuses", sealed + " LINK_FAILS=1", []string{"FAIL conf-sealed-env the presigned PUT link takes no PUT as the program sends it: PUT refused: HTTP Error 403: Forbidden"}},
		// conf-wall reads verify's sealed line only, and the proof goes on
		// whatever it says.
		{"the sealed probe not proven", sealed + " WALL=skip", []string{"NOT-PROVEN conf-wall the probe sandbox sb-w, on worker aerolvm-worker-a (pool conf): not proven: this server's toolbox port proxy did not reach the probe's port 8790 (403 port not exposed): it needs a server that pushes a Firecracker sandbox's exposed ports to its agent", "PASS conf-create-cli"}},
		{"no ECR login for the probe image", sealed + " NO_ECR_LOGIN=1", []string{"FAIL conf-wall no ECR login for the probe image (aws ecr get-login-password failed)", "PASS conf-create-cli"}},
		{"the sealed probe reached the worker", sealed + " WALL=fail", []string{"FAIL conf-wall the probe sandbox sb-w, on worker aerolvm-worker-a (pool conf): reached 10.0.1.5:8080/tcp (took the connection)", "PASS conf-sealed-env "}},
		{"no sealed line from verify", sealed + " WALL=none", []string{"FAIL conf-wall verify printed no line for the sealed probe (evidence/conf-wall.json; its errors in evidence/cli.err)", "PASS conf-create-cli"}},
		{"no probe image in ECR", sealed + " NO_PROBE_IMAGE=1", []string{"FAIL conf-wall no aerolvm-netprobe image tagged  in the run's ECR (build-job.yaml builds it)", "PASS conf-create-cli"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, out := m2eProof(t, tc.vars+"\n"+m2eConfStub+"conf_proof\n"+`result INFO canary "$([[ -e "$sd/kms/canary" ]] && echo left || echo gone)"`)
			for _, w := range append(tc.want, "INFO canary gone") {
				if !strings.Contains(got, w) {
					t.Errorf("results lack %q:\n%s\n%s", w, got, out)
				}
			}
			switch tc.name {
			case "the issuer not published again":
				if strings.Contains(got, "conf-create-cli") || strings.Contains(got, "conf-wall") {
					t.Errorf("sandboxes were made, or the sealed probe ran, with the issuer not published:\n%s", got)
				}
			case "a PUT link S3 refuses":
				if strings.Contains(got, "PASS conf-sealed-env") || strings.Contains(got, "conf-stop-start") {
					t.Errorf("E was made with a link S3 refuses:\n%s", got)
				}
			}
		})
	}
}

// An exec into a sealed sandbox must be refused with the sealed profile's
// own message: a 409 can also mean "not running".
func TestM2EKSNoExecNeedsTheSealedMessage(t *testing.T) {
	for _, tc := range []struct {
		name, answer, want string
	}{
		{"the sealed refusal", `echo 403; echo '{"error":"refused: this confidential sandbox'"'"'s profile is sealed; the host cannot run commands in it or read its files"}'`, "PASS conf-no-exec"},
		{"not running", `echo 409; echo '{"error":"sandbox is not running"}'`, "FAIL conf-no-exec"},
		{"an exec that ran", `echo 200; echo '{"stdout":""}'`, "FAIL conf-no-exec"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "api() { " + tc.answer + "; }; refused conf-no-exec \"403 409\" POST /v1/sandboxes/a/toolbox/process/execute '{}' \"profile is sealed\""
			if got, out := m2eProof(t, body); !strings.Contains(got, tc.want) {
				t.Errorf("results %q, want %q\n%s", got, tc.want, out)
			}
		})
	}
}

// Every evidence file the kit writes goes through the mask, and a cut
// always comes after it (an account ID cut in two would show half). The
// shared helpers' files are masked in place (mask_tree).
func TestM2EKSEvidenceIsMasked(t *testing.T) {
	writers := 0
	for _, f := range []string{"m2-eks.sh", "proof.sh"} {
		raw, err := os.ReadFile(k8sFile(t, "m2-eks", f))
		if err != nil {
			t.Fatal(err)
		}
		// Names that hold an evidence path, per function (a name like out
		// holds an evidence path in one function and a manifest in another).
		vars := map[string]bool{}
		fnStart := regexp.MustCompile(`^[a-z_0-9]+\(\) \{`)
		assign := regexp.MustCompile(`(\w+)="\$sd/evidence/`)
		target := regexp.MustCompile(`(>>?|tee( -a)?)\s*"\$(\{?)(\w+)`)
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if fnStart.MatchString(line) {
				vars = map[string]bool{}
			}
			for _, m := range assign.FindAllStringSubmatch(line, -1) {
				vars[m[1]] = true
			}
			for _, m := range target.FindAllStringSubmatch(line, -1) {
				evid := vars[m[4]] || (m[4] == "sd" && strings.Contains(line, `"$sd/evidence/`))
				if !evid || strings.Contains(line, `: > "$`+m[4]) {
					continue
				}
				writers++
				if !strings.Contains(line, "masked") {
					t.Errorf("%s:%d writes evidence unmasked: %s", f, i+1, strings.TrimSpace(line))
				}
			}
			if strings.Contains(line, "| ev ") || strings.Contains(line, "| ev_add ") {
				writers++
			}
			for _, cut := range []string{"head -c", "cut -c"} {
				j := strings.Index(line, cut)
				if j < 0 || strings.Contains(line, "/dev/urandom") {
					continue
				}
				if k := strings.Index(line, "masked"); k < 0 || k > j {
					t.Errorf("%s:%d cuts before it masks: %s", f, i+1, strings.TrimSpace(line))
				}
			}
			// A long substring cut (of text, not a commit SHA or one character).
			if regexp.MustCompile(`\$\{\w+:0:([2-9]\d|\d{3,})\}`).MatchString(line) {
				t.Errorf("%s:%d cuts a value with ${x:0:n}, before any mask: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
	if writers < 15 {
		t.Errorf("found %d evidence writers; the scan is not seeing them", writers)
	}
	// mask_tree: every file under the folder, in place.
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "a.txt"), "arn:aws:iam::123456789012:role/x and 1234567890123\n")
	if err := os.MkdirAll(filepath.Join(dir, "diag-x"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "diag-x", "b.log"), "image 123456789012.dkr.ecr.us-east-1.amazonaws.com/x\n")
	if _, out := m2eProof(t, `mask_tree "`+dir+`"`); out != "" {
		t.Logf("%s", out)
	}
	if a := readLog(t, filepath.Join(dir, "a.txt")); a != "arn:aws:iam::<account>:role/x and 1234567890123\n" {
		t.Errorf("a.txt: %q", a)
	}
	if b := readLog(t, filepath.Join(dir, "diag-x", "b.log")); strings.Contains(b, "123456789012") {
		t.Errorf("b.log: %q", b)
	}
}

// What the mask does, not only where it is called: ev and ev_add mask
// what they write; the kit's diag masks what m1-lib.sh's diag left in the
// evidence folder; and creates.log masks before it cuts, so an account ID
// across the 300-byte cut never shows its first digits.
func TestM2EKSMaskingWorks(t *testing.T) {
	pad := strings.Repeat("x", 285)
	body := `printf 'a 123456789012 b\n' | ev "$sd/evidence/e.txt"
printf 'c 123456789012\n' | ev_add "$sd/evidence/e.txt"
result INFO ev "$(tr '\n' '|' < "$sd/evidence/e.txt")"
` + m2eLine(t, "diag") + `
m1lib_diag() { mkdir -p "$sd/evidence/diag-$1"; echo "image 123456789012.dkr.ecr.us-east-1.amazonaws.com/x" > "$sd/evidence/diag-$1/pods.txt"; }
diag t1
result INFO diag "$(cat "$sd/evidence/diag-t1/pods.txt")"
api() { echo 400; echo '{"error":"` + pad + `123456789012"}'; }
create '{}' >/dev/null
result INFO creates "$(cat "$sd/evidence/creates.log")"`
	got, out := m2eProof(t, body)
	for _, w := range []string{"INFO ev a <account> b|c <account>|", "INFO diag image <account>.dkr.ecr.us-east-1.amazonaws.com/x", pad + "<acco"} {
		if !strings.Contains(got, w) {
			t.Errorf("results lack %q:\n%s\n%s", w, got, out)
		}
	}
	if strings.Contains(got, "12345") {
		t.Errorf("part of an account ID shows:\n%s", got)
	}
}

// start_counter's command, run for real in a shell against a fake machine:
// the counter goes to /dev/shm when that is a tmpfs (a container, gVisor,
// a Firecracker guest from #1661 and #1664 on), else to /tmp when that is
// (an older Firecracker guest, which mounts no /dev/shm: run m2e-1207a),
// and with neither it starts nothing and says why. count_of reads it back
// until the count grows, for up to 10 s: a busy test machine can be slow
// to run the counter's next step (this test failed twice under load when
// it read once after 2 s). Paths are moved under a temporary folder (the
// reason's too); setsid is a stub that records the counter's PID, so the
// test ends it.
func TestM1LibCounterNeedsAMemoryFilesystem(t *testing.T) {
	for _, tc := range []struct {
		name, mounts, want string
		ok                 bool
	}{
		{"a container: /dev/shm", "shm R/shm tmpfs rw 0 0\ntmp R/tmp tmpfs rw 0 0\n", "started R/shm ", true},
		{"a Firecracker guest: /tmp", "dev R/dev devtmpfs rw 0 0\ntmp R/tmp tmpfs rw 0 0\n", "started R/tmp ", true},
		{"neither on a tmpfs", "/dev/vda R/tmp ext4 rw 0 0\n", "no tmpfs on R/shm or R/tmp: /dev/vda R/tmp ext4 rw 0 0;", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := t.TempDir()
			for _, d := range []string{"shm", "tmp", "bin"} {
				if err := os.MkdirAll(filepath.Join(r, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			mustWrite(t, filepath.Join(r, "mounts"), strings.ReplaceAll(tc.mounts, "R/", r+"/"))
			if err := os.WriteFile(filepath.Join(r, "bin", "setsid"), []byte("#!/bin/sh\n\"$@\" &\necho $! > \""+r+"/pid\"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			body := `R='` + r + `'
sh_in() { local c="$2"; c="${c//\/tmp/$R/tmp}"; c="${c//\/dev\/shm/$R/shm}"; c="${c//\/proc\/mounts/$R/mounts}"; PATH="$R/bin:$PATH" sh -c "$c"; }
if start_counter sb; then
  result INFO started yes
  c1="$(count_of sb || true)"; c2="$c1"; n=0
  while [ "$n" -lt 50 ] && [ "${c2:-0}" -le "${c1:-0}" ]; do command sleep 0.2; c2="$(count_of sb || true)"; n=$((n+1)); done
  result INFO counts "[$c1] [$c2]"
else result INFO started "no: $counter_why"; fi
[ -f "$R/pid" ] && kill "$(cat "$R/pid")" 2>/dev/null; command sleep 1.2`
			got, out := m2eProof(t, body)
			if tc.ok {
				if !strings.Contains(got, "INFO started yes") {
					t.Fatalf("no counter: %q\n%s", got, out)
				}
				m := regexp.MustCompile(`INFO counts \[(\d+)\] \[(\d+)\]`).FindStringSubmatch(got)
				if m == nil {
					t.Fatalf("count_of read nothing: %q", got)
				}
				if a, _ := strconv.Atoi(m[1]); a < 1 {
					t.Errorf("the first count is %s, want 1 or more", m[1])
				} else if b, _ := strconv.Atoi(m[2]); b <= a {
					t.Errorf("the counter did not go on in 10 s: %d then %d", a, b)
				}
				dir := strings.TrimSuffix(strings.TrimPrefix(tc.want, "started R/"), " ")
				if _, err := os.Stat(filepath.Join(r, dir, "count")); err != nil {
					t.Errorf("the counter is not in %s: %v", dir, err)
				}
			} else if want := "INFO started no: " + strings.ReplaceAll(tc.want, "R/", r+"/"); !strings.Contains(got, want) {
				t.Errorf("results %q, want %q\n%s", got, want, out)
			}
		})
	}
}

// count_of reads once more when the first read is empty: a check takes an
// empty count after a stop as memory lost, so one slow exec must not look
// like a lost counter. A count read the first time is not read again, and
// a dry run never waits. The second read is the same command as the first
// (both places the counter may write), in the same sandbox.
func TestM1LibCountOfReadsAnEmptyCountTwice(t *testing.T) {
	for _, tc := range []struct {
		name, answers, want string
		calls               int
		dry                 bool
	}{
		{"read the first time", "7 9", "7", 1, false},
		{"empty, then a count", "- 8", "8", 2, false},
		{"empty twice", "- -", "", 2, false},
		{"a dry run reads once", "- 8", "", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// count_of runs sh_in in a subshell, so the calls file, not a
			// variable, says which answer comes next. Each line is one
			// call: the sandbox and the command.
			body := `answers=(` + tc.answers + `); : > "$sd/calls"
sh_in() { local i a; i="$(wc -l < "$sd/calls" | tr -d ' ')"; printf '%s|%s\n' "$1" "$2" >> "$sd/calls"; a="${answers[$i]}"; [ "$a" = - ] || echo "$a"; }
` + map[bool]string{true: "dry=1\n", false: ""}[tc.dry] + `c="$(count_of sb)"; n="$(wc -l < "$sd/calls" | tr -d ' ')"
result INFO count "[$c] $n"
result INFO cmds "$(sort -u "$sd/calls" | tr '\n' '#')"`
			got, out := m2eProof(t, body)
			if want := "INFO count [" + tc.want + "] " + strconv.Itoa(tc.calls); !strings.Contains(got, want) {
				t.Errorf("results %q, want %q\n%s", got, want, out)
			}
			if want := "INFO cmds sb|cat /dev/shm/count 2>/dev/null || cat /tmp/count 2>/dev/null#\n"; !strings.Contains(got+"\n", want) {
				t.Errorf("the reads were not all %q:\n%s", strings.TrimSuffix(strings.TrimPrefix(want, "INFO cmds "), "#\n"), got)
			}
		})
	}
}

// nitro-n1-cold-bar reads the cold p50 from ../m4/n1-stats.py's line, which
// writes "p50=1240", not "p50 1240": run m2e-1207b read none and failed a
// p50 of 1240 ms as "unknown". The real line passes at 1240; 2000 (the bar
// is under 2000) and 2100 fail; a missing or all-failed line fails as
// "unknown". A cold create that failed fails the bar too, whatever the p50
// of the rest (n1-stats' --need passes with half of them): failed=9 fails,
// and a line without failed= fails as unknown. Two cases run the real
// n1-stats.py on a bench log, so a change of its format fails here.
func TestM2EKSNitroColdBarReadsN1Stats(t *testing.T) {
	real := "firecracker-nitro-exec: n=20 failed=0 p50=48 p90=61 p99=70\nfirecracker-nitro-cold: n=20 failed=0 p50=1240 p90=1277 p99=1305\nfirecracker-nitro-burst: n=10 failed=0 p50=1900 p90=2400 p99=2500\n"
	var log, log9 strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&log, "N1 firecracker-nitro-cold %d: %d ms\n", i+1, 1200+i*5)
		ms := 1200 + i*5
		if i%2 == 1 && i < 18 {
			ms = -1 // 9 of 20 failed
		}
		fmt.Fprintf(&log9, "N1 firecracker-nitro-cold %d: %d ms\n", i+1, ms)
	}
	for _, tc := range []struct {
		name, stats, want string
		n1                bool
	}{
		{"the real line", real, "RESULT PASS nitro-n1-cold-bar cold create p50 1240 ms, failed=0 of 20 (SP-B's bar: under 2000 ms, none failed)", false},
		{"at the bar", strings.Replace(real, "p50=1240", "p50=2000", 1), "RESULT FAIL nitro-n1-cold-bar cold create p50 2000 ms, failed=0 of 20", false},
		{"just under the bar", strings.Replace(real, "p50=1240", "p50=1999", 1), "RESULT PASS nitro-n1-cold-bar cold create p50 1999 ms", false},
		{"9 of 20 failed", strings.Replace(real, "failed=0 p50=1240", "failed=9 p50=1240", 1), "RESULT FAIL nitro-n1-cold-bar cold create p50 1240 ms, failed=9 of 20", false},
		{"no failed= field", strings.Replace(real, "failed=0 p50=1240", "p50=1240", 1), "RESULT FAIL nitro-n1-cold-bar cold create p50 1240 ms, failed=unknown of 20", false},
		{"over the bar", strings.Replace(real, "p50=1240", "p50=2100", 1), "RESULT FAIL nitro-n1-cold-bar cold create p50 2100 ms", false},
		{"no cold line", "firecracker-nitro-exec: n=20 failed=0 p50=48 p90=61 p99=70\n", "RESULT FAIL nitro-n1-cold-bar cold create p50 unknown ms", false},
		{"every cold create failed", "firecracker-nitro-cold: n=20 all failed\n", "RESULT FAIL nitro-n1-cold-bar cold create p50 unknown ms", false},
		{"n1-stats.py's own output", log.String(), "RESULT PASS nitro-n1-cold-bar cold create p50 1250 ms, failed=0 of 20", true},
		{"n1-stats.py's own output, 9 failed", log9.String(), "RESULT FAIL nitro-n1-cold-bar cold create p50 ", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stats := filepath.Join(dir, "bench-stats.txt")
			if tc.n1 {
				mustWrite(t, filepath.Join(dir, "bench.log"), tc.stats)
				out, err := exec.Command("python3", "-I", k8sFile(t, "m4", "n1-stats.py"), filepath.Join(dir, "bench.log")).Output()
				if err != nil {
					t.Fatalf("n1-stats.py: %v\n%s", err, out)
				}
				mustWrite(t, stats, string(out))
			} else {
				mustWrite(t, stats, tc.stats)
			}
			out, code := m2eFuncs(t, `result() { echo "RESULT $*"; }`, []string{"nitro_cold_bar"}, "nitro_cold_bar "+shellQuote(stats))
			if code != 0 || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, %q, want %q", code, out, tc.want)
			}
		})
	}
	// No stats file at all.
	if out, _ := m2eFuncs(t, `result() { echo "RESULT $*"; }`, []string{"nitro_cold_bar"}, "nitro_cold_bar /nonexistent/bench-stats.txt"); !strings.Contains(out, "p50 unknown ms") {
		t.Errorf("no stats file: %q", out)
	}
	// The step itself judges the bar from the stats n1_stats wrote.
	sd := t.TempDir()
	pre := "sd=" + shellQuote(sd) + "\ndry=0\nREAL=" + shellQuote(real) + `
gate() { :; }; bench_up() { :; }; bench() { :; }
n1_stats() { printf '%s' "$REAL" > "${2%.log}-stats.txt"; }
result() { echo "RESULT $*"; }
nitro_parked_bar() { :; } # TestM2EKSNitroParkedBar grades it`
	if out, code := m2eFuncs(t, pre, []string{"nitro_cold_bar", "utc_at", "step_nitro_n1"}, "step_nitro_n1"); code != 0 || !strings.Contains(out, "RESULT PASS nitro-n1-cold-bar cold create p50 1240 ms") {
		t.Errorf("step_nitro_n1: exit %d, %q", code, out)
	}
}

// The product refuses failover.policy=recreate on Nitro where the lease
// file is on (Service.refuseUnfencedRecreate): run m2e-1207b's
// nitro-failover, nitro-drain-recreate and nitro-lease all failed on that
// 400. Now that refusal, with its reason, is the PASS; a VM made, another
// reason, or another code fails, and a VM made is deleted.
func TestM2EKSNitroRecreateRefused(t *testing.T) {
	const reason = `failover.policy=recreate is not available for runtime \"firecracker-nitro\" on this node: if the node lost touch with the cluster, its runtime supervisor could not stop such a sandbox alone (a Nitro VM's CPUs are not in any cgroup of this node), so it could run on here after being recreated elsewhere; use failover.policy=none, or a container or Firecracker runtime`
	for _, tc := range []struct{ name, answer, want string }{
		{"refused with the reason", `echo 400; cat "$sd/reason.json"`, "PASS nitro-recreate-refused a failover.policy=recreate create refused with 400: failover.policy=recreate is not available"},
		{"a VM made", `echo 201; echo '{"id":"sb-r"}'`, "FAIL nitro-recreate-refused a failover.policy=recreate VM was made (sb-r, 201)"},
		{"refused for another reason", `echo 400; echo '{"error":"memory_mb must be at least 256"}'`, "FAIL nitro-recreate-refused want 400 saying recreate is not available for runtime \"firecracker-nitro\" on this node, as its runtime supervisor could not stop such a sandbox alone; got 400: memory_mb must be at least 256"},
		{"another code", `echo 503; echo '{"error":"no capacity"}'`, "FAIL nitro-recreate-refused want 400"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `printf '%s\n' ` + shellQuote(`{"error":"`+reason+`"}`) + ` > "$sd/reason.json"
api() {
  echo "API $1 $2 ${3:-}" >> "$sd/api.log"
  case "$1 $2" in "POST /v1/sandboxes") ` + tc.answer + ` ;; *) echo 200; echo '{}' ;; esac
}
c_recreate_refused nitro firecracker-nitro
result INFO api "$(tr '\n' '|' < "$sd/api.log")"`
			got, out := m2eProof(t, body)
			if !strings.Contains(got, tc.want) {
				t.Errorf("results %q, want %q\n%s", got, tc.want, out)
			}
			if !strings.Contains(got, `"failover":{"policy":"recreate"}`) {
				t.Errorf("the create did not ask for recreate: %q", got)
			}
			if tc.name == "a VM made" && !strings.Contains(got, "API DELETE /v1/sandboxes/sb-r") {
				t.Errorf("the VM made was not deleted: %q", got)
			}
		})
	}
	// cluster_checks: KVM keeps its failover check; Nitro gets the refusal.
	for rt, want := range map[string]string{"firecracker": "c_failover kvm", "firecracker-nitro": "c_recreate_refused nitro"} {
		p := map[string]string{"firecracker": "kvm", "firecracker-nitro": "nitro"}[rt]
		pre := "scope=must\n" + `result() { :; }
c_zones() { :; }; c_drain() { :; }; c_egress() { :; }; c_default_runtime() { :; }
c_failover() { echo "c_failover $*"; }; c_recreate_refused() { echo "c_recreate_refused $*"; }`
		if out, _ := m2eFuncs(t, pre, []string{"cluster_checks"}, "cluster_checks "+p+" "+rt); !strings.Contains(out, want+" "+rt) || strings.Count(out, "c_") != 1 {
			t.Errorf("cluster_checks %s %s: %q, want only %q", p, rt, out, want)
		}
	}
}

// A drain on Nitro has a VM with no failover policy only. The product does
// not move such a VM: it stops it at the decommission's deadline, and the
// operator's DeleteNode then orphans its placement (no owner, orphaned,
// orphaned_owner_node_id the old worker). The stub answers as the product
// does: the placement JSON of GET /v1/cluster/placements/<id>
// (placementResponse), owned by w1 before the drain, orphaned from w1 after
// it. Both PASS shapes (still owned by the drained worker; orphaned from
// it), moved to another worker (owned, or orphaned from it) fails, an
// unreadable placement is NOT-PROVEN, and a create that gave nothing fails.
// No lookup runs with an empty sandbox ID (GET /v1/sandboxes/ answers a
// 404 page that jq cannot read).
func TestM2EKSNitroDrainNoPolicy(t *testing.T) {
	stub := `first_worker() { echo w1; }; machine_of() { echo m1; }; api_cordon() { :; }; api_uncordon() { :; }; worker_pods() { echo w1 w2; }
create() { [[ "${CREATE_FAILS:-}" ]] || echo sb-n; }
switch_machine() { : > "$sd/drained"; }
PL_W1='{"owner":{"node_id":"w1","api_url":"https://w1","is_self":false},"orphaned":false,"placement_version":3,"node_installed_version":3,"converged":true}'
PL_ORPHANED='{"owner":{"node_id":"","api_url":"","is_self":false},"orphaned":true,"owner_state":"orphaned","orphaned_owner_node_id":"w1","orphaned_unix":1796620000,"placement_version":4,"node_installed_version":4,"converged":true}'
api() {
  echo "API $1 $2" >> "$sd/api.log"
  case "$1 $2" in
    "GET /v1/cluster/placements/sb-n")
      if [[ ! -f "$sd/drained" ]]; then echo 200; echo "$PL_W1"; return 0; fi
      echo "${PL_CODE:-200}"
      case "${PLACEMENT:-}" in W1) echo "$PL_W1" ;; "") echo "$PL_ORPHANED" ;; *) echo "$PLACEMENT" ;; esac ;;
    *) echo 200; echo '{"status":"stopped"}' ;;
  esac
}
`
	for _, tc := range []struct{ name, vars, want string }{
		{"orphaned from the drained worker (the product's shape)", "", "PASS nitro-drain-no-policy sb-n (no failover policy) was not moved when w1 was drained: its placement was orphaned from w1 when the node was deleted"},
		{"still owned by the drained worker", "PLACEMENT=W1", "PASS nitro-drain-no-policy sb-n (no failover policy) was not moved when w1 was drained, as decommission does for such a VM: its placement still names w1 (status stopped"},
		{"owned by another worker", `PLACEMENT='{"owner":{"node_id":"w2"},"orphaned":false}'`, "FAIL nitro-drain-no-policy sb-n (no failover policy) moved w1 -> w2"},
		{"orphaned from another worker", `PLACEMENT='{"owner":{"node_id":""},"orphaned":true,"orphaned_owner_node_id":"w2"}'`, "FAIL nitro-drain-no-policy sb-n (no failover policy) moved w1 -> w2 when w1 was drained, and was then orphaned from w2"},
		{"placement unreadable", "PL_CODE=503 PLACEMENT='{\"error\":\"no leader\"}'", "NOT-PROVEN nitro-drain-no-policy sb-n: owner before the drain w1, after unknown"},
		{"no sandbox", "CREATE_FAILS=1", "FAIL nitro-drain-no-policy the create on w1 gave no sandbox"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, out := m2eProof(t, tc.vars+"\n"+stub+`c_drain nitro firecracker-nitro
result INFO api "$(tr '\n' '|' < "$sd/api.log" 2>/dev/null)"`)
			if !strings.Contains(got, tc.want) {
				t.Errorf("results %q, want %q\n%s", got, tc.want, out)
			}
			if strings.Contains(got, "recreate") {
				t.Errorf("a recreate VM on Nitro: %q", got)
			}
			if strings.Contains(got, "API GET /v1/sandboxes/|") || strings.Contains(got, "API GET /v1/sandboxes/\n") {
				t.Errorf("a lookup with an empty sandbox ID: %q", got)
			}
		})
	}
	// status_of, runtime_of, owner and placement_of ask nothing for no ID.
	got, _ := m2eProof(t, `dry=0; api() { echo "API $*" >> "$sd/api.log"; echo 200; echo '{}'; }
status_of ""; runtime_of ""; owner ""; placement_of ""
result INFO api "[$(cat "$sd/api.log" 2>/dev/null)]"`)
	if !strings.Contains(got, "INFO api []") {
		t.Errorf("a lookup with an empty ID: %q", got)
	}
}

// presign_put makes the sealed program's PUT link with boto3, on KIT_PY,
// the python the run checked for boto3, never on another python3 (review
// mutant K6).
func TestM2EKSPresignPutRunsOnKitPython(t *testing.T) {
	dir := t.TempDir()
	py := filepath.Join(dir, "kit-python")
	if err := os.WriteFile(py, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" >> \""+dir+"/args\"\necho https://bkt.s3.amazonaws.com/k?X-Amz-Signature=t\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, out := m2eProof(t, "KIT_PY="+shellQuote(py)+"\nresult INFO link \"$(presign_put bkt m2e/canary-1)\"")
	if !strings.Contains(got, "INFO link https://bkt.s3.amazonaws.com/k?X-Amz-Signature=t") {
		t.Errorf("results %q\n%s", got, out)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	if !strings.Contains(string(args), "boto3") || !strings.Contains(string(args), `signature_version="s3v4"`) || !strings.Contains(string(args), "bkt\nm2e/canary-1\nus-east-1\n") {
		t.Errorf("presign_put did not run on KIT_PY, SigV4, with the bucket, the key and the run's region:\n%s", args)
	}
}

// The lease fences only recreate sandboxes, and Nitro refuses those, so the
// Nitro lease check is an INFO line that says why: no sandbox made, no
// "no sandbox" FAIL. KVM's lease check is unchanged (it still makes its
// recreate VM).
func TestM2EKSNitroLeaseIsInfo(t *testing.T) {
	got, out := m2eProof(t, `first_worker() { echo w1; }; create() { echo "CREATE $*" >> "$sd/creates"; }
c_lease nitro firecracker-nitro
result INFO creates "[$(cat "$sd/creates" 2>/dev/null)]"`)
	if !strings.Contains(got, "INFO nitro-lease does not apply: the ownership lease fences only failover.policy=recreate sandboxes, and Nitro refuses those (nitro-recreate-refused)") ||
		!strings.Contains(got, "INFO creates []") || strings.Contains(got, "FAIL") {
		t.Errorf("results %q\n%s", got, out)
	}
	got, out = m2eProof(t, `first_worker() { echo w1; }; machine_of() { echo m1; }; api_cordon() { :; }; api_uncordon() { :; }; worker_pods() { echo w1; }
create() { echo "CREATE $*" >> "$sd/creates"; }
c_lease kvm firecracker
result INFO creates "[$(cat "$sd/creates" 2>/dev/null)]"`)
	if !strings.Contains(got, `"failover":{"policy":"recreate"}`) || !strings.Contains(got, "FAIL kvm-lease no sandbox") {
		t.Errorf("KVM's lease check changed: %q\n%s", got, out)
	}
}

// c_lease stops only the worker's sandboxd daemon, and continue_agent
// starts only it again. A Firecracker worker in single mode shares one
// process list across the pod, where the egress gateway and the daemon's
// own children run the same binary, so they are named sandboxd too.
// pkill -fx sandboxd matches a whole command line of exactly sandboxd,
// which only the daemon has: the chart's agent starts it with a bare
// `exec sandboxd`, and the egress container runs /usr/local/bin/sandboxd
// egress-gateway. The chart half is checked too, so a chart change that
// breaks the match fails here, offline.
func TestM2EKSLeaseStopsOnlyTheDaemon(t *testing.T) {
	got, out := m2eProof(t, `first_worker() { echo w1; }; machine_of() { echo m1; }; worker_pods() { echo w1; }
api_cordon() { :; }; api_uncordon() { :; }; api() { echo 200; echo '{}'; }
create() { echo sb-1; }; wait_until() { return 1; }; restarts() { echo agent=0; }; node_sh() { :; }
k() { echo "$*" >> "$sd/k.log"; }
c_lease kvm firecracker
result INFO k "$(tr '\n' '|' < "$sd/k.log")"`)
	want := "INFO k -n aerolvm-workers exec w1 -c agent -- sh -c pkill -STOP -fx sandboxd; true|" +
		"-n aerolvm-workers exec w1 -c agent -- sh -c pkill -CONT -fx sandboxd; true|"
	if !strings.Contains(got, want) {
		t.Errorf("c_lease's kubectl calls, in order, want only %q:\n%s\n%s", want, got, out)
	}
	chart, err := os.ReadFile(filepath.Join(repoRoot(t), "charts", "aerolvm", "templates", "_workerpod.tpl"))
	if err != nil {
		t.Fatal(err)
	}
	if starts := regexp.MustCompile(`(?m)^[ \t]+exec sandboxd([ \t].*)?$`).FindAllStringSubmatch(string(chart), -1); len(starts) != 1 || starts[0][1] != "" {
		t.Errorf("the worker pod's agent must start the daemon with one bare `exec sandboxd`, so its command line is exactly sandboxd; found %q", starts)
	}
	if !regexp.MustCompile(`(?m)^[ \t]+- /usr/local/bin/sandboxd\n[ \t]+- egress-gateway$`).Match(chart) {
		t.Error("the worker pod's egress container no longer runs /usr/local/bin/sandboxd egress-gateway; check that pkill -fx sandboxd still misses it")
	}
}

// A claimed Nitro parked VM keeps running under the parked ID it booted with
// (nitropark-<hex>; #1668), so the lost-worker check cannot find it by its
// sandbox ID. Its two VMs are now cold_vm's 768 MiB (a shape no pool holds,
// so their processes carry their IDs), and the old worker's parked VMs are
// found by the nitropark IDs the machine ran before the delete, read twice:
// after the creates and again just before the delete, so a refill between
// the two counts too. The IDs go into the evidence file. A read that did not
// run, or two that found none (the pool holds 2), is NOT-PROVEN unless
// something else was left; KVM reads none. The node check runs for real
// here, against fake /proc trees before and after the delete; a new
// worker's parked VM (a new ID) does not count.
func TestM2EKSLostWorkerFindsParkedVMs(t *testing.T) {
	procs := func(t *testing.T, root string, cmdlines map[string]string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, "proc", "1"), 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(root, "proc", "1", "mountinfo"), "1 0 0:1 / / rw - overlay overlay rw\n")
		if err := os.MkdirAll(filepath.Join(root, "cg"), 0o755); err != nil {
			t.Fatal(err)
		}
		for pid, cl := range cmdlines {
			if err := os.MkdirAll(filepath.Join(root, "proc", pid), 0o755); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(root, "proc", pid, "cmdline"), strings.ReplaceAll(cl, " ", "\x00")+"\x00")
			mustWrite(t, filepath.Join(root, "proc", pid, "cgroup"), "0::/kubepods/other\n")
		}
	}
	vms := map[string]string{"101": "firecracker --id sb-one", "102": "firecracker --id sb-two"}
	before := map[string]string{
		"101": vms["101"], "102": vms["102"],
		"201": "firecracker --id nitropark-aaa111", "202": "firecracker --id nitropark-bbb222",
	}
	newWorker := map[string]string{"301": "firecracker --id nitropark-ccc333"}
	const (
		ids    = "nitropark-aaa111 nitropark-bbb222"
		passed = "PASS nitro-lost-worker worker w1 force-deleted with 2 VMs running left nothing on its machine (LOST mounts=0 poddir=0 cgroups=0 procs=0 vms=0 parked=0"
		unsure = "NOT-PROVEN nitro-lost-worker worker w1 force-deleted with 2 VMs running left no mount, pod folder, cgroup, process or VM, but its parked VMs are not proven gone: "
	)
	for _, tc := range []struct {
		name          string
		phase, rt     string
		before, after map[string]string
		vars          string // REFILL=1: a parked VM boots at the annotate; FAILREAD=<n>: parked-ID read n does not run
		want          string
		ev            []string // lines the evidence file must hold
	}{
		{"clean, a new worker's parked VM", "nitro", "firecracker-nitro", before, newWorker, "", passed,
			[]string{"parked IDs read after the creates: " + ids, "parked IDs read just before the delete: " + ids}},
		{"a claimed parked VM left", "nitro", "firecracker-nitro", before,
			map[string]string{"202": "firecracker --id nitropark-bbb222", "301": "firecracker --id nitropark-ccc333"}, "",
			"FAIL nitro-lost-worker left on the machine: LOST mounts=0 poddir=0 cgroups=0 procs=0 vms=0 parked=1", nil},
		{"a VM left", "nitro", "firecracker-nitro", before, map[string]string{"101": "firecracker --id sb-one"}, "",
			"FAIL nitro-lost-worker left on the machine: LOST mounts=0 poddir=0 cgroups=0 procs=0 vms=1 parked=0", nil},
		// The refill window: a VM the first read missed is still the old
		// worker's, and the second read finds it.
		{"a refill between the reads, left", "nitro", "firecracker-nitro", before,
			map[string]string{"203": "firecracker --id nitropark-ddd444", "301": "firecracker --id nitropark-ccc333"}, "REFILL=1\n",
			"FAIL nitro-lost-worker left on the machine: LOST mounts=0 poddir=0 cgroups=0 procs=0 vms=0 parked=1",
			[]string{"parked IDs read after the creates: " + ids, "parked IDs read just before the delete: " + ids + " nitropark-ddd444"}},
		{"the first read did not run", "nitro", "firecracker-nitro", before, newWorker, "FAILREAD=1\n",
			unsure + "the parked-ID read after the creates did not run (LOST", []string{"parked IDs read after the creates: none"}},
		{"the second read did not run", "nitro", "firecracker-nitro", before, newWorker, "FAILREAD=2\n",
			unsure + "the parked-ID read just before the delete did not run (LOST", []string{"parked IDs read just before the delete: none"}},
		{"no parked VM in either read", "nitro", "firecracker-nitro", vms, newWorker, "",
			unsure + "no parked VM on the machine in either read (the pool holds 2) (LOST", nil},
		{"a read did not run and a VM left", "nitro", "firecracker-nitro", before, map[string]string{"102": "firecracker --id sb-two"}, "FAILREAD=1\n",
			"FAIL nitro-lost-worker left on the machine: LOST mounts=0 poddir=0 cgroups=0 procs=0 vms=1 parked=0", nil},
		// KVM has no parked pool: no parked read, and no VM of a
		// nitropark ID counts.
		{"KVM", "kvm", "firecracker", vms, newWorker, "",
			"PASS kvm-lost-worker worker w1 force-deleted with 2 VMs running left nothing on its machine (LOST mounts=0 poddir=0 cgroups=0 procs=0 vms=0 parked=0", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := t.TempDir()
			procs(t, filepath.Join(r, "before"), tc.before)
			procs(t, filepath.Join(r, "after"), tc.after)
			body := "R=" + shellQuote(r) + "\n" + tc.vars + `
first_worker() { echo w1; }; machine_of() { echo m1; }; uid_of() { echo 1111-2222; }; worker_pods() { echo w1; }
api_cordon() { :; }; api_uncordon() { :; }; wait_until() { return 0; }; new_on() { return 0; }
create() { echo "$1" >> "$sd/creates"; local n; n="$(wc -l < "$sd/creates" | tr -d ' ')"; [[ "$n" == 1 ]] && echo sb-one || echo sb-two; }
api() { echo 200; echo '{}'; }
k() {
  [[ "$*" == *" delete pod w1 "* ]] && : > "$sd/deleted"
  if [[ "$*" == *" annotate pod w1 "* && -n "${REFILL:-}" ]]; then
    mkdir -p "$R/before/proc/203"; printf 'firecracker\0--id\0nitropark-ddd444\0' > "$R/before/proc/203/cmdline"; echo 0::/kubepods/other > "$R/before/proc/203/cgroup"
  fi
  return 0
}
kr() { :; }
node_sh() {
  local c="$2" P="$R/before" n
  printf '%s\n' "$c" >> "$sd/node-sh-calls"
  if [[ "$c" == *PARKED-READ-DONE* ]]; then
    echo x >> "$sd/parked-reads"; n="$(wc -l < "$sd/parked-reads" | tr -d ' ')"
    [[ "${FAILREAD:-}" == "$n" ]] && { echo "(the debug pod did not finish)"; return 0; }
  fi
  [[ -f "$sd/deleted" ]] && P="$R/after"
  c="${c//\/proc\//$P/proc/}"; c="${c//\/var\/lib\/kubelet\/pods/$P/pods}"; c="${c//\/sys\/fs\/cgroup/$P/cg}"
  sh -c "$c"
}
c_lost_worker ` + tc.phase + " " + tc.rt + `
result INFO creates "$(tr '\n' '|' < "$sd/creates")"
result INFO reads "$(cat "$sd/parked-reads" 2>/dev/null | wc -l | tr -d ' ')"
result INFO ev "$(tr '\n' '|' < "$sd/evidence/` + tc.phase + `-lost-worker.txt")"`
			got, out := m2eProof(t, body)
			if !strings.Contains(got, tc.want) {
				t.Errorf("results %q, want %q\n%s", got, tc.want, out)
			}
			if strings.Count(got, `"memory_mb":768}`) != 2 {
				t.Errorf("the two VMs are not the cold shape (768 MiB): %q", got)
			}
			for _, w := range tc.ev {
				if !strings.Contains(got, w+"|") {
					t.Errorf("the evidence file lacks %q: %q", w, got)
				}
			}
			if tc.phase == "kvm" {
				if !strings.Contains(got, "INFO reads 0\n") || strings.Contains(got, "parked IDs") {
					t.Errorf("KVM read parked IDs: %q", got)
				}
			} else if !strings.Contains(got, "INFO reads 2\n") {
				t.Errorf("Nitro did not read the parked IDs twice: %q", got)
			}
		})
	}
}

// nitro-n1-parked grades the bench's warm creates (#1668 made the parked
// pool serve them): at least the warm count less 2 (the pool holds 2 and
// refills one after each claim, with 5 s between creates), and none is a
// FAIL. The detail has the hit and miss p50s apart, and the hits' claim
// (fc_parked) and claim-time egress (fc_egress) p50s from Server-Timing.
func TestM2EKSNitroParkedBar(t *testing.T) {
	bench := func(hits, misses int) (string, string) {
		var log strings.Builder
		for i := 1; i <= hits; i++ {
			fmt.Fprintf(&log, "N1 firecracker-nitro-warm %d: %d ms\n", i, 40+i)
			fmt.Fprintf(&log, "N1T firecracker-nitro-warm %d code=201 id=sb-%d t0=1 t1=2 Server-Timing: cluster_reserve;dur=1.0, fc_egress;dur=%d.5, fc_parked;dur=%d.0;desc=hit, total;dur=40.0\n", i, i, 10+i, 20+i)
		}
		for i := hits + 1; i <= hits+misses; i++ {
			fmt.Fprintf(&log, "N1 firecracker-nitro-warm-miss %d: %d ms\n", i, 900+i)
			fmt.Fprintf(&log, "N1T firecracker-nitro-warm-miss %d code=201 id=sb-%d t0=1 t1=2 Server-Timing: fc_boot;dur=850.0\n", i, i)
		}
		stats := ""
		if hits > 0 {
			stats += fmt.Sprintf("firecracker-nitro-warm: n=%d failed=0 p50=%d p90=1 p99=1\n", hits, 40+(hits+1)/2)
		}
		if misses > 0 {
			stats += fmt.Sprintf("firecracker-nitro-warm-miss: n=%d failed=0 p50=905 p90=1 p99=1\n", misses)
		}
		return log.String(), stats
	}
	// The pool's evidence: one worker, whose logs name nothing.
	parkedStubs := "\nworkers=w; worker_pods() { echo w1; }; kr() { :; }; nitro_pool_counters() { echo 'aerolvm_nitro_pool_hits_total 20'; }"
	for _, tc := range []struct {
		name         string
		hits, misses int
		want         string
	}{
		{"every create hit", 20, 0, "RESULT PASS nitro-n1-parked 20 of 20 warm creates from the parked pool (want at least 18); hit p50 50 ms, miss p50 none ms; on the hits, fc_parked p50 30.0 ms, fc_egress p50 20.5 ms"},
		{"two misses", 18, 2, "RESULT PASS nitro-n1-parked 18 of 20 warm creates from the parked pool (want at least 18); hit p50 49 ms, miss p50 905 ms"},
		{"three misses", 17, 3, "RESULT FAIL nitro-n1-parked 17 of 20 warm creates from the parked pool (want at least 18)"},
		{"no hit", 0, 20, "RESULT FAIL nitro-n1-parked no warm create came from the parked pool: 0 of 20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			log, stats := bench(tc.hits, tc.misses)
			mustWrite(t, filepath.Join(dir, "bench.log"), log)
			mustWrite(t, filepath.Join(dir, "bench-stats.txt"), stats)
			pre := `result() { echo "RESULT $*"; }; masked() { cat; }; ev() { masked > "$1"; }` + parkedStubs
			out, code := m2eFuncs(t, pre, []string{"stage_p50", "nitro_parked_bar", "parked_pool_evidence"}, "nitro_parked_bar "+shellQuote(dir)+" 20")
			if code != 0 || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, %q, want %q", code, out, tc.want)
			}
			// A FAIL says why, here that no log line names a reason; the
			// pool's evidence is written either way.
			if strings.Contains(tc.want, "FAIL") != strings.Contains(out, "; why: no parked-pool log line names a reason\n") {
				t.Errorf("the why part is wrong for %s: %q", tc.name, out)
			}
			for _, f := range []string{"parked-pool-w1.txt", "parked-pool-counts.txt"} {
				if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
					t.Errorf("no %s: %v", f, err)
				}
			}
			stages, _ := os.ReadFile(filepath.Join(dir, "parked-stages.txt"))
			if got := strings.Count(string(stages), "fc_parked="); got != tc.hits {
				t.Errorf("%d hits' stages written, want %d:\n%s", got, tc.hits, stages)
			}
		})
	}
	// The step itself grades it, after the cold bar, and gives it the warm
	// phase: from its start to 10 s after its end.
	sd := t.TempDir()
	log, stats := bench(20, 0)
	pre := "sd=" + shellQuote(sd) + "\ndry=0\nLOG=" + shellQuote(log) + "\nSTATS=" + shellQuote("firecracker-nitro-cold: n=20 failed=0 p50=1240 p90=1 p99=1\n"+stats) + `
gate() { :; }; bench_up() { :; }
bench() { [[ "$1" == warm ]] && { date -u +%Y-%m-%dT%H:%M:%S > "$sd/warm-at"; printf '%s' "$LOG" >> "$3"; }; return 0; }
n1_stats() { printf '%s' "$STATS" > "${2%.log}-stats.txt"; }
result() { echo "RESULT $*"; }; masked() { cat; }; ev() { masked > "$1"; }` + parkedStubs
	if out, code := m2eFuncs(t, pre, []string{"nitro_cold_bar", "stage_p50", "nitro_parked_bar", "parked_pool_evidence", "utc_at", "step_nitro_n1"}, "step_nitro_n1"); code != 0 ||
		!strings.Contains(out, "RESULT PASS nitro-n1-cold-bar") || !strings.Contains(out, "RESULT PASS nitro-n1-parked 20 of 20") {
		t.Errorf("step_nitro_n1: exit %d:\n%s", code, out)
	}
	counts, _ := os.ReadFile(filepath.Join(sd, "evidence", "nitro-n1", "parked-pool-counts.txt"))
	warmAt, _ := os.ReadFile(filepath.Join(sd, "warm-at"))
	m := regexp.MustCompile(`(?m)^the warm phase, (\S+) to (\S+) \(UTC\):$`).FindStringSubmatch(string(counts))
	if m == nil {
		t.Fatalf("no warm phase in parked-pool-counts.txt:\n%s", counts)
	}
	const layout = "2006-01-02T15:04:05"
	from, err1 := time.Parse(layout, m[1])
	to, err2 := time.Parse(layout, m[2])
	warm, err3 := time.Parse(layout, strings.TrimSpace(string(warmAt)))
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	if warm.Before(from) || to.Sub(warm) < 10*time.Second || to.Sub(from) > time.Minute {
		t.Errorf("warm phase %s to %s, the warm bench at %s: want from its start to 10 s after its end", m[1], m[2], warmAt)
	}
}

// A failing nitro-n1-parked says why (review of #1670): each worker's
// aerolvm_nitro_pool_* counters and parked-pool log lines go to
// evidence/nitro-n1/parked-pool-<worker>.txt, masked; the pool's events,
// counted from those lines, to parked-pool-counts.txt; and the FAIL line
// ends with what the lines name. sandboxd's logs may be text or JSON, and
// kubectl puts each line's time first (--timestamps). What a create met
// counts only in the warm phase when the step gives it; what the pool did
// comes from each worker's whole log, and a worker is gated when its last
// word on the floor is that it waits. A "shape" skip (a create the pool
// holds no VM of: the bench makes 31) is counted but never a reason.
func TestM2EKSNitroParkedBarSaysWhy(t *testing.T) {
	const acct = "123456789012"
	bench := ""
	for i := 1; i <= 20; i++ {
		bench += fmt.Sprintf("N1 firecracker-nitro-warm-miss %d: %d ms\n", i, 900+i)
	}
	const (
		waits  = `level=INFO msg="firecracker nitro parked pool: waiting for the node's egress floor and node guard before booting any VM" reason="egress floor not in"`
		fills  = `level=INFO msg="firecracker nitro parked pool: the node's egress floor and node guard are in; filling"`
		shape  = `level=INFO msg="firecracker create: parked pool skipped" sandbox_id=sb-c reason=shape image=alpine vcpus=1 memory_mib=768 disk_gb=0`
		egress = `level=INFO msg="firecracker create: parked pool skipped" sandbox_id=sb-e reason=egress image=alpine vcpus=1 memory_mib=512 disk_gb=0`
		none   = `level=INFO msg="firecracker create: parked pool miss: none ready" sandbox_id=sb-n image=alpine vcpus=1 memory_mib=512 disk_gb=0`
	)
	// at gives n log lines, as kubectl logs --timestamps prints them, from
	// the given second on.
	at := func(hhmmss string, n int, line string) string {
		s := ""
		for i := 0; i < n; i++ {
			s += fmt.Sprintf("2026-12-07T%s.%09dZ %s\n", hhmmss, i+1, line)
		}
		return s
	}
	for _, tc := range []struct {
		name     string
		window   string // the bar's <from> <to>, or ""
		logs     map[string]string
		why      string
		counts   []string
		unwanted string // never in the FAIL line
	}{
		{"gated, skipped and none ready", "", map[string]string{
			"w1-agent": at("10:00:00", 1, waits) + at("10:00:01", 1, `level=INFO msg="an unrelated line" account=`+acct) +
				at("10:00:02", 1, `level=INFO msg="firecracker create: parked pool skipped" sandbox_id=sb-1 reason=egress image=`+acct+`.dkr.ecr.us-east-1.amazonaws.com/alpine vcpus=1 memory_mib=512 disk_gb=0`) +
				at("10:00:03", 1, egress),
			"w2-agent": `2026-12-07T10:00:04.1Z {"time":"2026-12-07T10:00:04Z","level":"INFO","msg":"firecracker create: parked pool skipped","sandbox_id":"sb-3","reason":"egress","image":"alpine"}
2026-12-07T10:00:05.1Z {"time":"2026-12-07T10:00:05Z","level":"INFO","msg":"firecracker create: parked pool miss: none ready","sandbox_id":"sb-4","image":"alpine"}` + "\n",
		}, "gated: waiting for the egress floor and node guard (w1); skipped: egress x3; none ready: 1",
			[]string{"the whole log (no warm phase given):", "skipped by reason: egress x3", "misses (none ready): 1", "waiting for the egress floor and node guard: 1",
				"filling (floor and guard in): 0", "still waiting at the end: w1"}, ""},
		{"filling, then claims and boots failed", "", map[string]string{
			"w1-agent": at("09:00:00", 1, waits) + at("09:00:05", 1, fills) +
				at("09:00:06", 1, `level=WARN msg="firecracker nitro parked pool: a parked boot failed" image=alpine vcpus=1`) +
				at("09:00:07", 1, `level=INFO msg="firecracker nitro parked pool: refill stopped at the node's Nitro limits" image=alpine`),
			"w2-runtime": at("10:00:00", 1, `level=WARN msg="firecracker create: parked VM claim failed; its VM is ended and the create boots cold" sandbox_id=sb-9 vm=nitropark-aa`),
		}, "claims failed: 1; boots failed: 1; refill stopped at the Nitro limits",
			[]string{"claims failed: 1", "boots failed: 1", "filling (floor and guard in): 1", "still waiting at the end: none", "refill stopped at the Nitro limits: 1"}, "gated"},
		// The bench's cold, burst and exec creates are not the pool's
		// shape: 31 "shape" skips, which must not hide the one miss.
		{"shape skips are no reason", "", map[string]string{
			"w1-agent": at("10:00:00", 31, shape) + at("10:01:00", 1, none),
		}, "none ready: 1",
			[]string{"skipped by reason: shape x31", "misses (none ready): 1"}, "shape"},
		// The warm phase only, 10:00:00 to 10:02:10: the misses, skips and
		// failed claims of the checks and creates before it and after it do
		// not count; the wait for the floor, said once before it, and a
		// boot that failed before it still do.
		{"the warm phase only", "2026-12-07T10:00:00 2026-12-07T10:02:10", map[string]string{
			"w1-agent": at("09:58:00", 1, `level=WARN msg="firecracker nitro parked pool: a parked boot failed" image=alpine vcpus=1`) +
				at("09:59:00", 1, waits) + at("09:59:30", 3, none) + at("09:59:40", 20, shape) +
				at("09:59:50", 1, `level=WARN msg="firecracker create: parked VM claim failed; its VM is ended and the create boots cold" sandbox_id=sb-v vm=nitropark-bb`) +
				at("10:00:30", 1, none) + at("10:01:00", 1, egress) + at("10:02:05", 1, shape) +
				at("10:02:30", 10, shape) + at("10:03:00", 2, none),
		}, "gated: waiting for the egress floor and node guard (w1); skipped: egress x1; boots failed: 1; none ready: 1",
			[]string{"the warm phase, 2026-12-07T10:00:00 to 2026-12-07T10:02:10 (UTC):", "misses (none ready): 1", "skipped by reason: egress x1, shape x1",
				"claims failed: 0", "each worker's whole log:", "boots failed: 1", "still waiting at the end: w1"}, "shape"},
		// A worker's last word on the floor, in time order across its two
		// containers: w1 filled (its runtime log has the earlier wait), w2
		// still waits.
		{"the last word on the floor, per worker", "", map[string]string{
			"w1-agent":   at("09:00:05", 1, fills),
			"w1-runtime": at("09:00:01", 1, waits),
			"w2-agent":   at("09:00:02", 1, waits) + at("10:00:00", 1, none),
		}, "gated: waiting for the egress floor and node guard (w2); none ready: 1",
			[]string{"waiting for the egress floor and node guard: 2", "filling (floor and guard in): 1", "still waiting at the end: w2"}, "(w1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, logs := t.TempDir(), t.TempDir()
			mustWrite(t, filepath.Join(dir, "bench.log"), bench)
			mustWrite(t, filepath.Join(dir, "bench-stats.txt"), "firecracker-nitro-warm-miss: n=20 failed=0 p50=910 p90=1 p99=1\n")
			for f, l := range tc.logs {
				mustWrite(t, filepath.Join(logs, f+".txt"), l)
			}
			pre := shellFunc(t, "m1/m1-lib.sh", "masked") + `ev() { masked > "$1"; }
result() { echo "RESULT $*"; }
L=` + shellQuote(logs) + `; workers=w
worker_pods() { echo w1 w2; }
kr() { echo "$*" >> "$L/kr.log"; [[ "$1 $2 $3 $5" == "-n w logs -c" ]] && cat "$L/$4-$6.txt" 2>/dev/null; return 0; }
nitro_pool_counters() { echo "aerolvm_nitro_pool_skips_total{key=\"egress\"} 2"; }`
			out, code := m2eFuncs(t, pre, []string{"stage_p50", "nitro_parked_bar", "parked_pool_evidence"}, "nitro_parked_bar "+shellQuote(dir)+" 20 "+tc.window)
			want := "RESULT FAIL nitro-n1-parked no warm create came from the parked pool: 0 of 20 warm creates from the parked pool (want at least 18); hit p50 none ms, miss p50 910 ms; on the hits, fc_parked p50 none ms, fc_egress p50 none ms; why: " + tc.why + "\n"
			if code != 0 || !strings.Contains(out, want) {
				t.Errorf("exit %d:\n%s\nwant %q", code, out, want)
			}
			if tc.unwanted != "" && strings.Contains(out, "why: ") && strings.Contains(out[strings.Index(out, "why: "):], tc.unwanted) {
				t.Errorf("the why names %q:\n%s", tc.unwanted, out)
			}
			calls, _ := os.ReadFile(filepath.Join(logs, "kr.log"))
			if n := strings.Count(string(calls), " logs "); n != 4 || strings.Count(string(calls), " --timestamps") != n {
				t.Errorf("%d log reads, want 4, each with --timestamps:\n%s", n, calls)
			}
			w1, _ := os.ReadFile(filepath.Join(dir, "parked-pool-w1.txt"))
			for _, w := range []string{"== w1: aerolvm_nitro_pool_* on its /v1/metrics\naerolvm_nitro_pool_skips_total{key=\"egress\"} 2\n== w1: parked-pool log lines", "parked pool"} {
				if !strings.Contains(string(w1), w) {
					t.Errorf("parked-pool-w1.txt lacks %q:\n%s", w, w1)
				}
			}
			if strings.Contains(string(w1), "an unrelated line") {
				t.Errorf("parked-pool-w1.txt holds a line that is not the pool's:\n%s", w1)
			}
			w2, _ := os.ReadFile(filepath.Join(dir, "parked-pool-w2.txt"))
			if !strings.Contains(string(w2), "== w2: parked-pool log lines") {
				t.Errorf("parked-pool-w2.txt lacks w2's section:\n%s", w2)
			}
			counts, _ := os.ReadFile(filepath.Join(dir, "parked-pool-counts.txt"))
			for _, w := range tc.counts {
				if !strings.Contains(string(counts), w+"\n") {
					t.Errorf("parked-pool-counts.txt lacks %q:\n%s", w, counts)
				}
			}
			files, _ := filepath.Glob(filepath.Join(dir, "*"))
			for _, f := range append(files, "output") {
				b := []byte(out)
				if f != "output" {
					b, _ = os.ReadFile(f)
				}
				if strings.Contains(string(b), acct) {
					t.Errorf("%s holds an account ID:\n%s", filepath.Base(f), b)
				}
			}
		})
	}
}

// The counters come from each worker's /v1/metrics through a port-forward
// of its own (only servers, gateways and Prometheus may reach a worker's
// API port, and its image has no curl). Only the aerolvm_nitro_pool_*
// series are kept; the token is a header file; the forward is kubectl
// itself, on the port after the gateway forward's, and it ends once the
// read is done; a port that answers before the forward starts is someone
// else's and is not read; and no answer, or no series, is said. If the
// reader itself is stopped, the watchdog ends the forward.
func TestM2EKSNitroPoolCounters(t *testing.T) {
	bin := t.TempDir()
	// kubectl port-forward, here a process that only waits; it writes its
	// pid and arguments down.
	kubectl := filepath.Join(bin, "kubectl")
	mustWrite(t, kubectl, "#!/usr/bin/perl\nopen(my $f, '>>', $ENV{KLOG}) or die; print $f \"$$ @ARGV\\n\"; close $f; exit 1 if $ENV{KQUIT}; sleep 60;\n")
	if err := os.Chmod(kubectl, 0o755); err != nil {
		t.Fatal(err)
	}
	// bounded and pid_runs are there as in the kit, so a forward put back
	// under bounded is judged by what it leaves running.
	lib := shellFunc(t, "m1/m1-lib.sh", "bounded") + shellFunc(t, "m1/m1-lib.sh", "pid_runs")
	pre := func(sd, vars, curl string) string {
		return "sd=" + shellQuote(sd) + "\ndry=0\n" + vars + "workers=w\ngw_lport=21410\nexport KLOG=" + shellQuote(filepath.Join(sd, "kubectl.log")) +
			"\nPATH=" + shellQuote(bin) + ":$PATH\n" + lib + `
auth_header() { echo "$sd/auth-header"; }
sleep() { command sleep 0.05; }
curl() { echo "$*" >> "$sd/curl.log"; case "$*" in ` + curl + ` esac; }`
	}
	// forwardPid is the forward's pid, from the fake kubectl's note, after
	// checking what it was asked.
	forwardPid := func(t *testing.T, sd string) int {
		t.Helper()
		kl, _ := os.ReadFile(filepath.Join(sd, "kubectl.log"))
		f := strings.Fields(string(kl))
		if len(f) < 2 || !strings.Contains(string(kl), " --kubeconfig "+sd+"/kubeconfig -n w port-forward pod/w1 21411:21212\n") {
			t.Fatalf("the forward is not kubectl port-forward pod/w1 21411:21212 with the run's kubeconfig: %q", kl)
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			t.Fatal(err)
		}
		return pid
	}
	metrics := `printf 'aerolvm_auth_requests_total{key="x"} 1\naerolvm_nitro_pool_hits_total 3\naerolvm_nitro_pool_skips_total{key="egress"} 2\n\nHTTP 200'`
	for _, tc := range []struct {
		name, vars, curl, want string
		forward                bool
	}{
		{"read", "", `*/health) [[ -s "$KLOG" ]] ;; */v1/metrics) ` + metrics + ` ;;`,
			"OUT aerolvm_nitro_pool_hits_total 3|aerolvm_nitro_pool_skips_total{key=\"egress\"} 2|", true},
		{"no series", "", `*/health) [[ -s "$KLOG" ]] ;; */v1/metrics) printf '{"error":"forbidden"}\n\nHTTP 403' ;;`,
			"OUT no aerolvm_nitro_pool_ series on w1's /v1/metrics (HTTP 403)|", true},
		{"no answer", "", `*/health) return 7 ;;`, "OUT no answer from w1's API through a port-forward on 127.0.0.1:21411|", true},
		// A forward that cannot start (its port taken in between, say) is
		// not waited for: the reader stops asking once it has ended.
		{"the forward ends at once", "export KQUIT=1\n", `*/health) return 7 ;;`, "OUT no answer from w1's API through a port-forward on 127.0.0.1:21411|", true},
		{"the port is taken", "", `*/health) return 0 ;;`, "OUT 127.0.0.1:21411 answered before the forward to w1 began: not read|", false},
		{"a dry run", "dry=1\n", `*) return 0 ;;`, "OUT dry-run: no counters read from w1|", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			start := time.Now()
			out, code := m2eFuncs(t, pre(sd, tc.vars, tc.curl), []string{"nitro_pool_counters"}, `echo "OUT $(nitro_pool_counters w1 | tr '\n' '|')"`)
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("took %s: the forward was not ended when the read was done", took)
			}
			if code != 0 || !strings.Contains(out, tc.want+"\n") || strings.Contains(out, "aerolvm_auth_requests_total") {
				t.Errorf("exit %d: %q, want %q", code, out, tc.want)
			}
			if !tc.forward {
				if kl, _ := os.ReadFile(filepath.Join(sd, "kubectl.log")); len(kl) != 0 {
					t.Errorf("a forward was started: %s", kl)
				}
				return
			}
			if pid := forwardPid(t, sd); syscall.Kill(pid, 0) == nil {
				t.Errorf("the forward (pid %d) still runs", pid)
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
			cl, _ := os.ReadFile(filepath.Join(sd, "curl.log"))
			if n := strings.Count(string(cl), "/health\n"); tc.vars == "export KQUIT=1\n" && n > 8 {
				t.Errorf("asked %d times after the forward had ended:\n%s", n, cl)
			}
			if strings.Contains(tc.want, "series") && !strings.Contains(string(cl), "-H @"+sd+"/auth-header http://127.0.0.1:21411/v1/metrics") {
				t.Errorf("/v1/metrics not read with the header file:\n%s", cl)
			}
		})
	}
	// The watchdog's own time outlasts the longest wait for an answer (15
	// tries of curl -m 2 and a 1 s pause) and the read (curl -m 20), so it
	// never cuts a late read short (review of #1670).
	t.Run("the watchdog outlasts the wait and the read", func(t *testing.T) {
		fn := shellFunc(t, "m2-eks/m2-eks.sh", "nitro_pool_counters")
		for _, w := range []string{"  for _ in $(seq 1 15); do\n", `    curl -s -o /dev/null -m 2 "http://127.0.0.1:$port/health" && { up=1; break; }` + "\n    sleep 1\n", "curl -sS -m 20 "} {
			if !strings.Contains(fn, w) {
				t.Fatalf("nitro_pool_counters lacks %q; this test's sum is out of date:\n%s", w, fn)
			}
		}
		m := regexp.MustCompile(`"\$\{forward_secs:-([0-9]+)\}"`).FindStringSubmatch(fn)
		if m == nil {
			t.Fatalf("no watchdog time in nitro_pool_counters:\n%s", fn)
		}
		if secs, _ := strconv.Atoi(m[1]); secs < 15*(2+1)+20 {
			t.Errorf("the watchdog ends the forward after %d s, before the wait and the read can end (%d s)", secs, 15*(2+1)+20)
		}
	})
	// The reader killed while it waits for an answer: the watchdog (here
	// after 1 s, forward_secs) ends the forward it left.
	t.Run("the reader stopped", func(t *testing.T) {
		sd := t.TempDir()
		out, code := m2eFuncs(t, pre(sd, "forward_secs=1\n", `*/health) return 7 ;;`), []string{"nitro_pool_counters"}, `
nitro_pool_counters w1 >/dev/null & fn=$!
for _ in $(seq 1 100); do [[ -s "$KLOG" ]] && break; command sleep 0.05; done
kill -9 "$fn"; wait "$fn" 2>/dev/null || true
echo stopped`)
		if code != 0 || !strings.Contains(out, "stopped") {
			t.Fatalf("exit %d: %s", code, out)
		}
		pid := forwardPid(t, sd)
		deadline := time.Now().Add(10 * time.Second)
		for syscall.Kill(pid, 0) == nil {
			if time.Now().After(deadline) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				t.Fatalf("the forward (pid %d) still runs 10 s after its reader was stopped", pid)
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
}

// vm-bench.sh keeps the whole Server-Timing header: a claim's fc_parked
// comes late in it, after the cluster's own stages, and a header cut at 400
// characters (as it was) turned a parked hit into a "-miss".
func TestM2EKSVMBenchReadsALongServerTiming(t *testing.T) {
	needTools(t, "jq")
	var st strings.Builder
	st.WriteString("Server-Timing: ")
	for i := 0; st.Len() < 600; i++ {
		fmt.Fprintf(&st, "cluster_stage_%d;dur=1.%d, ", i, i)
	}
	hit := st.String() + "fc_egress;dur=12.5, fc_parked;dur=30.0;desc=hit, total;dur=40.0"
	if i := strings.Index(hit, "fc_parked"); i < 400 || len(hit) > 2000 {
		t.Fatalf("fc_parked at %d of %d: not past 400, or the header is past 2000", i, len(hit))
	}
	for _, tc := range []struct{ name, header, want string }{
		{"a hit late in a long header", hit, "N1 firecracker-nitro-warm 1: 0 ms\nN1T firecracker-nitro-warm 1 code=201 id=sb-1 t0=1000 t1=1000 " + hit + "\n"},
		{"a miss in a long header", st.String() + "fc_boot;dur=850.0", "N1 firecracker-nitro-warm-miss 1: 0 ms\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pre := "HDR=" + shellQuote(tc.header) + "\nrt=firecracker-nitro\n" + shellFunc(t, "m2-eks/vm-bench.sh", "one") + `
now() { echo 1000; }
post() { printf 'HTTP/1.1 201 Created\r\n%s\r\nContent-Type: application/json\r\n\r\n' "$HDR" > "$2"; printf '{"id":"sb-1"}\n201'; }
del() { echo "DEL $1"; }`
			out, code := m2eFuncs(t, pre, nil, `one firecracker-nitro-warm 1 '{}'`)
			if code != 0 || !strings.Contains(out, tc.want) || !strings.Contains(out, "DEL sb-1") {
				t.Errorf("exit %d:\n%s\nwant %q", code, out, tc.want)
			}
		})
	}
}

// The bench keeps the parked pool's shape for its warm creates (they must
// hit the pool) and another for its cold, burst and exec creates (they
// must not), and the parked pool's shape in values-nitro.yaml is the one
// vm() makes and not the one cold_vm() makes.
func TestM2EKSBenchShapesMatchTheParkedPool(t *testing.T) {
	values := readRepoFile(t, "integration-tests", "k8s", "m2-eks", "values-nitro.yaml")
	if !strings.Contains(values, "nitroParkedPool:\n      - { image: \"@@PARKED_IMAGE@@\", vcpus: 1, memoryMB: 512, count: 2 }") {
		t.Fatalf("values-nitro.yaml's parked pool is not alpine, 1 vCPU, 512 MiB, count 2; this test and nitro_parked_bar assume it:\n%s", values)
	}
	bench := readRepoFile(t, "integration-tests", "k8s", "m2-eks", "vm-bench.sh")
	for _, want := range []string{`cold_mem="${VM_COLD_MEM:-768}"`, `warm_mem="${VM_WARM_MEM:-512}"`,
		`one "$rt-warm" "$i" "$(shape "$warm_image" "$warm_mem")"`, `one "$rt-cold" "$i" "$(shape "$image" "$cold_mem")"`,
		`one "$rt-burst" "$i" "$(shape "$image" "$cold_mem")"`, `post "$(shape "$image" "$cold_mem")"`} {
		if !strings.Contains(bench, want) {
			t.Errorf("vm-bench.sh lacks %s", want)
		}
	}
	got, _ := m2eProof(t, `result INFO shapes "$(vm firecracker-nitro) $(cold_vm firecracker-nitro)"`)
	if !strings.Contains(got, `"cpu":1,"memory_mb":512} {`) || !strings.Contains(got, `"cpu":1,"memory_mb":768}`) {
		t.Errorf("vm() is not the parked shape or cold_vm() not 768 MiB: %q", got)
	}
}

// What a Nitro machine's boots did, as evidence: the node's logs and the
// instance's console output, masked, and the lines that say why for the
// FAIL line. Run m2e-1207a's machine joined with no pool and nothing said
// why; cloud-init had dropped the script part.
func TestM2EKSNitroBootEvidence(t *testing.T) {
	fns := shellFunc(t, "m2-eks/m2-eks.sh", "nitro_boot_evidence") + shellFunc(t, "m2-eks/m2-eks.sh", "nitro_boot_why")
	stubs := `REGION=us-east-1
node_sh() { printf '%s\n' "== /proc/cmdline" "BOOT_IMAGE=(hd0) ro console=ttyS0" "== cloud-init.log" \
  "cloud-init[1]: Failed calling handler ShellScriptPartHandler: [['text/x-shellscript', 'part-001']] (text/x-shellscript, part-001, 3) with frequency once-per-instance" \
  "UnicodeEncodeError: 'utf-8' codec can't encode character '\udca7' in position 312: surrogates not allowed" "role arn:aws:iam::123456789012:role/node"; }
kr() { [[ "$*" == "get node ip-1 -o jsonpath={.spec.providerID}" ]] && echo "$PROVIDER"; }
aws() { echo "aws $*" >> "$sd/aws.log"; echo "[ 9.1] aerolvm-nitro: started on kernel 6.18.62, pool 6G@0 (account 123456789012)"; }
`
	for _, tc := range []struct {
		name, vars string
		console    string // the console section's first line, "" for none
	}{
		{"a machine", "PROVIDER=aws:///us-east-1a/i-0abc123\n", "== EC2 console output, i-0abc123"},
		{"no instance ID", "PROVIDER=\n", "== EC2 console output: no instance ID in the node's providerID (none)"},
		{"a dry run", "dry=1\nPROVIDER=aws:///us-east-1a/i-0abc123\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.vars + stubs + fns + `nitro_boot_evidence ip-1
result INFO ev "$(tr '\n' '|' < "$sd/evidence/nitro-boot.txt")"
result INFO why "$(nitro_boot_why)"
result INFO aws "$(cat "$sd/aws.log" 2>/dev/null)"`
			got, out := m2eProof(t, body)
			if strings.Contains(got, "123456789012") || !strings.Contains(got, "arn:aws:iam::<account>:role/node") {
				t.Errorf("not masked: %q\n%s", got, out)
			}
			if !strings.Contains(got, "INFO why ") || !strings.Contains(got, "Failed calling handler ShellScriptPartHandler") || !strings.Contains(got, "surrogates not allowed") {
				t.Errorf("the why line lacks cloud-init's error: %q", got)
			}
			if tc.console == "" {
				if strings.Contains(got, "aws ec2") || strings.Contains(got, "EC2 console output") {
					t.Errorf("a dry run read the console: %q", got)
				}
				return
			}
			if !strings.Contains(got, tc.console) {
				t.Errorf("no %q: %q", tc.console, got)
			}
			if strings.HasPrefix(tc.console, "== EC2 console output, ") {
				if !strings.Contains(got, "INFO aws aws ec2 get-console-output --cli-connect-timeout 10 --cli-read-timeout 30 --region us-east-1 --instance-id i-0abc123 --latest --query Output --output text") ||
					!strings.Contains(got, "aerolvm-nitro: started on kernel 6.18.62, pool 6G@0 (account <account>)") {
					t.Errorf("the console output was not read or not kept: %q", got)
				}
				if !strings.Contains(got, "INFO why ") || !strings.Contains(got, "aerolvm-nitro: started on kernel") {
					t.Errorf("the why line lacks the script's own line: %q", got)
				}
			}
		})
	}
}

// A Nitro machine without its pool stops nitro-nodes, and the FAIL line
// says why from the machine's own boot evidence (run m2e-1207a's said
// nothing): here cloud-init's dropped script part. The evidence is kept,
// masked, whether the setup passes or not.
func TestM2EKSNitroSetupFailSaysWhy(t *testing.T) {
	for _, tc := range []struct {
		name, chk string
		pass      bool
	}{
		{"no pool", "NE=yes KVM=no POOL= SLOTS=0 KERNEL=6.18.62", false},
		{"the pool", "NE=yes KVM=no POOL=nitro_enclaves.mempool=6G@0 SLOTS=4 KERNEL=6.18.62", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			if err := os.MkdirAll(filepath.Join(sd, "evidence"), 0o700); err != nil {
				t.Fatal(err)
			}
			pre := "sd=" + sd + "\ndry=0\nname=m2t\nnworkers=3\nkvm_type=m8i.xlarge\nnitro_type=m7i.xlarge\nnitro_pool=6G@0\ndisk=60\nREGION=us-east-1\n" +
				"HERE=" + k8sFile(t, "m2-eks") + "\nREPO=" + repoRoot(t) + "\nALPINE=alpine\nCHK='" + tc.chk + "'\n" +
				`gate() { :; }
say() { echo "SAY $*"; }
result() { echo "RESULT $*"; }
masked() { sed -E 's/[0-9]{12}/<account>/g'; }
ev() { masked > "$1"; }
ev_add() { masked >> "$1"; }
kr() { case "$*" in *firecracker-kvm*) ;; *"-o jsonpath={.items[0].metadata.name}"*) echo ip-1 ;; *providerID*) echo aws:///us-east-1a/i-0abc ;; esac; }
k() { cat > /dev/null 2>&1 || true; }
tfout() { echo '["us-east-1a","us-east-1b"]'; }
wait_until() { return 0; }
aws() { echo "[ 9.1] cloud-init[1]: Failed calling handler ShellScriptPartHandler (account 123456789012)"; }
pool_room() { echo "ROOM $*"; }
node_sh() { case "$2" in *'NE=$('*) echo "$CHK" ;; *) echo "UnicodeEncodeError: surrogates not allowed" ;; esac; }`
			for _, fn := range []string{"pool_label", "pool_type", "cpus_of", "no_pool_nodes"} {
				pre += "\n" + m2eLine(t, fn)
			}
			out, code := m2eFuncs(t, pre, []string{"nitro_boot_evidence", "nitro_boot_why", "pool_nodes"}, `pool_nodes nitro`)
			ev, _ := os.ReadFile(filepath.Join(sd, "evidence", "nitro-boot.txt"))
			if !strings.Contains(string(ev), "UnicodeEncodeError") || !strings.Contains(string(ev), "== EC2 console output, i-0abc") ||
				strings.Contains(string(ev), "123456789012") {
				t.Errorf("the boot evidence: %q", ev)
			}
			if tc.pass {
				if code != 0 || !strings.Contains(out, "RESULT PASS nitro-node-setup") || !strings.Contains(out, "ROOM nitro ip-1") {
					t.Errorf("exit %d:\n%s", code, out)
				}
				return
			}
			if code == 0 || !strings.Contains(out, "RESULT FAIL nitro-node-setup "+tc.chk+"; why: ") ||
				!strings.Contains(out, "Failed calling handler ShellScriptPartHandler (account <account>)") || !strings.Contains(out, "UnicodeEncodeError") ||
				!strings.Contains(out, "evidence/nitro-boot.txt has its boots") || strings.Contains(out, "ROOM") {
				t.Errorf("exit %d, want a FAIL that says why:\n%s", code, out)
			}
		})
	}
}

// No Nitro machine Ready in 15 minutes: no node names one, so the kit finds
// the instances Karpenter made for the run's Nitro pool by their tags, keeps
// the console output of each (at most three), masked, and the FAIL line
// says why from it. A KVM pool that never comes up keeps its old exit and
// reads no console; a dry run reads nothing.
func TestM2EKSNitroNoMachineReadyKeepsTheConsole(t *testing.T) {
	for _, tc := range []struct {
		name, pool string
		dry        bool
	}{
		{"nitro", "nitro", false},
		{"kvm", "kvm", false},
		{"a dry run", "nitro", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			if err := os.MkdirAll(filepath.Join(sd, "evidence"), 0o700); err != nil {
				t.Fatal(err)
			}
			pre := "sd=" + sd + "\ndry=0\nname=m2t\nnworkers=3\nkvm_type=m8i.xlarge\nnitro_type=m7i.xlarge\nnitro_pool=6G@0\ndisk=60\nREGION=us-east-1\n" +
				"HERE=" + k8sFile(t, "m2-eks") + "\nREPO=" + repoRoot(t) + "\nALPINE=alpine\n" +
				`gate() { :; }
say() { echo "SAY $*"; }
result() { echo "RESULT $*"; }
masked() { sed -E 's/[0-9]{12}/<account>/g'; }
ev() { masked > "$1"; }
ev_add() { masked >> "$1"; }
kr() { :; }
k() { cat > /dev/null 2>&1 || true; }
tfout() { echo '["us-east-1a","us-east-1b"]'; }
wait_until() { return 1; }
aws() {
  echo "aws $*" >> "$sd/aws.log"
  case "$2" in
    describe-instances) printf 'i-0aaa1111bbbb2222c\tterminated\t2026-12-07T01:00:00Z\ni-0ddd3333eeee4444f\trunning\t2026-12-07T01:16:00Z\ni-0aaa1111bbbb2222c\tterminated\t2026-12-07T01:00:00Z\n' ;;
    get-console-output) echo "[ 9.1] cloud-init[1]: Failed calling handler ShellScriptPartHandler (account 123456789012)"; echo "[ 9.2] aerolvm-nitro: started on kernel 6.18.62, pool 6G@0" ;;
  esac
}
node_sh() { echo "NODE_SH $*"; }`
			if tc.dry {
				pre += "\ndry=1"
			}
			for _, fn := range []string{"pool_label", "pool_type", "cpus_of", "no_pool_nodes"} {
				pre += "\n" + m2eLine(t, fn)
			}
			out, code := m2eFuncs(t, pre, []string{"nitro_console_by_tag", "nitro_boot_why", "pool_nodes"}, `pool_nodes `+tc.pool)
			ev, _ := os.ReadFile(filepath.Join(sd, "evidence", "nitro-boot.txt"))
			calls, _ := os.ReadFile(filepath.Join(sd, "aws.log"))
			if code == 0 || !strings.Contains(out, "came up tagged with the run in 15 minutes") || strings.Contains(out, "NODE_SH") {
				t.Errorf("exit %d, want the step to stop before any node check:\n%s", code, out)
			}
			if tc.pool == "kvm" || tc.dry {
				// (A dry run's wait never fails; were it to, it still
				// calls nothing.)
				if len(calls) != 0 || len(ev) != 0 || (tc.pool == "kvm" && strings.Contains(out, "RESULT")) {
					t.Errorf("aws calls %q, evidence %q, out:\n%s", calls, ev, out)
				}
				return
			}
			for _, want := range []string{
				"aws ec2 describe-instances --cli-connect-timeout 10 --cli-read-timeout 30 --region us-east-1 --filters Name=tag:aerol:run,Values=m2t Name=tag:karpenter.sh/nodepool,Values=m2e-nitro",
				"aws ec2 get-console-output --cli-connect-timeout 10 --cli-read-timeout 30 --region us-east-1 --instance-id i-0aaa1111bbbb2222c --latest",
				"aws ec2 get-console-output --cli-connect-timeout 10 --cli-read-timeout 30 --region us-east-1 --instance-id i-0ddd3333eeee4444f --latest",
			} {
				if !strings.Contains(string(calls), want) {
					t.Errorf("no call %q in:\n%s", want, calls)
				}
			}
			if n := strings.Count(string(calls), "get-console-output"); n != 2 {
				t.Errorf("%d console reads, want one per instance (2):\n%s", n, calls)
			}
			for _, want := range []string{"i-0ddd3333eeee4444f\trunning", "== EC2 console output, i-0aaa1111bbbb2222c", "== EC2 console output, i-0ddd3333eeee4444f",
				"Failed calling handler ShellScriptPartHandler (account <account>)"} {
				if !strings.Contains(string(ev), want) {
					t.Errorf("the evidence lacks %q: %q", want, ev)
				}
			}
			if strings.Contains(string(ev)+out, "123456789012") {
				t.Errorf("not masked:\n%s\n%s", ev, out)
			}
			if !strings.Contains(out, "RESULT FAIL nitro-node-setup no machine Ready in 15 minutes") ||
				!strings.Contains(out, "why: ") || !strings.Contains(out, "aerolvm-nitro: started on kernel 6.18.62") {
				t.Errorf("the FAIL line does not say why:\n%s", out)
			}
		})
	}
}

// At most three consoles, and the three launched last: a pool that made
// many machines does not make the evidence (or the run) long, and the
// latest tries are the ones read. The list comes newest first from EC2
// (the --query sorts it); the kit keeps that order, not the IDs' order.
func TestM2EKSNitroConsoleByTagReadsThree(t *testing.T) {
	body := "REGION=us-east-1\nname=m2t\n" + shellFunc(t, "m2-eks/m2-eks.sh", "nitro_console_by_tag") + `
aws() {
  echo "aws $*" >> "$sd/aws.log"
  case "$2" in
    describe-instances)
      [[ "$*" == *"--query reverse(sort_by(Reservations[].Instances[], &LaunchTime))[].[InstanceId,State.Name,LaunchTime] "* ]] || { echo "not sorted newest first"; return 0; }
      printf 'i-05\trunning\t2026-12-07T01:50:00Z\ni-02\trunning\t2026-12-07T01:40:00Z\ni-09\tterminated\t2026-12-07T01:30:00Z\ni-01\tterminated\t2026-12-07T01:20:00Z\ni-07\tterminated\t2026-12-07T01:10:00Z\n' | sed 's/i-0\([0-9]\)/i-000000000000000\1/' ;;
    get-console-output) for a in "$@"; do [[ "$a" == i-* ]] && echo "read $a" >> "$sd/reads"; done ;;
  esac
}
nitro_console_by_tag
result INFO reads "$(tr '\n' ' ' < "$sd/reads")"`
	want := "INFO reads read i-0000000000000005 read i-0000000000000002 read i-0000000000000009 "
	if got, out := m2eProof(t, body); !strings.Contains(got, want) {
		t.Errorf("results %q, want %q\n%s", got, want, out)
	}
}

// Each AWS call of the Nitro evidence has a connect and a read timeout:
// the evidence must never hold the step on a slow or unreachable
// endpoint. Every aws command in nitro_boot_evidence and
// nitro_console_by_tag (any service: ec2, sts, s3) has both flags.
func TestM2EKSNitroEvidenceAWSCallsAreBounded(t *testing.T) {
	calls := 0
	awsCmd := regexp.MustCompile(`(?:^|[;&|({!]|\$\(|\bthen|\bdo|\belse)\s*aws\s`)
	for _, fn := range []string{"nitro_boot_evidence", "nitro_console_by_tag"} {
		for _, line := range strings.Split(shellFunc(t, "m2-eks/m2-eks.sh", fn), "\n") {
			if !awsCmd.MatchString(line) || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			calls++
			for _, flag := range []string{"--cli-connect-timeout 10 ", "--cli-read-timeout 30 "} {
				if !strings.Contains(line, flag) {
					t.Errorf("%s: an AWS call without %q: %s", fn, strings.TrimSpace(flag), strings.TrimSpace(line))
				}
			}
		}
	}
	if calls != 3 {
		t.Errorf("%d AWS calls in the Nitro evidence, want 3 (the console by node, the list by tag, the console by tag)", calls)
	}
}
