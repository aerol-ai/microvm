package safety

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// podmode-cluster.sh's gateway isolation checks after run m4p-1205e: a
// sandbox on one worker reached another worker's gateway (its proxy
// refused it, 403; its DNS port took a TCP connection). Runs m4p-1205b and
// m4p-1205d had passed the same check only because the other worker had no
// sandbox pod then, so its gateway policy selected nothing. These test the
// pieces that make the check say so: sandbox_pods_on, the evidence it
// keeps, and the same check after the failover. Stub kubectl only.

// sandbox_pods_on reads the pods the other worker's gateway policy
// selects, by its labels, and counts the running ones by any name, then
// those with the checking pod's name before the last "-" (evidence only):
// not being deleted, not Pending, not a warm-pool pod (review of #1633: a
// parked pod is no sandbox). With unique pod names (the product fix) the
// first count stays real and the second is 0. A read that fails is an
// error, masked before it is cut, never 0; each read is bounded.
func TestPodmodeClusterSandboxPodsOn(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `sns=aerolvm-sandboxes
k() {
  echo "k $*" >> "$OUT/calls"
  [ -z "${STUB_ERR:-}" ] || { echo "$STUB_ERR" >&2; return 1; }
  printf '%s' "$STUB_PODS"
}`, []string{"sandbox_pods_on"}, `sandbox_pods_on w2 "$POD"`)
	pod := func(name, phase string, deleting bool) string {
		d := ""
		if deleting {
			d = `,"deletionTimestamp":"2026-12-06T06:39:00Z"`
		}
		return `{"metadata":{"name":"` + name + `"` + d + `},"status":{"phase":"` + phase + `"}}`
	}
	// A parked warm-pool pod: kubepod's LabelWarmPool, "true".
	parked := func(name string) string {
		return `{"metadata":{"name":"` + name + `","labels":{"aerolvm.io/warm-pool":"true","app.kubernetes.io/component":"sandbox"}},"status":{"phase":"Running"}}`
	}
	list := func(p ...string) string { return `{"items":[` + strings.Join(p, ",") + `]}` }
	long := strings.Repeat("x", 95) + "111122223333 timed out"
	for _, c := range []struct {
		name, pod, pods, err, want string
	}{
		{"one sandbox pod running, the same prefix", "sb-624d2bf6e4310c62", list(pod("sb-036413e59966e3af", "Running", false)), "", "1 1\n"},
		// The product fix: each sandbox pod has a name prefix of its own.
		{"unique pod names", "8e05a946973ee02b-0", list(pod("036413e59966e3af-0", "Running", false), pod("faf318bfa4f3603a-0", "Running", false)), "", "2 0\n"},
		{"all that run count, by any name; the others do not", "sb-624d2bf6e4310c62", list(
			pod("sb-036413e59966e3af", "Running", false), pod("faf318bfa4f3603a-0", "Running", false),
			pod("sb-5ea07217a3c39dda", "Running", true), pod("sb-86bad79a411ebff1", "Pending", false),
			parked("aerolvm-park-df05d60d09f1f260")), "", "2 1\n"},
		{"parked pods only", "aerolvm-park-787b7bb0e055602c", list(parked("aerolvm-park-df05d60d09f1f260"), parked("aerolvm-park-35058051144432e2")), "", "0 0\n"},
		// The label decides, not the name: a pod named like a park but not
		// labelled as one counts.
		{"a park's name, no warm-pool label", "sb-1", list(pod("aerolvm-park-df05d60d09f1f260", "Running", false)), "", "1 0\n"},
		{"none", "sb-624d2bf6e4310c62", list(), "", "0 0\n"},
		{"no pod to compare", "", list(pod("sb-1", "Running", false)), "", "1 ?\n"},
		{"the read fails", "sb-1", "", long, "error " + strings.Repeat("x", 95) + "<acco\n"},
		// Run m4p-1205f: bash's own error starts with the script's path, and the
		// cut kept only the path. The path goes, down to the file name.
		{"a bash error", "sb-1", "", "/Users/x/.claude/worktrees/m4-eks-run/integration-tests/k8s/podmode-cluster.sh: line 161: ctx: unbound variable", "error podmode-cluster.sh: line 161: ctx: unbound variable\n"},
		{"not JSON", "sb-1", "<html>", "", "error the answer was not the pods' JSON\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			got := runPodmodeHarness(t, script, "OUT="+out, "POD="+c.pod, "STUB_PODS="+c.pods, "STUB_ERR="+c.err)
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			// The gateway policy's own selector, not a name, with no warm-pool pod.
			if calls := readLog(t, filepath.Join(out, "calls")); calls != "k -n aerolvm-sandboxes get pods -l aerolvm.io/node=w2,app.kubernetes.io/component=sandbox,aerolvm.io/warm-pool!=true -o json --request-timeout=10s\n" {
				t.Errorf("calls:\n%s", calls)
			}
		})
	}
}

// The selector sandbox_pods_on reads by is the one the operator's gateway
// policy selects sandbox pods with (workerGatewayPolicy): the worker label
// and the sandbox component. If the operator's labels change, this kit
// check must change with them.
func TestPodmodeClusterSandboxPodsOnMatchesTheGatewayPolicy(t *testing.T) {
	op, err := os.ReadFile(filepath.Join("..", "..", "operator", "internal", "controller", "podmode.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`sandboxPodWorkerLabel = "aerolvm.io/node"`, `sandboxComponent      = "sandbox"`,
		`PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{sandboxPodWorkerLabel: node, LabelComponent: sandboxComponent}}`} {
		if !strings.Contains(string(op), w) {
			t.Errorf("the operator's gateway policy no longer has %q", w)
		}
	}
	spec, err := os.ReadFile(filepath.Join("..", "..", "operator", "internal", "controller", "podspec.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(spec), `LabelComponent = "app.kubernetes.io/component"`) {
		t.Error(`the operator's LabelComponent is no longer "app.kubernetes.io/component"`)
	}
	src, err := os.ReadFile(k8sFile(t, "podmode-cluster.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `-l "aerolvm.io/node=$1,app.kubernetes.io/component=sandbox,aerolvm.io/warm-pool!=true"`) {
		t.Error("sandbox_pods_on does not read by the gateway policy's selector, less the warm-pool pods")
	}
	// And the warm-pool label is kubepod's own, set on every parked pod.
	kp, err := os.ReadFile(filepath.Join("..", "..", "internal", "runtime", "kubepod", "podspec.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`LabelWarmPool = "aerolvm.io/warm-pool"`, `labels[LabelWarmPool] = "true"`} {
		if !strings.Contains(string(kp), w) {
			t.Errorf("kubepod no longer has %q", w)
		}
	}
}

// run prints what the command printed, and the API's error as "error: ...",
// so a probe that did not run can say why (review of #1633: an exec that
// failed printed nothing, and its probe read as a FAIL); no answer prints
// nothing. Stub curl only.
func TestPodmodeClusterRunSaysWhy(t *testing.T) {
	needTools(t, "python3")
	src, err := os.ReadFile(k8sFile(t, "podmode-cluster.sh"))
	if err != nil {
		t.Fatal(err)
	}
	jLine := ""
	for _, l := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(l, "j() {") {
			jLine = l
		}
	}
	if jLine == "" {
		t.Fatal("podmode-cluster.sh has no j")
	}
	script := podmodeHarness(t, `auth=/dev/null api=http://127.0.0.1:1/v1
curl() { printf '%s' "$STUB_ANSWER"; }
`+jLine, []string{"run"}, `out="$(run sb-1 'echo hi')"; echo "out=[$out]"`)
	for _, c := range []struct{ name, answer, want string }{
		{"the command's output", `{"result":"","stdout":"hi\n","stderr":""}`, "out=[hi]\n"},
		{"the API's error", `{"error":"sandbox sb-1 is not running"}`, "out=[error: sandbox sb-1 is not running]\n"},
		{"no answer", "", "out=[]\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := runPodmodeHarness(t, script, "STUB_ANSWER="+c.answer); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// policy_evidence adds the sandbox namespace's PolicyEndpoints to the file
// AEROL_PODCLUSTER_POLICY_FILE names, masked, under a line that says when:
// nothing without the file, nothing on a cluster without the resource, and
// one masked line for any other failed read. It never prints.
func TestPodmodeClusterPolicyEvidence(t *testing.T) {
	needTools(t, "python3")
	script := podmodeHarness(t, `sns=aerolvm-sandboxes
k() {
  echo "k $*" >> "$OUT/calls"
  case "${STUB_MODE:-}" in
    missing) echo 'error: the server doesn'"'"'t have a resource type "policyendpoints"' >&2; return 1 ;;
    err) echo "Unable to connect to the server: dial tcp: lookup 111122223333.example: timeout" >&2; return 1 ;;
  esac
  printf 'items:\n- metadata: {name: w2-gateway-x7k2p}\n  spec:\n    podSelectorEndpoints: [{name: sb-036413e59966e3af, podIP: 10.80.21.7}]\n    policyRef: {name: w2-gateway}\n    note: arn:aws:iam::111122223333:role/x\n'
}`, []string{"policy_evidence"}, `policy_evidence "the first sandbox's check (sb-1 on 10.0.0.1)"; echo printed=nothing`)
	for _, c := range []struct {
		name, mode, file string
		wants            []string
		calls            bool
	}{
		{name: "no file asked for", file: ""},
		{name: "kept, masked", file: "pe.txt", calls: true,
			wants: []string{"== the first sandbox's check (sb-1 on 10.0.0.1), 20", "name: w2-gateway-x7k2p", "podSelectorEndpoints: [{name: sb-036413e59966e3af, podIP: 10.80.21.7}]", "arn:aws:iam::<account>:role/x"}},
		{name: "no PolicyEndpoints on this cluster", mode: "missing", file: "pe.txt", calls: true},
		{name: "a read that fails", mode: "err", file: "pe.txt", calls: true,
			wants: []string{"== the first sandbox's check (sb-1 on 10.0.0.1): the PolicyEndpoints could not be read: Unable to connect to the server: dial tcp: lookup <account>.example: timeout\n"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			f := ""
			if c.file != "" {
				f = filepath.Join(out, c.file)
			}
			if got := runPodmodeHarness(t, script, "OUT="+out, "STUB_MODE="+c.mode, "AEROL_PODCLUSTER_POLICY_FILE="+f); got != "printed=nothing\n" {
				t.Errorf("it printed: %q", got)
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			if (calls != "") != c.calls || (c.calls && calls != "k -n aerolvm-sandboxes get policyendpoints.networking.k8s.aws -o yaml --request-timeout=20s\n") {
				t.Errorf("calls:\n%s", calls)
			}
			kept := ""
			if f != "" {
				kept = readLog(t, f)
			}
			if len(c.wants) == 0 && kept != "" {
				t.Errorf("kept something:\n%s", kept)
			}
			for _, w := range c.wants {
				if !strings.Contains(kept, w) {
					t.Errorf("the file lacks %q:\n%s", w, kept)
				}
			}
			if strings.Contains(kept, "111122223333") {
				t.Errorf("the account ID is in the file:\n%s", kept)
			}
		})
	}
}

// failover_isolation_step: after the failover, the recreated sandbox gets
// isolation_checks to every other worker Serving now, not its own, and not
// one with no address, with its pod read first and the evidence kept once.
// With no other worker it is NOT PROVEN: nothing was there to check.
func TestPodmodeClusterFailoverIsolationStep(t *testing.T) {
	script := podmodeHarness(t, `fid=sb-86bad79a411ebff1 new_owner=aerolvm-general-jsn6q
serving_workers() { printf '%s' "$STUB_SERVING"; }
pod_of_wait() { echo "pod_of_wait $1" >> "$OUT/calls"; echo "sb-86bad79a411ebff1 aerolvm-general-jsn6q u2"; }
policy_evidence() { echo "policy_evidence $1" >> "$OUT/calls"; }
isolation_checks() { echo "isolation_checks $*" >> "$OUT/calls"; }`, []string{"failover_isolation_step"}, `failover_isolation_step; echo "failed=$failed"`)
	for _, c := range []struct {
		name, serving, want, calls string
	}{
		{"two others", "aerolvm-general-jsn6q us-east-1a 10.80.2.209\naerolvm-general-nfijg us-east-1b 10.80.20.100\naerolvm-general-3e5yq us-east-1a\naerolvm-general-9xk2m us-east-1b 10.80.9.19\n",
			"failed=0\n",
			"pod_of_wait sb-86bad79a411ebff1\npolicy_evidence after the failover (sb-86bad79a411ebff1 on aerolvm-general-jsn6q)\n" +
				"isolation_checks sb-86bad79a411ebff1 sb-86bad79a411ebff1 after the failover, sandbox sb-86bad79a411ebff1 aerolvm-general-nfijg 10.80.20.100\n" +
				"isolation_checks sb-86bad79a411ebff1 sb-86bad79a411ebff1 after the failover, sandbox sb-86bad79a411ebff1 aerolvm-general-9xk2m 10.80.9.19\n"},
		{"only its own", "aerolvm-general-jsn6q us-east-1a 10.80.2.209\n",
			"NOT PROVEN after the failover: the recreated sandbox reaches no other worker's gateway: no other worker with a pod address was Serving\nfailed=0\n", ""},
		{"none read", "", "NOT PROVEN after the failover: the recreated sandbox reaches no other worker's gateway: no other worker with a pod address was Serving\nfailed=0\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			if got := runPodmodeHarness(t, script, "OUT="+out, "STUB_SERVING="+c.serving); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if calls := readLog(t, filepath.Join(out, "calls")); calls != c.calls {
				t.Errorf("calls:\n%s\nwant:\n%s", calls, c.calls)
			}
		})
	}
}

// The failover runs the same check right after the recreated sandbox's own
// gateway check, and before the files check, while the sandboxes the
// gateway step made still run on the other workers.
func TestPodmodeClusterFailoverChecksIsolation(t *testing.T) {
	src, err := os.ReadFile(k8sFile(t, "podmode-cluster.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const want = "    egress_check \"$fid\" \"$nip\" \"after the failover, on $new_owner\"\n    failover_isolation_step\n    out=\"$(run \"$fid\" 'cat /tmp/marker"
	if !strings.Contains(string(src), want) {
		t.Errorf("podmode-cluster.sh does not run failover_isolation_step right after the recreated sandbox's gateway check")
	}
	// And the first check reads the evidence once, then checks every
	// other worker, reading its peers from fd 3, so a check that reads
	// stdin cannot eat the list.
	if !strings.Contains(string(src), `policy_evidence "the first sandbox's check ($first_id on $first_ip)"`) {
		t.Error("podmode-cluster.sh keeps no evidence at the first sandbox's check")
	}
	// Both loops: the first sandbox's, and the one after the failover.
	if n := strings.Count(string(src), `while read -r o oip <&3; do isolation_checks `); n != 2 {
		t.Errorf("%d loops read the workers from fd 3, want 2", n)
	}
	if n := strings.Count(string(src), `done 3<<<"$others"`); n != 2 {
		t.Errorf("%d loops are fed on fd 3, want 2", n)
	}
}
