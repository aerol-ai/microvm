package safety

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// spa-pod.sh (k8s/m2) runs spike SP-A's bench from a Job inside a
// Kubernetes cluster: fckind's spa proof on kind (spa.sh's pod-m8i leg) and,
// by hand, on the one-click EKS stack with NestedVirtSandboxes on (M2 (a),
// plans/security-gaps-m1-m4.md §4.4). These run it against a fake kubectl:
// what it applies, that the admin token never reaches its output, that it
// passes only on two passing verdicts, and that it always deletes its
// namespace. No cluster, no network.

const spaPodToken = "the-admin-token-value"

type spaPodRun struct {
	out, calls, applied string
	code                int
}

func runSPAPod(t *testing.T, jobState, logs string, args ...string) spaPodRun {
	t.Helper()
	needTools(t, "python3")
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	logsPath := filepath.Join(dir, "logs")
	if err := os.WriteFile(logsPath, []byte(logs), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := `#!/usr/bin/env bash
echo "$*" >>"$OUT/calls"
case " $* " in
  *" apply -f - "*) { cat; echo "---"; } >>"$OUT/applied" ;;
  *" create namespace "*) printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: x\n' ;;
  *" create configmap "*) printf 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: spa-bench\n' ;;
  *" get secret "*) printf '{"data": {"SB_PAT_TOKEN": "%s"}}' "$TOKEN_B64" ;;
  *" get job "*) printf '%s' "$JOB_STATE" ;;
  *" get pods "*) printf 'node-1' ;;
  *" logs -f "*)
    # FOLLOW_FAILS: the first that many follows print the log and fail,
    # as a logs -f that restarts reads the log again from the top.
    cat "$LOGS"
    n=$(cat "$OUT/follows" 2>/dev/null || echo 0); echo $((n + 1)) > "$OUT/follows"
    [ "$n" -lt "${FOLLOW_FAILS:-0}" ] && exit 1 ;;
  *" logs "*) cat "$LOGS" ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	// sleep: the wait loop's pauses.
	if err := os.WriteFile(filepath.Join(bin, "sleep"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{k8sFile(t, "m2", "spa-pod.sh")}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"OUT="+dir, "LOGS="+logsPath, "JOB_STATE="+jobState,
		"TOKEN_B64="+base64.StdEncoding.EncodeToString([]byte(spaPodToken)), "KUBECTL=kubectl --context kind-aerolvm")
	out, err := cmd.CombinedOutput()
	run := spaPodRun{out: string(out)}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		run.code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	applied, _ := os.ReadFile(filepath.Join(dir, "applied"))
	run.calls, run.applied = string(calls), string(applied)
	return run
}

var spaPodArgs = []string{"--api", "http://aerolvm-gateway.aerolvm-system:21212", "--token", "aerolvm-system/aerolvm-admin/SB_PAT_TOKEN", "--leg", "eks-m8i"}

const spaPodPass = "noise\nSPA cold create: p50 1500 ms\n" +
	"SPA VERDICT pause/resume: busy 40 of 40 intact (0 lost); idle 20 of 20 intact (0 lost) (go: every cycle intact) -> PASS\n" +
	"SPA VERDICT warm create p50 75.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS\n"

func TestSPAPodRunsTheBenchInAJob(t *testing.T) {
	run := runSPAPod(t, "1/", spaPodPass, spaPodArgs...)
	if run.code != 0 || !strings.Contains(run.out, "SPA-POD PASS: 2 verdicts, all PASS") {
		t.Fatalf("exit %d\n%s", run.code, run.out)
	}
	if !strings.Contains(run.out, "SPA VERDICT warm create p50 75.0 ms") || strings.Contains(run.out, "noise") {
		t.Errorf("want the bench's SPA lines and nothing else of its log:\n%s", run.out)
	}
	for _, l := range strings.Split(strings.TrimSpace(run.calls), "\n") {
		if !strings.HasPrefix(l, "--context kind-aerolvm ") {
			t.Errorf("a kubectl call without KUBECTL's context: %q", l)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(run.calls), "delete namespace aerolvm-spa --ignore-not-found --wait=false") {
		t.Errorf("the namespace is not deleted at the end:\n%s", run.calls)
	}
	if strings.Contains(run.out, spaPodToken) || strings.Contains(run.out, base64.StdEncoding.EncodeToString([]byte(spaPodToken))) {
		t.Fatal("the admin token reached the output")
	}

	var secret, job map[string]any
	for _, doc := range strings.Split(run.applied, "\n---\n") {
		var m map[string]any
		if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
			t.Fatalf("applied something that is not YAML: %v\n%s", err, doc)
		}
		switch m["kind"] {
		case "Secret":
			secret = m
		case "Job":
			job = m
		}
	}
	if secret == nil || job == nil {
		t.Fatalf("applied no Secret or no Job:\n%s", run.applied)
	}
	if at(secret, "data", "pat") != base64.StdEncoding.EncodeToString([]byte(spaPodToken)) || at(secret, "metadata", "namespace") != "aerolvm-spa" {
		t.Errorf("the token's copy is %v", secret)
	}
	pod := at(job, "spec", "template", "spec").(map[string]any)
	if at(job, "spec", "backoffLimit") != 0 || at(job, "spec", "activeDeadlineSeconds") != 5400 {
		t.Errorf("the Job retries or has no deadline: %v", at(job, "spec"))
	}
	if pod["automountServiceAccountToken"] != false || pod["hostNetwork"] != nil || at(pod, "securityContext", "runAsNonRoot") != true {
		t.Errorf("the bench pod is not a plain unprivileged pod: %v", pod)
	}
	// The token Secret's files are owned by root: the bench user can read
	// its token only through the pod's fsGroup and a group-readable mode
	// (live run m2a-pod-1201 failed at once without them).
	if at(pod, "securityContext", "fsGroup") != at(pod, "securityContext", "runAsUser") || at(pod, "securityContext", "fsGroup") == nil {
		t.Errorf("the bench pod has no fsGroup matching its user, so it cannot read its token: %v", pod["securityContext"])
	}
	for _, v := range pod["volumes"].([]any) {
		vol := v.(map[string]any)
		if vol["name"] == "token" {
			if mode := at(vol, "secret", "defaultMode"); mode != 0o440 && mode != 288 {
				t.Errorf("the token volume's mode is %v, want 0440 (group-readable)", mode)
			}
		}
	}
	c := pod["containers"].([]any)[0].(map[string]any)
	if at(c, "securityContext", "allowPrivilegeEscalation") != false || at(c, "securityContext", "readOnlyRootFilesystem") != true {
		t.Errorf("the bench container's securityContext is %v", c["securityContext"])
	}
	cmd := strings.Join(func() []string {
		var s []string
		for _, a := range c["command"].([]any) {
			s = append(s, a.(string))
		}
		return s
	}(), " ")
	for _, w := range []string{"spa-bench.py base --samples 20 --cycles 40 --idle-cycles 20 --leg eks-m8i --pat-file /token/pat",
		"spa-bench.py warm --samples 20 --cycles 40 --idle-cycles 20 --leg eks-m8i --pat-file /token/pat --depth 4"} {
		if !strings.Contains(cmd, w) {
			t.Errorf("the bench command lacks %q:\n%s", w, cmd)
		}
	}
	if !strings.Contains(run.applied, "{ name: SPA_API, value: \"http://aerolvm-gateway.aerolvm-system:21212\" }") {
		t.Errorf("the bench does not reach the API given:\n%s", run.applied)
	}
}

func TestSPAPodFailsUnlessEveryVerdictPasses(t *testing.T) {
	for name, tc := range map[string]struct{ state, logs, want string }{
		"a failed verdict":           {"1/", strings.Replace(spaPodPass, "75.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS", "140.0 ms over 20 hits of 20 (go: under 100 ms) -> FAIL", 1), "SPA-POD FAIL: 2 verdicts, 1 not PASS"},
		"one verdict":                {"1/", "SPA VERDICT pause/resume: ... -> PASS\n", "SPA-POD FAIL: 1 verdicts, 0 not PASS"},
		"the Job failed":             {"/1", "", "SPA-POD the bench printed no SPA lines"},
		"the Job failed, saying why": {"/1", "Traceback (most recent call last):\nPermissionError: [Errno 13] Permission denied: '/token/pat'\n", "SPA-POD   PermissionError: [Errno 13] Permission denied"},
	} {
		t.Run(name, func(t *testing.T) {
			run := runSPAPod(t, tc.state, tc.logs, spaPodArgs...)
			if run.code != 1 || !strings.Contains(run.out, tc.want) {
				t.Fatalf("exit %d (want 1), want %q:\n%s", run.code, tc.want, run.out)
			}
			if !strings.Contains(run.calls, "delete namespace aerolvm-spa") {
				t.Error("the namespace is not deleted after a failed run")
			}
		})
	}
}

// A run with pause/resume skipped as asked (0 cycles) and the warm verdict
// PASS is neither PASS nor FAIL: exit 3, so fckind's proof says SKIPPED and
// prints no agent log. A FAIL beside a skip is still a failure.
func TestSPAPodSaysSkippedWhenOnlyASkipIsNotPASS(t *testing.T) {
	skipped := "SPA VERDICT pause/resume: not run (0 busy and 0 idle cycles asked) -> SKIPPED\n" +
		"SPA VERDICT warm create p50 75.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS\n"
	run := runSPAPod(t, "1/", skipped, spaPodArgs...)
	if run.code != 3 || !strings.Contains(run.out, "SPA-POD SKIPPED: 2 verdicts, 1 not run as asked, none failed") {
		t.Fatalf("exit %d (want 3):\n%s", run.code, run.out)
	}
	run = runSPAPod(t, "1/", strings.Replace(skipped, "-> PASS", "-> FAIL", 1), spaPodArgs...)
	if run.code != 1 || !strings.Contains(run.out, "SPA-POD FAIL: 2 verdicts, 2 not PASS") {
		t.Fatalf("a FAIL beside a skip: exit %d (want 1):\n%s", run.code, run.out)
	}
	b, err := os.ReadFile(k8sFile(t, "fckind", "spa.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`[ "$rc" = 0 ] || [ "$rc" = 3 ] || spa_agent_log "$k" $pod`, `3) say "RESULT SKIPPED: SP-A in the worker pod`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("fckind/spa.sh lacks %q", w)
		}
	}
}

// spa_cpu reads the container's own group, the one directory named for its
// ID, not a group under it: the runtime container's has supervisor/ and
// sandboxes/ (internal/supervisor/cgroup.go), each with a cpu.stat. The
// kernel lists a group's entries in hash order, so a child can come before
// the group's own cpu.stat; group "a" makes that so here on any disk that
// lists by name.
func TestSPAPodCPUReadsTheContainersOwnGroup(t *testing.T) {
	dir := t.TempDir()
	id := strings.Repeat("cd34", 16)
	scope := filepath.Join(dir, "cg", "kubepods", "pod-1", "cri-containerd-"+id+".scope")
	for sub, usage := range map[string]string{"": "777", "a": "999", "sandboxes": "111", "supervisor": "222", "sandboxes/aerolvm-vmm": "333"} {
		d := filepath.Join(scope, sub)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{"cpu.max": "max 100000\n",
			"cpu.stat": "usage_usec " + usage + "\nuser_usec 1\nnr_periods 5\nnr_throttled 0\nthrottled_usec 0\n"} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	stubs := map[string]string{
		"kubectl": "#!/bin/sh\necho containerd://" + id + "\n",
		// The node runs the proof's script on the tree above.
		"docker": "#!/bin/sh\n[ \"$1 $2 $3 $4\" = \"exec aerolvm-control-plane sh -c\" ] || { echo unknown; exit 0; }\n" +
			"exec sh -c \"$(printf '%s' \"$5\" | sed 's#/sys/fs/cgroup#" + filepath.Join(dir, "cg") + "#g')\" \"$6\" \"$7\"\n",
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", "-c", `. "$1"; spa_cpu kubectl aerolvm-0 runtime`, "bash", k8sFile(t, "fckind", "spa.sh"))
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := "max=max/100000 usage_usec=777 nr_periods=5 nr_throttled=0 throttled_usec=0"; !strings.Contains(string(out), want) {
		t.Fatalf("spa_cpu read %q, want the container's own group: %q", out, want)
	}
}

func TestSPAPodRejectsBadInput(t *testing.T) {
	for _, args := range [][]string{
		{"--api", "aerolvm:21212", "--token", "a/b/c"},
		{"--api", "http://x; rm -rf /", "--token", "a/b/c"},
		{"--api", "http://aerolvm:21212", "--token", "a/b"},
		{"--api", "http://aerolvm:21212", "--token", "a/b/c", "--samples", "ten"},
		{"--api", "http://aerolvm:21212", "--token", "a/b/c", "--leg", "Bad Leg"},
		{"--api", "http://aerolvm:21212", "--token", "a/b/c", "--bogus", "1"},
		{"--api", "http://aerolvm:21212", "--token", "a/b/c", "--phase-control", "2"},
		{"--api", "http://aerolvm:21212", "--token", "a/b/c", "--before-warm", "/no/such/warm-wal.sh"},
		{"--api", "http://aerolvm:21212", "--token", "a/b/c", "--warm-only", "1"},
	} {
		run := runSPAPod(t, "1/", spaPodPass, args...)
		if run.code != 2 || run.calls != "" {
			t.Errorf("%v: exit %d (want 2), kubectl calls %q\n%s", args, run.code, run.calls, run.out)
		}
	}
}

// --phase-control 1 (m2-eks.sh M2E_SPA_DIAG) runs the warm phase twice:
// right after the template creates (tagged EARLY, not graded) and after
// pause/resume, which runs alone between them. Only the untagged verdicts
// count: an early warm FAIL leaves a passing run passing. Without it, the
// command is the two phases it always was.
func TestSPAPodPhaseControl(t *testing.T) {
	jobCmd := func(applied string) string {
		for _, doc := range strings.Split(applied, "\n---\n") {
			var m map[string]any
			if yaml.Unmarshal([]byte(doc), &m) != nil || m["kind"] != "Job" {
				continue
			}
			c := at(m, "spec", "template", "spec").(map[string]any)["containers"].([]any)[0].(map[string]any)
			var s []string
			for _, a := range c["command"].([]any) {
				s = append(s, a.(string))
			}
			return strings.Join(s, " ")
		}
		return ""
	}
	logs := "SPA EARLY VERDICT warm create p50 120.0 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\n" + spaPodPass
	run := runSPAPod(t, "1/", logs, append(slices.Clone(spaPodArgs), "--phase-control", "1")...)
	if run.code != 0 || !strings.Contains(run.out, "SPA-POD PASS: 2 verdicts, all PASS") {
		t.Fatalf("an early warm FAIL counted: exit %d\n%s", run.code, run.out)
	}
	if !strings.Contains(run.out, "SPA EARLY VERDICT warm create p50 120.0 ms") {
		t.Errorf("the early phase's lines are not printed:\n%s", run.out)
	}
	cmd := jobCmd(run.applied)
	order := []string{"spa-bench.py base --samples 20 --cycles 40 --idle-cycles 20 --leg eks-m8i --pat-file /token/pat --defer-cycles;",
		"spa-bench.py warm --samples 20 --cycles 40 --idle-cycles 20 --leg eks-m8i --pat-file /token/pat --depth 4 --tag EARLY;",
		"spa-bench.py cycles --samples 20 --cycles 40 --idle-cycles 20 --leg eks-m8i --pat-file /token/pat;",
		"spa-bench.py warm --samples 20 --cycles 40 --idle-cycles 20 --leg eks-m8i --pat-file /token/pat --depth 4"}
	last := 0
	for _, w := range order {
		i := strings.Index(cmd[last:], w)
		if i < 0 {
			t.Fatalf("the bench command lacks %q after the phase before it:\n%s", w, cmd)
		}
		last += i + len(w)
	}

	plain := jobCmd(runSPAPod(t, "1/", spaPodPass, spaPodArgs...).applied)
	if strings.Contains(plain, "--defer-cycles") || strings.Contains(plain, "--tag") || strings.Contains(plain, " cycles ") {
		t.Errorf("without --phase-control the command changed:\n%s", plain)
	}
}

// --before-warm runs the script once for each warm phase's first hit, as
// the Job's log shows it (followed with logs -f), with the phase's tag
// (MAIN for the graded phase), and prints what it said. A follow that
// restarts reads the log again from the top: each phase still runs it once.
func TestSPAPodBeforeWarm(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "warm-wal.sh")
	mustWrite(t, script, "#!/usr/bin/env bash\necho \"w1: looked ($1)\"\n")
	logs := "SPA EARLY warm pool: first hit 0.5 s after this phase started\n" +
		"SPA warm pool: first hit 0.4 s after this phase started\n" +
		"SPA WALWARM warm pool: first hit 0.3 s after this phase started\n" + spaPodPass
	for _, fails := range []string{"0", "2"} {
		t.Run("follow restarts "+fails, func(t *testing.T) {
			t.Setenv("FOLLOW_FAILS", fails)
			run := runSPAPod(t, "1/", logs, append(slices.Clone(spaPodArgs), "--before-warm", script)...)
			if run.code != 0 {
				t.Fatalf("exit %d\n%s", run.code, run.out)
			}
			for _, w := range []string{"SPA-POD before-warm (EARLY): w1: looked (EARLY)", "SPA-POD before-warm (MAIN): w1: looked (MAIN)",
				"SPA-POD before-warm (WALWARM): w1: looked (WALWARM)"} {
				if n := strings.Count(run.out, w); n != 1 {
					t.Errorf("want %q once, got %d:\n%s", w, n, run.out)
				}
			}
			if want := map[string]int{"0": 1, "2": 3}[fails]; strings.Count(run.calls, "logs -f job/spa-bench --pod-running-timeout=10m") != want {
				t.Errorf("want %d follows:\n%s", want, run.calls)
			}
		})
	}
	none := runSPAPod(t, "1/", logs, spaPodArgs...)
	if strings.Contains(none.out, "before-warm") || strings.Contains(none.calls, "logs -f") {
		t.Errorf("without --before-warm the log is followed or a script runs:\n%s\n%s", none.out, none.calls)
	}
}

// --walwarm-phase 1 (m2-eks.sh M2E_SPA_WAL_WARM) adds one warm phase after
// the graded one, tagged WALWARM, with a 30 s settle, so a --before-warm
// script that reads the WAL into memory has done before its samples start
// and never runs before the graded phase. Its verdict is not counted.
func TestSPAPodWalwarmPhase(t *testing.T) {
	logs := "SPA WALWARM VERDICT warm create p50 60.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS\n" +
		spaPodPass
	fail := strings.Replace(logs, "SPA VERDICT warm create p50 75.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS",
		"SPA VERDICT warm create p50 100.7 ms over 20 hits of 20 (go: under 100 ms) -> FAIL", 1)
	for _, tc := range []struct {
		name, logs string
		code       int
		says       string
	}{
		{"graded pass", logs, 0, "SPA-POD PASS: 2 verdicts, all PASS"},
		// A fast ungraded WALWARM phase never turns a graded FAIL into a pass.
		{"graded fail", fail, 1, "SPA-POD FAIL: 2 verdicts, 1 not PASS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runSPAPod(t, "1/", tc.logs, append(slices.Clone(spaPodArgs), "--walwarm-phase", "1")...)
			if run.code != tc.code || !strings.Contains(run.out, tc.says) {
				t.Fatalf("exit %d, want %d and %q:\n%s", run.code, tc.code, tc.says, run.out)
			}
			var cmd string
			for _, doc := range strings.Split(run.applied, "\n---\n") {
				if strings.Contains(doc, "kind: Job") {
					cmd = doc
				}
			}
			graded := strings.Index(cmd, "spa-bench.py warm --samples 20 --cycles 40 --idle-cycles 20 --leg eks-m8i --pat-file /token/pat --depth 4;")
			walwarm := strings.Index(cmd, "SPA_WARM_SETTLE=30 python3 -I /bench/spa-bench.py warm --samples 20 --cycles 40 --idle-cycles 20 --leg eks-m8i --pat-file /token/pat --depth 4 --tag WALWARM")
			if graded < 0 || walwarm < 0 || walwarm < graded {
				t.Errorf("want the WALWARM phase, with a 30 s settle, after the graded warm phase:\n%s", cmd)
			}
		})
	}
}

// fckind's spa proof turns on Firecracker and its warm pool through the
// chart's own settings and runs spa-pod.sh against the worker pod; spa.sh's
// pod-m8i leg runs that proof, and verdict.py reads its FCK SPA lines.
func TestSPAPodLegIsWired(t *testing.T) {
	for file, wants := range map[string][]string{
		"userdata.sh": {`[ "$proof" = spa ] && { . integration-tests/k8s/fckind/spa.sh; proof_spa; finish; }`},
		"spa.sh": {
			"--set worker.firecracker.enabled=true --set worker.firecracker.warmPool.depth=4",
			"bash integration-tests/k8s/m2/spa-pod.sh --api http://aerolvm.aerolvm:21212",
			"--token aerolvm/aerolvm-api-token/SB_PAT_TOKEN",
			"rc=${PIPESTATUS[0]}",
		},
	} {
		b, err := os.ReadFile(k8sFile(t, "fckind", file))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(string(b), w) {
				t.Errorf("fckind/%s lacks %q", file, w)
			}
		}
		if out, err := exec.Command("bash", "-n", k8sFile(t, "fckind", file)).CombinedOutput(); err != nil {
			t.Errorf("bash -n fckind/%s: %v\n%s", file, err, out)
		}
	}
	needTools(t, "python3")
	for name, tc := range map[string]struct {
		lines string
		want  string
	}{
		"go": {"FCK SPA VERDICT pause/resume: busy 40 of 40 intact (0 lost); idle 20 of 20 intact (0 lost) (go: every cycle intact) -> PASS\n" +
			"FCK SPA VERDICT warm create p50 70.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS\nFCK DONE\n", "VERDICT SP-A: go"},
		"no go": {"FCK SPA VERDICT pause/resume: busy 39 of 40 intact (1 lost); idle 20 of 20 intact (0 lost) (go: every cycle intact) -> FAIL\n" +
			"FCK SPA VERDICT warm create p50 70.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS\nFCK DONE\n", "VERDICT SP-A: NO GO"},
		"unfinished": {"FCK SPA VERDICT pause/resume: ... -> PASS\n", "VERDICT SP-A: NO GO"},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			if err := os.WriteFile(filepath.Join(state, "pod-m8i.txt"), []byte(tc.lines), 0o644); err != nil {
				t.Fatal(err)
			}
			out, _ := exec.Command("python3", "-I", k8sFile(t, "m2", "verdict.py"), state).CombinedOutput()
			if !strings.Contains(string(out), tc.want) {
				t.Fatalf("verdict.py: want %q\n%s", tc.want, out)
			}
		})
	}
}

// fckind's two diagnostics in a worker's agent find the sandboxd daemon by
// its whole command line (pgrep -fx), as m2-eks's lease check does
// (TestM2EKSLeaseStopsOnlyTheDaemon). Plain pgrep -x matches by name, and
// the egress gateway is named sandboxd too; it is the oldest one, and so
// the first pgrep lists, once the agent has restarted.
func TestFckindDiagnosticsFindTheDaemon(t *testing.T) {
	raw, err := os.ReadFile(k8sFile(t, "fckind", "userdata.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), "$(pgrep -fx sandboxd | head -1)/"); n != 2 {
		t.Errorf("fckind/userdata.sh reads the daemon by pgrep -fx in %d places, want 2", n)
	}
	if strings.Contains(string(raw), "pgrep -x sandboxd") {
		t.Error("fckind/userdata.sh finds sandboxd by name (pgrep -x), which can pick the egress gateway")
	}
}

// EC2 takes at most 16 KB of user data, and fckind's goes gzipped (as
// launch.py and fckind.sh send it), with a presigned link in it: about
// 1.6 KB, most of it a session token that does not compress. At that size
// it came to about 15.8 KB before the spa proof, which is why that proof
// is a file of its own (fckind/spa.sh), sourced from the source tree.
func TestFckindUserDataFitsEC2(t *testing.T) {
	raw, err := os.ReadFile(k8sFile(t, "fckind", "userdata.sh"))
	if err != nil {
		t.Fatal(err)
	}
	token := make([]byte, 1100)
	rand.New(rand.NewSource(1)).Read(token)
	link := "https://aerol-itest-artifacts-123456789012.s3.us-east-1.amazonaws.com/builds/fckind/src.tgz?X-Amz-Security-Token=" +
		base64.URLEncoding.EncodeToString(token)
	rendered := strings.NewReplacer("@SRC_URL@", link, "@SRC_SHA@", strings.Repeat("0", 64), "@PROOF@", "spa").Replace(string(raw))
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(rendered)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if buf.Len() > 16384 {
		t.Fatalf("fckind's user data is %d bytes gzipped; EC2 takes 16384", buf.Len())
	}
}

// After the bench, fckind's spa proof prints the cgroup2 mount on the kind
// node and in the worker pod (a VM's move between groups waits out an RCU
// grace period unless the mount has favordynmods) and the VMs' cgroup in
// the pod: its groups, the VM processes in them and the dying groups the
// kernel still counts.
func TestSPAPodPrintsTheCgroupMount(t *testing.T) {
	dir := t.TempDir()
	vmms := filepath.Join(dir, "cg", "kubepods", "pod-1", "aerolvm-vmm")
	for group, procs := range map[string]string{"sb-1": "101\n102\n", "vmms-2": "201\n"} {
		if err := os.MkdirAll(filepath.Join(vmms, group), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(vmms, group, "cgroup.procs"), []byte(procs), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(vmms, "cgroup.stat"), []byte("nr_descendants 2\nnr_subsys_cpu 2\nnr_dying_descendants 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	node := filepath.Join(dir, "node-mountinfo")
	pod := filepath.Join(dir, "pod-mountinfo")
	for f, body := range map[string]string{
		node: "30 25 0:26 / /proc rw,nosuid - proc proc rw\n31 25 0:27 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw,nsdelegate,memory_recursiveprot\n",
		pod:  "40 35 0:27 /kubepods/pod-1 /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw,nsdelegate,memory_recursiveprot\n",
	} {
		if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// docker runs the proof's awk on the node's mountinfo; kubectl answers
	// cat with the pod's and runs the pod's shell script on the tree above.
	stubs := map[string]string{
		"docker": "#!/bin/sh\n[ \"$1 $2 $3\" = \"exec aerolvm-control-plane awk\" ] || { echo \"unexpected: $*\" >&2; exit 1; }\nexec awk \"$4\" " + node + "\n",
		"kubectl": "#!/bin/sh\n[ \"$1 $2 $3 $4 $5\" = \"exec aerolvm-0 -c agent --\" ] || { echo \"unexpected: $*\" >&2; exit 1; }\n" +
			"case \"$6\" in cat) exec cat " + pod + ";; sh) exec sh -c \"$(printf '%s' \"$8\" | sed 's#/sys/fs/cgroup#" + filepath.Join(dir, "cg") + "#g')\";; esac\nexit 1\n",
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", "-c", `say() { echo "FCK $*"; }; . "$1"; spa_cgroup "$2" aerolvm-0`, "bash",
		k8sFile(t, "fckind", "spa.sh"), filepath.Join(dir, "kubectl"))
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("spa_cgroup: %v\n%s", err, out)
	}
	for _, want := range []string{
		"FCK cgroup2 on the node: 31 25 0:27 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw,nsdelegate,memory_recursiveprot; favordynmods: off",
		"FCK cgroup2 in the pod: 40 35 0:27 /kubepods/pod-1 /sys/fs/cgroup rw,",
		"FCK   VMs cgroup after the bench: " + vmms + ": 2 groups, 3 VM processes, nr_descendants 2 nr_dying_descendants 5 ",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// After a failed verdict, fckind's spa proof prints what the agent logged
// about the warm pool and the toolbox calls: a count per kind and the
// first two lines of each, and the span the log covers.
func TestSPAPodPrintsTheAgentLogOnFailure(t *testing.T) {
	dir := t.TempDir()
	kubectl := filepath.Join(dir, "kubectl")
	log := `time=2026-12-01T17:20:00.000Z level=INFO msg="firecracker vmm pool enabled" depth_default=4
time=2026-12-01T17:20:01.000Z level=INFO msg="vmm pool: slot loaded" template_id=tpl-1 slot_id=vmms-1
time=2026-12-01T17:21:00.000Z level=INFO msg="firecracker create: warm pool skipped" reason=egress_block_all
time=2026-12-01T17:21:01.000Z level=INFO msg="firecracker create: warm pool skipped" reason=egress_block_all
time=2026-12-01T17:21:02.000Z level=INFO msg="firecracker create: warm pool skipped" reason=egress_block_all
time=2026-12-01T17:30:00.000Z level=WARN msg="firecracker: toolbox tcp not reachable after vsock readiness" attempts=7
time=2026-12-01T17:30:31.000Z level=WARN msg="toolbox proxy failed" error="dial tcp 172.16.0.2:2280: i/o timeout"
`
	script := "#!/bin/sh\n[ \"$1 $2 $3 $4\" = \"logs aerolvm-0 -c agent\" ] || { echo \"unexpected: $*\" >&2; exit 1; }\ncat <<'LOG'\n" + log + "LOG\n"
	if err := os.WriteFile(kubectl, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", `say() { echo "FCK $*"; }; . "$1"; spa_agent_log "$2" aerolvm-0`, "bash",
		k8sFile(t, "fckind", "spa.sh"), kubectl)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("spa_agent_log: %v\n%s", err, out)
	}
	o := string(out)
	for _, want := range []string{
		"FCK agent log: 7 lines, time=2026-12-01T17:20:00.000Z to time=2026-12-01T17:30:31.000Z",
		`FCK agent log: 1 lines with "firecracker vmm pool enabled"`,
		`FCK agent log: 3 lines with "warm pool skipped"`,
		`FCK agent log: 0 lines with "warm pool hit"`,
		`FCK agent log: 1 lines with "toolbox tcp not reachable"`,
		`FCK agent log: 1 lines with "toolbox proxy failed"`,
		`FCK agent log: 0 lines with "read the TAP's MAC failed"`,
		`FCK   time=2026-12-01T17:30:31.000Z level=WARN msg="toolbox proxy failed"`,
	} {
		if !strings.Contains(o, want) {
			t.Errorf("no %q in:\n%s", want, o)
		}
	}
	if strings.Count(o, `reason=egress_block_all`) != 2 {
		t.Errorf("want the first two skip lines only:\n%s", o)
	}
}

// fckind's spa proof reads each worker container's CPU limit and
// throttling from the kind node's cgroup files, before and after the bench,
// and prints the difference: the M2 (a) warm claim spent ~46 ms outside its
// stages in a pod and ~9 ms on a host (m2a-pod-1202), and the chart caps
// sandboxd at 500m by default.
func TestSPAPodPrintsTheContainersCPU(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	id := strings.Repeat("ab12", 16)
	write("kubectl", "#!/bin/sh\ncase \"$*\" in *'@.name==\"agent\"'*) echo containerd://"+id+";; *) echo '';; esac\n")
	// The node's answer for the agent: the stub stands in for docker exec
	// on the kind node, and checks it is asked for that container.
	write("docker", "#!/bin/sh\n[ \"$1 $2\" = \"exec aerolvm-control-plane\" ] && [ \"$7\" = \""+id+"\" ] || { echo unknown; exit 0; }\n"+
		"n=$(cat \"$0.n\" 2>/dev/null || echo 0); echo $((n+1)) >\"$0.n\"\n"+
		"if [ \"$n\" = 0 ]; then echo 'max=50000/100000 usage_usec=1000 nr_periods=10 nr_throttled=2 throttled_usec=300 ';\n"+
		"else echo 'max=50000/100000 usage_usec=91000 nr_periods=4010 nr_throttled=802 throttled_usec=40300 '; fi\n")
	cmd := exec.Command("bash", "-c", `. "$1"; k="kubectl -n aerolvm"; a=$(spa_cpu "$k" aerolvm-0 agent); r=$(spa_cpu "$k" aerolvm-0 runtime)
echo "agent: $(spa_cpu_delta "$a" "$(spa_cpu "$k" aerolvm-0 agent)")"; echo "runtime: $(spa_cpu_delta "$r" "$(spa_cpu "$k" aerolvm-0 runtime)")"`,
		"bash", k8sFile(t, "fckind", "spa.sh"))
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"agent: max=50000/100000 usage_usec=90000 nr_periods=4000 nr_throttled=800 throttled_usec=40000",
		"runtime: unknown",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	b, _ := os.ReadFile(k8sFile(t, "fckind", "spa.sh"))
	for _, w := range []string{`cpu0a=$(spa_cpu "$k" $pod agent) cpu0r=$(spa_cpu "$k" $pod runtime)`,
		`say "cpu agent over the bench: $(spa_cpu_delta "$cpu0a" "$(spa_cpu "$k" $pod agent)")"`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("fckind/spa.sh lacks %q", w)
		}
	}
}

// M2_SPA_* reach the pod leg's machine: m2/spa.sh renders them into
// fckind's user data as M2_SPA, and refuses an agent CPU that is not one.
func TestSPAPodSettingsReachTheMachine(t *testing.T) {
	state := t.TempDir()
	out, code, calls := m2Run(t, "spa.sh", []string{"M2_STATE=" + state, "M2_SPA_CYCLES=0", "M2_SPA_IDLE_CYCLES=0", "M2_SPA_AGENT_CPU_B=2"},
		"--dry-run", "--run", "m2t-spab", "--legs", "pod-m8i")
	if code != 0 || calls != "" {
		t.Fatalf("exit %d, aws calls %q\n%s", code, calls, out)
	}
	if !strings.Contains(out, "samples 20, cycles 0 busy + 0 idle; pod B pass with agent cpu 2") {
		t.Errorf("no settings line:\n%s", out)
	}
	ud, err := os.ReadFile(filepath.Join(state, "m2t-spab", "userdata-pod-m8i.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ud), "export M2_SPA='20 0 0 2'") {
		t.Errorf("the user data does not carry the settings")
	}
	for _, bad := range []string{"2; rm -rf /", "0", "two", "1.5"} {
		out, code, calls := m2Run(t, "spa.sh", []string{"M2_SPA_AGENT_CPU_B=" + bad}, "--dry-run", "--run", "m2t-spab2", "--legs", "pod-m8i")
		if code != 2 || calls != "" {
			t.Errorf("M2_SPA_AGENT_CPU_B=%q: exit %d (want 2)\n%s", bad, code, out)
		}
	}
	// fckind.sh renders the same user data on its own, with the defaults.
	b, _ := os.ReadFile(k8sFile(t, "fckind.sh"))
	if !strings.Contains(string(b), `.replace("@SPA@", "")`) {
		t.Error("fckind.sh leaves @SPA@ in its user data")
	}
}

// fckind's spa proof reads M2_SPA, and with an agent CPU for B runs a
// second pass after the graded one: the chart upgraded with that CPU
// (requests equal to limits), the worker made again, the same bench as the
// graded pass (its samples and cycles, so pause/resume comes before the
// warm creates in both: no fresh-worker warm phase set against one after
// the cycles), its Job given the minutes left before the machine powers
// off, and the bench's lines relabelled "FCK SPA B agent_cpu=<n>" so
// verdict.py never reads them. With under 15 minutes left it does not run.
func TestSPAPodBPass(t *testing.T) {
	dir, work := t.TempDir(), t.TempDir()
	log := filepath.Join(dir, "calls")
	write := func(path, body string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rec := "echo \"$(basename \"$0\") $*\" >>" + log + "\n"
	write(filepath.Join(dir, "helm"), "#!/bin/sh\n"+rec)
	write(filepath.Join(dir, "docker"), "#!/bin/sh\necho unknown\n")
	write(filepath.Join(dir, "kubectl"), "#!/bin/sh\n"+rec+"case \"$*\" in *limits.cpu*) echo 2;; esac\n")
	write(filepath.Join(work, "integration-tests/k8s/m2/spa-pod.sh"), "#!/bin/sh\necho \"spa-pod.sh $*\" >>"+log+"\n"+
		"echo 'SPA warm stages: {\"fc_warm\": 70.1}'\necho 'SPA VERDICT warm create p50 70.1 ms over 20 hits of 20 (go: under 100 ms) -> PASS'\necho 'SPA-POD PASS: 2 verdicts, all PASS'\n")
	// 20 minutes up: 100 - 20 - 10 = 70 left for the Job.
	uptime := filepath.Join(dir, "uptime")
	write(uptime, "1234.56 4321.00\n")
	run := func(spa, code string) string {
		cmd := exec.Command("bash", "-c", `say() { echo "FCK $*"; }; . "$1"; `+code, "bash", k8sFile(t, "fckind", "spa.sh"))
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "M2_SPA="+spa, "SPA_UPTIME_FILE="+uptime)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	for spa, want := range map[string]string{
		"20 0 0 2":        "spa settings: samples 20, cycles 0 busy + 0 idle, B pass with agent cpu 2",
		"5 40 20 1500m":   "spa settings: samples 5, cycles 40 busy + 20 idle, B pass with agent cpu 1500m",
		"":                "spa settings: samples 20, cycles 40 busy + 20 idle\n",
		"@SPA@":           "spa settings: samples 20, cycles 40 busy + 20 idle\n",
		"20 0 0 2;reboot": "spa settings: samples 20, cycles 0 busy + 0 idle\n",
	} {
		if out := run(spa, "spa_settings"); !strings.Contains(out, want) {
			t.Errorf("M2_SPA=%q: %q, want %q", spa, out, want)
		}
	}

	out := run("5 40 20 2", `spa_settings; spa_pass_b "kubectl -n aerolvm" aerolvm-0`)
	calls, _ := os.ReadFile(log)
	for _, want := range []string{
		"helm --kube-context kind-aerolvm upgrade aerolvm charts/aerolvm -n aerolvm --reuse-values --set worker.agent.resources.requests.cpu=2 --set worker.agent.resources.limits.cpu=2",
		"kubectl -n aerolvm delete pod aerolvm-0 --wait=true",
		"kubectl -n aerolvm wait --for=condition=Ready pod/aerolvm-0 --timeout=300s",
		"--leg pod-m8i-b --depth 4 --samples 5 --cycles 40 --idle-cycles 20 --namespace aerolvm-spa-b --timeout-min 70\n",
	} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("no call %q in:\n%s", want, calls)
		}
	}
	if strings.Contains(string(calls), "--warm-only") {
		t.Errorf("the B pass ran a warm-only bench:\n%s", calls)
	}
	for _, want := range []string{
		"FCK SPA B agent_cpu=2: agent cpu limit now 2",
		`FCK SPA B agent_cpu=2 warm stages: {"fc_warm": 70.1}`,
		"FCK SPA B agent_cpu=2 VERDICT warm create p50 70.1 ms",
		"FCK SPA-POD B PASS",
		"FCK SPA B agent_cpu=2: cpu agent over the bench: unknown",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}

	// The Job's minutes from the uptime: 10 kept for the proof's end, at
	// most spa-pod.sh's 90, none below 0, 20 with no uptime to read.
	for _, tc := range []struct{ uptime, want string }{
		{"0.50 1.00\n", "90"},
		{"600.00 1.00\n", "80"},
		{"4500.99 1.00\n", "15"},
		{"4560.00 1.00\n", "14"},
		{"7000.00 1.00\n", "0"},
		{"", "20"},
		{"none", "20"},
	} {
		f := filepath.Join(t.TempDir(), "uptime")
		if tc.uptime != "none" {
			write(f, tc.uptime)
		}
		cmd := exec.Command("bash", "-c", `. "$1"; spa_minutes_left`, "bash", k8sFile(t, "fckind", "spa.sh"))
		cmd.Env = append(os.Environ(), "SPA_UPTIME_FILE="+f)
		if got, err := cmd.CombinedOutput(); err != nil || string(got) != tc.want+"\n" {
			t.Errorf("uptime %q: %q (%v), want %s", tc.uptime, got, err, tc.want)
		}
	}

	// 76 minutes up: 14 left, too few for the whole bench. It says so
	// and changes nothing: no upgrade, no restart, no bench.
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	write(uptime, "4560.00 1.00\n")
	late := run("5 40 20 2", `spa_settings; spa_pass_b "kubectl -n aerolvm" aerolvm-0; echo "the proof goes on"`)
	if !strings.Contains(late, "FCK SPA B agent_cpu=2: not run: 14 minutes left before this machine powers off") || !strings.Contains(late, "the proof goes on") {
		t.Errorf("a late B pass:\n%s", late)
	}
	if b, err := os.ReadFile(log); err == nil {
		t.Errorf("a late B pass still called:\n%s", b)
	}

	// verdict.py grades the graded pass alone: a B line, even a FAIL, is
	// not read.
	needTools(t, "python3")
	state := t.TempDir()
	lines := "FCK SPA VERDICT pause/resume: busy 40 of 40 intact (0 lost); idle 20 of 20 intact (0 lost) (go: every cycle intact) -> PASS\n" +
		"FCK SPA VERDICT warm create p50 90.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS\n" +
		"FCK SPA B agent_cpu=2 VERDICT warm create p50 300.0 ms over 20 hits of 20 (go: under 100 ms) -> FAIL\nFCK DONE\n"
	if err := os.WriteFile(filepath.Join(state, "pod-m8i.txt"), []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	vout, _ := exec.Command("python3", "-I", k8sFile(t, "m2", "verdict.py"), state).CombinedOutput()
	if !strings.Contains(string(vout), "VERDICT SP-A: go") || strings.Contains(string(vout), "300.0") {
		t.Errorf("verdict.py read a B line:\n%s", vout)
	}
}
