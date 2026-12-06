package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// podmode.sh's wait for the admission policy (policy_in_force): Kubernetes
// enforces a new ValidatingAdmissionPolicy only once its own cache holds
// it, a moment after the install. In a CI run (#1635) the pod with no
// RuntimeClass was admitted at 09:24:22.44 and the next check refused at
// 22.51, so "the admission policy refuses a pod with no RuntimeClass"
// failed. It now waits until a pod with no RuntimeClass is refused: up to
// 20 tries, 0.5 s apart, then one clear FAIL. Stub kubectl only.
func TestPodmodeWaitsForTheAdmissionPolicy(t *testing.T) {
	src, err := os.ReadFile(k8sFile(t, "podmode.sh"))
	if err != nil {
		t.Fatal(err)
	}
	stepLine := ""
	for _, l := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(l, "step() {") {
			stepLine = l
		}
	}
	if stepLine == "" {
		t.Fatal("podmode.sh has no step()")
	}
	// It runs before the first check of the policy, after Pod Security's.
	if !strings.Contains(string(src), "refused \"Pod Security baseline refuses a privileged pod\" \"violates PodSecurity\" privileged runc '{privileged: true}'\npolicy_in_force\nrefused \"the admission policy refuses a pod with no RuntimeClass\"") {
		t.Error("podmode.sh does not wait for the admission policy right before checking it")
	}
	const refusal = `The pods "no-class" is invalid: : ValidatingAdmissionPolicy 'aerolvm-sandbox-runtime-class' with binding 'aerolvm-sandbox-runtime-class' denied request: sandbox pods must name one of the install's RuntimeClasses`
	var b strings.Builder
	b.WriteString("set -uo pipefail\nfailed=0 sns=aerolvm-sandboxes sandbox_image=busybox:1.36\n")
	b.WriteString(stepLine + "\n")
	b.WriteString(`now_ms() { local n; n="$(cat "$OUT/clock" 2>/dev/null || echo 0)"; n=$((n + 1)); echo "$n" > "$OUT/clock"; echo $((n * 100)); }
sleep() { local n; echo "sleep $1" >> "$OUT/sleeps"; n="$(cat "$OUT/clock" 2>/dev/null || echo 0)"; echo $((n + 5)) > "$OUT/clock"; }
k() {
  cat > "$OUT/pod"
  echo "k $*" >> "$OUT/calls"
  local n
  n=$(wc -l < "$OUT/calls" | tr -d ' ')
  if [ "$n" -ge "$REFUSE_AT" ]; then echo "$REFUSAL" >&2; return 1; fi
  echo "pod/no-class created (server dry run)"
}
`)
	b.WriteString(shellFunc(t, "podmode.sh", "pod_yaml"))
	b.WriteString(shellFunc(t, "podmode.sh", "policy_in_force"))
	b.WriteString("policy_in_force; echo \"failed=$failed\"\n")
	script := filepath.Join(t.TempDir(), "harness.sh")
	writeFile(t, script, b.String())
	for _, c := range []struct {
		name, refuseAt, want string
		calls, sleeps        int
	}{
		{"in force at once", "1", "   the admission policy is in force, 100 ms after the worker was Ready\nfailed=0\n", 1, 0},
		// #1635: admitted twice, then refused.
		{"in force at the third try", "3", "   the admission policy is in force, 1100 ms after the worker was Ready\nfailed=0\n", 3, 2},
		{"never in force", "99",
			"FAIL the admission policy is in force within about 10 s of the worker being Ready: the last pod with no RuntimeClass was not refused: pod/no-class created (server dry run)\nfailed=1\n", 20, 20},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			cmd := exec.Command("bash", script)
			cmd.Env = append(m4Environ(), "OUT="+out, "REFUSE_AT="+c.refuseAt, "REFUSAL="+refusal)
			got, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			if string(got) != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			if n := strings.Count(calls, "k apply --dry-run=server -f -\n"); n != c.calls || strings.Count(calls, "\n") != c.calls {
				t.Errorf("%d dry-run applies, want %d:\n%s", n, c.calls, calls)
			}
			if s := readLog(t, filepath.Join(out, "sleeps")); s != strings.Repeat("sleep 0.5\n", c.sleeps) {
				t.Errorf("sleeps:\n%s\nwant %d of 0.5 s", s, c.sleeps)
			}
			// The pod it tries: in the sandbox namespace, with no RuntimeClass.
			pod := readLog(t, filepath.Join(out, "pod"))
			if !strings.Contains(pod, "metadata: {name: no-class, namespace: aerolvm-sandboxes}") || strings.Contains(pod, "runtimeClassName") {
				t.Errorf("not a pod with no RuntimeClass in the sandbox namespace:\n%s", pod)
			}
		})
	}
}
