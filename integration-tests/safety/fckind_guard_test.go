package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The live proof of the guard (fckind's guard proof, k8s/fckind/guard.sh)
// runs the stack's own functions, cut out of the template as CodeBuild
// gets the script: guard_installer must give exactly INSTALLER_SCRIPT, and
// guard_fn each whole function the proof loads.
func TestFCKindGuardCutsTheStacksFunctions(t *testing.T) {
	root := repoRoot(t)
	run := func(script string, args ...string) string {
		t.Helper()
		cmd := exec.Command("bash", append([]string{"-c", `say() { :; }; . "$0"; ` + script, filepath.Join(root, "integration-tests", "k8s", "fckind", "guard.sh")}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return string(out)
	}
	stack := filepath.Join(root, "packaging", "eks", "aerolvm-eks.yaml")
	want := eksInstallerScript(t, eksStack(t))
	got := run(`guard_installer "$1"`, stack)
	if strings.TrimRight(got, "\n") != strings.TrimRight(want, "\n") {
		t.Fatalf("guard_installer does not cut INSTALLER_SCRIPT as CodeBuild gets it:\n%s", lineDiff(want, got))
	}
	installer := filepath.Join(t.TempDir(), "installer.sh")
	if err := os.WriteFile(installer, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"checksum", "approval_off", "approver_policy", "approval_policies", "approved_condition", "trial_cas", "approve_trial_ca"} {
		body := run(`guard_fn "$1" "$2"`, installer, fn)
		start := strings.Index(want, "\n"+fn+"() {")
		if start < 0 || !strings.HasPrefix(body, fn+"() {") {
			t.Errorf("guard_fn %s gave %q", fn, body)
			continue
		}
		if !strings.Contains(want, "\n"+body) || !strings.HasSuffix(strings.TrimRight(body, "\n"), "}") {
			t.Errorf("guard_fn %s is not the whole function:\n%s", fn, body)
		}
		check := exec.Command("bash", "-n")
		check.Stdin = strings.NewReader(body)
		if out, err := check.CombinedOutput(); err != nil {
			t.Errorf("guard_fn %s does not parse: %v\n%s", fn, err, out)
		}
	}
}
