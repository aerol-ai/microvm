package safety

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// bashMajor is the major version of the bash at path (or found in PATH),
// 0 when it cannot tell.
func bashMajor(path string) int {
	p, err := exec.LookPath(path)
	if err != nil {
		return 0
	}
	out, err := exec.Command(p, "-c", `echo "${BASH_VERSINFO[0]}"`).Output()
	if err != nil {
		return 0
	}
	v, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return v
}

// oldBash is a bash older than 4 (macOS's /bin/bash is 3.2), or a skip.
func oldBash(t *testing.T) string {
	t.Helper()
	for _, b := range []string{"/bin/bash", "bash"} {
		if v := bashMajor(b); v > 0 && v < 4 {
			p, _ := exec.LookPath(b)
			return p
		}
	}
	t.Skip("no bash older than 4 here (macOS's /bin/bash is 3.2)")
	return ""
}

// The M1, M4 and M2-on-EKS kits need bash 4. An operator who runs one with
// macOS's /bin/bash (by name, or through "#!/usr/bin/env bash" with it first
// in PATH) gets a refusal at once: exit 2, a line that says why, and nothing
// run. No AWS call, no state folder, so no cluster and nothing to tear
// down. The rest of each kit, and the tests that run its parts
// (startM1), assume bash 4.
func TestKitsRefuseBashOlderThan4(t *testing.T) {
	old := oldBash(t)
	for _, kit := range []string{"m1/m1-eks.sh", "m4/m4-eks.sh", "m2-eks/m2-eks.sh"} {
		for _, how := range []string{"by name", "by its #! line"} {
			t.Run(kit+" "+how, func(t *testing.T) {
				dir := t.TempDir()
				bin := filepath.Join(dir, "bin")
				if err := os.MkdirAll(bin, 0o755); err != nil {
					t.Fatal(err)
				}
				// Every tool a kit could call records the call and fails.
				for _, tool := range []string{"aws", "kubectl", "helm", "terraform", "jq", "python3", "git", "curl"} {
					body := "#!/bin/sh\necho \"" + tool + " $*\" >> \"$CALLS\"\nexit 97\n"
					if err := os.WriteFile(filepath.Join(bin, tool), []byte(body), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(old, filepath.Join(bin, "bash")); err != nil {
					t.Fatal(err)
				}
				name := "kbv-" + strconv.Itoa(os.Getpid())
				state := k8sFile(t, ".state", name)
				// A kit that fails this test may have made its state folder.
				t.Cleanup(func() { _ = os.RemoveAll(state) })
				script := k8sFile(t, kit)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				var cmd *exec.Cmd
				if how == "by name" {
					cmd = exec.CommandContext(ctx, old, script, name, "all")
				} else {
					cmd = exec.CommandContext(ctx, script, name, "all")
				}
				calls := filepath.Join(dir, "calls")
				cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + dir, "CALLS=" + calls}
				out, err := cmd.CombinedOutput()
				code := 0
				if ee, ok := err.(*exec.ExitError); ok {
					code = ee.ExitCode()
				} else if err != nil {
					t.Fatal(err)
				}
				base := filepath.Base(kit)
				if code != 2 || !strings.Contains(string(out), base+": needs bash 4 or newer; this is bash 3.") {
					t.Errorf("exit %d, want 2 and %q:\n%s", code, base+": needs bash 4 or newer", out)
				}
				if raw, err := os.ReadFile(calls); err == nil {
					t.Errorf("it ran tools before it refused:\n%s", raw)
				}
				if _, err := os.Stat(state); err == nil {
					t.Errorf("it made its state folder before it refused")
				}
			})
		}
	}
}
