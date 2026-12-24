// Offline tests for the local edge lab (k8s/edgelab.sh, ER15): they run the
// script with kubectl, kind, docker and git stubbed, so nothing touches a
// cluster.
//
// Runs in the normal `go test ./...` / `make test` flow (no build tag).
package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// edgelabStubs puts logging stand-ins for kubectl, kind and docker on PATH
// and returns the environment and the log they write. kind lists one
// cluster, aerolvm-edgelab.
func edgelabStubs(t *testing.T) ([]string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	for name, body := range map[string]string{
		"kubectl": `echo "kubectl $*" >> "$STUB_LOG"`,
		"docker":  `echo "docker $*" >> "$STUB_LOG"`,
		"kind":    `echo "kind $*" >> "$STUB_LOG"; [ "$1 $2" = "get clusters" ] && echo aerolvm-edgelab; exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := append(cleanEnviron(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+log)
	return env, log
}

// The steps move DNS records, stop cert-manager and put a wrong
// certificate in the edge's Secret: the script refuses any kubectl context
// but a local kind cluster's, before it calls kubectl or docker, whatever
// step was asked for.
func TestEdgelabRefusesNonKindContexts(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	for _, ctx := range []string{"arn:aws:eks:eu-west-1:111122223333:cluster/bank-prod", "prod", "kind-not-a-local-cluster"} {
		env, log := edgelabStubs(t)
		cmd := exec.Command("bash", script, t.TempDir(), "teardown")
		cmd.Env = append(env, "KUBECTL_CONTEXT="+ctx)
		out, err := cmd.CombinedOutput()
		if code := cmd.ProcessState.ExitCode(); err == nil || code != 2 || !strings.Contains(string(out), "refusing to run") {
			t.Errorf("context %q: exit %d, %s", ctx, code, out)
		}
		if calls := readLog(t, log); strings.Contains(calls, "kubectl") || strings.Contains(calls, "docker") {
			t.Errorf("context %q: the script ran commands before refusing:\n%s", ctx, calls)
		}
	}
	env, log := edgelabStubs(t)
	cmd := exec.Command("bash", script, t.TempDir(), "teardown")
	cmd.Env = append(env, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(readLog(t, log), "delete namespace edgelab") {
		t.Fatalf("a local kind cluster is refused: %v %s\n%s", err, out, readLog(t, log))
	}
}

// A run that dies in the middle of p2-1 leaves cert-manager stopped and a
// wrong certificate in the edge's Secret; one that dies in dns-wrong
// leaves the records off the edge. The EXIT trap puts all of it back.
func TestEdgelabExitPutsBackWhatAStepBroke(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	env, log := edgelabStubs(t)
	sd := t.TempDir()
	saved := filepath.Join(sd, "saved.b64")
	if err := os.WriteFile(saved, []byte("UEVCQkxF"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Sourced with a state dir and no step: the functions and the trap
	// exist, nothing runs. Then play a run that dies in both steps.
	cmd := exec.Command("bash", "-c", `source "$0" "$1"; p21_saved="$2"; zone_moved=fulldomain.auth.example; exit 3`, script, sd, saved)
	cmd.Env = append(env, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
	if out, err := cmd.CombinedOutput(); cmd.ProcessState.ExitCode() != 3 {
		t.Fatalf("exit %d (%v): %s", cmd.ProcessState.ExitCode(), err, out)
	}
	calls := readLog(t, log)
	for _, want := range []string{
		"patch secret aerolvm-edge-tls --type=merge --patch-file",
		"-n cert-manager scale deploy cert-manager --replicas=1",
		"-n edgelab create configmap edge-dns",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("the exit trap did not run %q; calls:\n%s", want, calls)
		}
	}
	if b, err := os.ReadFile(filepath.Join(sd, "dns", "db")); err != nil || !strings.Contains(string(b), "CNAME fulldomain.auth.example.") {
		t.Errorf("the zone put back lost the challenge record: %v\n%s", err, b)
	}

	// A run that ended cleanly leaves nothing to put back.
	env, log = edgelabStubs(t)
	cmd = exec.Command("bash", "-c", `source "$0" "$1"; exit 0`, script, t.TempDir())
	cmd.Env = append(env, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if calls := readLog(t, log); strings.Contains(calls, "kubectl") {
		t.Errorf("a clean exit still put things back:\n%s", calls)
	}
}

// Setup sets worker.diskFloorRatio 0, which only a new worker pod reads:
// workers_floor0 decommissions each worker still on another floor, and is
// true only once none is left and enough workers with floor 0 are Ready.
func TestEdgelabWorkersFloor0(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	for _, tc := range []struct {
		name, pods string
		want       int
		ok         bool
		annotated  []string
	}{
		{"the workers k8s-dev.sh made", "w-a 0.20 true\nw-b 0.20 true\n", 2, false, []string{"w-a", "w-b"}},
		{"one replaced, one left", "w-b 0.20 true\nw-c 0 true\n", 2, false, []string{"w-b"}},
		{"a new worker not Ready yet", "w-c 0 true\nw-d 0 false\n", 2, false, nil},
		{"one fewer than before", "w-c 0 true\n", 2, false, nil},
		{"all replaced and Ready", "w-c 0 true\nw-d 0 true\n", 2, true, nil},
		{"a pod with no floor set", "w-a  true\nw-c 0 true\n", 1, false, []string{"w-a"}},
		// The operator starts the new pod before the old one leaves: enough
		// Ready floor-0 workers, but a stale one is still there.
		{"old pod still there", "w-a 0.20 true\nw-c 0 true\nw-d 0 true\n", 2, false, []string{"w-a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "calls.log")
			pods := filepath.Join(dir, "pods")
			if err := os.WriteFile(pods, []byte(tc.pods), 0o600); err != nil {
				t.Fatal(err)
			}
			for name, body := range map[string]string{
				"kubectl": `echo "kubectl $*" >> "$STUB_LOG"; case "$*" in *"get pods -A -l app.kubernetes.io/component=worker"*) cat "$PODS" ;; esac`,
				"kind":    `[ "$1 $2" = "get clusters" ] && echo aerolvm-edgelab; exit 0`,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", "-c", `source "$0" "$1"; workers_floor0 "$2"`, script, t.TempDir(), strconv.Itoa(tc.want))
			cmd.Env = append(cleanEnviron(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"STUB_LOG="+log, "PODS="+pods, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
			out, err := cmd.CombinedOutput()
			if got := err == nil; got != tc.ok {
				t.Errorf("workers_floor0 %d = %v, want %v: %s", tc.want, got, tc.ok, out)
			}
			var annotated []string
			for _, line := range strings.Split(readLog(t, log), "\n") {
				if f := strings.Fields(line); strings.Contains(line, " annotate aerolnode ") && len(f) > 7 {
					if !strings.Contains(line, "-n aerolvm-system") || !strings.Contains(line, "aerolvm.io/decommission=true") {
						t.Errorf("annotate call: %s", line)
					}
					annotated = append(annotated, f[7])
				}
			}
			if strings.Join(annotated, " ") != strings.Join(tc.annotated, " ") {
				t.Errorf("decommissioned %v, want %v", annotated, tc.annotated)
			}
		})
	}
}
