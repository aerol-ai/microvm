package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSharedRingCheckReadsAnnotationsOnly: test.yml's kubernetes job
// checks that a control-only cell's servers do not keep one shared key ring
// by default (the lab annotation aerolvm.io/insecure-shared-ring). The check
// used to grep the whole render for the annotation's name. The render holds
// the CRDs too (the CRD upgrade hook's ConfigMap), so when the CRD's docs
// named the annotation (#2199's status.insecureSharedRing), the check failed
// with the switch off. It now reads the annotation from each document's
// metadata with yq. This runs the check's own lines, with a fake helm,
// against renders where only the CRD text names the annotation and where a
// real annotation is set, on and off.
func TestSharedRingCheckReadsAnnotationsOnly(t *testing.T) {
	for _, tool := range []string{"bash", "yq"} {
		if _, err := exec.LookPath(tool); err != nil {
			// The CI step needs both and fails without them, so on CI
			// this test must too: a runner that lost yq would otherwise
			// skip it and go green. Off CI, a missing tool only skips.
			if os.Getenv("CI") != "" {
				t.Fatalf("%s not available, and CI is set: the kubernetes job's shared-ring check needs it", tool)
			}
			t.Skipf("%s not available", tool)
		}
	}
	job, ok := readTestWorkflow(t).Jobs["kubernetes"]
	if !ok {
		t.Fatal("test.yml has no kubernetes job")
	}
	var script string
	for _, s := range job.Steps {
		if s.Name == "Lint and render the chart" {
			script = s.Run
		}
	}
	if script == "" {
		t.Fatal("the kubernetes job has no step \"Lint and render the chart\"")
	}
	const first, last = "# The servers' lab shared-ring switch", "# End of the shared-ring check."
	i, j := strings.Index(script, first), strings.Index(script, last)
	if i < 0 || j < i {
		t.Fatalf("the step has no shared-ring check between %q and %q", first, last)
	}
	check := script[i : j+len(last)]

	// The CRD upgrade hook's ConfigMap, holding a CRD whose docs name the
	// annotation, even in the form an annotation takes.
	const crds = `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: t-aerolvm-crds
data:
  aerolvm.io_aerolclusters.yaml: |
    description: whether the servers keep one shared key ring (the lab
      annotation aerolvm.io/insecure-shared-ring). Set it with
      aerolvm.io/insecure-shared-ring: "true".
`
	cell := func(annotation string) string {
		s := "---\napiVersion: aerolvm.io/v1alpha1\nkind: AerolCluster\nmetadata:\n  name: t\n"
		if annotation != "" {
			s += "  annotations:\n    aerolvm.io/insecure-shared-ring: " + annotation + "\n"
		}
		return s + "spec:\n  orchestrator:\n    controlOnly: {}\n"
	}
	for _, tc := range []struct {
		name    string
		off, on string // the default render, and the one with the switch on
		ok      bool
		err     string // the ::error:: the check must give
	}{
		{name: "the CRD docs name the annotation; the switch works", off: crds + cell(""), on: crds + cell(`"true"`), ok: true},
		{name: "the switch on by default", off: crds + cell(`"true"`), on: crds + cell(`"true"`), err: "kept a shared key ring by default"},
		{name: "an annotation by default, even false", off: cell(`"false"`), on: cell(`"true"`), err: "kept a shared key ring by default"},
		{name: "the switch renders no annotation; only the CRD text has it", off: crds + cell(""), on: crds + cell(""), err: "rendered no annotation"},
		{name: "the switch renders false", off: cell(""), on: cell(`"false"`), err: "rendered no annotation"},
		// A render yq cannot read fails the step, never passes it.
		{name: "a render yq cannot read", off: "kind: [\n", on: cell(`"true"`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, out := runSharedRingCheck(t, check, tc.off, tc.on)
			if ok != tc.ok {
				t.Fatalf("check passed = %v, want %v:\n%s", ok, tc.ok, out)
			}
			if tc.err != "" && (!strings.Contains(out, "::error::") || !strings.Contains(out, tc.err)) {
				t.Errorf("want the error %q:\n%s", tc.err, out)
			}
		})
	}
}

// TestSharedRingCheckNeedsYqOnCI: with no yq on PATH, the test above
// fails when CI is set and skips when it is not. It runs this test binary
// again, with a PATH that has bash and nothing else.
func TestSharedRingCheckNeedsYqOnCI(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	bin := t.TempDir()
	if err := os.Symlink(bash, filepath.Join(bin, "bash")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ci   string
		fail bool
		want string
	}{
		{ci: "true", fail: true, want: "yq not available, and CI is set"},
		{ci: "", want: "--- SKIP: TestSharedRingCheckReadsAnnotationsOnly"},
	} {
		child := exec.Command(os.Args[0], "-test.run", "^TestSharedRingCheckReadsAnnotationsOnly$", "-test.count=1", "-test.v")
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "PATH=") && !strings.HasPrefix(kv, "CI=") {
				child.Env = append(child.Env, kv)
			}
		}
		child.Env = append(child.Env, "PATH="+bin)
		if tc.ci != "" {
			child.Env = append(child.Env, "CI="+tc.ci)
		}
		out, err := child.CombinedOutput()
		if _, isExit := err.(*exec.ExitError); err != nil && !isExit {
			t.Fatal(err)
		}
		if (err != nil) != tc.fail || !strings.Contains(string(out), tc.want) {
			t.Errorf("CI=%q, no yq: failed = %v, want %v, and %q in:\n%s", tc.ci, err != nil, tc.fail, tc.want, out)
		}
	}
}

// runSharedRingCheck runs the check as GitHub runs a step with no shell
// set (bash -e): $out is the default render, and a fake helm prints the
// render with the switch on, and only for that.
func runSharedRingCheck(t *testing.T, check, off, on string) (bool, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "off.yaml"), off)
	mustWrite(t, filepath.Join(dir, "on.yaml"), on)
	helm := `#!/usr/bin/env bash
case " $* " in
*" cluster.orchestrator.controlOnly.insecureSharedRing=true "*) cat "$FAKE_DIR/on.yaml" ;;
*) echo "fake helm: unexpected helm $*" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "helm"), []byte(helm), 0o755); err != nil {
		t.Fatal(err)
	}
	step := "control='--set mode=cluster'\nout=\"$(cat \"$FAKE_DIR/off.yaml\")\"\n" + check + "\necho shared-ring check passed\n"
	mustWrite(t, filepath.Join(dir, "step.sh"), step)
	cmd := exec.Command("bash", "-e", filepath.Join(dir, "step.sh"))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if _, isExit := err.(*exec.ExitError); err != nil && !isExit {
		t.Fatal(err)
	}
	return err == nil && strings.Contains(string(out), "shared-ring check passed"), string(out)
}
