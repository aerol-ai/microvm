package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// renderNotes renders the chart's NOTES.txt with args. helm template never
// prints NOTES.txt, and helm install --dry-run needs a cluster, so a copy
// of the chart carries the notes as a file and a ConfigMap template that
// renders it with tpl, in the chart's own template set.
func renderNotes(t *testing.T, helm string, args ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "aerolvm")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "charts", "aerolvm"))); err != nil {
		t.Fatal(err)
	}
	notes, err := os.ReadFile(filepath.Join(dir, "templates", "NOTES.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes-under-test.tmpl"), notes, 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: notes-under-test}\ndata:\n  notes: |\n{{ tpl (.Files.Get \"notes-under-test.tmpl\") . | indent 4 }}\n"
	if err := os.WriteFile(filepath.Join(dir, "templates", "zz-notes-under-test.yaml"), []byte(wrapper), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := renderChartDir(helm, dir, append(args, "--show-only", "templates/zz-notes-under-test.yaml")...)
	if err != nil {
		t.Fatal(err)
	}
	var cm struct {
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal([]byte(out), &cm); err != nil {
		t.Fatalf("notes ConfigMap: %v\n%s", err, out)
	}
	return cm.Data["notes"]
}

// TestChartNotesMatchTheInstallMode: the notes a pod-mode cluster install
// prints say every AerolVM namespace enforces restricted (no privileged
// worker), and give the aerolvm k8s verify command, which checks pod mode's
// own walls there (M4 PR 12). The default cluster install keeps its text.
func TestChartNotesMatchTheInstallMode(t *testing.T) {
	helm := chartHelm(t)
	pod := renderNotes(t, helm, podClusterFlags...)
	for _, want := range []string{
		"This namespace and aerolvm-workers must enforce restricted Pod Security",
		"no AerolVM pod runs\nprivileged",
		"Sandbox pods run in aerolvm-sandboxes, which enforces baseline.",
		"aerolvm k8s verify --namespace aerolvm-system --worker-namespace aerolvm-workers",
		"section 12 for pod mode",
	} {
		if !strings.Contains(pod, want) {
			t.Errorf("pod-mode cluster notes lack %q:\n%s", want, pod)
		}
	}
	for _, bad := range []string{"run privileged in", "does not cover pod mode"} {
		if strings.Contains(pod, bad) {
			t.Errorf("pod-mode cluster notes say %q:\n%s", bad, pod)
		}
	}

	def := renderNotes(t, helm, chartClusterFlags...)
	for _, want := range []string{"Worker pods run privileged in\naerolvm-workers", "aerolvm k8s verify --namespace aerolvm-system --worker-namespace aerolvm-workers"} {
		if !strings.Contains(def, want) {
			t.Errorf("default cluster notes lack %q:\n%s", want, def)
		}
	}

	// Single mode: no privilege, and an upgrade moves the egress gateway
	// with sandboxd (both run its image), never sandboxd alone.
	single := renderNotes(t, helm, "--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true")
	if !strings.Contains(single, "(pod mode)") || strings.Contains(single, "privileged") ||
		!strings.Contains(single, "set image pod/t-0 agent=<image> egress=<image>") ||
		!strings.Contains(single, "aerolvm k8s verify --namespace ") {
		t.Errorf("single-mode pod-mode notes:\n%s", single)
	}
}
