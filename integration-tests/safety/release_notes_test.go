package safety

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReleaseWorkflowKeepsTheWrittenNotes guards RELEASING.md's promise that
// the release workflow appends GitHub's list of merged pull requests to the
// notes the maintainer wrote. softprops/action-gh-release v3.0.5 replaces an
// existing release's body when generate_release_notes is on and append_body
// is not, so the hand-written Highlights and Upgrade notes (which the docs
// changelog copies) would be lost on every release.
func TestReleaseWorkflowKeepsTheWrittenNotes(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	start := strings.Index(wf, "- name: Publish GitHub release assets\n")
	if start < 0 {
		t.Fatal("release.yml has no step \"Publish GitHub release assets\"")
	}
	step := wf[start:]
	if end := strings.Index(step[len("- name:"):], "- name:"); end >= 0 {
		step = step[:len("- name:")+end]
	}
	if !strings.Contains(step, "softprops/action-gh-release@") {
		t.Fatalf("the publish step no longer uses softprops/action-gh-release; check how it treats the written notes:\n%s", step)
	}
	if strings.Contains(step, "generate_release_notes: true\n") && !strings.Contains(step, "append_body: true\n") {
		t.Errorf("the publish step generates notes without append_body: true, so it replaces the written notes:\n%s", step)
	}
}
