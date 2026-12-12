package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// releaseNotesStep is a release.yml step with the fields the release-notes
// checks read. workflowStep has no env or shell.
type releaseNotesStep struct {
	Name  string            `yaml:"name"`
	Uses  string            `yaml:"uses"`
	Shell string            `yaml:"shell"`
	Run   string            `yaml:"run"`
	Env   map[string]string `yaml:"env"`
	With  map[string]string `yaml:"with"`
}

// releasePublishSteps returns the release job's steps, the index of the
// step that publishes with softprops/action-gh-release, and the index of
// the step that cuts the body an earlier run left (-1 when there is none).
// It reads release.yml as YAML, so a comment never counts as a setting.
func releasePublishSteps(t *testing.T) ([]releaseNotesStep, int, int) {
	t.Helper()
	var wf struct {
		Jobs map[string]struct {
			Steps []releaseNotesStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github", "workflows", "release.yml")), &wf); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	job, ok := wf.Jobs["release"]
	if !ok {
		t.Fatal("release.yml has no release job")
	}
	publish := slices.IndexFunc(job.Steps, func(s releaseNotesStep) bool {
		return strings.HasPrefix(s.Uses, "softprops/action-gh-release@")
	})
	if publish < 0 {
		t.Fatal("the release job no longer publishes with softprops/action-gh-release; check how its replacement treats the written notes and a re-run")
	}
	cut := slices.IndexFunc(job.Steps, func(s releaseNotesStep) bool {
		return strings.Contains(s.Run, "gh release view") && strings.Contains(s.Run, "--notes-file")
	})
	return job.Steps, publish, cut
}

// TestReleaseWorkflowKeepsTheWrittenNotes guards RELEASING.md's promise that
// the release workflow appends GitHub's list of merged pull requests to the
// notes the maintainer wrote. softprops/action-gh-release v3.0.5 replaces an
// existing release's body when generate_release_notes is on and append_body
// is not, so the hand-written Highlights and Upgrade notes (which the docs
// changelog copies) would be lost on every release.
func TestReleaseWorkflowKeepsTheWrittenNotes(t *testing.T) {
	steps, publish, _ := releasePublishSteps(t)
	with := steps[publish].With
	if with["generate_release_notes"] == "true" && with["append_body"] != "true" {
		t.Errorf("the publish step generates notes with append_body %q, not true, so it replaces the written notes: with = %v", with["append_body"], with)
	}
}

// TestReleaseWorkflowCutsAnEarlierList: with generate_release_notes and
// append_body, the publish step appends GitHub's "## What's Changed" list
// to whatever body the release has, and writes the body before it uploads
// a file. A re-run of the job after a failed upload or a failed "Mark the
// release as latest" step would list the merged pull requests twice. A
// step before it cuts the body at its first "## What's Changed" line, the
// line the docs changelog cuts at (docs/src/utils/release-notes.mjs), and
// saves the body only when that changed it. This runs that step's script
// against a fake gh, so the first-run case (written notes only) is proved
// to save nothing.
func TestReleaseWorkflowCutsAnEarlierList(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	steps, publish, cut := releasePublishSteps(t)
	if steps[publish].With["generate_release_notes"] != "true" {
		t.Skip("the publish step generates no list, so a re-run cannot repeat one")
	}
	if cut < 0 {
		t.Fatal("the release job has no step that cuts the list of merged pull requests an earlier run added, so a re-run lists them twice")
	}
	if cut > publish {
		t.Fatalf("the cut is step %d, after the publish step %d: the publish step has appended the list again by then", cut, publish)
	}
	step := steps[cut]
	if step.Shell != "bash" {
		t.Errorf("the cut step runs with shell %q; want bash, so a failed gh fails the step (-o pipefail)", step.Shell)
	}
	if step.Env["GH_TOKEN"] == "" || step.Env["GH_REPO"] == "" {
		t.Errorf("the cut step's env = %v; gh needs GH_TOKEN and GH_REPO", step.Env)
	}

	for _, tc := range []struct {
		name string
		body string
		// edit says the step must save the body, as notes.
		edit  bool
		notes string
	}{
		{
			name: "first run: the written notes only",
			body: "## Features in v1.2.3\n\nLead.\n\n### Highlights\n\n- **A.** B.\n\n---\n\n### Upgrade notes\n\n- C.",
		},
		{
			name: "first run: written notes that end in blank lines",
			body: "## Features in v1.2.3\n\n- A.\n\n\n",
		},
		{
			name:  "one list from an earlier run",
			body:  "## Features in v1.2.3\n\n- A.\n\n## What's Changed\n* fix: x by @a in https://github.com/aerol-ai/microvm/pull/1\n\n## New Contributors\n* @a made their first contribution\n\n**Full Changelog**: https://github.com/aerol-ai/microvm/compare/v1.2.2...v1.2.3",
			edit:  true,
			notes: "## Features in v1.2.3\n\n- A.\n",
		},
		{
			name:  "two lists from two earlier runs",
			body:  "## Features in v1.2.3\n\n- A.\n\n## What's Changed\n* x\n\n**Full Changelog**: u\n\n## What's Changed\n* x\n\n**Full Changelog**: u\n",
			edit:  true,
			notes: "## Features in v1.2.3\n\n- A.\n",
		},
		{
			name:  "Windows line ends",
			body:  "## Features in v1.2.3\r\n\r\n- A.\r\n\r\n## What's Changed\r\n* x\r\n",
			edit:  true,
			notes: "## Features in v1.2.3\r\n\r\n- A.\r\n",
		},
		{
			name:  "a heading with more after it, as the docs cut it",
			body:  "- A.\n## What's Changed since v1.2.2\n* x\n",
			edit:  true,
			notes: "- A.\n",
		},
		{
			name:  "the list and nothing written",
			body:  "## What's Changed\n* x\n",
			edit:  true,
			notes: "",
		},
		{
			name: "a deeper heading is not the list",
			body: "- A.\n\n### What's Changed in the API\n\n- B.\n",
		},
		{
			name: "the heading's text inside a line is not the list",
			body: "- Leave out `## What's Changed`: the workflow adds it.\n",
		},
		{
			name: "an empty body",
			body: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edit, notes, view := runReleaseNotesCut(t, step.Run, tc.body)
			if want := "release\nview\nv1.2.3\n--json\nbody\n--jq\n.body\n"; view != want {
				t.Errorf("gh release view got args:\n%s\nwant:\n%s", view, want)
			}
			if edit != tc.edit {
				t.Fatalf("saved the body = %v, want %v (notes %q)", edit, tc.edit, notes)
			}
			if tc.edit && notes != tc.notes {
				t.Errorf("saved notes:\n%q\nwant:\n%q", notes, tc.notes)
			}
		})
	}
}

// runReleaseNotesCut runs script as GitHub runs a bash step, with VERSION
// v1.2.3 and a fake gh whose release view prints body the way gh's --jq
// prints a string (with a newline after it). It reports whether the script
// ran gh release edit, the notes it passed, and gh release view's
// arguments, one per line.
func runReleaseNotesCut(t *testing.T, script, body string) (edited bool, notes, viewArgs string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "body"), body)
	gh := `#!/usr/bin/env bash
set -euo pipefail
case "$1 $2" in
"release view")
	printf '%s\n' "$@" > "$FAKE_GH_DIR/view-args"
	cat "$FAKE_GH_DIR/body"
	printf '\n'
	;;
"release edit")
	[[ "$3" == v1.2.3 && "$4" == --notes-file && $# -eq 5 ]] || { echo "unexpected gh release edit $*" >&2; exit 1; }
	cp "$5" "$FAKE_GH_DIR/notes"
	;;
*)
	echo "unexpected gh $*" >&2
	exit 1
	;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(gh), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "step.sh"), script)
	runnerTemp := filepath.Join(dir, "runner-temp")
	if err := os.Mkdir(runnerTemp, 0o755); err != nil {
		t.Fatal(err)
	}
	// GitHub runs a step with shell: bash as bash --noprofile --norc -eo pipefail {0}.
	cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", filepath.Join(dir, "step.sh"))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_GH_DIR="+dir, "VERSION=v1.2.3", "RUNNER_TEMP="+runnerTemp)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the cut step failed: %v\n%s", err, out)
	}
	view, err := os.ReadFile(filepath.Join(dir, "view-args"))
	if err != nil {
		t.Fatalf("the cut step never ran gh release view: %v", err)
	}
	saved, err := os.ReadFile(filepath.Join(dir, "notes"))
	if os.IsNotExist(err) {
		return false, "", string(view)
	}
	if err != nil {
		t.Fatal(err)
	}
	return true, string(saved), string(view)
}
