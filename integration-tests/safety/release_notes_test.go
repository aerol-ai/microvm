package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
// line the docs changelog cuts at (docs/src/utils/release-notes.mjs), or,
// with no such line, at the "**Full Changelog**" lines a release with no
// merged pull requests gets. It cuts only lines in the shape GitHub writes
// them; when a maintainer's text is among them it warns and saves nothing.
// It prints the body before anything else. This runs that step's script
// against a fake gh.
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

	// The shapes GitHub writes, as on every published release up to v0.7.9.
	const (
		notes     = "## Features in v1.2.3\n\n- A.\n"
		changelog = "**Full Changelog**: https://github.com/aerol-ai/microvm/compare/v1.2.2...v1.2.3"
		list      = "## What's Changed\n" +
			"* fix(api): keep `x` in https://example.com/doc by @a in https://github.com/aerol-ai/microvm/pull/41\n" +
			"* build(deps): bump y from 1 to 2 by @dependabot[bot] in https://github.com/aerol-ai/microvm/pull/42\n\n" +
			"## New Contributors\n* @a made their first contribution in https://github.com/aerol-ai/microvm/pull/41\n\n" +
			changelog
	)
	for _, tc := range []struct {
		name string
		body string
		// edit says the step must save the body, as want; warn, that it
		// must leave the body alone and warn.
		edit bool
		want string
		warn bool
	}{
		{name: "first run: the written notes only", body: "## Features in v1.2.3\n\nLead.\n\n### Highlights\n\n- **A.** B.\n\n---\n\n### Upgrade notes\n\n- C."},
		{name: "first run: written notes that end in blank lines", body: notes + "\n\n"},
		{name: "one list from an earlier run", body: notes + "\n" + list, edit: true, want: notes},
		{name: "two lists from two earlier runs", body: notes + "\n" + list + "\n\n" + list + "\n", edit: true, want: notes},
		{
			name: "Windows line ends",
			body: strings.ReplaceAll(notes+"\n"+list+"\n", "\n", "\r\n"),
			edit: true,
			want: strings.ReplaceAll(notes, "\n", "\r\n"),
		},
		{name: "the list and nothing written", body: list + "\n", edit: true, want: ""},
		{name: "no merged pull requests: one Full Changelog line", body: notes + "\n" + changelog, edit: true, want: notes},
		{name: "no merged pull requests: two runs' lines", body: notes + "\n" + changelog + "\n\n" + changelog + "\n", edit: true, want: notes},
		{name: "a Full Changelog line with text after it is written", body: "- A.\n\n" + changelog + "\n\n- B.\n"},
		{name: "another repository's Full Changelog line is written", body: "- A.\n\n**Full Changelog**: https://github.com/other/repo/compare/v1...v2\n"},
		{name: "a deeper heading is not the list", body: "- A.\n\n### What's Changed in the API\n\n- B.\n"},
		{name: "the heading's text inside a line is not the list", body: "- Leave out `## What's Changed`: the workflow adds it.\n"},
		{name: "an empty body", body: ""},
		// A maintainer's text after the cut line stays, with a warning.
		{name: "text written below the list", body: notes + "\n" + list + "\n\nThanks to everyone who tested this release.\n", warn: true},
		{name: "a written heading that starts the same", body: "- A.\n\n## What's Changed for operators\n\n- Rotate the keys.\n", warn: true},
		{name: "the heading inside a code block", body: "- A.\n\n```markdown\n## What's Changed\n* fix: x by @a in https://github.com/aerol-ai/microvm/pull/1\n```\n\n- B.\n", warn: true},
		{name: "another repository's pull request in the list", body: notes + "\n## What's Changed\n* fix: x by @a in https://github.com/other/repo/pull/1\n", warn: true},
		// Lines close to GitHub's shapes, each one check of the shape away.
		{name: "words after a Full Changelog link below the list", body: notes + "\n" + list + "\n" + changelog + " (read the upgrade notes)\n", warn: true},
		{name: "no merged pull requests: words after the Full Changelog link", body: notes + "\n" + changelog + " and the notes above\n"},
		{name: "a sentence that ends in a pull request link", body: notes + "\n" + list + "\n\nFixed in https://github.com/aerol-ai/microvm/pull/12\n", warn: true},
		{name: "a list item with no title", body: notes + "\n" + list + "\n* in https://github.com/aerol-ai/microvm/pull/7\n", warn: true},
		// The refused line is shown only in the group above, where no line
		// runs as a workflow command; a bare CR must not start one after it.
		{name: "a refused line with a bare CR", body: notes + "\n" + list + "\n\nThanks\r::warning title=From the body::x\n", warn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runReleaseNotesCut(t, step.Run, tc.body)
			if want := "release\nview\nv1.2.3\n--json\nbody\n--jq\n.body\n"; run.viewArgs != want {
				t.Errorf("gh release view got args:\n%s\nwant:\n%s", run.viewArgs, want)
			}
			if run.edited != tc.edit {
				t.Fatalf("saved the body = %v, want %v (notes %q)\n%s", run.edited, tc.edit, run.notes, run.output)
			}
			if tc.edit && run.notes != tc.want {
				t.Errorf("saved notes:\n%q\nwant:\n%q", run.notes, tc.want)
			}
			if warned := strings.Contains(run.output, "::warning title=Release notes left alone::"); warned != tc.warn {
				t.Errorf("warned = %v, want %v:\n%s", warned, tc.warn, run.output)
			}
			// The body is in the log, untouched and never read as a
			// workflow command, before the step can change it.
			m := regexp.MustCompile(`(?s)::group::The release body before this step\n::stop-commands::([0-9a-f]{32})\n(.*)\n::([0-9a-f]{32})::\n::endgroup::\n`).FindStringSubmatch(run.output)
			if m == nil || m[1] != m[3] {
				t.Fatalf("the step did not print the body in a group with workflow commands stopped:\n%s", run.output)
			}
			if m[2] != tc.body+"\n" {
				t.Errorf("printed body %q, want %q", m[2], tc.body+"\n")
			}
			if i := strings.Index(run.output, "fake gh: release edit"); i >= 0 && i < strings.Index(run.output, "::endgroup::") {
				t.Errorf("the step edited the release before it printed the body:\n%s", run.output)
			}
			// After the group, commands run again: no text of the body.
			after := run.output[strings.Index(run.output, "::endgroup::\n")+len("::endgroup::\n"):]
			for _, l := range strings.Split(after, "\n") {
				if strings.HasPrefix(l, "line ") && !regexp.MustCompile(`^line [0-9]+ of the body is not in the shape of the generated list$`).MatchString(l) {
					t.Errorf("the step printed a line of the body after the group, where it can run as a workflow command: %q", l)
				}
			}
			if strings.Contains(after, "From the body") {
				t.Errorf("text of the body reached the log after the group:\n%s", after)
			}
		})
	}
}

// releaseNotesCutRun is what one run of the cut step did.
type releaseNotesCutRun struct {
	edited   bool   // it ran gh release edit
	notes    string // the notes it passed
	viewArgs string // gh release view's arguments, one per line
	output   string // its log
}

// runReleaseNotesCut runs script as GitHub runs a bash step, with VERSION
// v1.2.3, GH_REPO aerol-ai/microvm and a fake gh whose release view prints
// body the way gh's --jq prints a string (with a newline after it).
func runReleaseNotesCut(t *testing.T, script, body string) releaseNotesCutRun {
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
	echo "fake gh: release edit"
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
		"FAKE_GH_DIR="+dir, "VERSION=v1.2.3", "RUNNER_TEMP="+runnerTemp, "GH_REPO=aerol-ai/microvm")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the cut step failed: %v\n%s", err, out)
	}
	run := releaseNotesCutRun{output: string(out)}
	view, err := os.ReadFile(filepath.Join(dir, "view-args"))
	if err != nil {
		t.Fatalf("the cut step never ran gh release view: %v", err)
	}
	run.viewArgs = string(view)
	saved, err := os.ReadFile(filepath.Join(dir, "notes"))
	if os.IsNotExist(err) {
		return run
	}
	if err != nil {
		t.Fatal(err)
	}
	run.edited, run.notes = true, string(saved)
	return run
}
