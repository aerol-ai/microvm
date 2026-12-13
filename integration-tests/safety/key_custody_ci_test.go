package safety

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestKeyCustodyJobRetriesItsImagePulls: test.yml's key-custody-integration
// job starts Vault and OpenBao dev servers from images on Docker Hub. In
// run 48962152236 (attempt 1) one OpenBao layer failed with "connection
// reset by peer", docker run exited 125 and the job failed; the re-run
// passed. The step now pulls each image first, up to 3 times with a short
// wait, and only then runs them. This runs the step's own script against a
// fake docker, curl and sleep: a pull that fails once or twice is tried
// again, a third failure fails the step before anything runs, the images
// stay pinned by digest, and the waits stay well inside the job's 5
// minutes.
func TestKeyCustodyJobRetriesItsImagePulls(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	job, ok := readTestWorkflow(t).Jobs["key-custody-integration"]
	if !ok {
		t.Fatal("test.yml has no key-custody-integration job")
	}
	i := slices.IndexFunc(job.Steps, func(s kindStep) bool { return s.Name == "Start Vault and OpenBao dev servers" })
	if i < 0 {
		t.Fatal("the key-custody-integration job has no step \"Start Vault and OpenBao dev servers\"")
	}
	script := job.Steps[i].Run

	// Every image the step names is pinned by digest.
	images := regexp.MustCompile(`\S+@sha256:[0-9a-f]{64}\b`).FindAllString(script, -1)
	var vault, openbao string
	for _, img := range images {
		img = img[strings.Index(img, "=")+1:]
		switch {
		case strings.HasPrefix(img, "hashicorp/vault:"):
			vault = img
		case strings.HasPrefix(img, "openbao/openbao:"):
			openbao = img
		}
	}
	if vault == "" || openbao == "" || len(images) != 2 {
		t.Fatalf("want the Vault and OpenBao images, each pinned by digest, named once; found %q", images)
	}
	if regexp.MustCompile(`(?m)(hashicorp/vault|openbao/openbao)(:[^@\s]*)?(\s|$)`).MatchString(script) {
		t.Errorf("the step names an image that is not pinned by digest:\n%s", script)
	}

	// The most a run may wait between tries: the job has 5 minutes, and
	// its green runs took about one.
	const maxWait = 30
	for _, tc := range []struct {
		name   string
		fails  map[string]int // failed pulls of an image before one works
		ok     bool
		pulls  map[string]int
		sleeps []int
	}{
		{name: "every pull works", ok: true, pulls: map[string]int{vault: 1, openbao: 1}},
		{name: "one OpenBao pull fails, as in run 48962152236", fails: map[string]int{openbao: 1}, ok: true, pulls: map[string]int{vault: 1, openbao: 2}, sleeps: []int{5}},
		{name: "two Vault pulls fail", fails: map[string]int{vault: 2}, ok: true, pulls: map[string]int{vault: 3, openbao: 1}, sleeps: []int{5, 10}},
		{name: "both images need a third try", fails: map[string]int{vault: 2, openbao: 2}, ok: true, pulls: map[string]int{vault: 3, openbao: 3}, sleeps: []int{5, 10, 5, 10}},
		{name: "every Vault pull fails", fails: map[string]int{vault: 99}, pulls: map[string]int{vault: 3}, sleeps: []int{5, 10}},
		{name: "every OpenBao pull fails", fails: map[string]int{openbao: 99}, pulls: map[string]int{vault: 1, openbao: 3}, sleeps: []int{5, 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runKeyCustodyStart(t, script, tc.fails)
			if run.ok != tc.ok {
				t.Fatalf("step succeeded = %v, want %v:\n%s", run.ok, tc.ok, run.output)
			}
			pulls := map[string]int{}
			lastPull, firstRun := -1, -1
			var started []string
			for n, c := range run.calls {
				switch {
				case c == "pull -q "+vault || c == "pull -q "+openbao:
					pulls[strings.TrimPrefix(c, "pull -q ")]++
					lastPull = n
				case strings.HasPrefix(c, "run -d "):
					if firstRun < 0 {
						firstRun = n
					}
					started = append(started, c)
				default:
					t.Errorf("unexpected docker call %q", c)
				}
			}
			if !maps.Equal(pulls, tc.pulls) {
				t.Errorf("pulls = %v, want %v", pulls, tc.pulls)
			}
			if !slices.Equal(run.sleeps, tc.sleeps) {
				t.Errorf("waits between tries = %v s, want %v s", run.sleeps, tc.sleeps)
			}
			total := 0
			for _, s := range run.sleeps {
				total += s
			}
			if total > maxWait {
				t.Errorf("the step waited %d s between pulls; keep it at %d s or less, inside the job's 5 minutes", total, maxWait)
			}
			if warnings := strings.Count(run.output, "::warning::docker pull "); warnings != len(tc.sleeps) {
				t.Errorf("%d warnings for %d tries again:\n%s", warnings, len(tc.sleeps), run.output)
			}
			if !tc.ok {
				if len(started) != 0 {
					t.Errorf("a pull failed 3 times, but the step still ran %q", started)
				}
				if !strings.Contains(run.output, "::error::docker pull ") {
					t.Errorf("the step failed with no ::error:: line:\n%s", run.output)
				}
				return
			}
			if len(started) != 2 || !strings.Contains(started[0], " "+vault+" ") || !strings.Contains(started[1], " "+openbao+" ") {
				t.Errorf("docker run calls = %q; want Vault, then OpenBao, each from its pinned image", started)
			}
			if firstRun < lastPull {
				t.Errorf("docker run came before the last pull: %q", run.calls)
			}
		})
	}
}

// keyCustodyStartRun is what one run of the start step did.
type keyCustodyStartRun struct {
	ok     bool
	calls  []string // docker's arguments, one call per entry
	sleeps []int    // the seconds each sleep was asked for
	output string
}

// runKeyCustodyStart runs script as GitHub runs a step with no shell: set
// on Linux (bash -e), with a fake docker whose pull of an image fails the
// first fails[image] times, a curl that always answers, and a sleep that
// only records how long it was asked to wait.
func runKeyCustodyStart(t *testing.T, script string, fails map[string]int) keyCustodyStartRun {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for img, n := range fails {
		lines = append(lines, img+" "+strconv.Itoa(n))
	}
	mustWrite(t, filepath.Join(dir, "fails"), strings.Join(lines, "\n")+"\n")
	mustWrite(t, filepath.Join(dir, "calls"), "")
	mustWrite(t, filepath.Join(dir, "sleeps"), "")
	fakes := map[string]string{
		"docker": `#!/usr/bin/env bash
set -eu
echo "$*" >> "$FAKE_DIR/calls"
case "$1" in
pull)
	image="${!#}"
	n="$(grep -cxF "pull -q $image" "$FAKE_DIR/calls")"
	fails="$(awk -v i="$image" '$1 == i { print $2 }' "$FAKE_DIR/fails")"
	if [ "$n" -le "${fails:-0}" ]; then
		echo "fake docker: read: connection reset by peer" >&2
		exit 1
	fi
	echo "$image" >> "$FAKE_DIR/pulled"
	echo "$image"
	;;
run)
	for a in "$@"; do
		case "$a" in
		*@sha256:*) grep -qxF "$a" "$FAKE_DIR/pulled" 2>/dev/null || { echo "fake docker: $a was never pulled" >&2; exit 125; } ;;
		esac
	done
	echo 0123456789ab
	;;
*)
	echo "fake docker: unexpected docker $*" >&2
	exit 1
	;;
esac
`,
		"curl":  "#!/bin/sh\nexit 0\n",
		"sleep": "#!/bin/sh\necho \"$1\" >> \"$FAKE_DIR/sleeps\"\n",
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(dir, "step.sh"), script)
	cmd := exec.Command("bash", "-e", filepath.Join(dir, "step.sh"))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if _, isExit := err.(*exec.ExitError); err != nil && !isExit {
		t.Fatal(err)
	}
	run := keyCustodyStartRun{ok: err == nil, output: string(out)}
	calls, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
		if c != "" {
			run.calls = append(run.calls, c)
		}
	}
	sleeps, err := os.ReadFile(filepath.Join(dir, "sleeps"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range strings.Fields(string(sleeps)) {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("sleep %q: %v", s, err)
		}
		run.sleeps = append(run.sleeps, n)
	}
	return run
}
