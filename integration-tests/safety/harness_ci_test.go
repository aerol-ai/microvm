package safety

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The live suite's harness (integration-tests/suite/harness) is a package
// of its own, behind no build tag, with offline tests: the soak samples'
// parsers, the SSH and unit waits, and TestSoakScriptSQLMatchesTheStoreSchema,
// which reads internal/store's schema. For a long time only release.yml's
// go test ./... ran them, after a merge. Now two jobs run all of them on
// pull requests: installer-and-harness (a change under integration-tests)
// and go-tests (a change to the daemon, internal/store among it, or to the
// harness). go-race runs them on pushes to main.

// ciWorkflow is the part of test.yml these checks read. Env values are
// read as any: only whether GOFLAGS is set matters.
type ciWorkflow struct {
	Env  map[string]any   `yaml:"env"`
	Jobs map[string]ciJob `yaml:"jobs"`
}

type ciJob struct {
	Env      map[string]any `yaml:"env"`
	Strategy struct {
		Matrix struct {
			Include []map[string]any `yaml:"include"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []ciStep `yaml:"steps"`
}

type ciStep struct {
	Name string         `yaml:"name"`
	If   string         `yaml:"if"`
	Uses string         `yaml:"uses"`
	With map[string]any `yaml:"with"`
	Run  string         `yaml:"run"`
	Env  map[string]any `yaml:"env"`
}

// Codecov's go-main number is for the daemon's code. go-tests uploads the
// coverage of every package it runs, so a package it runs from outside
// ./cmd, ./internal, ./pkg and ./images (the harness) must be in
// codecov.yml's ignore, or its lines join that number and the patch check.
// The upload itself keeps its file and flag.
func TestCodecovGradesOnlyDaemonCode(t *testing.T) {
	var cc struct {
		Ignore []string `yaml:"ignore"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "codecov.yml")), &cc); err != nil {
		t.Fatalf("parse codecov.yml: %v", err)
	}
	var wf ciWorkflow
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github", "workflows", "test.yml")), &wf); err != nil {
		t.Fatalf("parse test.yml: %v", err)
	}
	job, ok := wf.Jobs["go-tests"]
	if !ok {
		t.Fatal("test.yml has no go-tests job")
	}
	for _, inc := range job.Strategy.Matrix.Include {
		pkgs, _ := inc["packages"].(string)
		for _, p := range strings.Fields(pkgs) {
			dir := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSuffix(p, "..."), "/"), "./")
			root, _, _ := strings.Cut(dir, "/")
			if slices.Contains([]string{"cmd", "internal", "pkg", "images"}, root) {
				continue
			}
			if !slices.ContainsFunc(cc.Ignore, func(g string) bool { return pathFilterMatch(g, dir+"/x.go") }) {
				t.Errorf("go-tests (%v) runs %s, outside the daemon's code, and codecov.yml's ignore %q does not cover it", inc["group"], p, cc.Ignore)
			}
		}
	}
	uploads := 0
	for _, s := range job.Steps {
		if !strings.HasPrefix(s.Uses, "codecov/codecov-action@") {
			continue
		}
		uploads++
		if s.With["files"] != "coverage.out" || s.With["flags"] != "go-main" {
			t.Errorf("go-tests' Codecov upload sends files %v with flags %v, want coverage.out with go-main", s.With["files"], s.With["flags"])
		}
	}
	if uploads != 1 {
		t.Errorf("go-tests has %d Codecov uploads, want 1", uploads)
	}
}

// harnessPkg reports whether a go package pattern names the harness
// package: its path, with or without a trailing slash, or its /... form.
func harnessPkg(arg string) bool {
	return strings.TrimSuffix(strings.TrimSuffix(arg, "..."), "/") == "./integration-tests/suite/harness"
}

// narrowingFlag reports whether arg is a go test flag that runs less than
// every test: -run and -skip pick tests, -list runs none, -tags builds
// other files. Every spelling go accepts counts: -x, --x, -x=v, -test.x.
func narrowingFlag(arg string) bool {
	if !strings.HasPrefix(arg, "-") {
		return false
	}
	name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
	switch strings.TrimPrefix(name, "test.") {
	case "run", "skip", "list", "tags":
		return true
	}
	return false
}

// shellCommands is run's commands, one per line, each as its words. Each
// backslash-newline is joined first, so a command split over lines is one
// command, and a flag on a continued line is still its flag.
func shellCommands(run string) [][]string {
	var out [][]string
	for _, l := range strings.Split(strings.ReplaceAll(run, "\\\n", " "), "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			out = append(out, f)
		}
	}
	return out
}

// coversHarness reports whether a go package pattern matches the harness
// package once go list expands it, as go-test-split.sh expands each
// GO_TEST_SKIP entry: the harness path itself (harnessPkg), or a /...
// pattern on the harness folder or a folder above it (./integration-tests/...,
// ./...).
func coversHarness(pattern string) bool {
	if harnessPkg(pattern) {
		return true
	}
	prefix, ok := strings.CutSuffix(pattern, "/...")
	if !ok {
		return false
	}
	const h = "./integration-tests/suite/harness"
	return prefix == "." || strings.HasPrefix(h, prefix+"/")
}

// commandArgs is a command's words from the program on: leading NAME=value
// words, and an env command with its own NAME=value words, set env for it,
// so env GOFLAGS=x go test is read as the go test it is.
func commandArgs(c []string) []string {
	i := 0
	for {
		for i < len(c) && !strings.HasPrefix(c[i], "-") && strings.Contains(c[i], "=") {
			i++
		}
		if i < len(c) && c[i] == "env" {
			i++
			continue
		}
		return c[i:]
	}
}

// harnessGoTest reads one step: whether a go test command in run runs the
// harness package, and, if one does, what would make it run less than all
// of its tests: a narrowing flag, or GOFLAGS (which can carry one). GOFLAGS
// counts when any of envs sets it (the workflow's, the job's and the
// step's), and when any word of the step sets it: a NAME=value before the
// command, env GOFLAGS=, export GOFLAGS=, go env -w GOFLAGS=.
//
// Known limits: a step that writes GOFLAGS to $GITHUB_ENV sets it for the
// steps after it, and only the step that runs the harness is read here; and
// a step's if: is not read, so a step that never runs (if: false) still
// counts as running the harness.
func harnessGoTest(run string, envs ...map[string]any) (runs bool, problems []string) {
	cmds := shellCommands(run)
	for _, c := range cmds {
		args := commandArgs(c)
		if len(args) < 2 || args[0] != "go" || args[1] != "test" || !slices.ContainsFunc(args[2:], harnessPkg) {
			continue
		}
		runs = true
		for _, a := range args[2:] {
			if narrowingFlag(a) {
				problems = append(problems, "the harness runs with "+a+": "+strings.Join(c, " "))
			}
		}
	}
	if runs {
		for _, c := range cmds {
			for _, w := range c {
				if strings.HasPrefix(strings.TrimLeft(w, `"'`), "GOFLAGS=") {
					problems = append(problems, "GOFLAGS is set in the step: "+strings.Join(c, " "))
				}
			}
		}
		for _, env := range envs {
			if v, ok := env["GOFLAGS"]; ok {
				problems = append(problems, "GOFLAGS is set in the env, and can carry -run or -skip: "+strings.TrimSpace(yamlScalar(v)))
			}
		}
	}
	return runs, problems
}

func yamlScalar(v any) string {
	b, _ := yaml.Marshal(v)
	return string(b)
}

// stepGroup is a step condition that is one matrix-group test and nothing
// else: matrix.group == 'x' or matrix.group != 'x'.
var stepGroup = regexp.MustCompile(`^matrix\.group\s*(==|!=)\s*'([^']*)'$`)

// stepRunsForGroup reports whether a step whose condition is cond runs in
// matrix group group. Only a condition that is exactly one group test, bare
// or in ${{ }}, can leave a group out (the cluster package's fsmskew step
// runs only in cluster-service). It fails safe: any other condition (&&,
// ||, a function, another context) counts as running in every group, so
// the checks above still read the step, and a complex condition cannot
// hide one from them.
func stepRunsForGroup(cond, group string) bool {
	c := strings.TrimSpace(cond)
	if inner, ok := strings.CutPrefix(c, "${{"); ok {
		if inner, ok = strings.CutSuffix(inner, "}}"); !ok {
			return true
		}
		c = strings.TrimSpace(inner)
	}
	m := stepGroup.FindStringSubmatch(c)
	if m == nil {
		return true
	}
	return (m[2] == group) == (m[1] == "==")
}

// splitAsGoTest is the go test a go-test-split.sh step runs for one matrix
// entry: the script passes its own flags to go test, and PACKAGES is the
// entry's packages.
func splitAsGoTest(run, packages string) string {
	run = strings.ReplaceAll(run, "scripts/go-test-split.sh", "go test")
	return strings.ReplaceAll(run, " -- $PACKAGES", " "+packages)
}

func TestStepRunsForGroup(t *testing.T) {
	for _, tc := range []struct {
		cond, group string
		want        bool
	}{
		// No condition, or one that is not a group test: every group.
		{"", "rest", true},
		{"${{ !cancelled() }}", "rest", true},
		// Exactly one group test, in ${{ }} or bare.
		{"${{ matrix.group == 'cluster-service' }}", "rest", false},
		{"${{ matrix.group == 'cluster-service' }}", "cluster-service", true},
		{"matrix.group=='rest'", "rest", true},
		{"matrix.group == 'rest'", "cluster-service", false},
		{"${{ matrix.group != 'rest' }}", "rest", false},
		{"${{ matrix.group != 'rest' }}", "cluster-service", true},
		// Anything more fails safe: the step counts in every group.
		{"${{ !cancelled() && matrix.group == 'cluster-service' }}", "rest", true},
		{"${{ matrix.group == 'cluster-service' || matrix.group == 'x' }}", "rest", true},
		{"${{ matrix.group == 'cluster-service' && github.event_name == 'push' }}", "rest", true},
		{"${{ contains(matrix.group, 'cluster') }}", "rest", true},
		{"${{ github.event_name == 'cluster-service' }}", "rest", true},
		{"${{ matrix.group == 'cluster-service'", "rest", true},
		{"${{ matrix.group == 'cluster-service' }} extra", "rest", true},
	} {
		if got := stepRunsForGroup(tc.cond, tc.group); got != tc.want {
			t.Errorf("stepRunsForGroup(%q, %q) = %t, want %t", tc.cond, tc.group, got, tc.want)
		}
	}
}

func TestHarnessGoTestCheck(t *testing.T) {
	const h = "./integration-tests/suite/harness/"
	type env = map[string]any
	for _, tc := range []struct {
		name             string
		run              string
		wfEnv, job, step env
		runs             bool
		problem          string // a word the one problem names; "" = none
	}{
		{name: "one line", run: "go test -count=1 -timeout 25m ./integration-tests/safety/ " + h + " ./Terraform/validate/", runs: true},
		{name: "split with backslashes", run: "go test -count=1 -timeout 25m \\\n  ./integration-tests/safety/ \\\n  " + h + " \\\n  ./Terraform/validate/", runs: true},
		{name: "the /... form", run: "go test -count=1 ./integration-tests/suite/harness/...", runs: true},
		{name: "no trailing slash", run: "go test -count=1 ./integration-tests/suite/harness", runs: true},
		{name: "another command first", run: "go vet ./...\ngo test -count=1 " + h, runs: true},
		{name: "not run", run: "go test -count=1 ./integration-tests/safety/ ./Terraform/validate/"},
		{name: "go vet only", run: "go vet " + h},
		{name: "GOFLAGS where the harness does not run", run: "go test ./integration-tests/safety/", step: env{"GOFLAGS": "-run=X"}},
		{name: "-run", run: "go test -count=1 -run TestX " + h, runs: true, problem: "-run"},
		{name: "-run on a continued line", run: "go test -count=1 \\\n  -run X \\\n  " + h, runs: true, problem: "-run"},
		{name: "--run=X", run: "go test --run=X " + h, runs: true, problem: "--run=X"},
		{name: "-test.run", run: "go test -test.run=X " + h, runs: true, problem: "-test.run"},
		{name: "-skip .", run: "go test -count=1 -skip . " + h, runs: true, problem: "-skip"},
		{name: "-list", run: "go test -list . " + h, runs: true, problem: "-list"},
		{name: "-tags", run: "go test -tags integration " + h, runs: true, problem: "-tags"},
		{name: "GOFLAGS in the step env", run: "go test " + h, step: env{"GOFLAGS": "-run=X"}, runs: true, problem: "GOFLAGS"},
		{name: "GOFLAGS in the job env", run: "go test " + h, job: env{"GOFLAGS": "-skip=."}, runs: true, problem: "GOFLAGS"},
		{name: "GOFLAGS in the workflow env", run: "go test " + h, wfEnv: env{"GOFLAGS": "-run=X"}, runs: true, problem: "GOFLAGS"},
		{name: "GOFLAGS on the command", run: "GOFLAGS=-run=X go test " + h, runs: true, problem: "GOFLAGS"},
		{name: "export GOFLAGS= in the step", run: "export GOFLAGS=-run=X\ngo test " + h, runs: true, problem: "GOFLAGS"},
		{name: "env GOFLAGS= on the command", run: "env GOFLAGS=-skip=. go test " + h, runs: true, problem: "GOFLAGS"},
		{name: "GOFLAGS set, then exported", run: "GOFLAGS=-run=X\nexport GOFLAGS\ngo test " + h, runs: true, problem: "GOFLAGS"},
		{name: "go env -w GOFLAGS=", run: "go env -w GOFLAGS=-run=X\ngo test " + h, runs: true, problem: "GOFLAGS"},
		{name: "an env command with no GOFLAGS", run: "env CGO_ENABLED=1 go test " + h, runs: true},
		{name: "GOFLAGS read, never set", run: "echo \"$GOFLAGS\"\ngo test " + h, runs: true},
		{name: "go-test-split.sh, as go-tests runs it", run: splitAsGoTest("scripts/go-test-split.sh -count=1 -timeout 20m -- $PACKAGES", "./cmd/... "+h), runs: true},
		{name: "go-test-split.sh with -run", run: splitAsGoTest("scripts/go-test-split.sh -run X -count=1 -- $PACKAGES", "./cmd/... "+h), runs: true, problem: "-run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runs, problems := harnessGoTest(tc.run, tc.wfEnv, tc.job, tc.step)
			if runs != tc.runs {
				t.Errorf("runs the harness: %t, want %t", runs, tc.runs)
			}
			switch {
			case tc.problem == "" && len(problems) > 0:
				t.Errorf("problems %q, want none", problems)
			case tc.problem != "" && (len(problems) != 1 || !strings.Contains(problems[0], tc.problem)):
				t.Errorf("problems %q, want one naming %q", problems, tc.problem)
			}
		})
	}
}

// A go-tests skip entry takes the harness out when go list expands it to
// the harness: its own path, or a /... pattern on a folder above it.
func TestCoversHarness(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    bool
	}{
		{"./integration-tests/suite/harness/", true},
		{"./integration-tests/suite/harness", true},
		{"./integration-tests/suite/harness/...", true},
		{"./integration-tests/suite/...", true},
		{"./integration-tests/...", true},
		{"./...", true},
		{"./internal/cluster", false},
		{"./internal/...", false},
		{"./integration-tests/safety/...", false},
		{"./integration-tests/suite/harnessx/...", false},
		// A package path without /... is that one package, not those under it.
		{"./integration-tests/suite", false},
	} {
		if got := coversHarness(tc.pattern); got != tc.want {
			t.Errorf("coversHarness(%q) = %t, want %t", tc.pattern, got, tc.want)
		}
	}
}

func TestSuiteHarnessTestsRunOnPullRequests(t *testing.T) {
	var wf ciWorkflow
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github", "workflows", "test.yml")), &wf); err != nil {
		t.Fatalf("parse test.yml: %v", err)
	}
	// installer-and-harness: a go test line names the harness.
	job, ok := wf.Jobs["installer-and-harness"]
	if !ok {
		t.Fatal("test.yml has no installer-and-harness job")
	}
	ran := false
	for _, s := range job.Steps {
		runs, problems := harnessGoTest(s.Run, wf.Env, job.Env, s.Env)
		ran = ran || runs
		for _, p := range problems {
			t.Errorf("installer-and-harness, step %q: %s", s.Name, p)
		}
	}
	if !ran {
		t.Error("no go test line in test.yml's installer-and-harness job runs ./integration-tests/suite/harness/")
	}
	// go-tests and go-race: a matrix entry's packages list the harness, its
	// skip list does not, and the go-test-split.sh step runs it whole.
	for _, name := range []string{"go-tests", "go-race"} {
		job, ok := wf.Jobs[name]
		if !ok {
			t.Fatalf("test.yml has no %s job", name)
		}
		listed := false
		for _, inc := range job.Strategy.Matrix.Include {
			pkgs, _ := inc["packages"].(string)
			if !slices.ContainsFunc(strings.Fields(pkgs), harnessPkg) {
				continue
			}
			listed = true
			if skip, _ := inc["skip"].(string); slices.ContainsFunc(strings.Fields(skip), coversHarness) {
				t.Errorf("%s (%v) lists the harness in packages, and a skip entry takes it out again: %q", name, inc["group"], skip)
			}
			split := false
			group, _ := inc["group"].(string)
			for _, s := range job.Steps {
				if !strings.Contains(s.Run, "go-test-split.sh") {
					continue
				}
				if !stepRunsForGroup(s.If, group) {
					continue
				}
				split = true
				runs, problems := harnessGoTest(splitAsGoTest(s.Run, pkgs), wf.Env, job.Env, s.Env)
				if !runs {
					t.Errorf("%s, step %q: its go-test-split.sh call does not run the matrix's packages", name, s.Name)
				}
				for _, p := range problems {
					t.Errorf("%s (%v), step %q: %s", name, inc["group"], s.Name, p)
				}
			}
			if !split {
				t.Errorf("%s has no go-test-split.sh step", name)
			}
		}
		if !listed {
			t.Errorf("no %s matrix entry lists ./integration-tests/suite/harness/ in its packages", name)
		}
	}
	// The filters: a change to the harness alone starts both jobs, and a
	// change to internal/store alone starts go-tests.
	for _, c := range []struct{ filter, path string }{
		{"installer_harness", "integration-tests/suite/harness/bank_vitals.go"},
		{"go_main", "integration-tests/suite/harness/bank_vitals.go"},
		{"go_main", "internal/store/store.go"},
	} {
		if !slices.ContainsFunc(testYMLFilter(t, c.filter), func(p string) bool { return pathFilterMatch(p, c.path) }) {
			t.Errorf("test.yml's %s filter does not match %s: a change there alone would not run the harness tests", c.filter, c.path)
		}
	}
}

// An advisory step (continue-on-error) cannot fail a job, but a hung one
// still holds it: a job has a 6-hour limit, and a test process that cannot
// exit outlives go test's own timeout and kill (TODOS.md "The FUSE test can
// leave a test process that never exits"). Once "Confined WASM worker as
// root (advisory)" held go-tests for over 40 minutes. So every advisory
// step in every workflow has a timeout-minutes of its own.
func TestAdvisoryStepsHaveATimeout(t *testing.T) {
	dir := filepath.Join(repoRoot(t), ".github", "workflows")
	files, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows in %s: %v", dir, err)
	}
	advisory := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		n, missing, err := advisoryStepsWithoutTimeout(raw)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(f), err)
		}
		advisory += n
		for _, m := range missing {
			t.Errorf("%s: advisory step %s has no timeout-minutes: a hang in it holds the job for up to 6 hours", filepath.Base(f), m)
		}
	}
	if advisory == 0 {
		t.Fatal("found no advisory step: the check reads nothing (test.yml has one)")
	}
}

// advisoryStepsWithoutTimeout counts the steps of a workflow that may fail
// without failing their job, and names those of them with no positive
// timeout-minutes. An expression (${{ ... }}) counts as set, for both.
func advisoryStepsWithoutTimeout(raw []byte) (int, []string, error) {
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Name            string `yaml:"name"`
				ContinueOnError any    `yaml:"continue-on-error"`
				TimeoutMinutes  any    `yaml:"timeout-minutes"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		return 0, nil, err
	}
	set := workflowValueSet
	n := 0
	var missing []string
	for _, id := range slices.Sorted(maps.Keys(wf.Jobs)) {
		for i, s := range wf.Jobs[id].Steps {
			if !set(s.ContinueOnError) {
				continue
			}
			n++
			if !set(s.TimeoutMinutes) {
				missing = append(missing, fmt.Sprintf("%s step %d %q", id, i+1, s.Name))
			}
		}
	}
	return n, missing, nil
}

// workflowValueSet reports whether a workflow flag or count is set: true, a
// positive number, or an expression (${{ ... }}).
func workflowValueSet(v any) bool {
	switch v := v.(type) {
	case bool:
		return v
	case int:
		return v > 0
	case float64:
		return v > 0
	case string:
		return strings.HasPrefix(strings.TrimSpace(v), "${{")
	}
	return false
}

// Every job of test.yml has a timeout-minutes of its own, about 3 times its
// longest green run: without one a hung job holds its runner for GitHub's
// 6-hour limit, as a stuck test once held go-tests (TestAdvisoryStepsHaveATimeout
// covers the steps that may fail). testJobsWithoutTimeout names the jobs
// left out on purpose, and why. One that gets a timeout, or is gone, fails
// the test too, so the list does not go stale.
var testJobsWithoutTimeout = map[string]string{
	"python-integrations-tests": "it has had no green run to measure a timeout from",
}

func TestTestJobsHaveATimeout(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "test.yml"))
	if err != nil {
		t.Fatal(err)
	}
	jobs, missing, err := jobsWithoutTimeout(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) == 0 {
		t.Fatal("found no job in test.yml: the check reads nothing")
	}
	for _, id := range missing {
		if _, ok := testJobsWithoutTimeout[id]; !ok {
			t.Errorf("test.yml job %s has no timeout-minutes: a hang in it holds a runner for up to 6 hours. Give it about 3 times its longest green run", id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(testJobsWithoutTimeout)) {
		switch {
		case !jobs[id]:
			t.Errorf("test.yml has no job %s any more: take it off testJobsWithoutTimeout", id)
		case !slices.Contains(missing, id):
			t.Errorf("test.yml job %s has a timeout now: take it off testJobsWithoutTimeout (%s)", id, testJobsWithoutTimeout[id])
		}
	}
}

func positiveNumber(v any) bool {
	switch v := v.(type) {
	case int:
		return v > 0
	case float64:
		return v > 0
	}
	return false
}

// matrixTimeout is a timeout-minutes taken from the job's matrix.
var matrixTimeout = regexp.MustCompile(`^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$`)

// jobsWithoutTimeout lists a workflow's jobs and names, sorted, those with
// no positive timeout-minutes. A timeout taken from the matrix
// (${{ matrix.<key> }}) counts only when every include entry sets <key> to
// a positive number; any other expression counts as set.
func jobsWithoutTimeout(raw []byte) (map[string]bool, []string, error) {
	var wf struct {
		Jobs map[string]struct {
			TimeoutMinutes any `yaml:"timeout-minutes"`
			Strategy       struct {
				Matrix struct {
					Include []map[string]any `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		return nil, nil, err
	}
	jobs := map[string]bool{}
	var missing []string
	for _, id := range slices.Sorted(maps.Keys(wf.Jobs)) {
		jobs[id] = true
		job := wf.Jobs[id]
		s, isString := job.TimeoutMinutes.(string)
		ok := positiveNumber(job.TimeoutMinutes) || isString && workflowValueSet(s)
		if m := matrixTimeout.FindStringSubmatch(strings.TrimSpace(s)); isString && m != nil {
			legs := job.Strategy.Matrix.Include
			ok = len(legs) > 0
			for _, leg := range legs {
				ok = ok && positiveNumber(leg[m[1]])
			}
		}
		if !ok {
			missing = append(missing, id)
		}
	}
	return jobs, missing, nil
}

func TestJobsWithoutTimeout(t *testing.T) {
	for _, tc := range []struct {
		name    string
		jobs    string
		missing []string
	}{
		{name: "a timeout", jobs: "a:\n  timeout-minutes: 5\n"},
		{name: "no timeout", jobs: "a:\n  runs-on: x\n", missing: []string{"a"}},
		{name: "a zero timeout", jobs: "a:\n  timeout-minutes: 0\n", missing: []string{"a"}},
		{name: "a timeout from an input", jobs: "a:\n  timeout-minutes: ${{ inputs.minutes }}\n"},
		{name: "from the matrix, every leg sets it", jobs: "a:\n  timeout-minutes: ${{ matrix.timeout }}\n  strategy:\n    matrix:\n      include:\n        - {g: x, timeout: 20}\n        - {g: y, timeout: 45}\n"},
		{name: "from the matrix, a leg without it", jobs: "a:\n  timeout-minutes: ${{ matrix.timeout }}\n  strategy:\n    matrix:\n      include:\n        - {g: x, timeout: 20}\n        - {g: y}\n", missing: []string{"a"}},
		{name: "from the matrix, a leg with zero", jobs: "a:\n  timeout-minutes: ${{ matrix.timeout }}\n  strategy:\n    matrix:\n      include:\n        - {g: x, timeout: 0}\n", missing: []string{"a"}},
		{name: "from the matrix, a leg with true", jobs: "a:\n  timeout-minutes: ${{ matrix.timeout }}\n  strategy:\n    matrix:\n      include:\n        - {g: x, timeout: true}\n", missing: []string{"a"}},
		{name: "from a matrix with no include", jobs: "a:\n  timeout-minutes: ${{ matrix.timeout }}\n", missing: []string{"a"}},
		{name: "two jobs, sorted", jobs: "b:\n  runs-on: x\na:\n  runs-on: x\nc:\n  timeout-minutes: 3\n", missing: []string{"a", "b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jobs, missing, err := jobsWithoutTimeout([]byte("jobs:\n" + indentYAML(tc.jobs, "  ")))
			if err != nil {
				t.Fatal(err)
			}
			if len(jobs) == 0 || !slices.Equal(missing, tc.missing) {
				t.Fatalf("jobs %v, missing %v; want missing %v", jobs, missing, tc.missing)
			}
		})
	}
	if _, _, err := jobsWithoutTimeout([]byte("jobs: [")); err == nil {
		t.Fatal("bad YAML parsed")
	}
}

func TestAdvisoryStepsWithoutTimeout(t *testing.T) {
	for _, tc := range []struct {
		name    string
		steps   string
		n       int
		missing int
	}{
		{name: "advisory with a timeout", steps: "- name: a\n  continue-on-error: true\n  timeout-minutes: 5\n", n: 1},
		{name: "advisory with no timeout", steps: "- name: a\n  continue-on-error: true\n", n: 1, missing: 1},
		{name: "advisory with a zero timeout", steps: "- name: a\n  continue-on-error: true\n  timeout-minutes: 0\n", n: 1, missing: 1},
		{name: "advisory by expression, no timeout", steps: "- name: a\n  continue-on-error: ${{ matrix.experimental }}\n", n: 1, missing: 1},
		{name: "advisory, timeout by expression", steps: "- name: a\n  continue-on-error: true\n  timeout-minutes: ${{ inputs.minutes }}\n", n: 1},
		{name: "continue-on-error false", steps: "- name: a\n  continue-on-error: false\n"},
		{name: "a gating step with no timeout", steps: "- name: a\n  run: go test ./...\n"},
		{name: "two advisory, one without", steps: "- name: a\n  continue-on-error: true\n  timeout-minutes: 3\n- name: b\n  continue-on-error: true\n", n: 2, missing: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "jobs:\n  j:\n    steps:\n" + indentYAML(tc.steps, "      ")
			n, missing, err := advisoryStepsWithoutTimeout([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			if n != tc.n || len(missing) != tc.missing {
				t.Fatalf("advisory %d, missing %v; want %d and %d missing", n, missing, tc.n, tc.missing)
			}
		})
	}
	if _, _, err := advisoryStepsWithoutTimeout([]byte("jobs: [")); err == nil {
		t.Fatal("bad YAML parsed")
	}
}

// An "(advisory)" step reports what the unit tests cannot, such as a test
// that needs root. It comes after the unit-test step, and a step whose if
// has no status function runs only when every step before it passed. So a
// flaky unit test hid both advisory results twice on #2474. Each one starts
// its if with !cancelled(): it runs after a failed step too, but not on a
// cancelled run (always() would run it there, on a runner the run no longer
// wants). And it keeps continue-on-error, so its own failure does not fail
// the job.
func TestAdvisoryStepsRunAfterAFailure(t *testing.T) {
	dir := filepath.Join(repoRoot(t), ".github", "workflows")
	files, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows in %s: %v", dir, err)
	}
	advisory := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		if filepath.Base(f) == "test.yml" {
			want = requiredAdvisorySteps
		}
		n, problems, err := advisoryStepsHiddenByAFailure(raw, want...)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(f), err)
		}
		advisory += n
		for _, p := range problems {
			t.Errorf("%s: %s", filepath.Base(f), p)
		}
	}
	if advisory == 0 {
		t.Fatal(`found no step named "(advisory)": the check reads nothing (test.yml has two)`)
	}
}

// requiredAdvisorySteps are the advisory steps test.yml must keep. A step
// renamed so its name no longer ends in "(advisory)" would leave the check
// above, and could go back to an if that a failed step skips.
var requiredAdvisorySteps = []string{
	"Confined WASM worker as root (advisory)",
	"Docker DNS on a user-defined network, as root (advisory)",
}

// statusFunc is a status check function in a step's if. GitHub reads
// function names in any case, so ALWAYS() counts too.
var statusFunc = regexp.MustCompile(`(?i)\b(always|success|failure|cancelled)\(`)

// advisoryStepsHiddenByAFailure counts the steps of a workflow whose name
// ends in "(advisory)", and names each one that a failed step before it
// would skip, that a cancelled run would still start, or whose own failure
// would fail its job. Its if must be !cancelled() alone, or !cancelled() &&
// a test with no || and no other status function in it. Each name in want
// must be one of those steps.
func advisoryStepsHiddenByAFailure(raw []byte, want ...string) (int, []string, error) {
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Name            string `yaml:"name"`
				If              string `yaml:"if"`
				ContinueOnError any    `yaml:"continue-on-error"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		return 0, nil, err
	}
	var found, problems []string
	for _, id := range slices.Sorted(maps.Keys(wf.Jobs)) {
		for i, s := range wf.Jobs[id].Steps {
			if !strings.HasSuffix(strings.TrimSpace(s.Name), "(advisory)") {
				continue
			}
			found = append(found, strings.TrimSpace(s.Name))
			step := fmt.Sprintf("%s step %d %q", id, i+1, s.Name)
			cond := strings.Join(strings.Fields(s.If), "")
			if inner, ok := strings.CutPrefix(cond, "${{"); ok {
				cond = strings.TrimSuffix(inner, "}}")
			}
			rest, ok := strings.CutPrefix(cond, "!cancelled()")
			switch {
			case !ok || (rest != "" && !strings.HasPrefix(rest, "&&")):
				problems = append(problems, step+": its if does not start with !cancelled() &&, so a failed step before it skips it and hides its result: "+s.If)
			case strings.Contains(rest, "||") || statusFunc.MatchString(rest):
				problems = append(problems, step+": its if has || or another status function after !cancelled(), so it may run on a cancelled run or be skipped after a failure: "+s.If)
			}
			if !workflowValueSet(s.ContinueOnError) {
				problems = append(problems, step+": it has no continue-on-error, so its own failure fails the job")
			}
		}
	}
	for _, w := range want {
		if !slices.Contains(found, w) {
			problems = append(problems, fmt.Sprintf("no advisory step named %q: renamed, it leaves this check", w))
		}
	}
	return len(found), problems, nil
}

func TestAdvisoryStepsHiddenByAFailure(t *testing.T) {
	const keep = "  continue-on-error: true\n"
	for _, tc := range []struct {
		name     string
		steps    string
		want     []string
		n        int
		problems int
	}{
		{name: "!cancelled() and a group", steps: "- name: a (advisory)\n  if: ${{ !cancelled() && matrix.group == 'rest' }}\n" + keep, n: 1},
		{name: "!cancelled() alone, bare", steps: "- name: a (advisory)\n  if: '!cancelled()'\n" + keep, n: 1},
		{name: "spaces inside", steps: "- name: a (advisory)\n  if: ${{  ! cancelled( )  &&  matrix.group == 'rest' }}\n" + keep, n: 1},
		{name: "continue-on-error by expression", steps: "- name: a (advisory)\n  if: ${{ !cancelled() }}\n  continue-on-error: ${{ matrix.experimental }}\n", n: 1},
		{name: "only a group: a failure before it skips it", steps: "- name: a (advisory)\n  if: matrix.group == 'rest'\n" + keep, n: 1, problems: 1},
		{name: "no if", steps: "- name: a (advisory)\n" + keep, n: 1, problems: 1},
		{name: "always() runs on a cancelled run", steps: "- name: a (advisory)\n  if: ${{ always() && matrix.group == 'rest' }}\n" + keep, n: 1, problems: 1},
		{name: "always() after !cancelled()", steps: "- name: a (advisory)\n  if: ${{ !cancelled() && always() }}\n" + keep, n: 1, problems: 1},
		{name: "success() after !cancelled()", steps: "- name: a (advisory)\n  if: ${{ !cancelled() && success() }}\n" + keep, n: 1, problems: 1},
		{name: "ALWAYS() in capitals after !cancelled()", steps: "- name: a (advisory)\n  if: ${{ !cancelled() && ALWAYS() }}\n" + keep, n: 1, problems: 1},
		{name: "|| right after !cancelled()", steps: "- name: a (advisory)\n  if: ${{ !cancelled() || github.event_name == 'push' }}\n" + keep, n: 1, problems: 1},
		{name: "|| later", steps: "- name: a (advisory)\n  if: ${{ !cancelled() && matrix.group == 'rest' || github.event_name == 'push' }}\n" + keep, n: 1, problems: 1},
		{name: "!cancelled() negated", steps: "- name: a (advisory)\n  if: ${{ !(!cancelled()) }}\n" + keep, n: 1, problems: 1},
		{name: "!cancelled() inside a longer word", steps: "- name: a (advisory)\n  if: ${{ !cancelled()x }}\n" + keep, n: 1, problems: 1},
		{name: "no continue-on-error: a failure fails the job", steps: "- name: a (advisory)\n  if: ${{ !cancelled() }}\n", n: 1, problems: 1},
		{name: "continue-on-error false", steps: "- name: a (advisory)\n  if: ${{ !cancelled() }}\n  continue-on-error: false\n", n: 1, problems: 1},
		{name: "both wrong", steps: "- name: a (advisory)\n  if: matrix.group == 'rest'\n", n: 1, problems: 2},
		{name: "not named advisory", steps: "- name: Advisory notes\n  run: true\n- name: a\n  if: matrix.group == 'rest'\n"},
		{name: "two advisory, one hidden", steps: "- name: a (advisory)\n  if: ${{ !cancelled() }}\n" + keep + "- name: b (advisory)\n  if: matrix.group == 'rest'\n" + keep, n: 2, problems: 1},
		{name: "a required step is there", steps: "- name: a (advisory)\n  if: ${{ !cancelled() }}\n" + keep, want: []string{"a (advisory)"}, n: 1},
		{name: "a required step renamed away from (advisory), with the old if", steps: "- name: a\n  if: matrix.group == 'rest'\n" + keep, want: []string{"a (advisory)"}, problems: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "jobs:\n  j:\n    steps:\n" + indentYAML(tc.steps, "      ")
			n, problems, err := advisoryStepsHiddenByAFailure([]byte(raw), tc.want...)
			if err != nil {
				t.Fatal(err)
			}
			if n != tc.n || len(problems) != tc.problems {
				t.Fatalf("advisory %d, problems %q; want %d and %d problems", n, problems, tc.n, tc.problems)
			}
		})
	}
	if _, _, err := advisoryStepsHiddenByAFailure([]byte("jobs: [")); err == nil {
		t.Fatal("bad YAML parsed")
	}
}

func indentYAML(s, pre string) string {
	lines := strings.SplitAfter(s, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = pre + l
		}
	}
	return strings.Join(lines, "")
}
