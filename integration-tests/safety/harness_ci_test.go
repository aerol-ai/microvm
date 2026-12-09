package safety

import (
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
	Run  string         `yaml:"run"`
	Env  map[string]any `yaml:"env"`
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

// harnessGoTest reads one step: whether a go test command in run runs the
// harness package, and, if one does, what would make it run less than all
// of its tests: a narrowing flag, or GOFLAGS (which can carry one) set in
// any of envs (the workflow's, the job's and the step's) or on the command.
func harnessGoTest(run string, envs ...map[string]any) (runs bool, problems []string) {
	for _, c := range shellCommands(run) {
		// Leading NAME=value words set env for the command.
		i := 0
		var assigns []string
		for ; i < len(c) && !strings.HasPrefix(c[i], "-") && strings.Contains(c[i], "="); i++ {
			assigns = append(assigns, c[i])
		}
		args := c[i:]
		if len(args) < 2 || args[0] != "go" || args[1] != "test" || !slices.ContainsFunc(args[2:], harnessPkg) {
			continue
		}
		runs = true
		for _, a := range args[2:] {
			if narrowingFlag(a) {
				problems = append(problems, "the harness runs with "+a+": "+strings.Join(c, " "))
			}
		}
		for _, a := range assigns {
			if strings.HasPrefix(a, "GOFLAGS=") {
				problems = append(problems, "GOFLAGS is set on the command: "+strings.Join(c, " "))
			}
		}
	}
	if runs {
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

// splitAsGoTest is the go test a go-test-split.sh step runs for one matrix
// entry: the script passes its own flags to go test, and PACKAGES is the
// entry's packages.
func splitAsGoTest(run, packages string) string {
	run = strings.ReplaceAll(run, "scripts/go-test-split.sh", "go test")
	return strings.ReplaceAll(run, " -- $PACKAGES", " "+packages)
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
			if skip, _ := inc["skip"].(string); slices.ContainsFunc(strings.Fields(skip), harnessPkg) {
				t.Errorf("%s (%v) lists the harness in packages and in skip", name, inc["group"])
			}
			split := false
			for _, s := range job.Steps {
				if !strings.Contains(s.Run, "go-test-split.sh") {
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
