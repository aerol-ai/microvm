package safety

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// goTestCommand is one `go test` line of a workflow step.
type goTestCommand struct {
	step     int
	line     string
	timeout  time.Duration // 0 when the line sets no -timeout
	packages []string      // the arguments that are not flags
}

// goTestCommands finds the `go test` lines of a step's run script, with
// any `\` line continuations joined.
func goTestCommands(t *testing.T, step int, run string) []goTestCommand {
	t.Helper()
	var cmds []goTestCommand
	for _, line := range strings.Split(strings.ReplaceAll(run, "\\\n", " "), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "go" || fields[1] != "test" {
			continue
		}
		c := goTestCommand{step: step, line: strings.TrimSpace(line)}
		for i := 2; i < len(fields); i++ {
			f := fields[i]
			switch {
			case f == "-timeout" && i+1 < len(fields):
				i++
				d, err := time.ParseDuration(fields[i])
				if err != nil {
					t.Fatalf("%q: -timeout %q: %v", c.line, fields[i], err)
				}
				c.timeout = d
			case strings.HasPrefix(f, "-timeout="):
				d, err := time.ParseDuration(strings.TrimPrefix(f, "-timeout="))
				if err != nil {
					t.Fatalf("%q: %v", c.line, err)
				}
				c.timeout = d
			case !strings.HasPrefix(f, "-"):
				c.packages = append(c.packages, f)
			}
		}
		cmds = append(cmds, c)
	}
	return cmds
}

// releaseTestJobSlack is the release test job's time outside its go test
// -timeouts: its other steps took under a minute in the v0.7.8 and v0.7.9
// releases (runs 48989702022 and 48997788485), and go test waits a minute
// past -timeout before it kills a test binary that hung.
const releaseTestJobSlack = 5 * time.Minute

// TestReleaseTestJobRunsSafetyOnItsOwn: the release's test job ran every
// package in one `go test ./...` with one -timeout. integration-tests/safety
// is by far the slowest package (733-936 s in the v0.7.8 and v0.7.9
// releases, against 566-585 s for internal/cluster, the next) and grows with
// every kit, so it gets a step and a -timeout of its own, as test.yml's
// installer-and-harness job gives it. Every other package keeps its
// coverage summary in the first step, and the job has a timeout-minutes
// above the go test -timeouts added up plus releaseTestJobSlack: the steps
// run one after another, so a test that hangs in the last one is reported
// by go test's own timeout (which prints the stuck goroutines) before the
// job is cut, and a hang no longer holds a runner for 6 hours.
func TestReleaseTestJobRunsSafetyOnItsOwn(t *testing.T) {
	var wf struct {
		Jobs map[string]struct {
			TimeoutMinutes any `yaml:"timeout-minutes"`
			Steps          []struct {
				Name  string `yaml:"name"`
				Shell string `yaml:"shell"`
				Run   string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github", "workflows", "release.yml")), &wf); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	job, ok := wf.Jobs["test"]
	if !ok {
		t.Fatal("release.yml has no test job")
	}
	var cmds []goTestCommand
	for i, s := range job.Steps {
		cmds = append(cmds, goTestCommands(t, i, s.Run)...)
	}
	if len(cmds) == 0 {
		t.Fatal("the release's test job runs no go test")
	}

	module := regexp.MustCompile(`(?m)^module (\S+)$`).FindStringSubmatch(readRepoFile(t, "go.mod"))
	if module == nil {
		t.Fatal("go.mod names no module")
	}
	safetyPath := module[1] + "/integration-tests/safety"
	isSafety := func(p string) bool {
		return strings.TrimSuffix(p, "/") == "./integration-tests/safety"
	}

	// The safety package: alone in its step, with its own -timeout.
	safety := slices.IndexFunc(cmds, func(c goTestCommand) bool { return slices.ContainsFunc(c.packages, isSafety) })
	if safety < 0 {
		t.Fatalf("no go test in the release's test job names ./integration-tests/safety/ on its own; it runs inside another package list:\n%v", cmds)
	}
	sc := cmds[safety]
	if len(sc.packages) != 1 {
		t.Errorf("%q runs other packages with the safety package; give it a step of its own", sc.line)
	}
	if sc.timeout < 30*time.Minute {
		t.Errorf("%q: -timeout %v; the safety package took up to 936 s in a release, so give it 30 minutes or more", sc.line, sc.timeout)
	}
	for _, c := range cmds {
		if c.step == sc.step && c.line != sc.line {
			t.Errorf("the safety package's step also runs %q; give it a step of its own", c.line)
		}
	}

	// Every other package: one coverage run that leaves safety out.
	cover := slices.IndexFunc(cmds, func(c goTestCommand) bool {
		return strings.Contains(c.line, "-coverprofile=coverage.out")
	})
	if cover < 0 {
		t.Fatal("no go test in the release's test job writes coverage.out")
	}
	cc := cmds[cover]
	if cc.step == sc.step {
		t.Errorf("the coverage run and the safety package share step %d", cc.step)
	}
	if cc.timeout == 0 {
		t.Errorf("%q sets no -timeout; go test's default 10 minutes is close to internal/cluster's 566-585 s", cc.line)
	}
	coverRun := job.Steps[cc.step].Run
	if slices.Contains(cc.packages, "./...") || slices.ContainsFunc(cc.packages, isSafety) {
		t.Errorf("%q runs the safety package too", cc.line)
	}
	list := "go list ./... | grep -vxF " + safetyPath
	if !strings.Contains(coverRun, list) {
		t.Errorf("the coverage step does not take its packages from %q, every package but the safety one:\n%s", list, coverRun)
	}
	if job.Steps[cc.step].Shell != "bash" {
		t.Errorf("the coverage step runs with shell %q; want bash, so a failed go list fails the step (-o pipefail)", job.Steps[cc.step].Shell)
	}
	summary := strings.Index(coverRun, "go tool cover -func=coverage.out | tail -n 1")
	if summary < strings.Index(coverRun, cc.line) {
		t.Errorf("the coverage step does not print the coverage total after its go test:\n%s", coverRun)
	}

	// The job's own limit.
	minutes, isInt := job.TimeoutMinutes.(int)
	if !isInt || minutes <= 0 {
		t.Fatalf("the release's test job has timeout-minutes %v; without one a hang holds the runner for 6 hours", job.TimeoutMinutes)
	}
	var sum time.Duration
	for _, c := range cmds {
		sum += c.timeout
	}
	if limit := time.Duration(minutes) * time.Minute; limit <= sum+releaseTestJobSlack {
		t.Errorf("the test job's timeout-minutes %d is not above its go test -timeouts added up (%v) plus %v for its other steps: a test that hangs in the last go test step would be cut by the job before go test reports it", minutes, sum, releaseTestJobSlack)
	}
}
