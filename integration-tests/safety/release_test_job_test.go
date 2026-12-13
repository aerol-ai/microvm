package safety

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// goTestCommand is one `go test` line of a workflow step.
type goTestCommand struct {
	job      string
	step     int
	line     string
	timeout  time.Duration // 0 when the line sets no -timeout
	packages []string      // the arguments that are not flags
}

// goTestCommands finds the `go test` lines of a step's run script, with
// any `\` line continuations joined.
func goTestCommands(t *testing.T, job string, step int, run string) []goTestCommand {
	t.Helper()
	var cmds []goTestCommand
	for _, line := range strings.Split(strings.ReplaceAll(run, "\\\n", " "), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "go" || fields[1] != "test" {
			continue
		}
		c := goTestCommand{job: job, step: step, line: strings.TrimSpace(line)}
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

// releaseJob is a release.yml job with the fields the test-job checks read.
type releaseJob struct {
	Needs           any    `yaml:"needs"`
	If              string `yaml:"if"`
	ContinueOnError any    `yaml:"continue-on-error"`
	TimeoutMinutes  any    `yaml:"timeout-minutes"`
	Steps           []struct {
		Name            string `yaml:"name"`
		If              string `yaml:"if"`
		Shell           string `yaml:"shell"`
		Run             string `yaml:"run"`
		ContinueOnError any    `yaml:"continue-on-error"`
	} `yaml:"steps"`
}

func readReleaseJobs(t *testing.T) map[string]releaseJob {
	t.Helper()
	var wf struct {
		Jobs map[string]releaseJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github", "workflows", "release.yml")), &wf); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	if len(wf.Jobs) == 0 {
		t.Fatal("release.yml has no jobs: the checks read nothing")
	}
	return wf.Jobs
}

// releaseGoTests is where release.yml runs its Go tests: the coverage run
// of every package but the safety one, and the safety package's run.
type releaseGoTests struct {
	all            []goTestCommand
	cover, safety  goTestCommand
	safetyPackage  string // the safety package's import path
	isSafetyFolder func(string) bool
}

func findReleaseGoTests(t *testing.T, jobs map[string]releaseJob) releaseGoTests {
	t.Helper()
	var r releaseGoTests
	for _, id := range slices.Sorted(maps.Keys(jobs)) {
		for i, s := range jobs[id].Steps {
			r.all = append(r.all, goTestCommands(t, id, i, s.Run)...)
		}
	}
	if len(r.all) == 0 {
		t.Fatal("release.yml runs no go test")
	}
	module := regexp.MustCompile(`(?m)^module (\S+)$`).FindStringSubmatch(readRepoFile(t, "go.mod"))
	if module == nil {
		t.Fatal("go.mod names no module")
	}
	r.safetyPackage = module[1] + "/integration-tests/safety"
	r.isSafetyFolder = func(p string) bool {
		return strings.TrimSuffix(p, "/") == "./integration-tests/safety"
	}
	safety := slices.IndexFunc(r.all, func(c goTestCommand) bool { return slices.ContainsFunc(c.packages, r.isSafetyFolder) })
	if safety < 0 {
		t.Fatalf("no go test in release.yml names ./integration-tests/safety/ on its own; it runs inside another package list:\n%v", r.all)
	}
	cover := slices.IndexFunc(r.all, func(c goTestCommand) bool {
		return strings.Contains(c.line, "-coverprofile=coverage.out")
	})
	if cover < 0 {
		t.Fatal("no go test in release.yml writes coverage.out")
	}
	r.safety, r.cover = r.all[safety], r.all[cover]
	return r
}

// releaseTestJobSlack is a release test job's time outside its go test
// -timeouts: its other steps took under a minute in the v0.7.8 and v0.7.9
// releases (runs 48989702022 and 48997788485), and go test waits a minute
// past -timeout before it kills a test binary that hung.
const releaseTestJobSlack = 5 * time.Minute

// TestReleaseRunsSafetyInAJobOfItsOwn: the release's test job ran every
// package in one `go test ./...` with one -timeout. integration-tests/safety
// is by far the slowest package (733-936 s in the v0.7.8 and v0.7.9
// releases, against 566-585 s for internal/cluster, the next) and grows with
// every kit, so it gets a -timeout of its own, as test.yml's
// installer-and-harness job gives it. Run as a second step of the test job,
// it made that job longer by the whole safety run (13-16 minutes on its own
// in test.yml), so it runs in a job of its own, at the same time as the
// coverage run of every other package.
// TestReleasePublishesOnlyAfterBothTestJobs checks that nothing is published
// unless both pass. Each job has a timeout-minutes above its go test
// -timeouts added up plus releaseTestJobSlack, so a test that hangs is
// reported by go test's own timeout (which prints the stuck goroutines)
// before the job is cut, and a hang never holds a runner for 6 hours.
func TestReleaseRunsSafetyInAJobOfItsOwn(t *testing.T) {
	jobs := readReleaseJobs(t)
	r := findReleaseGoTests(t, jobs)

	// The safety package: alone in its job, with its own -timeout.
	sc := r.safety
	if len(sc.packages) != 1 {
		t.Errorf("%q runs other packages with the safety package; give it a job of its own", sc.line)
	}
	if sc.timeout < 30*time.Minute {
		t.Errorf("%q: -timeout %v; the safety package took up to 936 s in a release, so give it 30 minutes or more", sc.line, sc.timeout)
	}
	for _, c := range r.all {
		if c.job == sc.job && c.line != sc.line {
			t.Errorf("the safety package's job %s also runs %q; give the safety package a job of its own, so the two run at the same time", sc.job, c.line)
		}
	}

	// Every other package: one coverage run that leaves safety out, in
	// another job.
	cc := r.cover
	if cc.job == sc.job {
		t.Errorf("the coverage run and the safety package share job %s; they run one after the other there", cc.job)
	}
	if cc.timeout == 0 {
		t.Errorf("%q sets no -timeout; go test's default 10 minutes is close to internal/cluster's 566-585 s", cc.line)
	}
	coverStep := jobs[cc.job].Steps[cc.step]
	if slices.Contains(cc.packages, "./...") || slices.ContainsFunc(cc.packages, r.isSafetyFolder) {
		t.Errorf("%q runs the safety package too", cc.line)
	}
	list := "go list ./... | grep -vxF " + r.safetyPackage
	if !strings.Contains(coverStep.Run, list) {
		t.Errorf("the coverage step does not take its packages from %q, every package but the safety one:\n%s", list, coverStep.Run)
	}
	if coverStep.Shell != "bash" {
		t.Errorf("the coverage step runs with shell %q; want bash, so a failed go list fails the step (-o pipefail)", coverStep.Shell)
	}
	summary := strings.Index(coverStep.Run, "go tool cover -func=coverage.out | tail -n 1")
	if summary < strings.Index(coverStep.Run, cc.line) {
		t.Errorf("the coverage step does not print the coverage total after its go test:\n%s", coverStep.Run)
	}

	// Each job's own limit.
	for _, id := range []string{cc.job, sc.job} {
		minutes, isInt := jobs[id].TimeoutMinutes.(int)
		if !isInt || minutes <= 0 {
			t.Errorf("release.yml job %s has timeout-minutes %v; without one a hang holds the runner for 6 hours", id, jobs[id].TimeoutMinutes)
			continue
		}
		var sum time.Duration
		for _, c := range r.all {
			if c.job == id {
				sum += c.timeout
			}
		}
		if limit := time.Duration(minutes) * time.Minute; limit <= sum+releaseTestJobSlack {
			t.Errorf("release.yml job %s has timeout-minutes %d, not above its go test -timeouts added up (%v) plus %v for its other steps: a test that hangs in its last go test would be cut by the job before go test reports it", id, minutes, sum, releaseTestJobSlack)
		}
	}
}

// releaseJobsBeforeTests are the release.yml jobs, besides the two test
// jobs, that may run before the tests pass, and why. Every other job must
// wait for both test jobs. A job that leaves this list, or is gone, fails
// the test too, so the list does not go stale.
var releaseJobsBeforeTests = map[string]string{
	"hold-latest":  "it only points latest back at the previous stable release, so a release with no files yet is never latest",
	"guest-kernel": "it builds and checks the Nitro guest and hands it over as artifacts, with contents: read; the release job waits for it",
}

// statusFunction is a status check in an if: expression. An if: with none
// gets success() && added in front, so the job is skipped when a job it
// needs failed. An if: with one does not, so even success() can let the job
// run then: `success() || x` runs it whenever x holds.
var statusFunction = regexp.MustCompile(`\b(success|always|failure|cancelled)\s*\(`)

// TestReleasePublishesOnlyAfterBothTestJobs: the release's Go tests run in
// two jobs at the same time (TestReleaseRunsSafetyInAJobOfItsOwn). A job
// that waited for only one of them could build, push an image or publish
// the release while the other one still runs, or after it failed. So every
// job but the two test jobs and releaseJobsBeforeTests needs both, directly
// or through a job it needs. No such job has a status function in its if:
// (success(), always(), failure(), cancelled()), which can run it when a
// test job failed. No test job or step has continue-on-error, which would
// let a failed test pass its job. And no go test step has an if: (it could
// skip the tests) or a | on its go test line (|| true, or a pipe without
// pipefail, would hide a failed test).
func TestReleasePublishesOnlyAfterBothTestJobs(t *testing.T) {
	jobs := readReleaseJobs(t)
	r := findReleaseGoTests(t, jobs)
	testJobs := []string{r.cover.job, r.safety.job}

	for _, id := range slices.Sorted(maps.Keys(releaseJobsBeforeTests)) {
		if _, ok := jobs[id]; !ok {
			t.Errorf("release.yml has no job %s any more: take it off releaseJobsBeforeTests", id)
		}
		if slices.Contains(testJobs, id) {
			t.Errorf("release.yml job %s runs Go tests now: take it off releaseJobsBeforeTests", id)
		}
	}

	// waitsFor is every job id a job waits for, directly or not.
	waitsFor := func(id string) map[string]bool {
		seen := map[string]bool{}
		todo := needsList(jobs[id].Needs)
		for len(todo) > 0 {
			n := todo[0]
			todo = todo[1:]
			if seen[n] {
				continue
			}
			seen[n] = true
			todo = append(todo, needsList(jobs[n].Needs)...)
		}
		return seen
	}
	gated := 0
	for _, id := range slices.Sorted(maps.Keys(jobs)) {
		if slices.Contains(testJobs, id) {
			continue
		}
		if _, ok := releaseJobsBeforeTests[id]; ok {
			continue
		}
		gated++
		w := waitsFor(id)
		for _, tj := range testJobs {
			if !w[tj] {
				t.Errorf("release.yml job %s can run before job %s passes, or after it failed: make it, or a job it needs, need %s", id, tj, tj)
			}
		}
		if statusFunction.MatchString(jobs[id].If) {
			t.Errorf("release.yml job %s has if: %q; a status function there can run it when a test job failed: leave it out, and GitHub adds success() &&", id, jobs[id].If)
		}
	}
	if gated == 0 {
		t.Fatal("found no job that waits for the tests: the check reads nothing")
	}
	for _, tj := range testJobs {
		if v := jobs[tj].ContinueOnError; v != nil && v != false {
			t.Errorf("release.yml test job %s has continue-on-error %v: a failed test would not stop the release", tj, v)
		}
		for _, s := range jobs[tj].Steps {
			if v := s.ContinueOnError; v != nil && v != false {
				t.Errorf("release.yml test job %s, step %q, has continue-on-error %v: a failed test would not stop the release", tj, s.Name, v)
			}
		}
	}
	for _, c := range r.all {
		s := jobs[c.job].Steps[c.step]
		if s.If != "" {
			t.Errorf("release.yml job %s, step %q, runs %q under if: %q; the step could be skipped and the release go on with its tests not run", c.job, s.Name, c.line, s.If)
		}
		if strings.Contains(c.line, "|") {
			t.Errorf("release.yml job %s, step %q: %q has a |; || or a pipe can hide a failed test from the step", c.job, s.Name, c.line)
		}
	}
}
