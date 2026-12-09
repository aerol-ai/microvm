package safety

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The live suite's harness (integration-tests/suite/harness) is a package
// of its own, behind no build tag, with offline tests: the soak samples'
// parsers, the SSH and unit waits. go-tests runs ./cmd, ./internal, ./pkg
// and ./images only, so for a long time only release.yml's go test ./...
// ran them, after a merge. The installer-and-harness job runs them on
// pull requests: all of them (no -run), and on a change to the harness
// alone (its installer_harness filter).
func TestSuiteHarnessTestsRunOnPullRequests(t *testing.T) {
	var wf workflowFile
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github", "workflows", "test.yml")), &wf); err != nil {
		t.Fatalf("parse test.yml: %v", err)
	}
	job, ok := wf.Jobs["installer-and-harness"]
	if !ok {
		t.Fatal("test.yml has no installer-and-harness job")
	}
	ran := false
	for _, s := range job.Steps {
		for _, line := range strings.Split(s.Run, "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != "go" || f[1] != "test" {
				continue
			}
			for _, a := range f[2:] {
				if strings.TrimSuffix(a, "/") == "./integration-tests/suite/harness" {
					ran = true
					if strings.Contains(line, "-run") || strings.Contains(line, "-tags") {
						t.Errorf("step %q runs the harness tests with a filter or a build tag: %s", s.Name, line)
					}
				}
			}
		}
	}
	if !ran {
		t.Error("no go test line in test.yml's installer-and-harness job runs ./integration-tests/suite/harness/")
	}
	matched := false
	for _, p := range installerHarnessFilter(t) {
		if pathFilterMatch(p, "integration-tests/suite/harness/bank_vitals.go") {
			matched = true
		}
	}
	if !matched {
		t.Error("test.yml's installer_harness filter does not match integration-tests/suite/harness/: a change there alone would not run its tests")
	}
}
