package safety

import (
	"strings"
	"testing"
)

// releaseJSONStep is the release job's step that writes release.json. The
// test job runs cmd/releasemeta too, for the pin check below, so the guards
// that look for the generator find it by this line.
const releaseJSONStep = `run: go run ./cmd/releasemeta -version "$VERSION" -install-script`

// The release checks upgrade_from_min against the earlier releases before
// anything is built (#2036): cmd/releasemeta -prior-releases, fed with the
// release.json of every earlier stable release, fails when the floor is
// above the release two state-changing releases back. It runs in the test
// job, ahead of the Go tests, with a token that can read the releases, and
// a release that has a release.json and fails to download fails the step.
func TestReleaseChecksTheUpgradeFloorKeepsThePin(t *testing.T) {
	jobs, _ := readSigJobs(t)
	test, ok := jobs["test"]
	if !ok {
		t.Fatal("release.yml has no test job")
	}
	check := stepAt(test.Steps, func(s sigStep) bool { return strings.Contains(s.Run, "-prior-releases") })
	if check < 0 {
		t.Fatal("the test job never runs cmd/releasemeta -prior-releases: nothing checks upgrade_from_min against a pinned data plane")
	}
	goTests := stepAt(test.Steps, func(s sigStep) bool { return s.Name == "Run Go tests" })
	setupGo := stepAt(test.Steps, func(s sigStep) bool { return strings.HasPrefix(s.Uses, "actions/setup-go@") })
	if goTests < 0 || setupGo < 0 || check < setupGo || check > goTests {
		t.Errorf("the pin check is step %d; want it after Go is set up (%d) and before the Go tests (%d)", check, setupGo, goTests)
	}
	s := test.Steps[check]
	if s.Env["GH_TOKEN"] == "" {
		t.Error("the pin check has no GH_TOKEN, so gh cannot list the releases")
	}
	for _, want := range []string{
		`go run ./cmd/releasemeta -version "$VERSION" -prior-releases prior-releases`,
		"--exclude-drafts --exclude-pre-releases",
		`grep -vxF "$VERSION"`,
		`--pattern release.json --dir "prior-releases/$tag"`,
		// Not `gh release view ... | grep`: under pipefail a failed read
		// would read as "no release.json" and skip the tag.
		`assets="$(gh release view "$tag"`,
	} {
		if !strings.Contains(s.Run, want) {
			t.Errorf("the pin check's script lacks %q:\n%s", want, s.Run)
		}
	}
	if strings.Contains(s.Run, "upgrade-from-min-breaks-pin") {
		t.Error("release.yml passes -upgrade-from-min-breaks-pin: the override belongs in cmd/releasemeta/policy.go, where the release PR shows it")
	}
}
