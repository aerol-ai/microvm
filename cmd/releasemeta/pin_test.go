package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/release"
)

// publishedFSMOps is each published release's fsm_ops_version, as its
// release.json on the GitHub release says (read 2026-12-28). v0.6.x and
// older ship no release.json.
var publishedFSMOps = map[string]int{
	"v0.7.0": 15, "v0.7.1": 15, "v0.7.2": 16, "v0.7.3": 16, "v0.7.4": 21,
	"v0.7.5": 21, "v0.7.6": 21, "v0.7.7": 22, "v0.7.8": 27, "v0.7.9": 27,
	"v0.7.10": 29, "v0.7.11": 29, "v0.7.12": 29, "v0.7.13": 29, "v0.7.14": 29,
}

// priorReleasesDir lays releases out as release.yml downloads them: one
// folder per tag, each with that release's release.json. A negative
// fsm_ops_version writes a release.json without the field.
func priorReleasesDir(t *testing.T, fsmOps map[string]int) string {
	t.Helper()
	dir := t.TempDir()
	for tag, fsm := range fsmOps {
		sub := filepath.Join(dir, tag)
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"version":%q,"upgrade_from_min":"v0.6.11","fsm_ops_version":%d}`, tag, fsm)
		if fsm < 0 {
			body = fmt.Sprintf(`{"version":%q,"upgrade_from_min":"v0.6.11"}`, tag)
		}
		writeFile(t, sub, "release.json", body)
	}
	return dir
}

func with(base map[string]int, extra map[string]int) map[string]int {
	out := map[string]int{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func upTo(last string) map[string]int {
	out := map[string]int{}
	for tag, fsm := range publishedFSMOps {
		if c, _ := release.CompareVersions(tag, last); c <= 0 {
			out[tag] = fsm
		}
	}
	return out
}

// The check against the published releases (#2036). A data plane pinned at
// the release two state-changing releases back must still be one the
// servers run beside. v0.7.9 raised upgrade_from_min to v0.7.8 (the
// Firecracker v1.18 move): with this check that release, and v0.7.10 to
// v0.7.14 after it, would have needed the owner's sign-off. The next
// release (fsm_ops_version 52 on this tree) keeps v0.7.8 inside the pin.
func TestCheckPinFloor(t *testing.T) {
	for _, tc := range []struct {
		name, version, floor string
		fsmOps               int
		prior                map[string]int
		breaksPin            bool
		wantErr, wantWarn    string
	}{
		{name: "the next release, which changes cluster state", version: "v0.8.0", floor: "v0.7.8", fsmOps: 52, prior: publishedFSMOps},
		{name: "the next release, its floor raised past the pin", version: "v0.8.0", floor: "v0.7.10", fsmOps: 52, prior: publishedFSMOps,
			wantErr: "upgrade_from_min v0.7.10 is above v0.7.8, the oldest release a pinned data plane may run"},
		{name: "a patch that changes nothing keeps the floor where it was", version: "v0.7.15", floor: "v0.7.7", fsmOps: 29, prior: publishedFSMOps},
		{name: "a patch that changes nothing, floor v0.7.8", version: "v0.7.15", floor: "v0.7.8", fsmOps: 29, prior: publishedFSMOps,
			wantErr: "above v0.7.7"},
		{name: "v0.7.9 as released", version: "v0.7.9", floor: "v0.7.8", fsmOps: 27, prior: upTo("v0.7.8"),
			wantErr: "upgrade_from_min v0.7.8 is above v0.7.4"},
		{name: "v0.7.10 as released", version: "v0.7.10", floor: "v0.7.8", fsmOps: 29, prior: upTo("v0.7.9"),
			wantErr: "upgrade_from_min v0.7.8 is above v0.7.7"},
		{name: "v0.7.9 with the owner's sign-off", version: "v0.7.9", floor: "v0.7.8", fsmOps: 27, prior: upTo("v0.7.8"), breaksPin: true,
			wantWarn: "WARNING: upgradeFromMinBreaksPin is set, so this release goes out anyway: upgrade_from_min v0.7.8 is above v0.7.4"},
		{name: "a sign-off left set on a release that keeps the pin", version: "v0.8.0", floor: "v0.7.8", fsmOps: 52, prior: publishedFSMOps, breaksPin: true,
			wantWarn: "upgradeFromMinBreaksPin is set, but upgrade_from_min v0.7.8 keeps the pin (at or below v0.7.8); unset it"},
		// Releases after this one (a patch on an older line) and
		// prereleases are no data plane this release's servers run beside.
		{name: "newer releases and prereleases do not count", version: "v0.8.0", floor: "v0.7.8", fsmOps: 52,
			prior: with(publishedFSMOps, map[string]int{"v0.7.13-rc.1": 40, "v0.8.1": 60, "v0.9.0": 70})},
		// A release.json without the field reads as before v0.7.0: the
		// release after it is not counted as a change, which moves the
		// floor back (the safe side).
		{name: "a release.json without fsm_ops_version", version: "v0.7.5", floor: "v0.7.0", fsmOps: 21,
			prior: with(upTo("v0.7.4"), map[string]int{"v0.6.13": -1})},
		{name: "a release.json without fsm_ops_version, floor past the pin", version: "v0.7.5", floor: "v0.7.2", fsmOps: 21,
			prior: with(upTo("v0.7.4"), map[string]int{"v0.6.13": -1}), wantErr: "upgrade_from_min v0.7.2 is above v0.7.0"},
		{name: "no earlier releases: a download that went wrong", version: "v0.8.0", floor: "v0.7.8", fsmOps: 52, prior: map[string]int{},
			wantErr: "holds no earlier stable release with an fsm_ops_version (0 release.json files read)"},
		{name: "a bad version", version: "dev", floor: "v0.7.8", fsmOps: 52, prior: publishedFSMOps, wantErr: `version "dev" does not start with v`},
		{name: "a bad floor", version: "v0.8.0", floor: "0.7.8", fsmOps: 52, prior: publishedFSMOps, wantErr: "upgrade_from_min: version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			err := checkPinFloor(tc.version, tc.floor, tc.fsmOps, priorReleasesDir(t, tc.prior), tc.breaksPin, &stderr)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("checkPinFloor: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("checkPinFloor = %v, want an error with %q", err, tc.wantErr)
			}
			if !strings.Contains(stderr.String(), tc.wantWarn) || (tc.wantWarn == "" && stderr.Len() != 0) {
				t.Fatalf("stderr = %q, want %q", stderr.String(), tc.wantWarn)
			}
		})
	}
}

// A release.json the check cannot read fails it: that release could be the
// one that changed cluster state.
func TestCheckPinFloorUnreadableRelease(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":       "{",
		"no version":     `{"fsm_ops_version":3}`,
		"a version tag?": `{"version":"latest","fsm_ops_version":3}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := priorReleasesDir(t, publishedFSMOps)
			writeFile(t, filepath.Join(dir, "v0.7.14"), "release.json", body)
			if err := checkPinFloor("v0.8.0", "v0.7.8", 52, dir, false, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "-prior-releases") {
				t.Fatalf("checkPinFloor = %v, want a -prior-releases error", err)
			}
		})
	}
	if err := checkPinFloor("v0.8.0", "v0.7.8", 52, filepath.Join(t.TempDir(), "missing"), false, &bytes.Buffer{}); err == nil {
		t.Fatal("a missing -prior-releases folder passed")
	}
}

// release.yml's test job runs releasemeta with -prior-releases before the
// build: the check fails the run, and passes on to write release.json.
func TestRunChecksThePinWithPriorReleases(t *testing.T) {
	dir := t.TempDir()
	script := writeFile(t, dir, "install.sh", "x")
	cluster := filepath.Join(dir, "cluster")
	if err := os.Mkdir(cluster, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, cluster, "fsm.go", "package cluster\n\nconst fsmOpsVersion = 52\n")
	prior := priorReleasesDir(t, publishedFSMOps)
	base := []string{"-version", "v0.8.0", "-install-script", script, "-cluster-dir", cluster, "-prior-releases", prior}
	for _, tc := range []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{name: "keeps the pin", args: []string{"-upgrade-from-min", "v0.7.8"}},
		{name: "breaks the pin", args: []string{"-upgrade-from-min", "v0.7.9"}, wantCode: 1, wantErr: "upgrade_from_min v0.7.9 is above v0.7.8"},
		{name: "breaks the pin with the override", args: []string{"-upgrade-from-min", "v0.7.9", "-upgrade-from-min-breaks-pin"}, wantErr: "WARNING"},
		{name: "no fsmOpsVersion to read", args: []string{"-cluster-dir", dir}, wantCode: 1, wantErr: "fsmOpsVersion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(append(append([]string{}, base...), tc.args...), envOf(nil), &stdout, &stderr); code != tc.wantCode {
				t.Fatalf("run = %d, want %d (stderr %s)", code, tc.wantCode, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want %q", stderr.String(), tc.wantErr)
			}
			if tc.wantCode == 0 && !strings.Contains(stdout.String(), `"upgrade_from_min"`) {
				t.Fatalf("stdout = %q, want release.json", stdout.String())
			}
		})
	}
}

// This tree's own floor keeps the pin over the published releases, as
// release.yml will check it. When a release changes upgradeFromMin or the
// FSM ops version, this is where a broken pin shows first.
func TestThisTreeKeepsThePin(t *testing.T) {
	fsmOps, err := readIntConst(filepath.Join("..", "..", "internal", "cluster"), "fsmOpsVersion")
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if err := checkPinFloor("v0.8.0", upgradeFromMin, fsmOps, priorReleasesDir(t, publishedFSMOps), upgradeFromMinBreaksPin, &stderr); err != nil {
		t.Fatalf("this tree as v0.8.0: %v", err)
	}
}
