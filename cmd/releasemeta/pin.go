package main

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/aerol-ai/microvm/pkg/release"
)

// pinnedReleases is how many releases that change cluster state a managed
// cell's servers may run ahead of its pinned data plane
// (plans/managed-sandbox-plane.md, Phase 7 item 1; see upgradeFromMin).
const pinnedReleases = 2

// priorRelease is what the pin check needs from an earlier release's
// release.json.
type priorRelease struct {
	tag     string
	version release.Version
	fsmOps  int
}

// loadPriorReleases reads every file named release.json under dir: the
// earlier releases' own release.json, as release.yml downloads them from
// the GitHub releases (one folder per tag). Only the version and
// fsm_ops_version are read, so a release.json from before a later field
// still counts. A file that does not parse fails the check: a release the
// check cannot read could be the one that changed cluster state.
func loadPriorReleases(dir string) ([]priorRelease, error) {
	var out []priorRelease
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() != "release.json" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var m struct {
			Version       string `json:"version"`
			FSMOpsVersion int    `json:"fsm_ops_version"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		v, err := release.ParseVersion(m.Version)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, priorRelease{tag: m.Version, version: v, fsmOps: m.FSMOpsVersion})
		return nil
	})
	return out, err
}

// pinFloor returns the release pinnedReleases state-changing releases back
// from current: the oldest data plane current's servers must still run
// beside. A release changes cluster state when its fsm_ops_version is above
// the release before it (the rule upgradeFromMin's comment gives). Only
// releases before current count, and no prereleases: a cell pins a release.
// A release.json without fsm_ops_version (none before v0.7.0 shipped
// one) is left out, so the first release that has it is never counted as a
// change. Leaving a change out only moves the floor back, which is the
// safe side. When the releases read hold no more changes than the pin
// spans, every one of them is inside the pin, and the floor is the oldest.
// ok is false when no earlier release was read at all.
func pinFloor(current release.Version, currentFSMOps int, prior []priorRelease) (floor priorRelease, ok bool) {
	var known []priorRelease
	for _, p := range prior {
		if p.fsmOps > 0 && len(p.version.Prerelease) == 0 && p.version.Compare(current) < 0 {
			known = append(known, p)
		}
	}
	if len(known) == 0 {
		return priorRelease{}, false
	}
	known = append(known, priorRelease{tag: "this release", version: current, fsmOps: currentFSMOps})
	slices.SortFunc(known, func(a, b priorRelease) int { return a.version.Compare(b.version) })
	var changed []priorRelease
	for i := 1; i < len(known); i++ {
		if known[i].fsmOps > known[i-1].fsmOps {
			changed = append(changed, known[i])
		}
	}
	// With the last pinnedReleases changes ahead of it, a data plane on the
	// change before them is still inside the pin.
	if len(changed) <= pinnedReleases {
		return known[0], true
	}
	return changed[len(changed)-1-pinnedReleases], true
}

// checkPinFloor fails when upgradeFrom is above the release two
// state-changing releases back (#2036): the leader would refuse
// (version_skew) the servers-only upgrade of a managed cell whose data
// plane is still inside its pin. breaksPin lets such a release go out on
// purpose; it is set in policy.go only with the owner's sign-off, and the
// release notes then say which pinned cells must move their data plane
// first. It also fails, rather than pass unchecked, when -prior-releases
// holds no earlier stable release: that is a download that went wrong.
func checkPinFloor(version, upgradeFrom string, fsmOps int, priorDir string, breaksPin bool, stderr io.Writer) error {
	current, err := release.ParseVersion(version)
	if err != nil {
		return err
	}
	from, err := release.ParseVersion(upgradeFrom)
	if err != nil {
		return fmt.Errorf("upgrade_from_min: %w", err)
	}
	prior, err := loadPriorReleases(priorDir)
	if err != nil {
		return fmt.Errorf("-prior-releases: %w", err)
	}
	floor, ok := pinFloor(current, fsmOps, prior)
	switch {
	case !ok:
		err = fmt.Errorf("-prior-releases %s holds no earlier stable release with an fsm_ops_version (%d release.json files read), "+
			"so the release %d state-changing releases back is not known", priorDir, len(prior), pinnedReleases)
	case from.Compare(floor.version) > 0:
		err = fmt.Errorf("upgrade_from_min %s is above %s, the oldest release a pinned data plane may run (up to %d state-changing releases back): "+
			"the leader would refuse the servers-only upgrade of a managed cell whose data plane is pinned at %s, inside its pin (version_skew). "+
			"Lower upgrade_from_min to %s or below, or, with the owner's sign-off, set upgradeFromMinBreaksPin in cmd/releasemeta/policy.go and say so in the release notes",
			upgradeFrom, floor.tag, pinnedReleases, floor.tag, floor.tag)
	default:
		if breaksPin {
			fmt.Fprintf(stderr, "releasemeta: upgradeFromMinBreaksPin is set, but upgrade_from_min %s keeps the pin (at or below %s); unset it\n", upgradeFrom, floor.tag)
		}
		return nil
	}
	if !breaksPin {
		return err
	}
	fmt.Fprintf(stderr, "releasemeta: WARNING: upgradeFromMinBreaksPin is set, so this release goes out anyway: %v\n", err)
	return nil
}
