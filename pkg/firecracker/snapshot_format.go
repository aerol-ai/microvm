package firecracker

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// SnapshotFormat is the data format version of a Firecracker snapshot's
// state file, as Firecracker prints it: "v12.0.0". A binary writes one
// format (`firecracker --snapshot-version`) and loads only the formats its
// rule allows (CanLoad), so a VM saved by one Firecracker may not load
// under another (plans/firecracker-v1.18-kvm.md §3.1 fact 1).
type SnapshotFormat string

// SnapshotFormatUnknown: the format was not recorded (a save from before
// AerolVM recorded it) or the binary could not be asked.
const SnapshotFormatUnknown SnapshotFormat = ""

// SnapshotFormatUnreadable is what a template records when the node's
// binary could not read its snapshot to name the format: `--describe-snapshot`
// exited with an error on a file it opened, as a binary does for a format
// it cannot load (plans/firecracker-v1.18-kvm.md §3.1 fact 2). It is not a
// format: no binary CanLoad it, so the template is booted, not loaded, and
// saved again.
const SnapshotFormatUnreadable SnapshotFormat = "unreadable"

// snapshotFormatRE finds a format in Firecracker's answer line. It is loose
// on purpose (any "v1.2.3" in the line), as the driver's version match is:
// Firecracker prints "v12.0.0" on a line of its own.
var snapshotFormatRE = regexp.MustCompile(`\bv?(\d+)\.(\d+)\.(\d+)\b`)

// ParseSnapshotFormat reads a format from what `firecracker
// --snapshot-version` or `--describe-snapshot` printed, and returns it as
// "vMAJOR.MINOR.PATCH", so two formats compare as strings. Only the first
// line counts: that is the answer, and anything after it (a log line, say)
// is not. false when that line names none.
func ParseSnapshotFormat(out string) (SnapshotFormat, bool) {
	line, _, _ := strings.Cut(out, "\n")
	major, minor, patch, ok := formatParts(line)
	if !ok {
		return SnapshotFormatUnknown, false
	}
	return SnapshotFormat(fmt.Sprintf("v%d.%d.%d", major, minor, patch)), true
}

// CanLoad is Firecracker's own load rule (src/vmm/src/snapshot/mod.rs): a
// binary whose format is f loads a snapshot of the same major version whose
// minor version is not newer than f's. The patch version does not count.
// An unknown format on either side cannot be judged, so it is false: the
// caller asks the binary instead, or refuses.
func (f SnapshotFormat) CanLoad(snapshot SnapshotFormat) bool {
	if f == SnapshotFormatUnknown || snapshot == SnapshotFormatUnknown {
		return false
	}
	if f == snapshot {
		return true
	}
	binMajor, binMinor, ok := f.recorded()
	if !ok {
		return false
	}
	snapMajor, snapMinor, ok := snapshot.recorded()
	if !ok {
		return false
	}
	return binMajor == snapMajor && snapMinor <= binMinor
}

// CannotLoad reports a snapshot that a binary writing f is known not to
// load: both sides are known, and the rule (CanLoad) says no. Unknown on
// either side is not judged: the load is tried, as before formats were
// recorded. The same strings are equal on the first compare, so a match
// costs one string compare.
func (f SnapshotFormat) CannotLoad(snapshot SnapshotFormat) bool {
	if f == snapshot || f == SnapshotFormatUnknown || snapshot == SnapshotFormatUnknown {
		return false
	}
	return !f.CanLoad(snapshot)
}

// recorded is f's major and minor version when f is in the form
// ParseSnapshotFormat writes. Anything else was not recorded by AerolVM, and
// is not judged.
func (f SnapshotFormat) recorded() (major, minor uint64, ok bool) {
	major, minor, patch, ok := formatParts(string(f))
	if !ok || string(f) != fmt.Sprintf("v%d.%d.%d", major, minor, patch) {
		return 0, 0, false
	}
	return major, minor, true
}

func formatParts(s string) (major, minor, patch uint64, ok bool) {
	m := snapshotFormatRE.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, 0, false
	}
	var err [3]error
	major, err[0] = strconv.ParseUint(m[1], 10, 32)
	minor, err[1] = strconv.ParseUint(m[2], 10, 32)
	patch, err[2] = strconv.ParseUint(m[3], 10, 32)
	if err[0] != nil || err[1] != nil || err[2] != nil {
		return 0, 0, 0, false
	}
	return major, minor, patch, true
}
