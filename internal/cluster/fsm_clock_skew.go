//go:build fsmskew

package cluster

import "sync/atomic"

// A -tags fsmskew build moves each new FSM's local-clock fallback
// (applyNow) by its own offset. A test that applies hand-built entries (no
// AppendedAt) twice and compares the runs then fails on every run, not
// only when the runs fall on either side of a second boundary (#2217).
// Real Raft entries always carry AppendedAt, so real-cluster tests cannot
// see the skew; they skip in this build (skipRealRaftUnderSkew).
func fsmClockSkewBuild() bool { return true }

var fsmClockSkewSeq atomic.Int64

// newFSMClockSkew cycles 0 to 4 s, so two FSMs built one after the other
// never share a clock. It stays small: a growing offset would soon push an
// FSM's apply time past the fences and reservations tests set an hour or
// so from the wall clock, and fail them for another reason.
func newFSMClockSkew() int64 {
	return fsmClockSkewSeq.Add(1) % 5
}
