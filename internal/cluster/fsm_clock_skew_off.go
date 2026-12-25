//go:build !fsmskew

package cluster

// fsmClockSkewBuild is false in every normal build: no FSM's apply time
// moves (fsm_clock_skew.go is the -tags fsmskew build).
const fsmClockSkewBuild = false

func newFSMClockSkew() int64 { return 0 }
