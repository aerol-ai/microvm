//go:build !fsmskew

package cluster

// fsmClockSkewBuild is false in every normal build: no FSM's apply time
// moves (fsm_clock_skew.go is the -tags fsmskew build). It is a func, not a
// const: cmd/releasemeta reads this package's constants without build tags,
// and refuses one declared twice.
func fsmClockSkewBuild() bool { return false }

func newFSMClockSkew() int64 { return 0 }
