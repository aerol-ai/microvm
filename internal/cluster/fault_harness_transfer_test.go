package cluster

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// transferWithRetry retries raft's transfer timeout and ErrNotLeader, waits
// out the "in progress" that follows a try of its own without spending an
// attempt on it, counts raft's nil only when leadership moved, stops when
// leadership moved anyway, and still fails a transfer that never works.
func TestTransferWithRetry(t *testing.T) {
	timeout := fmt.Errorf("leadership transfer timeout")
	busy := raft.ErrLeadershipTransferInProgress
	cases := []struct {
		name      string
		results   []error // one per call; the last one repeats
		movedAt   int     // call after which leadership has moved (0 = never)
		wait      time.Duration
		wantErr   error
		wantMsg   string // when the error is not a sentinel
		wantCalls int    // -1 skips the check
	}{
		{name: "works first time", results: []error{nil}, movedAt: 1, wantCalls: 1},
		{name: "timeout, then works", results: []error{timeout, nil}, movedAt: 2, wantCalls: 2},
		{name: "timeout, in progress, then works", results: []error{timeout, busy, nil}, movedAt: 3, wantCalls: 3},
		// Raft's nil while the old leader won the next election: not the move.
		{name: "nil, but the old leader leads again, then works", results: []error{nil, nil}, movedAt: 2, wantCalls: 2},
		{name: "nil every time, leadership never moves: fails after the bound", results: []error{nil}, wantErr: errTransferDidNotMove, wantCalls: 3},
		{name: "timeout every time: fails after the bound", results: []error{timeout, timeout, timeout}, wantErr: timeout, wantCalls: 3},
		{name: "timeout but leadership moved anyway", results: []error{timeout}, movedAt: 1, wantCalls: 1},
		{name: "not the leader, leadership already moved", results: []error{raft.ErrNotLeader}, movedAt: 1, wantCalls: 1},
		{name: "not the leader, then works", results: []error{raft.ErrNotLeader, nil}, movedAt: 2, wantCalls: 2},
		{name: "transfer to itself: no retry", results: []error{fmt.Errorf("cannot transfer leadership to itself")}, wantErr: nil, wantCalls: 1, wantMsg: "cannot transfer leadership to itself"},
		{name: "in progress on the first try: no retry", results: []error{busy}, wantErr: busy, wantCalls: 1},
		// CI run 53170853810: the timed-out try still ran for the next two
		// calls, and then won.
		{name: "timeout, in progress until the timed-out try wins", results: []error{timeout, busy, busy, busy, busy}, movedAt: 5, wantCalls: 5},
		{name: "in progress spends no attempt", results: []error{timeout, busy, busy, timeout, busy, timeout}, wantErr: timeout, wantCalls: 6},
		{name: "in progress that never ends: fails after the wait", results: []error{timeout, busy}, wait: 100 * time.Millisecond, wantErr: busy, wantCalls: -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wait := tc.wait
			if wait == 0 {
				wait = time.Second
			}
			calls := 0
			start := time.Now()
			err := transferWithRetry(3, wait, func() error {
				calls++
				return tc.results[min(calls, len(tc.results))-1]
			}, func() bool { return tc.movedAt != 0 && calls >= tc.movedAt }, t.Logf)
			switch {
			case tc.wantMsg != "":
				if err == nil || err.Error() != tc.wantMsg {
					t.Fatalf("err %v, want %q", err, tc.wantMsg)
				}
			case !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil):
				t.Fatalf("err %v, want %v", err, tc.wantErr)
			}
			if tc.wantCalls >= 0 && calls != tc.wantCalls {
				t.Fatalf("%d transfer calls, want %d", calls, tc.wantCalls)
			}
			if tc.wait > 0 && time.Since(start) < tc.wait {
				t.Fatalf("gave up after %s, inside the %s wait", time.Since(start), tc.wait)
			}
		})
	}
}

// transferAwaitingWin counts a try that raft timed out as done when the
// target wins within the wait (#2123). Raft answers the transfer after one
// election timeout even when the target already holds TimeoutNow and only
// finishes its election later. The plain retry gives up on that in about
// 100 ms; this one waits for the win, and still fails a transfer that never
// works.
func TestTransferAwaitingWin(t *testing.T) {
	timeout := fmt.Errorf("leadership transfer timeout")
	never := time.Duration(-1)
	cases := []struct {
		name      string
		results   []error       // one per attempt
		winAfter  time.Duration // since the first call; never = no win
		winAtCall int           // or won once this many calls were made (0 = no)
		wait      time.Duration
		wantErr   error
		wantCalls int
	}{
		{name: "works first time", results: []error{nil}, winAfter: never, winAtCall: 1, wait: time.Second, wantCalls: 1},
		{name: "timeout, the target wins late", results: []error{timeout}, winAfter: 300 * time.Millisecond, wait: time.Second, wantCalls: 1},
		{name: "old leader stepped down, the target wins late", results: []error{raft.ErrNotLeader}, winAfter: 300 * time.Millisecond, wait: time.Second, wantCalls: 1},
		{name: "timeout, no win, the second try works", results: []error{timeout, nil}, winAfter: never, winAtCall: 2, wait: 50 * time.Millisecond, wantCalls: 2},
		{name: "nil, no win, the second try works", results: []error{nil, nil}, winAfter: never, winAtCall: 2, wait: 50 * time.Millisecond, wantCalls: 2},
		{name: "never wins: fails after the bound", results: []error{timeout, timeout, timeout}, winAfter: never, wait: 50 * time.Millisecond, wantErr: timeout, wantCalls: 3},
		{name: "another error: no wait, no retry", results: []error{raft.ErrLeadershipTransferInProgress}, winAfter: 0, wait: time.Second, wantErr: raft.ErrLeadershipTransferInProgress, wantCalls: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var start time.Time
			won := func() bool {
				if tc.winAtCall > 0 && calls >= tc.winAtCall {
					return true
				}
				return tc.winAfter != never && !start.IsZero() && time.Since(start) >= tc.winAfter
			}
			err := transferAwaitingWin(tc.wait, func() error {
				if calls == 0 {
					start = time.Now()
				}
				calls++
				return tc.results[calls-1]
			}, won, t.Logf)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil) {
				t.Fatalf("err %v, want %v", err, tc.wantErr)
			}
			if calls != tc.wantCalls {
				t.Fatalf("%d transfer calls, want %d", calls, tc.wantCalls)
			}
		})
	}

	// The same late win through the plain retry, as the tests called raft
	// before: it spends its three tries in about 100 ms and fails.
	calls := 0
	start := time.Now()
	err := transferWithRetry(faultTransferAttempts, transferInFlightWait, func() error { calls++; return timeout },
		func() bool { return time.Since(start) >= 300*time.Millisecond }, t.Logf)
	if err == nil || calls != faultTransferAttempts {
		t.Fatalf("plain retry on a late win: err %v after %d calls; want the timeout after %d", err, calls, faultTransferAttempts)
	}
}

// Raft answers "leadership transfer timeout" one election timeout after a
// transfer starts, but it keeps that transfer running until its TimeoutNow
// RPC to the target returns (raft.go leaderLoop: the timer branch answers
// the caller, then waits on doneCh before it clears the in-progress flag).
// Until then every new transfer gets ErrLeadershipTransferInProgress, and
// the target can still take over once it reads the RPC. The leader-change
// fault test failed that way in CI: two "in progress" answers 50 ms apart
// spent its tries, and leadership then moved to the target anyway.
//
// Here the old leader's TimeoutNow waits at a gate, which opens two
// election timeouts after raft first answers "in progress". transferWithRetry
// must wait for the transfer raft still runs, not spend its tries on it.
func TestTransferWithRetryWaitsForRaftsTimedOutTry(t *testing.T) {
	const electionTimeout = 150 * time.Millisecond // newWindowClusterWith
	nodes := newWindowClusterWith(t, 20*time.Millisecond)
	waitWindow(t, "a leader", func() bool { return windowLeader(nodes) != nil })
	old := windowLeader(nodes)
	var target *windowNode
	for _, n := range nodes {
		if n != old {
			target = n
			break
		}
	}
	gate := &old.trans.timeoutNow
	gate.close()
	var answers []error
	var busySince, busyUntil time.Time
	err := transferWithRetry(faultTransferAttempts, transferInFlightWait, func() error {
		err := old.r.LeadershipTransferToServer(raft.ServerID(target.id), raft.ServerAddress(target.id)).Error()
		answers = append(answers, err)
		if errors.Is(err, raft.ErrLeadershipTransferInProgress) {
			busyUntil = time.Now()
			if busySince.IsZero() {
				busySince = busyUntil
			}
			if busyUntil.Sub(busySince) >= 2*electionTimeout {
				gate.open()
			}
		}
		return err
	}, func() bool { return old.r.State() != raft.Leader }, t.Logf)
	if err != nil {
		t.Fatalf("transferWithRetry = %v after raft's answers %v; raft still ran the try it had timed out", err, answers)
	}
	if len(answers) < 2 || answers[0] == nil || answers[0].Error() != "leadership transfer timeout" ||
		!errors.Is(answers[1], raft.ErrLeadershipTransferInProgress) {
		t.Fatalf("raft's answers = %v, want its transfer timeout, then %q", answers, raft.ErrLeadershipTransferInProgress)
	}
	if busy := busyUntil.Sub(busySince); busy < 2*electionTimeout {
		t.Fatalf("raft answered %q for %s, want the %s the gate was held", raft.ErrLeadershipTransferInProgress, busy, 2*electionTimeout)
	}
	// The try raft had timed out reached the gate: its TimeoutNow was the
	// RPC it waited on.
	gate.waitEntered(t)
	waitWindow(t, "the target to lead", func() bool { return windowLeader(nodes) == target })
}

// agreedWindowLeader waits until exactly one window node leads and every
// node names it, and returns it.
func agreedWindowLeader(t *testing.T, nodes []*windowNode) *windowNode {
	t.Helper()
	var leader *windowNode
	waitWindow(t, "an agreed leader", func() bool {
		leader = nil
		for _, n := range nodes {
			if n.r.State() == raft.Leader {
				if leader != nil {
					return false
				}
				leader = n
			}
		}
		if leader == nil {
			return false
		}
		for _, n := range nodes {
			if _, id := n.r.LeaderWithID(); string(id) != leader.id {
				return false
			}
		}
		return true
	})
	return leader
}

// Raft answers a transfer nil when the old leader leaves its leader loop
// during it ("lost leadership during transfer (expected)", raft.go
// leaderLoop), not when the target has won. The old leader steps down on
// the target's vote request; if the target's election then fails, the
// next election can go back to the old leader. Under CPU starvation the
// leader-change fault test saw that: no transfer error, and the old
// leader leading after the reserves.
//
// Here the target's vote request reaches the old leader, but its answer is
// lost, and the third server cannot win: only the old leader can, and it
// does, in a later term. transferWithRetry must not count raft's nil as
// the move; it tries again, and the second try moves leadership.
func TestTransferWithRetryChecksRaftsNilMovedLeadership(t *testing.T) {
	nodes := newWindowClusterWith(t, 20*time.Millisecond)
	old := agreedWindowLeader(t, nodes)
	var target, third *windowNode
	for _, n := range nodes {
		switch {
		case n == old:
		case target == nil:
			target = n
		default:
			third = n
		}
	}
	startTerm := old.r.CurrentTerm()
	target.trans.setVotes(true, raft.ServerAddress(old.id))
	third.trans.setVotes(true, "")

	var answers []error
	var backAfterNil bool
	err := transferWithRetry(faultTransferAttempts, transferInFlightWait, func() error {
		err := old.r.LeadershipTransferToServer(raft.ServerID(target.id), raft.ServerAddress(target.id)).Error()
		answers = append(answers, err)
		if len(answers) == 1 && err == nil {
			// Raft said nil; wait for the old leader to win the next
			// election, then let every server vote again.
			waitWindow(t, "the old leader to lead again", func() bool {
				return old.r.State() == raft.Leader && old.r.CurrentTerm() > startTerm
			})
			backAfterNil = true
			target.trans.setVotes(false, "")
			third.trans.setVotes(false, "")
		}
		return err
	}, func() bool { return agreedWindowLeader(t, nodes) != old }, t.Logf)
	if len(answers) == 0 || answers[0] != nil {
		t.Fatalf("raft's first answer = %v, want nil: the old leader stepped down on the target's vote request", answers)
	}
	if !backAfterNil {
		t.Fatal("the old leader never led again after raft's nil")
	}
	if err != nil {
		t.Fatalf("transferWithRetry = %v after raft's answers %v", err, answers)
	}
	if got := agreedWindowLeader(t, nodes); got == old {
		t.Fatalf("transferWithRetry returned nil with %s still leading (raft's answers %v)", old.id, answers)
	}
	if len(answers) < 2 {
		t.Fatalf("raft's answers = %v: transferWithRetry took raft's nil as the move and never tried again", answers)
	}
}
