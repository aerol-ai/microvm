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
// attempt on it, stops when leadership moved anyway, and still fails a
// transfer that never works.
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
		{name: "works first time", results: []error{nil}, wantCalls: 1},
		{name: "timeout, then works", results: []error{timeout, nil}, wantCalls: 2},
		{name: "timeout, in progress, then works", results: []error{timeout, busy, nil}, wantCalls: 3},
		{name: "timeout every time: fails after the bound", results: []error{timeout, timeout, timeout}, wantErr: timeout, wantCalls: 3},
		{name: "timeout but leadership moved anyway", results: []error{timeout}, movedAt: 1, wantCalls: 1},
		{name: "not the leader, leadership already moved", results: []error{raft.ErrNotLeader}, movedAt: 1, wantCalls: 1},
		{name: "not the leader, then works", results: []error{raft.ErrNotLeader, nil}, wantCalls: 2},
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
		wait      time.Duration
		wantErr   error
		wantCalls int
	}{
		{name: "works first time", results: []error{nil}, winAfter: never, wait: time.Second, wantCalls: 1},
		{name: "timeout, the target wins late", results: []error{timeout}, winAfter: 300 * time.Millisecond, wait: time.Second, wantCalls: 1},
		{name: "old leader stepped down, the target wins late", results: []error{raft.ErrNotLeader}, winAfter: 300 * time.Millisecond, wait: time.Second, wantCalls: 1},
		{name: "timeout, no win, the second try works", results: []error{timeout, nil}, winAfter: never, wait: 50 * time.Millisecond, wantCalls: 2},
		{name: "never wins: fails after the bound", results: []error{timeout, timeout, timeout}, winAfter: never, wait: 50 * time.Millisecond, wantErr: timeout, wantCalls: 3},
		{name: "another error: no wait, no retry", results: []error{raft.ErrLeadershipTransferInProgress}, winAfter: 0, wait: time.Second, wantErr: raft.ErrLeadershipTransferInProgress, wantCalls: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var start time.Time
			won := func() bool {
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
