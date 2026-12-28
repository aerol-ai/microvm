package cluster

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// transferWithRetry retries only raft's transfer timeout (and the brief
// "in progress" right after one), stops when leadership moved anyway, and
// still fails a transfer that never works.
func TestTransferWithRetry(t *testing.T) {
	timeout := fmt.Errorf("leadership transfer timeout")
	cases := []struct {
		name      string
		results   []error // one per attempt
		movedAt   int     // attempt after which leadership has moved (0 = never)
		wantErr   error
		wantMsg   string // when the error is not a sentinel
		wantCalls int
	}{
		{name: "works first time", results: []error{nil}, wantCalls: 1},
		{name: "timeout, then works", results: []error{timeout, nil}, wantCalls: 2},
		{name: "timeout, in progress, then works", results: []error{timeout, raft.ErrLeadershipTransferInProgress, nil}, wantCalls: 3},
		{name: "timeout every time: fails after the bound", results: []error{timeout, timeout, timeout}, wantErr: timeout, wantCalls: 3},
		{name: "timeout but leadership moved anyway", results: []error{timeout}, movedAt: 1, wantCalls: 1},
		{name: "not the leader, leadership already moved", results: []error{raft.ErrNotLeader}, movedAt: 1, wantCalls: 1},
		{name: "not the leader, then works", results: []error{raft.ErrNotLeader, nil}, wantCalls: 2},
		{name: "transfer to itself: no retry", results: []error{fmt.Errorf("cannot transfer leadership to itself")}, wantErr: nil, wantCalls: 1, wantMsg: "cannot transfer leadership to itself"},
		{name: "in progress on the first try: no retry", results: []error{raft.ErrLeadershipTransferInProgress}, wantErr: raft.ErrLeadershipTransferInProgress, wantCalls: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := transferWithRetry(3, func() error {
				calls++
				return tc.results[calls-1]
			}, func() bool { return tc.movedAt != 0 && calls >= tc.movedAt }, t.Logf)
			switch {
			case tc.wantMsg != "":
				if err == nil || err.Error() != tc.wantMsg {
					t.Fatalf("err %v, want %q", err, tc.wantMsg)
				}
			case !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil):
				t.Fatalf("err %v, want %v", err, tc.wantErr)
			}
			if calls != tc.wantCalls {
				t.Fatalf("%d transfer calls, want %d", calls, tc.wantCalls)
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
	err := transferWithRetry(faultTransferAttempts, func() error { calls++; return timeout },
		func() bool { return time.Since(start) >= 300*time.Millisecond }, t.Logf)
	if err == nil || calls != faultTransferAttempts {
		t.Fatalf("plain retry on a late win: err %v after %d calls; want the timeout after %d", err, calls, faultTransferAttempts)
	}
}
