package cluster

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// TestCreatesPausedLatch: a worker's latch holds for createsPausedLatchFor
// after a server's pause answer, then expires. A resume can land at any
// moment of that window; the latch is set only by a server's answer, and
// after a resume none comes, so a resume gives at most
// createsPausedLatchFor of extra early refusals, however late in the window
// it lands.
func TestCreatesPausedLatch(t *testing.T) {
	var l createsPausedLatch
	t0 := time.Unix(1_800_000_000, 0)
	if l.active(t0) {
		t.Fatal("the zero latch is active")
	}
	l.note(t0)
	// The window the PR and the docs promise, read on a fixed clock: 10 s
	// from the answer, not whatever the constant says.
	if !l.active(t0.Add(10*time.Second-time.Nanosecond)) || l.active(t0.Add(10*time.Second)) {
		t.Fatalf("the latch from %v: active just before 10 s %v, at 10 s %v; want true, false",
			t0, l.active(t0.Add(10*time.Second-time.Nanosecond)), l.active(t0.Add(10*time.Second)))
	}
	for _, tc := range []struct {
		at   time.Duration
		want bool
	}{
		{0, true},
		{createsPausedLatchFor - time.Nanosecond, true},
		{createsPausedLatchFor, false},
		{time.Hour, false},
	} {
		if got := l.active(t0.Add(tc.at)); got != tc.want {
			t.Fatalf("active %v after the answer = %v, want %v", tc.at, got, tc.want)
		}
	}
	// The pause answers at t0, then a resume lands r later. Every early
	// refusal after the resume falls before t0 + createsPausedLatchFor:
	// at most createsPausedLatchFor - r of them, never more than the latch.
	for _, r := range []time.Duration{0, time.Second, createsPausedLatchFor / 2, createsPausedLatchFor - time.Millisecond} {
		var l createsPausedLatch
		l.note(t0)
		resume := t0.Add(r)
		var lastRefusal time.Time
		for at := resume; at.Before(resume.Add(2 * createsPausedLatchFor)); at = at.Add(10 * time.Millisecond) {
			if l.active(at) {
				lastRefusal = at
			}
		}
		if extra := lastRefusal.Sub(resume); extra >= createsPausedLatchFor || extra > createsPausedLatchFor-r {
			t.Fatalf("a resume %v into the latch gave %v of extra refusals", r, extra)
		}
	}
	// A second answer later restarts the window from that answer.
	l.note(t0.Add(time.Minute))
	if !l.active(t0.Add(time.Minute+createsPausedLatchFor-time.Nanosecond)) || l.active(t0.Add(time.Minute+createsPausedLatchFor)) {
		t.Fatal("a later answer does not restart the window")
	}
}

// TestCreatesPausedEarly: a server reads its FSM, a worker its latch, which
// only a server's pause answer sets; a client with no hint answers false.
func TestCreatesPausedEarly(t *testing.T) {
	if CreatesPausedEarly(NewNoop("n1", "", "")) {
		t.Fatal("Noop is paused early")
	}

	// A server: the FSM's flag, set by a pause's apply and cleared by a
	// resume's.
	c := &Cluster{fsm: newPlacementFSM()}
	if CreatesPausedEarly(c) {
		t.Fatal("a server with nothing paused is paused early")
	}
	c.fsm.Apply(cpeLog(t, 1, ccCmd(0, true, "db upgrade", nil)))
	if !CreatesPausedEarly(c) {
		t.Fatal("a paused server does not refuse early")
	}
	c.fsm.Apply(cpeLog(t, 2, ccCmd(1, false, "", nil)))
	if CreatesPausedEarly(c) {
		t.Fatal("a resumed server still refuses early")
	}
	if (*Cluster)(nil).CreatesPausedHint() || (&Cluster{}).CreatesPausedHint() || (*Agent)(nil).CreatesPausedHint() {
		t.Fatal("a nil client or one with no FSM is paused early")
	}

	// A worker: only a server's pause answer latches it.
	paused := true
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && (r.URL.Path == PublicInternalApplyPath || r.URL.Path == InternalAPIPath) {
			if paused {
				http.Error(w, "cluster: fsm apply: "+ErrCreatesPaused.Error(), http.StatusServiceUnavailable)
				return
			}
			http.Error(w, "cluster: fsm apply: "+ErrCapacityExceeded.Error(), http.StatusServiceUnavailable)
			return
		}
		http.NotFound(w, r)
	}))
	reserve := func() error {
		return agent.ReserveOnTarget(context.Background(), "sb-x", PlacementTarget{NodeID: "node2", APIURL: "http://node2"}, nil,
			PlacementSecrets{IncarnationID: "inc"}, time.Minute)
	}
	paused = false
	if err := reserve(); errors.Is(err, ErrCreatesPaused) || CreatesPausedEarly(agent) {
		t.Fatalf("another refusal latched the worker: %v", err)
	}
	paused = true
	if err := reserve(); !errors.Is(err, ErrCreatesPaused) {
		t.Fatalf("reserve while paused = %v", err)
	}
	if !CreatesPausedEarly(agent) {
		t.Fatal("a server's pause answer did not latch the worker")
	}
	if until := time.Unix(0, agent.createsPaused.until.Load()); time.Until(until) > createsPausedLatchFor {
		t.Fatalf("the latch runs %v, more than %v", time.Until(until), createsPausedLatchFor)
	}
	// An early refusal never renews the latch; only a server's answer
	// does. Otherwise a worker with steady local-only creates would keep
	// refusing after a resume for as long as the creates keep coming.
	until := agent.createsPaused.until.Load()
	for i := 0; i < 50; i++ {
		if !CreatesPausedEarly(agent) {
			t.Fatalf("read %d: the latch ended early", i)
		}
		time.Sleep(time.Millisecond)
	}
	if got := agent.createsPaused.until.Load(); got != until {
		t.Fatalf("50 early refusals moved the latch's end by %v", time.Duration(got-until))
	}
}

func cpeLog(t *testing.T, index uint64, cmd command) *raft.Log {
	t.Helper()
	data, err := encodeCommand(cmd)
	if err != nil {
		t.Fatal(err)
	}
	return &raft.Log{Index: index, Data: data}
}
