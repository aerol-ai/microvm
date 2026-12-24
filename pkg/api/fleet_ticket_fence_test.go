package api

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/fleetticket"
)

// fenceCall is one uncordon on w-1: a call whose second run is not
// harmless (it can undo a later cordon).
const fenceCall = "/v1/cluster/nodes/w-1/uncordon"

// signedAt is a ticket for fenceCall issued at issued (whole seconds, as
// the fleet manager signs).
func signedAt(t *testing.T, issued time.Time) string {
	t.Helper()
	tk := ticketFor(t, newTicketRequest(http.MethodPost, fenceCall, ""), "", "node.uncordon")
	tk.IssuedAt = issued.Truncate(time.Second)
	tk.ExpiresAt = tk.IssuedAt.Add(fleetticket.MaxLife)
	return bearerOf(t, ticketKey(1), tk)
}

func sendAt(t *testing.T, cell *testCell, to, bearer string, now time.Time) *httptest.ResponseRecorder {
	t.Helper()
	setTicketAuth(t, cell.servers[to], func(a *fleetTicketAuthenticator) { a.now = func() time.Time { return now } })
	req := newTicketRequest(http.MethodPost, fenceCall, "")
	req.Header.Set("Authorization", "Bearer "+bearer)
	return serveReq(cell.handlers[to], req)
}

func runs(cell *testCell) int {
	n := 0
	for _, ran := range cell.ran {
		n += len(ran())
	}
	return n
}

// The term fence holds while the servers' clocks agree within
// maxServerClockOffset, whatever the fleet manager's clock says (review
// of #1979, round 2, F2-1). The old leader, its clock skew ahead, takes the
// latest ticket it accepts (signed MaxSkew past its own clock); then the
// new leader, whose clock is right, starts its term and gets the copy. Up
// to the bound the copy is refused and the call ran once. Past it, the
// copy runs again: the limit the runbook states.
func TestFleetTicketFenceServerClockOffset(t *testing.T) {
	// A term start half a second into a second, so the whole-second
	// ticket times fall the same way on every run.
	start := time.Now().Truncate(time.Second).Add(500 * time.Millisecond)
	for _, tc := range []struct {
		skew  time.Duration
		twice bool
	}{
		{0, false},
		{time.Second, false},
		{3 * time.Second, false}, // ran twice with the old 2 s slack
		{maxServerClockOffset / 2, false},
		{maxServerClockOffset, false},
		{maxServerClockOffset + 3*time.Second, true},
	} {
		cell := newTestCell(remoteCellConfig(ticketKey(1)), "srv-a", "srv-a", "srv-b")
		oldClock := start.Add(tc.skew)
		bearer := signedAt(t, oldClock.Add(fleetticket.MaxSkew))
		if rec := sendAt(t, cell, "srv-a", bearer, oldClock); rec.Code != http.StatusAccepted {
			t.Fatalf("skew %v: the old leader: %d %s", tc.skew, rec.Code, rec.Body.String())
		}
		cell.leader, cell.since["srv-b"] = "srv-b", start
		rec := sendAt(t, cell, "srv-b", bearer, start.Add(tc.skew))
		if got := runs(cell); tc.twice != (got == 2) || !tc.twice && rec.Code != http.StatusServiceUnavailable {
			t.Errorf("skew %v: the copy on the new leader: %d %s, %d runs", tc.skew, rec.Code, rec.Body.String(), got)
		}
	}
}

// Retry-After is the wait to the fence rounded up to a whole second, so a
// fleet manager that waits exactly that long and signs a new ticket gets
// in (review of #1979, round 2, F2-2): a ticket's time is whole seconds,
// and the fence and the clock are not.
func TestFleetTicketFenceRetryAfterIsEnough(t *testing.T) {
	base := time.Now().Truncate(time.Second).Add(-time.Hour)
	for _, tc := range []struct{ now, fence time.Duration }{
		{900 * time.Millisecond, 700 * time.Millisecond}, // was one second short
		{100 * time.Millisecond, 700 * time.Millisecond},
		{500 * time.Millisecond, 0},
		{0, 0},
		{0, 999 * time.Millisecond},
	} {
		cell := newTestCell(remoteCellConfig(ticketKey(1)), "srv-a", "srv-a")
		now := base.Add(tc.now)
		fence := base.Add(5 * time.Second).Add(tc.fence)
		cell.since["srv-a"] = fence.Add(-fleetticket.MaxSkew - termFenceSlack)
		first := sendAt(t, cell, "srv-a", signedAt(t, now), now)
		retry, err := strconv.Atoi(first.Header().Get("Retry-After"))
		if first.Code != http.StatusServiceUnavailable || err != nil {
			t.Fatalf("now +%v, fence +%v: %d %q", tc.now, tc.fence, first.Code, first.Header().Get("Retry-After"))
		}
		later := now.Add(time.Duration(retry) * time.Second)
		if rec := sendAt(t, cell, "srv-a", signedAt(t, later), later); rec.Code != http.StatusAccepted {
			t.Errorf("now +%v, fence +%v: Retry-After %d, then a new ticket: %d %s", tc.now, tc.fence, retry, rec.Code, rec.Body.String())
		}
		// And no longer than needed: a second less is still under it.
		if retry > 1 {
			sooner := now.Add(time.Duration(retry-1) * time.Second)
			if rec := sendAt(t, cell, "srv-a", signedAt(t, sooner), sooner); rec.Code != http.StatusServiceUnavailable {
				t.Errorf("now +%v, fence +%v: Retry-After %d is longer than needed: %d", tc.now, tc.fence, retry, rec.Code)
			}
		}
	}
	for in, want := range map[time.Time]time.Time{
		base:                                 base,
		base.Add(time.Nanosecond):            base.Add(time.Second),
		base.Add(999 * time.Millisecond):     base.Add(time.Second),
		base.Add(time.Second):                base.Add(time.Second),
		base.Add(-1 * time.Millisecond):      base,
		base.Add(1500 * time.Millisecond):    base.Add(2 * time.Second),
		base.Add(-999999 * time.Microsecond): base,
	} {
		if got := wholeSecondUp(in); !got.Equal(want) {
			t.Errorf("wholeSecondUp(%v) = %v, want %v", in, got, want)
		}
	}
}
