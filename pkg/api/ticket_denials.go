package api

import (
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// Refused-ticket records, one per ticket and reason (review of #1979,
// round 2, F2-3).
//
// A ticket refused for its call (another route, action, request or body,
// or a 503 that names it) writes a denied api record that names the
// ticket, even with SB_AUDIT_API_RECORDS=off: it is the customer's record
// of what Aerol tried (auth_denied.go recordAuthFailure). One record per
// request would let a single ticket, even one already spent, write a
// record on every request for the rest of its five minutes; the 401
// limiter does not cover these, as they name their caller. So a server
// writes the first refusal of each ticket for each reason, and counts the
// rest in aerolvm_auth_failures_total as before. A ticket names one call,
// so its first record says what every later copy would.
//
// The keys live until the ticket expires (plus replayHold), up to
// maxReplayEntries at once. Only Aerol's key makes a ticket, so a full
// table is a flood from Aerol's side: refusals of tickets not yet held are
// then counted but not recorded, with a warning, until tickets expire.

// ticketDenialKey is one ticket refused for one reason.
type ticketDenialKey struct{ id, reason string }

func newTicketDenials() *heldTickets[ticketDenialKey] {
	return newHeldTickets[ticketDenialKey](maxReplayEntries)
}

// recordTicketDenial reports whether to write the record of caller's
// ticket refused for reason. A caller that is not a ticket is not limited
// here.
func (s *Server) recordTicketDenial(caller controlplane.Access, reason string) bool {
	t := caller.FleetTicket
	if t == nil || s.ticketDenials == nil {
		return true
	}
	switch s.ticketDenials.take(ticketDenialKey{t.ID, reason}, caller.ExpiresAt, time.Now()) {
	case replayNew:
		return true
	case replayFull:
		if s.logger != nil {
			s.logger.Warn("fleet ticket refusals not recorded: too many live tickets refused", "reason", reason, "ticket", t.ID)
		}
	}
	return false
}
