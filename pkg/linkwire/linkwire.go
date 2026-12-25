// Package linkwire is the wire contract of a remote cell's link status:
// what Aerol's enrollment service reads, with a fleet ticket for
// cluster.link-status, to learn that a new data plane's gateways reached
// the cell (plans/managed-sandbox-plane.md Phase 5, design Q7).
//
// The answer is the cell's own witness: the leader counts the gateways
// that hold a link to it now, from the sessions it accepted. It is not
// the operator's report, so a customer's operator cannot make a cell look
// linked. It is the leader's memory, not a record: a gateway that drops
// its link leaves the count at once, and a new leader answers from its
// own sessions. The durable fact "this cell linked once" belongs to the
// enrollment service, which records it the first time it reads
// LinkedGateways above 0.
package linkwire

import "time"

// StatusPath is the route on the cell's API.
const StatusPath = "/v1/cluster/link-status"

// Status is the leader's view of the cell's link.
type Status struct {
	// LinkedGateways is how many gateways hold a link to the leader now.
	LinkedGateways int `json:"linked_gateways"`
	// LinkedSince is when the oldest of their open sessions started:
	// some gateway has held a link to the leader at least since then. It
	// is absent while LinkedGateways is 0.
	LinkedSince *time.Time `json:"linked_since,omitempty"`
}

// Error codes, in the code field of the API's error body.
const (
	// ErrCodeNoLink: this cell takes no link (it is not a remote cell's
	// server). Retrying does not help.
	ErrCodeNoLink = "no_link"
	// ErrCodeNotLeader: the leader changed while the call was forwarded.
	// Retry.
	ErrCodeNotLeader = "not_leader"
)
