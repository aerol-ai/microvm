package models

import "time"

// The identity floor of a remote cell's node, for its own operator only:
// `sandboxd identity-floor show|reset` in the node's pod (#2228). A floor
// is written "<version>:<sha256 hex>", or "0" for none.

// IdentityFloorView is GET /v1/identity/floor: the node's floor, what its
// sources serve now, and whether a reset is allowed now.
type IdentityFloorView struct {
	// Node is "gateway" or "worker"; NodeID names it.
	Node   string `json:"node"`
	NodeID string `json:"node_id"`
	// Floor is the node's floor: on a gateway the signer Secret's, on a
	// worker its floor file's.
	Floor string `json:"floor"`
	// Waiting: the node waits for the approved identity file.
	Waiting bool `json:"waiting"`
	// InUse is the approved version the node uses, 0 for none.
	InUse uint64 `json:"in_use"`
	// Sources are what the node read now: the cell, on a gateway; every
	// gateway, on a worker.
	Sources []IdentityFloorSource `json:"sources"`
	// ApprovalKeyID is a gateway's current approval key, which its reset
	// names in rotate_approval_key.
	ApprovalKeyID string `json:"approval_key_id,omitempty"`
	// ResetAllowed says whether the reset in Command would be taken now;
	// Reason says why not.
	ResetAllowed bool   `json:"reset_allowed"`
	Reason       string `json:"reason,omitempty"`
	Command      string `json:"command,omitempty"`
	// LastResetAt is this node's last reset, and NextResetAt the first
	// time another is allowed (one an hour).
	LastResetAt *time.Time `json:"last_reset_at,omitempty"`
	NextResetAt *time.Time `json:"next_reset_at,omitempty"`
}

// IdentityFloorSource is what one source served.
type IdentityFloorSource struct {
	// Name is "cell" or the gateway's node id.
	Name string `json:"name"`
	// Serves is the version it serves, "0" for no approved file; "" when
	// it did not answer.
	Serves string `json:"serves,omitempty"`
	// Refusal is why the node does not take it (the check that failed),
	// "" when it would.
	Refusal string `json:"refusal,omitempty"`
	// Error is why it did not answer.
	Error string `json:"error,omitempty"`
}

// IdentityFloorResetRequest is POST /v1/identity/floor/reset.
type IdentityFloorResetRequest struct {
	// From is the node's floor now, exactly; To the floor after.
	From string `json:"from"`
	To   string `json:"to"`
	// Ticket names the change ticket: letters, digits and . _ : / # -,
	// at most 128.
	Ticket string `json:"ticket"`
	// RotateApprovalKey is a gateway's current approval key, which the
	// reset replaces in the same write. A worker's reset leaves it out.
	RotateApprovalKey string `json:"rotate_approval_key,omitempty"`
}

// IdentityFloorResetResult is the reset's answer.
type IdentityFloorResetResult struct {
	Node   string `json:"node"`
	NodeID string `json:"node_id"`
	From   string `json:"from"`
	To     string `json:"to"`
	Ticket string `json:"ticket"`
	// Again: the floor already was To, from this reset (a retry).
	// Nothing was written.
	Again bool `json:"again,omitempty"`
	// ApprovalKeyID and PreviousKeyID are a gateway's: the new approval
	// key, and the one the reset replaced.
	ApprovalKeyID string `json:"approval_key_id,omitempty"`
	PreviousKeyID string `json:"previous_key_id,omitempty"`
	// NotAnswered are the gateways a worker's reset could not read.
	NotAnswered []string `json:"not_answered,omitempty"`
	Message     string   `json:"message"`
}
