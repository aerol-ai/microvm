package models

import "time"

// Scoped API token wire types (plans/identity-and-access.md §5.4): the
// /v1/tokens bodies, shared by the server, the aerolvm CLI and the SDKs.

// CreateAPITokenRequest is the body of POST /v1/tokens.
type CreateAPITokenRequest struct {
	// Name is 1 to 64 characters of A-Z, a-z, 0-9, '.', '_' and '-',
	// unique among the team's tokens.
	Name string `json:"name"`
	// Role is viewer, runner, auditor, admin or enrollment (a remote
	// cell's enrollment credential, which calls only the routes that
	// grant it).
	Role string `json:"role"`
	// Team is a team name (1 to 63 of a-z, 0-9, '-') or "*" for every
	// team. auditor, admin and enrollment require "*".
	Team string `json:"team"`
	// ExpiresIn is the lifetime: "90d", "720h" or any Go duration. It is
	// required and capped by SB_TOKEN_MAX_TTL.
	ExpiresIn string `json:"expires_in"`
}

// APIToken is one token as GET /v1/tokens lists it. It never carries the
// secret or its hash.
type APIToken struct {
	// ID is the public id (tok_…): the audit caller id, and what
	// DELETE /v1/tokens/{id} takes.
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	Team      string    `json:"team"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Expired tokens no longer authenticate. They stay listed until the
	// expiry sweep removes them 30 days after they expire.
	Expired bool `json:"expired"`
	// FirstUsedAt is when a call the token authenticated was first taken
	// by a node that holds the token store (a single node, or a cluster's
	// servers); left out while it has none.
	FirstUsedAt *time.Time `json:"first_used_at,omitempty"`
	// RenewedFrom is, on an enrollment credential's renewal (POST
	// /v1/tokens/renew), the token it renews. That token is revoked at the
	// renewal's first use.
	RenewedFrom string `json:"renewed_from,omitempty"`
}

// CreatedAPIToken is the 201 body of POST /v1/tokens: the stored token plus
// its plaintext, which the server shows this once and never stores. It is
// also the 200 body of POST /v1/tokens/renew, whose plaintext the cell
// works out again for a retry and never stores either.
type CreatedAPIToken struct {
	APIToken
	Token string `json:"token"`
}

// APITokenList is the body of GET /v1/tokens.
type APITokenList struct {
	Tokens []APIToken `json:"tokens"`
}

// GatewayApprovalKey is the body of GET
// /v1/cluster/gateway-signer/approval-key and of its rotate: the key a
// remote cell's gateways sign API token records with, by id, and the
// generation of the signing state that holds it. Never key material.
type GatewayApprovalKey struct {
	KeyID      string `json:"key_id"`
	Generation uint64 `json:"generation"`
	// Rotated and PreviousKeyID are a rotate's: whether this call put
	// KeyID in, and the key it replaced.
	Rotated       bool   `json:"rotated,omitempty"`
	PreviousKeyID string `json:"previous_key_id,omitempty"`
	// ResetPending is the generation of a reset that waits for the
	// operator: the signer Secret was put back from an older backup, and
	// API token creates stop until the approval key is rotated or the
	// reset acknowledged. 0 (left out) when none waits.
	ResetPending uint64 `json:"reset_pending,omitempty"`
	// IdentityVersion is a rotate's: the version that approves the
	// customer's identity file again under the new key, the same bytes
	// (rekey). 0 (left out) when the gateways held no approved file.
	IdentityVersion uint64 `json:"identity_version,omitempty"`
}

// AckGatewaySignerResetRequest is the body of POST
// /v1/cluster/gateway-signer/reset/ack. Generation names the reset, as
// reset_pending gives it, so an acknowledgement sent again, or one a later
// reset overtook, clears nothing it did not name.
type AckGatewaySignerResetRequest struct {
	Generation uint64 `json:"generation"`
}

// GatewaySignerResetAck is the answer of that POST: whether this call
// cleared the reset, the reset still pending after it (0: none), and the
// generation of the signing state after it.
type GatewaySignerResetAck struct {
	Acked        bool   `json:"acked"`
	ResetPending uint64 `json:"reset_pending"`
	Generation   uint64 `json:"generation"`
}

// RotateGatewayApprovalKeyRequest is the body of POST
// /v1/cluster/gateway-signer/approval-key/rotate. IfCurrent names the key
// to replace, so a retry rotates once: a call that finds another key
// current changes nothing.
type RotateGatewayApprovalKeyRequest struct {
	IfCurrent string `json:"if_current"`
}
