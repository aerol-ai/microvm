package models

import "time"

// The wire shapes of a remote cell's gateway routes for the customer's
// approval of the cell's identity file (/v1/identity/signin/..., #2168).
// Aerol proposes a file on the cell, and the customer's admin lists, reads
// and approves it at one of their own gateways, which signs the approval
// with the customer's approval key. Aerol proposing files is planned: the
// routes are here, and Aerol sends no proposal yet. The CLI declares its own copy
// (cmd/aerolvm keeps no server types).

// The statuses of a proposal, as a gateway judges it.
const (
	// SignInProposalPending: it can be approved now.
	SignInProposalPending = "pending"
	// SignInProposalStale: it was made against another version than the
	// one this gateway uses; the console must propose it again.
	SignInProposalStale = "stale"
	// SignInProposalExpired: past its expiry by this gateway's clock, or
	// its expiry is further from its creation than the cell allows.
	SignInProposalExpired = "expired"
	// SignInProposalApprovedNotTaken: the gateways approved it, and the
	// cell has not taken the approval yet. A gateway sends it again on
	// every pass until the cell does.
	SignInProposalApprovedNotTaken = "approved_not_taken"
)

// SignInProposalView is one console proposal as a gateway shows it.
type SignInProposalView struct {
	ID          string `json:"id"`
	BaseVersion uint64 `json:"base_version"`
	// ContentSHA256 is the hex SHA-256 of the proposed file: what an
	// approval names, so the bytes approved are the bytes read.
	ContentSHA256 string `json:"content_sha256"`
	// Proposer is the console's principal, as the cell took it: Aerol
	// asserts it, nothing on the customer's side checks it.
	Proposer  string    `json:"proposer"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
	// ApprovedAt is when the gateways approved it, with status
	// approved_not_taken.
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
}

// SignInProposalList is GET /v1/identity/signin/proposals.
type SignInProposalList struct {
	Proposals []SignInProposalView `json:"proposals"`
	// File is the identity file this gateway uses, for the proposals'
	// base.
	File SignInFileView `json:"file"`
}

// SignInCheck is one check of an approval, as words the CLI prints.
type SignInCheck struct {
	Pass bool   `json:"pass"`
	Text string `json:"text"`
}

// SignInProposalDetail is GET /v1/identity/signin/proposals/{id}: the
// proposal, its file, one line per change from the file this gateway uses,
// and the checks an approval runs now.
type SignInProposalDetail struct {
	SignInProposalView
	Content string        `json:"content"`
	Changes []string      `json:"changes"`
	Checks  []SignInCheck `json:"checks"`
}

// SignInApproveRequest is the body of POST
// /v1/identity/signin/proposals/{id}/approve and of POST
// /v1/identity/signin/helm/approve: the version the admin read the change
// against, and the hash of the file they read, so only those bytes are
// approved.
type SignInApproveRequest struct {
	BaseVersion   uint64 `json:"base_version"`
	ContentSHA256 string `json:"content_sha256"`
	// BaseSHA256 is the hex SHA-256 of the base version's file. Only the
	// approval after a wiped signer Secret reads it: then the base is the
	// cell's version, which no gateway can check, and the admin names it.
	BaseSHA256 string `json:"base_sha256,omitempty"`
}

// SignInApproveResult is an approval's answer: 200 when the cell took it,
// 202 when the gateways hold it and the cell has not taken it yet, 409
// with the checks when one failed and nothing was approved.
type SignInApproveResult struct {
	Version       uint64        `json:"version,omitempty"`
	ContentSHA256 string        `json:"content_sha256,omitempty"`
	ApprovedAt    *time.Time    `json:"approved_at,omitempty"`
	Taken         bool          `json:"taken"`
	Message       string        `json:"message"`
	Checks        []SignInCheck `json:"checks"`
}

// SignInFileView is GET /v1/identity/signin/file: the identity file this
// gateway uses, and where the approvals stand.
type SignInFileView struct {
	// Version is the approved version in force; 0 is the Helm file the
	// cell was installed with, before any approval.
	Version       uint64 `json:"version"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	// Source is console, helm or rekey for an approved version, install
	// for version 0.
	Source     string     `json:"source"`
	ProposalID string     `json:"proposal_id,omitempty"`
	Approver   string     `json:"approver,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
	// Waiting: this gateway does not know yet which version the customer
	// approved, so sign-in through an identity provider waits (503).
	Waiting bool `json:"waiting"`
	// CellVersion is the version the cell served at this gateway's last
	// read; omitted before one answered.
	CellVersion *uint64 `json:"cell_version,omitempty"`
	// Pending is the gateways' newest approval when the cell has not
	// taken it yet.
	Pending *SignInPendingView `json:"pending,omitempty"`
	// Recovery is set when the signer Secret holds no approval and the
	// cell's version was approved under a key the gateways no longer
	// hold (a wiped Secret): nodes wait until the admin approves a file
	// again (POST /v1/identity/signin/helm/approve, or a new proposal).
	Recovery *SignInRecoveryView `json:"recovery,omitempty"`
}

// SignInPendingView is an approval the cell has not taken yet.
type SignInPendingView struct {
	Version    uint64     `json:"version"`
	Source     string     `json:"source"`
	ProposalID string     `json:"proposal_id,omitempty"`
	Approver   string     `json:"approver,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
}

// SignInRecoveryView is the cell's version that no gateway can check
// after a wiped signer Secret: an approval after it names it as its base.
type SignInRecoveryView struct {
	CellVersion uint64 `json:"cell_version"`
	CellSHA256  string `json:"cell_sha256"`
}

// SignInHelmView is GET /v1/identity/signin/helm: the customer's Helm
// identity file as this gateway reads it through the Kubernetes API, and
// what an approval of it would make. A gateway signs a Helm change by
// itself; an admin approves the Helm file only after a wiped signer
// Secret (Recovery).
type SignInHelmView struct {
	Content       string        `json:"content"`
	ContentSHA256 string        `json:"content_sha256"`
	BaseVersion   uint64        `json:"base_version"`
	BaseSHA256    string        `json:"base_sha256,omitempty"`
	Changes       []string      `json:"changes"`
	Checks        []SignInCheck `json:"checks"`
}
