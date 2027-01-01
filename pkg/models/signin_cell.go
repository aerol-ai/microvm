package models

import "time"

// The wire shapes of a remote cell's own sign-in routes
// (/v1/cluster/signin/..., #2168 part 1): Aerol proposes a new identity
// file there, withdraws it, and reads where its proposals stand. This is
// planned: the routes are here, and Aerol sends no proposal yet.
// The customer reads and approves them at a gateway
// (/v1/identity/signin/..., signin_approvals.go).

// SignInProposeRequest is the body of POST /v1/cluster/signin/proposals.
// The console picks the id: the same id with the same base and content is
// the same proposal (a retry), anything else under it is refused (409).
type SignInProposeRequest struct {
	ID string `json:"id"`
	// BaseVersion is the version the change is made against: the cell's
	// current version (GET /v1/cluster/signin/file), 0 before any.
	BaseVersion uint64 `json:"base_version"`
	// Content is the whole identity file, as text.
	Content string `json:"content"`
}

// SignInCellFileView is GET /v1/cluster/signin/file: the version the cell
// holds, as the gateways sent it. It carries no content, and no approval:
// the cell cannot check one, and every node checks it before use.
type SignInCellFileView struct {
	// Version is 0 before any approved version: every node then uses the
	// customer's Helm file from the install.
	Version       uint64 `json:"version"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	// Source is console (an approved proposal), gateway (a file a gateway
	// signed by itself: a change to the Helm file, or the same file under
	// a new approval key), or install for version 0.
	Source     string     `json:"source"`
	ProposalID string     `json:"proposal_id,omitempty"`
	TakenAt    *time.Time `json:"taken_at,omitempty"`
}

// The sources of SignInCellFileView.
const (
	SignInCellSourceConsole = "console"
	SignInCellSourceGateway = "gateway"
	SignInCellSourceInstall = "install"
)

// SignInCellProposalList is GET /v1/cluster/signin/proposals: the
// proposals the cell holds, each with its status as the cell judges it
// (pending, stale or expired; an approved one is gone, and the file names
// it), and the file their bases count from.
type SignInCellProposalList struct {
	Proposals []SignInProposalView `json:"proposals"`
	File      SignInCellFileView   `json:"file"`
}
