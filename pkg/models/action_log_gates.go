package models

import "time"

// ActionLogCommandGatesView is GET /v1/action-log/command-gates on a
// remote cell's gateway or worker: the node's cell ids and each
// command-call gate, as the cell reports it and as the node keeps it
// (#2691). Only the node's own operator reads it (`sandboxd
// action-log-gate show`).
type ActionLogCommandGatesView struct {
	NodeID string `json:"node_id"`
	// Cells are the node's cell ids, from its own CA pin: the first is the
	// one the cluster goes by.
	Cells []string `json:"cells"`
	// CellVersionsFrom is the lowest cluster version the cell's servers
	// report now; 0 unknown.
	CellVersionsFrom int                    `json:"cell_versions_from"`
	Gates            []ActionLogCommandGate `json:"gates"`
}

// ActionLogCommandGate is one command-call gate.
type ActionLogCommandGate struct {
	Name string `json:"name"`
	// Version is the cluster version that turns it on.
	Version int `json:"version"`
	// Reported: the cell's servers report it on now.
	Reported bool `json:"reported"`
	// Latched: this node saw it on for its cell, and keeps it on.
	Latched   bool       `json:"latched"`
	LatchedAt *time.Time `json:"latched_at,omitempty"`
	// Held: latched while the cell reports it off. Every command is then
	// checked as strictly as before the drop.
	Held bool `json:"held"`
}

// ActionLogCommandGateLowerRequest is POST
// /v1/action-log/command-gates/lower: the operator's lowering of one
// gate's latch, for a rollback of the cell on purpose.
type ActionLogCommandGateLowerRequest struct {
	Gate   string `json:"gate"`
	Ticket string `json:"ticket"`
}

// ActionLogCommandGateLowerResult is the lowering's answer.
type ActionLogCommandGateLowerResult struct {
	Gate string `json:"gate"`
	// Lowered: a latch was stored and is gone. False when none was.
	Lowered bool   `json:"lowered"`
	Message string `json:"message"`
}
