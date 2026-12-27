package worker

import (
	"errors"
	"strings"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// set_audit_binding (#2059): sandboxd hands a running sandbox a new egress
// audit capability before its capability runs out, and after the ingest
// key changes. Only the binding the egress observer reads changes; the
// guest keeps running. A refused swap keeps the binding the sandbox has.

// ErrAuditBindingUnsupported is a worker from before set_audit_binding. It
// keeps the capability it was given at start.
var ErrAuditBindingUnsupported = errors.New("worker does not take a new audit capability while running")

// residentUnsupportedReply is how a resident host from before
// set_audit_binding refuses a message it does not know (ResidentServer's
// unsupported). That text is fixed in the workers already running.
const residentUnsupportedReply = "not supported in resident-host mode"

// auditBindingRefusal starts every refusal of set_audit_binding by a
// worker that knows it (SupportsAuditBinding reads it).
const auditBindingRefusal = "set_audit_binding: "

// auditBindingStaleReply is the refusal of a push for another incarnation
// than the one running (replaceAuditBinding). The client reads it as
// ErrAuditBindingStale.
const auditBindingStaleReply = "the running sandbox is another incarnation"

// ErrAuditBindingStale is a push for an incarnation the worker no longer
// runs: minted before a restore or recreate bound a new one. The worker
// keeps the binding it has; nothing is left to refresh.
var ErrAuditBindingStale = errors.New("audit capability is for another incarnation than the one running")

// checkAuditBindingSwap refuses a capability that is empty, or that names
// another sandbox or incarnation than the message: a mixed-up push must
// not file one sandbox's records under another.
func checkAuditBindingSwap(sandboxID string, p setAuditBindingPayload) error {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return errors.New(auditBindingRefusal + "sandbox id required")
	}
	sb, inc, _, ok := auditlog.CapabilityFields(p.Capability)
	if !ok {
		return errors.New(auditBindingRefusal + "a well-formed capability is required")
	}
	if sb != sandboxID || inc != strings.TrimSpace(p.IncarnationID) {
		return errors.New(auditBindingRefusal + "the capability names another sandbox or incarnation")
	}
	return nil
}

// replaceAuditBinding replaces sandboxID's binding in bindings, under the
// caller's lock. It never adds one: a sandbox with no binding is not
// running here, and a push must not bring a stopped sandbox's records back.
// Nor does it change the incarnation: a push minted before a restore or a
// recreate that lands after it would file the new lifetime's records
// under the old one. Start, restore and recreate bind the incarnation;
// a push only renews its capability.
func replaceAuditBinding(bindings map[string]egressAuditBinding, sandboxID string, p setAuditBindingPayload) error {
	sandboxID = strings.TrimSpace(sandboxID)
	cur, ok := bindings[sandboxID]
	if !ok {
		return errors.New(auditBindingRefusal + "no running sandbox " + sandboxID + " here")
	}
	if cur.incarnationID != strings.TrimSpace(p.IncarnationID) {
		return errors.New(auditBindingRefusal + auditBindingStaleReply)
	}
	bindings[sandboxID] = egressAuditBinding{capability: strings.TrimSpace(p.Capability), incarnationID: strings.TrimSpace(p.IncarnationID)}
	return nil
}

func (s *Server) swapAuditBinding(sandboxID string, p setAuditBindingPayload) error {
	if err := checkAuditBindingSwap(sandboxID, p); err != nil {
		return err
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	return replaceAuditBinding(s.auditBindings, sandboxID, p)
}

func (s *ResidentServer) swapAuditBinding(sandboxID string, p setAuditBindingPayload) error {
	if err := checkAuditBindingSwap(sandboxID, p); err != nil {
		return err
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	return replaceAuditBinding(s.auditBindings, sandboxID, p)
}

// serveSetAuditBinding answers one set_audit_binding message.
func serveSetAuditBinding(env Envelope, swap func(string, setAuditBindingPayload) error, replyOK func(string) error, replyErr func(string, error) error) error {
	var p setAuditBindingPayload
	if err := decodePayload(env.Payload, &p); err != nil {
		return replyErr(env.SandboxID, err)
	}
	if err := swap(env.SandboxID, p); err != nil {
		return replyErr(env.SandboxID, err)
	}
	return replyOK(env.SandboxID)
}
