// Package controlplane is the neutral seam between sandboxd and an optional
// managed control plane. It declares small capability interfaces — caller-token
// validation, usage-sample reporting, and standing-driven fleet enforcement —
// and ships a no-op implementation that is the default in the open-source build.
//
// The open-source daemon links only against this package. A managed build wires
// a concrete Provider (backed by a private client) at startup; nothing about
// that client's behavior lives here. With the no-op Provider, sandboxd behaves
// byte-for-byte as it did before this seam existed: user tokens are rejected
// (leaving only the operator PAT path), usage reporting is discarded, and the
// enforcement loop does nothing.
package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
)

// ErrTokenRejected is returned by Validator.Validate for any token the control
// plane declines (or for every token under the no-op Provider). The API edge
// maps it to 401.
var ErrTokenRejected = errors.New("controlplane: token rejected")

// ErrAdmissionDenied is returned by Admitter.Admit when the caller's account is
// not permitted to create a sandbox right now (e.g. its access has been
// suspended or terminated by the control plane). It is a definite "no": the API
// edge maps it to 403. Distinct from ErrAdmissionUnavailable, which is a
// retryable "ask again later".
var ErrAdmissionDenied = errors.New("controlplane: admission denied")

// ErrAdmissionUnavailable is returned by Admitter.Admit when the control plane
// cannot vouch for the caller right now (standing data is not yet known and the
// contract's grace window has elapsed). It is retryable; the API edge maps it
// to 503 with a Retry-After hint.
var ErrAdmissionUnavailable = errors.New("controlplane: admission temporarily unavailable")

// Identity is the account a caller token resolves to. OwnerRef is the stable
// account key stamped onto sandboxes and usage samples; ExternalID is the
// provider's subject, used as the principal id (controlplane:<ExternalID>).
//
// Role and Name are optional. A managed provider may set Role to viewer or
// runner only, never a fleet role; empty means runner, which is exactly the
// owner-scoped verb set every managed caller had before roles existed
// (plans/identity-and-access.md §5.1, CEO review finding 1.4).
type Identity struct {
	ExternalID string
	OwnerRef   string
	Role       Role
	Name       string
}

// Access is the authenticated caller context attached by the API auth
// middleware and read by the service layer to enforce owner scoping
// (plans/identity-and-access.md §5.1: who, what, where).
//
// Fleet is scope, not power: true means the caller is unscoped and sees every
// owner (the PAT, a cluster peer, later a role bound to "*"); false means
// Identity.OwnerRef is the one owner the request is fenced to. Fleet was named
// Operator before roles existed, when the one bit meant both "unscoped" and
// "operator powers"; an auditor needs the first without the second, so the
// powers move to Role and Principal (task T2's permission checks).
//
// Background loops and internal calls run with no Access in context. The
// service layer treats "no Access present" as unscoped (fleet-wide) so those
// paths are never accidentally constrained — only an explicit non-fleet
// Access narrows visibility.
type Access struct {
	Identity Identity
	Fleet    bool
	Role     Role
	// Principal is who made the request; its ID is what audit records and
	// trace attributes name.
	Principal Principal
	// Via is the edge node's id when a peer forwarded the request over mTLS.
	// It comes from the verified peer certificate, never from a header.
	Via string
	// ExpiresAt is when the presented credential stops working; zero for
	// credentials that do not expire (the PAT, managed provider tokens).
	ExpiresAt time.Time
	// IssuedAt is when the presented credential was made; zero when the
	// credential does not say. An API token sets it, so its holder can
	// tell how much of its life is left (GET /v1/whoami): the remote
	// cell's operator renews its enrollment credential at 2/3 of it
	// (#2300).
	IssuedAt time.Time
	// MCPOnly marks a credential that is valid only on /mcp or on a forward a
	// peer marked X-Cluster-Surface: mcp (an OAuth access token whose audience
	// is one of an issuer's mcp_audiences, §5.14). The API edge refuses it
	// everywhere else. No T1 authenticator sets it.
	MCPOnly bool
	// Bindings is every role binding the credential matched, first match
	// first (an OIDC token can match several identity-file bindings, §5.3).
	// Role, Fleet and Identity.OwnerRef describe the one team selection
	// picked: the first, unless X-AerolVM-Team names another. Empty for a
	// credential with exactly one binding (the PAT, a node, a managed
	// account, an avm_ token). The slice is shared with the verified-token
	// cache: read it, never write it.
	Bindings []TeamBinding
	// ClaimNames, for an OIDC caller, names its issuer's claims, for
	// `whoami --explain` (D22). nil for every other credential.
	ClaimNames *ClaimNames
	// SandboxToken is the verified claims of a sandbox token caller
	// (PrincipalSandboxToken): the one sandbox, port, path prefix and
	// methods it covers. The API edge refuses the token on every request
	// they do not cover, and Can grants it sandbox.exec only. nil for every
	// other credential.
	SandboxToken *sandboxtoken.Claims
	// NodeRole is the admitted role of a node principal (PrincipalNode):
	// NodeRoleServer, NodeRoleWorker, NodeRoleIngress, or "" when the
	// receiving node could not read it. Only a server's holds a role
	// (NodeAccess). Empty for every other credential.
	NodeRole string
	// FleetTicket is the ticket of a fleet ticket caller
	// (PrincipalFleetTicket). The API edge took it only on the one route
	// and request it names, and Can grants it one verb: fleet.admin, or
	// token.write for the enrollment credential's actions. nil for every
	// other credential.
	FleetTicket *FleetTicketCall
}

type accessCtxKey struct{}

// ContextWithAccess returns a child context carrying a. The auth middleware
// calls this after authenticating; downstream service methods read it back via
// AccessFromContext.
func ContextWithAccess(ctx context.Context, a Access) context.Context {
	return context.WithValue(ctx, accessCtxKey{}, a)
}

// AccessFromContext returns the Access attached to ctx, if any. ok is false for
// background loops and internal calls that never went through the auth edge —
// callers must treat that as unscoped (operator-equivalent) access.
func AccessFromContext(ctx context.Context) (Access, bool) {
	a, ok := ctx.Value(accessCtxKey{}).(Access)
	return a, ok
}

// Sample is one neutral usage record. It carries units, never money — the
// managed side is solely responsible for any interpretation of these values.
type Sample struct {
	EventID     string
	OwnerRef    string
	SandboxID   string
	Kind        string
	Value       float64
	Unit        string
	WindowStart time.Time
	WindowEnd   time.Time
}

// Validator resolves a caller token to an Identity. Implementations are
// expected to cache internally; the daemon calls this per authenticated request
// for non-PAT tokens.
type Validator interface {
	Validate(ctx context.Context, token string) (Identity, error)
}

// Reporter ships usage samples toward the managed ingest. Implementations must
// be non-blocking enough to sit on the daemon's background loops without
// stalling them.
type Reporter interface {
	Report(ctx context.Context, batch []Sample) error
}

// FleetController is implemented by the service layer so the managed build can
// converge the fleet to a standing directive without the control-plane client
// knowing any orchestration internals. Every method must be idempotent.
type FleetController interface {
	StopByOwner(ctx context.Context, ownerRef string) error
	RestoreByOwner(ctx context.Context, ownerRef string) error
	DeleteByOwner(ctx context.Context, ownerRef string) error
	FireWebhook(ctx context.Context, ownerRef, level string) error
}

// Enforcement is the background standing loop. Start is called once at daemon
// boot by the managed build; the no-op Start returns immediately.
type Enforcement interface {
	Start(ctx context.Context)
}

// Admitter is the create-admission gate. The daemon consults it before
// reserving capacity for a new sandbox: a non-nil error refuses the create
// (e.g. the owner's account is suspended, or fleet standing is unknown beyond
// the contract grace). The no-op Admitter admits everything, so the
// open-source build never gates creates.
type Admitter interface {
	Admit(ctx context.Context, ownerRef string) error
}

// AuditHead is a hash-chain head shipped to an off-node witness so retroactive
// tampering of a node's local audit log is detectable. Hex digest only — never
// plaintext audit payloads.
type AuditHead struct {
	NodeID   string
	HeadHex  string
	EventID  string
	Observed time.Time
	// Handoff is set only when the head is a move's pinned handoff: where
	// the records it lists went. A witness stores it with the head (the S3
	// witness in its body, pkg/auditwitness); one that cannot may drop it,
	// and a verifier then just cannot check that the target kept them.
	Handoff *AuditHandoffNote
}

// AuditHandoffNote names a move's target, how many records it carried,
// and a plain sha256 of the sandbox id and its lifetime (never the id;
// auditlog.HandoffSandboxKey).
type AuditHandoffNote struct {
	Target  string
	Records int
	Sandbox string
	// RetentionDays is the source's audit retention, as its handoff pins it
	// (auditlog.Handoff.RetentionDays; 0: never cut).
	RetentionDays int
}

// WitnessReceipt is the witness's acknowledgment that a head was recorded.
type WitnessReceipt struct {
	RecordedAt time.Time
	ReceiptID  string
	// HandoffNoted is true when the witness also stored the head's
	// AuditHead.Handoff note where a verifier finds it. False for a head
	// with no note, and for a witness that keeps none: the head is still
	// witnessed either way.
	HandoffNoted bool
}

// Witness records audit-chain heads off-node. No-op unless a provider or
// SB_AUDIT_WITNESS_BACKEND supplies one (pkg/auditwitness: an S3 bucket with
// Object Lock); a provider's witness wins. Enterprise mode requires a real
// Witness (see SB_SECRET_AUDIT_EXTERNAL_WITNESS).
type Witness interface {
	WitnessHeads(ctx context.Context, heads []AuditHead) (WitnessReceipt, error)
	// LastWitnessedHead returns the most recent head the witness recorded for
	// nodeID. ok is false when the witness has never recorded a head for that
	// node (distinct from a transport error).
	LastWitnessedHead(ctx context.Context, nodeID string) (headHex string, ok bool, err error)
}

// WitnessAnchorReader is a Witness that can read back the head it stored
// last under an old day's key, with its own time for it: the retention
// anchor (pkg/auditlog RetentionAnchor, #2666). A node with an external
// witness cuts a retention stub only before its anchor, so the offline
// verifier can prove the stub. Optional: with a witness that is not one,
// such a node cuts no stub, and its expired records stay whole until
// retention can drop them from the start of the log.
type WitnessAnchorReader interface {
	// AnchorHead reads nodeID's newest head key on or before day. ok is
	// false when there is none.
	AnchorHead(ctx context.Context, nodeID string, day time.Time) (a AnchorHead, ok bool, err error)
}

// AnchorHead is one day key's current head, as the witness stored it.
type AnchorHead struct {
	HeadHex string
	// StoredAt is the witness's own time for this version (S3
	// LastModified), never the node's.
	StoredAt time.Time
	// Day is the key's UTC day.
	Day time.Time
}

// AuditEventBatch is a JSONL-oriented batch of audit event payloads for
// off-node export. Payloads are already-redacted JSON objects (never plaintext
// secrets). Offset is an opaque exporter cursor.
type AuditEventBatch struct {
	NodeID string
	Offset string
	// BatchID is deterministic for node + local offset + payload. Including the
	// payload digest prevents retention rewrites from reusing an old offset's
	// idempotency key.
	BatchID   string
	Events    []json.RawMessage
	ShippedAt time.Time
}

// AuditExporter ships full audit event batches off-node (SIEM / object store).
// Distinct from Witness (heads only). Optional; when unset, disk loss loses
// events that were never exported.
type AuditExporter interface {
	ExportEvents(ctx context.Context, batch AuditEventBatch) (nextOffset string, err error)
}

// OptionalExportEvents is implemented by Witness backends that also accept
// full event batches. Detected via type assertion at boot.
type OptionalExportEvents interface {
	ExportEvents(ctx context.Context, batch AuditEventBatch) (nextOffset string, err error)
}

// Provider bundles the capabilities a build supplies to the daemon. The
// open-source build uses Noop(); a managed build constructs one backed by the
// private client. Passed explicitly into the API server and background wiring —
// there is no global registry, so the dependency stays visible and testable.
//
// EnforcementFor is a factory rather than a ready Enforcement because the
// FleetController it drives is the service layer, which only exists partway
// through daemon boot. The daemon calls EnforcementFor(svc).Start(ctx) once the
// service is constructed. A nil factory (or one returning the no-op) means no
// enforcement loop runs.
type Provider struct {
	Validator      Validator
	Reporter       Reporter
	Admitter       Admitter
	Witness        Witness
	AuditExporter  AuditExporter
	EnforcementFor func(FleetController) Enforcement
	// CredentialRenewal may refuse an enrollment credential's renewal
	// (credential_renewal.go).
	CredentialRenewal CredentialRenewal
}

// Noop returns a Provider whose capabilities do nothing: every token is
// rejected, every report is dropped, every create is admitted, and enforcement
// never runs. This is the open-source default and the safe fallback whenever
// the feature is disabled.
func Noop() Provider {
	return Provider{
		Validator:      noopValidator{},
		Reporter:       noopReporter{},
		Admitter:       noopAdmitter{},
		Witness:        noopWitness{},
		AuditExporter:  noopAuditExporter{},
		EnforcementFor: func(FleetController) Enforcement { return noopEnforcement{} },
		// Every renewal is allowed.
		CredentialRenewal: noopCredentialRenewal{},
	}
}

// WithDefaults fills any nil capability on p with its no-op equivalent, so a
// managed build can supply only the pieces it has wired without risking a nil
// dereference on the others.
func (p Provider) WithDefaults() Provider {
	if p.Validator == nil {
		p.Validator = noopValidator{}
	}
	if p.Reporter == nil {
		p.Reporter = noopReporter{}
	}
	if p.Admitter == nil {
		p.Admitter = noopAdmitter{}
	}
	if p.Witness == nil {
		p.Witness = noopWitness{}
	}
	if p.AuditExporter == nil {
		p.AuditExporter = noopAuditExporter{}
	}
	if p.EnforcementFor == nil {
		p.EnforcementFor = func(FleetController) Enforcement { return noopEnforcement{} }
	}
	if p.CredentialRenewal == nil {
		p.CredentialRenewal = noopCredentialRenewal{}
	}
	return p
}

// HasExternalValidator reports whether p.Validator is a non-noop
// implementation, i.e. whether the provider brings its own caller login.
// sandboxd's own identity (SB_IDENTITY_ENABLED) refuses to boot next to one:
// two identity sources would have to share one owner namespace.
func (p Provider) HasExternalValidator() bool {
	return !IsNoopValidator(p.Validator)
}

// IsNoopValidator reports whether v rejects every token: nil or the no-op
// validator. The API edge uses it to label refusals "unknown" rather than
// "controlplane" when no provider is wired.
func IsNoopValidator(v Validator) bool {
	if v == nil {
		return true
	}
	_, isNoop := v.(noopValidator)
	return isNoop
}

// HasExternalWitness reports whether p.Witness is a non-noop implementation.
func (p Provider) HasExternalWitness() bool {
	if p.Witness == nil {
		return false
	}
	_, isNoop := p.Witness.(noopWitness)
	return !isNoop
}

// HasAuditExporter reports whether p.AuditExporter is a non-noop implementation.
func (p Provider) HasAuditExporter() bool {
	if p.AuditExporter == nil {
		return false
	}
	_, isNoop := p.AuditExporter.(noopAuditExporter)
	return !isNoop
}

type noopValidator struct{}

func (noopValidator) Validate(context.Context, string) (Identity, error) {
	return Identity{}, ErrTokenRejected
}

type noopReporter struct{}

func (noopReporter) Report(context.Context, []Sample) error { return nil }

type noopAdmitter struct{}

func (noopAdmitter) Admit(context.Context, string) error { return nil }

type noopWitness struct{}

func (noopWitness) WitnessHeads(context.Context, []AuditHead) (WitnessReceipt, error) {
	return WitnessReceipt{}, nil
}

func (noopWitness) LastWitnessedHead(context.Context, string) (string, bool, error) {
	return "", false, nil
}

type noopAuditExporter struct{}

func (noopAuditExporter) ExportEvents(context.Context, AuditEventBatch) (string, error) {
	return "", nil
}

type noopEnforcement struct{}

func (noopEnforcement) Start(context.Context) {}
