package runtime

import (
	"context"
	"time"
)

// GuestAttestation is the result of one measured boot's attestation check
// (plans/security-gaps-m1-m4.md §5.2 point 7): a confidential Nitro VM's
// guest attested what it booted, and the driver checked the document
// (internal/runtime/firecracker nitro_guest.go). The service writes it to
// the audit log as a guest_attestation record. It holds no secret: PCRs, a
// hash and a nonce are public values.
type GuestAttestation struct {
	SandboxID string
	// Owner is the owner the guest measured into PCR18 (WithCreateOwner).
	Owner string
	// Verified is true only when the document passed every check and the
	// guest went on to boot.
	Verified bool
	// Check is GuestAttestationVerified, or why not: a pkg/nitroattest
	// check (its Check value) or one of the GuestAttestation* codes below.
	Check string
	// PCR0 and PCR16-18 are the document's, in hex, as it carried them: on
	// a refusal too, then unverified. Empty when no document was read.
	PCR0, PCR16, PCR17, PCR18, PCR19 string
	// DocumentSHA256 is the SHA-256 of the attestation document (the
	// COSE_Sign1), and Nonce the nonce sent with the request, both in hex.
	DocumentSHA256 string
	Nonce          string
}

// ConfidentialReporter is a runtime whose sandboxes on this node are
// confidential: the machine must not read their memory or their secrets
// (plans/security-gaps-m1-m4.md §5.1). The Firecracker driver on a Nitro
// node in confidential mode is one. The service asks it before a create, so
// nothing that would reach the guest through the host in the clear (env, a
// cloud identity token, TLS inspection, credential injection) gets that far.
type ConfidentialReporter interface {
	Confidential() bool
}

// IsConfidential reports whether rt says its sandboxes on this node are
// confidential. A runtime that does not implement ConfidentialReporter is
// not.
func IsConfidential(rt Runtime) bool {
	c, ok := rt.(ConfidentialReporter)
	return ok && c.Confidential()
}

// The GuestAttestation.Check codes that are not a document check.
const (
	// GuestAttestationVerified: the document passed every check.
	GuestAttestationVerified = "verified"
	// GuestAttestationMeasureMismatch: the guest measured other PCR16-19
	// than the sandbox's, before any document.
	GuestAttestationMeasureMismatch = "measure_mismatch"
	// GuestAttestationNoDocument: the guest answered the request without a
	// document.
	GuestAttestationNoDocument = "no_document"
	// GuestAttestationGuestFailed: the guest did not get as far as a
	// document (no dial, another protocol, a refused boot, a timeout), or
	// the boot failed after it.
	GuestAttestationGuestFailed = "guest_failed"
	// GuestAttestationReleaseRefused: a server made no nonce or released
	// no token for the guest (its D12 check, or the guest's identity).
	GuestAttestationReleaseRefused = "release_refused"
)

// GuestReleaser releases a confidential guest's secrets (plans/security-
// gaps-m1-m4.md §5.2 point 4; eng review D7, D12, D13): a nonce from a
// server, then the guest's attestation on it for the sandbox's
// cloud-identity token, sealed to the guest's own key (pkg/attestbox). The
// worker carries the sealed token and cannot read it. *service.Service
// implements it; the Firecracker driver asks it during a confidential boot.
type GuestReleaser interface {
	GuestReleaseNonce(ctx context.Context, sandboxID string) ([]byte, error)
	ReleaseGuestToken(ctx context.Context, sandboxID string, nonce, nsmAnswer []byte) (GuestRelease, error)
}

// GuestRelease is a released token, sealed to the guest's key, and when
// it expires.
type GuestRelease struct {
	Sealed  []byte
	Expires time.Time
	// KeyID is the signing key's id (the token's kid): the sandbox's
	// identity row records it, as for a plain push.
	KeyID string
}
