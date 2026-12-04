package service

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/nitroattest"
)

// KindGuestAttestation is the audit record of one confidential boot's
// attestation check (plans/security-gaps-m1-m4.md §5.2 point 7): which
// sandbox, whether sandboxd verified the document its guest gave and, if
// not, why; and what the document said. A new Kind value and no new field,
// like key_custody_changed, so every build, older ones included,
// re-marshals the record byte for byte and the chain stays verifiable
// across a rollback or a mixed-version cluster.
//
// The fields it uses:
//   - result: success when the document passed every check, else failure;
//   - reason: "verified", or why not, from a fixed list
//     (guestAttestationReasons), never free text;
//   - ref: what the document carried, as a reader checks it:
//     "pcr0=<hex> pcr16=<hex> pcr17=<hex> pcr18=<hex> document=sha256:<hex>
//     nonce=<hex>", each part only when known. PCRs, a hash and a nonce
//     are public values: nothing secret goes in.
const KindGuestAttestation = "guest_attestation"

// guestAttestationReasons is the fixed list a guest_attestation record's
// reason comes from; anything else is recorded as "error".
var guestAttestationReasons = map[string]bool{
	runtime.GuestAttestationVerified:          true,
	runtime.GuestAttestationMeasureMismatch:   true,
	runtime.GuestAttestationNoDocument:        true,
	runtime.GuestAttestationGuestFailed:       true,
	runtime.GuestAttestationReleaseRefused:    true,
	string(nitroattest.CheckNSMError):         true,
	string(nitroattest.CheckMalformed):        true,
	string(nitroattest.CheckRoot):             true,
	string(nitroattest.CheckChain):            true,
	string(nitroattest.CheckCertificateDates): true,
	string(nitroattest.CheckSignature):        true,
	string(nitroattest.CheckDigest):           true,
	string(nitroattest.CheckTimestamp):        true,
	string(nitroattest.CheckNonce):            true,
	string(nitroattest.CheckDebugMode):        true,
	string(nitroattest.CheckPCR):              true,
}

// guestAttestationHexRE bounds what goes into ref: lower-case hex of a
// SHA-512 at most. The driver writes only hex there; this keeps it so.
var guestAttestationHexRE = regexp.MustCompile(`^[0-9a-f]{1,128}$`)

// RecordGuestAttestation writes one guest_attestation record for a
// confidential boot's attestation check. The Firecracker driver calls it at
// the end of every measured boot, on the create or start path
// (firecracker.GuestAttestationRecorder), so it never blocks on disk: the
// sink's Emit is a buffered send. Its one lookup is the sandbox's audit
// identity (incarnation and owner), memoized once the sandbox's row exists.
// A node with no audit log records nothing.
func (s *Service) RecordGuestAttestation(_ context.Context, rec runtime.GuestAttestation) {
	if s == nil || strings.TrimSpace(rec.SandboxID) == "" {
		return
	}
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	incarnationID, ownerRef := s.AuditIdentityForSandbox(rec.SandboxID)
	if ownerRef == "" {
		// A create's row is written after the VM boots: the owner the guest
		// measured is the one the row will get (runtime.WithCreateOwner).
		ownerRef = strings.TrimSpace(rec.Owner)
	}
	result := secretAuditResultFailure
	if rec.Verified {
		result = secretAuditResultSuccess
	}
	reason := rec.Check
	if !guestAttestationReasons[reason] {
		reason = secretAuditReasonError
	}
	if rec.Verified && reason != runtime.GuestAttestationVerified {
		// Verified with another reason is a caller's mistake: record what
		// can be trusted, a failure.
		result, reason = secretAuditResultFailure, secretAuditReasonError
	}
	actor := s.auditActor()
	ev := SecretAuditEvent{
		Time:          time.Now().UTC(),
		Actor:         actor,
		NodeID:        actor,
		SandboxID:     strings.TrimSpace(rec.SandboxID),
		Ref:           guestAttestationRef(rec),
		Result:        result,
		Reason:        reason,
		Kind:          KindGuestAttestation,
		IncarnationID: incarnationID,
		OwnerRef:      ownerRef,
	}
	ensureSecretAuditEventID(&ev)
	sink.Emit(ev)
}

// guestAttestationRef is a record's ref: the document's PCRs, its hash and
// the nonce, each only when it is hex.
func guestAttestationRef(rec runtime.GuestAttestation) string {
	var parts []string
	for _, p := range []struct{ name, value, prefix string }{
		{"pcr0", rec.PCR0, ""},
		{"pcr16", rec.PCR16, ""},
		{"pcr17", rec.PCR17, ""},
		{"pcr18", rec.PCR18, ""},
		{"pcr19", rec.PCR19, ""},
		{"document", rec.DocumentSHA256, "sha256:"},
		{"nonce", rec.Nonce, ""},
	} {
		if guestAttestationHexRE.MatchString(p.value) {
			parts = append(parts, p.name+"="+p.prefix+p.value)
		}
	}
	return strings.Join(parts, " ")
}
