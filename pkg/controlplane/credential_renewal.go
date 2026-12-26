package controlplane

import "context"

// CredentialRenewal is the seam an enrollment credential's renewal goes
// through (#2300): a remote cell's operator renews its own credential on
// the control cell, and a managed build may refuse it, for example for a
// closed or suspended account. The renewal is refused, with the named code
// credential_renewal_refused, and the refusal is audited like a renewal.
// Optional: the open-source build's no-op allows every renewal.
type CredentialRenewal interface {
	// AllowCredentialRenewal answers nil to allow the renewal, or the
	// reason it refuses. The message reaches the caller, so it names the
	// reason and nothing secret.
	AllowCredentialRenewal(ctx context.Context, req CredentialRenewalRequest) error
}

// CredentialRenewalRequest is a renewal the seam decides: the credential
// that asks and the successor the cell would make for it.
type CredentialRenewalRequest struct {
	// TokenID is the credential that asks, its public id (tok_...).
	TokenID string
	// SuccessorID is the successor's id, derived from TokenID.
	SuccessorID string
	// OwnerRef is the credential's team, as the token store keeps it.
	OwnerRef string
	// CellID is this cell's fleet id (SB_FLEET_CELL_ID), or "".
	CellID string
}

type noopCredentialRenewal struct{}

func (noopCredentialRenewal) AllowCredentialRenewal(context.Context, CredentialRenewalRequest) error {
	return nil
}
