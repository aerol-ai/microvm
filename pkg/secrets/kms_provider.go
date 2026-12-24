package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// KMSProvider seals secrets with a per-row DEK whose wrap material lives in
// KMS (or FakeKMS). Ciphertext still lands in BlobStore — KMS never stores
// the payload. Open skips recipient binding: any node that holds the row and
// can Unwrap via IAM may decrypt (removes WALL 2). Fan-out is still required
// for WALL 1 (bytes must reach the failover node).
//
// v4 envelopes bind sandbox identity into payload AAD and KMS EncryptionContext
// so ciphertext cannot be relabeled across sandboxes.
type KMSProvider struct {
	wrapper DataKeyWrapper
	store   BlobStore
	// local is the server key. A node that switched from local to a key
	// store still holds local rows; an untagged row is tried with it first,
	// then with AWS KMS (§12, eng D22).
	local *Cipher
}

// NewKMSProvider returns a Provider backed by wrapper + store.
func NewKMSProvider(wrapper DataKeyWrapper, store BlobStore) *KMSProvider {
	return &KMSProvider{wrapper: wrapper, store: store}
}

// Put seals s for recipients (recorded for fan-out targeting) and stores the
// envelope. Empty secrets return a zero Handle without writing a row.
func (p *KMSProvider) Put(ctx context.Context, sandboxID string, s Secrets, recipients []string) (Handle, error) {
	if s.IsEmpty() {
		return Handle{}, nil
	}
	if p == nil || p.wrapper == nil {
		return Handle{}, fmt.Errorf("%w: secret provider wrap backend is not configured", ErrProviderUnavailable)
	}
	if p.store == nil {
		return Handle{}, fmt.Errorf("cluster secret store is not configured")
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return Handle{}, fmt.Errorf("cluster secret sandbox id is required")
	}
	recipients = NormalizeRecipients(recipients)
	plain, err := json.Marshal(s)
	if err != nil {
		return Handle{}, fmt.Errorf("marshal cluster secrets: %w", err)
	}
	version := RefVersion
	incarnationID := IncarnationIDFromContext(ctx)
	if incarnationID == "" {
		return Handle{}, fmt.Errorf("cluster secret incarnation id is required")
	}
	ref := FormatRef(sandboxID, incarnationID, version)
	gen, err := p.store.NextSealGeneration(ctx, sandboxID)
	if err != nil {
		return Handle{}, err
	}
	binding := SealBinding{SandboxID: sandboxID, IncarnationID: incarnationID, Ref: ref, Version: version, Generation: gen}
	encCtx := EncryptionContextForBinding(binding)
	// The name of the key comes back in the same Encrypt answer: no call
	// is added to the create path.
	sealed, err := sealRawEnvelopeNamed(plain, recipients, binding, func(dek []byte) ([]byte, string, error) {
		return wrapNamed(ctx, p.wrapper, dek, encCtx)
	})
	if err != nil {
		return Handle{}, mapProviderWrapError(err)
	}
	blob := SecretBlob{
		Ref:            ref,
		SandboxID:      sandboxID,
		IncarnationID:  incarnationID,
		Version:        version,
		Recipients:     recipients,
		SealedPayload:  sealed,
		SealGeneration: gen,
	}
	if _, peers, ok := PutOutboxFromContext(ctx); ok {
		cp := append([]string(nil), peers...)
		blob.OutboxRecipients = &cp
	}
	if retired, ok := RetiredRecipientsFromContext(ctx); ok {
		cp := append([]string(nil), retired...)
		blob.RetiredRecipients = &cp
	}
	if err := p.store.Put(ctx, blob); err != nil {
		return Handle{}, err
	}
	return Handle{Ref: ref, Version: version, SealGeneration: gen}, nil
}

// Open resolves h to plaintext. sandboxID is verified against the v4 binding.
// nodeID is checked against the recipient set only for a local row left from
// before a switch to the key store; for key-store rows KMS IAM (or the Vault
// policy, or the HSM login) is the authorization boundary.
func (p *KMSProvider) Open(ctx context.Context, sandboxID string, h Handle, nodeID string) (Secrets, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if h.Ref == "" {
		return Secrets{}, nil
	}
	if p == nil || p.store == nil {
		return Secrets{}, fmt.Errorf("cluster secret store is not configured")
	}
	if sandboxID == "" {
		return Secrets{}, fmt.Errorf("%w: cluster secret sandbox id is required", ErrDecryptFailed)
	}
	parsed, handleErr := validateCurrentHandle(sandboxID, h)
	if handleErr != nil {
		return Secrets{}, handleErr
	}
	rec, err := p.store.Get(ctx, h.Ref)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Secrets{}, fmt.Errorf("%w: cluster secret ref %q not found", ErrNotFound, h.Ref)
		}
		return Secrets{}, err
	}
	if rec.Ref != h.Ref || rec.Version != h.Version {
		return Secrets{}, fmt.Errorf("%w: cluster secret ref %q version mismatch: placement=%d store=%d", ErrVersionMismatch, h.Ref, h.Version, rec.Version)
	}
	if rec.SandboxID == "" || sandboxID != rec.SandboxID {
		return Secrets{}, fmt.Errorf("%w: cluster secret sandbox_id mismatch", ErrDecryptFailed)
	}
	if rec.SealGeneration <= 0 {
		return Secrets{}, fmt.Errorf("%w: cluster secret seal generation is required", ErrDecryptFailed)
	}
	if h.SealGeneration != rec.SealGeneration {
		return Secrets{}, fmt.Errorf("%w: cluster secret ref %q generation mismatch: placement=%d store=%d", ErrVersionMismatch, h.Ref, h.SealGeneration, rec.SealGeneration)
	}
	if p.wrapper == nil {
		return Secrets{}, fmt.Errorf("%w: secret provider wrap backend is not configured", ErrProviderUnavailable)
	}
	incarnationID := strings.TrimSpace(rec.IncarnationID)
	if incarnationID == "" || parsed.IncarnationID != incarnationID || parsed.Version != rec.Version {
		return Secrets{}, fmt.Errorf("%w: cluster secret ref/incarnation binding is invalid", ErrDecryptFailed)
	}
	binding := SealBinding{
		SandboxID:     sandboxID,
		IncarnationID: incarnationID,
		Ref:           rec.Ref,
		Version:       rec.Version,
		Generation:    rec.SealGeneration,
	}
	encCtx := EncryptionContextForBinding(binding)
	if p.local != nil {
		if env, perr := parseEnvelope(rec.SealedPayload); perr == nil && WrappedKeyBackend(env.WrappedKey) == "" && opensLocally(env, p.local) {
			// A local row from before the switch: the local rules apply,
			// recipient check included.
			bag, err := OpenEnvelopeBound(p.local, rec.SealedPayload, nodeID, binding)
			if err != nil {
				return Secrets{}, mapProviderWrapError(fmt.Errorf("decrypt cluster secrets: %w", err))
			}
			return bag, nil
		} else if p.local.Revoked() && perr == nil && WrappedKeyBackend(env.WrappedKey) == "" {
			// A revoked server key cannot tell a local row from an AWS KMS
			// one; neither may be opened while the node is stopped.
			return Secrets{}, fmt.Errorf("%w: the server key was dropped", ErrKeyRevoked)
		}
	}
	plain, err := OpenRawEnvelopeExternalBound(rec.SealedPayload, binding, func(wrapped []byte) ([]byte, error) {
		return p.wrapper.Unwrap(ctx, wrapped, encCtx)
	})
	if err != nil {
		return Secrets{}, mapProviderWrapError(fmt.Errorf("decrypt cluster secrets: %w", err))
	}
	var bag Secrets
	if err := json.Unmarshal(plain, &bag); err != nil {
		return Secrets{}, fmt.Errorf("unmarshal cluster secrets: %w", err)
	}
	return bag, nil
}

// Delete removes all sealed rows for sandboxID.
func (p *KMSProvider) Delete(ctx context.Context, sandboxID string) error {
	if p == nil || p.store == nil {
		return nil
	}
	return p.store.DeleteForSandbox(ctx, sandboxID)
}

func mapProviderWrapError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrProviderUnavailable),
		errors.Is(err, ErrProviderThrottled),
		errors.Is(err, ErrProviderDenied),
		errors.Is(err, ErrDecryptFailed),
		errors.Is(err, ErrRecipientDenied),
		errors.Is(err, ErrNotFound),
		errors.Is(err, ErrVersionMismatch):
		return err
	default:
		return err
	}
}
