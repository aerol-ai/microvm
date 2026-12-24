package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/pkg/ringwire"
)

// The rewrap sweep (plans/customer-key-custody.md §11, §12). Rotating a key
// is free; retiring the old version is not, because every row sealed earlier
// still wraps its data key under it. The sweep moves each row's WrappedKey
// onto the sealing provider's current key. The payload, its AAD, the seal
// generation and the ref stay the same.

// WrappedKeyVersion names the key a wrapped key is under: "vault:v3" for
// Vault Transit, "p11:<label>" for PKCS#11, "" for an untagged key (local or
// AWS KMS, whose bytes do not name the key: its rows carry the name beside
// them, WrappedUnder).
func WrappedKeyVersion(w []byte) string { return ringwire.KeyVersion(w) }

// KeyVersioner is a key store that names its current key in the form
// WrappedKeyVersion uses. AWS KMS names one only while a move to another
// key is under way (AWSKMS.CurrentKeyVersion).
type KeyVersioner interface {
	CurrentKeyVersion(ctx context.Context) (string, error)
}

// CurrentKeyVersion asks w (through the limiter and the router) for the
// sealing provider's current key. ok is false when the provider has no
// versions to move between (AWS KMS with one key).
func CurrentKeyVersion(ctx context.Context, w DataKeyWrapper) (version string, ok bool, err error) {
	v, isVersioner := w.(KeyVersioner)
	if !isVersioner {
		return "", false, nil
	}
	version, err = v.CurrentKeyVersion(ctx)
	if errors.Is(err, errNoKeyVersions) {
		return "", false, nil
	}
	return version, err == nil, err
}

// errNoKeyVersions is what a wrapper in the chain returns when the backend
// behind it has no key versions.
var errNoKeyVersions = errors.New("the key store has no key versions")

// NamedWrapper is a key store whose wrapped bytes do not name the key they
// are under (AWS KMS, #1994): WrapNamed also returns that name, in the form
// WrappedKeyVersion gives a tagged backend's, "" when it cannot tell.
type NamedWrapper interface {
	WrapNamed(ctx context.Context, dek []byte, encCtx map[string]string) (wrapped []byte, under string, err error)
}

// wrapNamed wraps dek with w and names the key it went under when w can
// say; a tagged backend's bytes name it themselves, so under is "".
func wrapNamed(ctx context.Context, w DataKeyWrapper, dek []byte, encCtx map[string]string) ([]byte, string, error) {
	if nw, ok := w.(NamedWrapper); ok {
		return nw.WrapNamed(ctx, dek, encCtx)
	}
	wrapped, err := w.Wrap(ctx, dek, encCtx)
	return wrapped, "", err
}

// WrapNamed implements NamedWrapper for the router: the sealing provider's
// name for the key, when it gives one.
func (r *Router) WrapNamed(ctx context.Context, dek []byte, encCtx map[string]string) ([]byte, string, error) {
	nw, ok := r.namedSeal()
	if !ok {
		wrapped, err := r.Wrap(ctx, dek, encCtx)
		return wrapped, "", err
	}
	var under string
	wrapped, err := r.do(ctx, r.sealName, "wrap", func(ctx context.Context) ([]byte, error) {
		w, u, err := nw.WrapNamed(ctx, dek, encCtx)
		under = u
		return w, err
	})
	return wrapped, under, err
}

func (r *Router) namedSeal() (NamedWrapper, bool) {
	if r == nil {
		return nil, false
	}
	nw, ok := r.seal.(NamedWrapper)
	return nw, ok
}

// WrapNamed implements NamedWrapper for the limiter, in the same slot as
// Wrap.
func (l *limitedWrapper) WrapNamed(ctx context.Context, dek []byte, encCtx map[string]string) ([]byte, string, error) {
	nw, ok := l.inner.(NamedWrapper)
	if !ok {
		wrapped, err := l.Wrap(ctx, dek, encCtx)
		return wrapped, "", err
	}
	var under string
	wrapped, err := l.call(ctx, func(ctx context.Context) ([]byte, error) {
		w, u, err := nw.WrapNamed(ctx, dek, encCtx)
		under = u
		return w, err
	})
	return wrapped, under, err
}

// CurrentKeyVersion implements KeyVersioner for the router: the sealing
// provider's current key.
func (r *Router) CurrentKeyVersion(ctx context.Context) (string, error) {
	if r == nil {
		return "", errNoKeyVersions
	}
	if v, ok := r.seal.(KeyVersioner); ok {
		return v.CurrentKeyVersion(ctx)
	}
	return "", errNoKeyVersions
}

// CurrentKeyVersion implements KeyVersioner for the limiter. The one call
// per sweep pass takes a background slot like the sweep's other calls.
func (l *limitedWrapper) CurrentKeyVersion(ctx context.Context) (string, error) {
	v, ok := l.inner.(KeyVersioner)
	if !ok {
		return "", errNoKeyVersions
	}
	release, err := l.acquire(ctx, callBackground)
	if err != nil {
		return "", err
	}
	defer release()
	return v.CurrentKeyVersion(ctx)
}

// RowState is a sealed row's place relative to the sealing provider.
type RowState int

const (
	// RowCurrent needs nothing.
	RowCurrent RowState = iota
	// RowStale is wrapped under an older version or label of the sealing
	// provider, or is a local row on a node that seals with a key store
	// (§12): the sweep rewraps it.
	RowStale
	// RowForeign is wrapped by a backend the node does not seal with (an
	// external to external switch, which v1 does not support). Left alone.
	RowForeign
)

// ClassifyRow places sealed relative to the sealing provider's current key
// version (current is "" for AWS KMS with one key). local is the server
// key: an untagged row it opens is a local row.
func ClassifyRow(sealed []byte, local *Cipher, provider, current string) (RowState, error) {
	env, err := parseEnvelope(sealed)
	if err != nil {
		return RowCurrent, err
	}
	provider = NormalizeProviderName(provider)
	backend := WrappedKeyBackend(env.WrappedKey)
	if backend == "" {
		if provider != ProviderLocal && opensLocally(env, local) {
			return RowStale, nil
		}
		switch provider {
		case ProviderLocal:
			return RowCurrent, nil
		case ProviderAWSKMS:
			// AWS KMS names a version only while a move to another key is
			// under way (AWSKMS.CurrentKeyVersion). Then a row not named
			// for the current key is stale: one under the other key, and
			// one from before the names, which could be under either
			// (#1994).
			if current == "" || env.WrappedUnder == current {
				return RowCurrent, nil
			}
			return RowStale, nil
		}
		return RowForeign, nil
	}
	if backend != provider {
		return RowForeign, nil
	}
	if current == "" || WrappedKeyVersion(env.WrappedKey) == current {
		return RowCurrent, nil
	}
	if backend == ProviderVault && vaultVersionNumber(WrappedKeyVersion(env.WrappedKey)) > vaultVersionNumber(current) {
		// Newer than what the key store just named (a rotation mid-pass):
		// not stale.
		return RowCurrent, nil
	}
	return RowStale, nil
}

// RowKeyName is the key an AWS KMS row names (#1994), "awskms:<key id>",
// or "" for a row with no name or that does not parse. The sweep reads it
// on a node with one key, where ClassifyRow counts every row current: a
// row named for another key does not open there.
func RowKeyName(sealed []byte) string {
	env, err := parseEnvelope(sealed)
	if err != nil {
		return ""
	}
	return env.WrappedUnder
}

func vaultVersionNumber(v string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(v, tagVault+"v"))
	return n
}

// opensLocally reports whether the server key opens env's data key: a local
// row. GCM authenticates the attempt, so a wrong guess fails cleanly.
func opensLocally(env sealedSecretsEnvelope, local *Cipher) bool {
	_, err := localDataKey(env, local)
	return err == nil
}

func localDataKey(env sealedSecretsEnvelope, local *Cipher) ([]byte, error) {
	if local == nil {
		return nil, errors.New("no server key")
	}
	recipients, binding, err := envelopeBinding(env)
	if err != nil {
		return nil, err
	}
	return local.DecryptWithAAD(env.WrappedKey, KeyAADBound(recipients, binding))
}

// RewrapEnvelope moves sealed's data key onto w's current key: the key is
// opened with the server key (a local row) or w, checked against the
// payload, and wrapped again. Everything else in the envelope is kept, so
// the result is the same secret by SameEnvelopeContent.
func RewrapEnvelope(ctx context.Context, sealed []byte, local *Cipher, w DataKeyWrapper) ([]byte, error) {
	env, err := parseEnvelope(sealed)
	if err != nil {
		return nil, err
	}
	recipients, binding, err := envelopeBinding(env)
	if err != nil {
		return nil, err
	}
	encCtx := EncryptionContextForBinding(binding)
	dek, lerr := localDataKey(env, local)
	if lerr != nil {
		if errors.Is(lerr, ErrKeyRevoked) {
			return nil, lerr
		}
		if dek, err = w.Unwrap(ctx, env.WrappedKey, encCtx); err != nil {
			return nil, fmt.Errorf("rewrap: open data key: %w", err)
		}
	}
	if _, err := OpenEnvelopePayloadBound(dek, env.Payload, recipients, binding); err != nil {
		return nil, fmt.Errorf("rewrap: data key does not open the payload: %w", err)
	}
	wrapped, under, err := wrapNamed(ctx, w, dek, encCtx)
	if err != nil {
		return nil, fmt.Errorf("rewrap: wrap data key: %w", err)
	}
	env.WrappedKey, env.WrappedUnder = wrapped, under
	out, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("rewrap: marshal envelope: %w", err)
	}
	return out, nil
}

// SameEnvelopeContent reports whether a and b are the same sealed secret
// apart from WrappedKey and the name of the key it is under (eng D3): after
// a rewrap two holders of one generation hold different bytes for the same
// content.
func SameEnvelopeContent(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	ea, err := parseEnvelope(a)
	if err != nil {
		return false
	}
	eb, err := parseEnvelope(b)
	if err != nil {
		return false
	}
	ea.WrappedKey, eb.WrappedKey = nil, nil
	ea.WrappedUnder, eb.WrappedUnder = "", ""
	ea.Recipients, eb.Recipients = NormalizeRecipients(ea.Recipients), NormalizeRecipients(eb.Recipients)
	ja, _ := json.Marshal(ea)
	jb, _ := json.Marshal(eb)
	return bytes.Equal(ja, jb)
}

func parseEnvelope(sealed []byte) (sealedSecretsEnvelope, error) {
	var env sealedSecretsEnvelope
	if err := json.Unmarshal(sealed, &env); err != nil {
		return env, fmt.Errorf("%w: unmarshal cluster secret envelope: %v", ErrDecryptFailed, err)
	}
	if env.Version != EnvelopeVersion || len(env.WrappedKey) == 0 || len(env.Payload) == 0 {
		return env, fmt.Errorf("%w: not a complete v%d cluster secret envelope", ErrDecryptFailed, EnvelopeVersion)
	}
	return env, nil
}

func envelopeBinding(env sealedSecretsEnvelope) ([]string, SealBinding, error) {
	recipients, err := requireRecipients(env.Recipients)
	if err != nil {
		return nil, SealBinding{}, err
	}
	binding, err := requireSealBinding(SealBinding{
		SandboxID: env.SandboxID, IncarnationID: env.IncarnationID, Ref: env.Ref,
		Version: env.RefVersion, Generation: env.Generation,
	})
	return recipients, binding, err
}
