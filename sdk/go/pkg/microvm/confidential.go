package microvm

import (
	"context"

	"github.com/aerol-ai/microvm/sdk/go/internal/apiclient"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

var (
	// ErrConfidentialUnavailable matches the *APIError (409, Code
	// "confidential_unavailable") a confidential create gets when no node
	// can run it now. Its Message says what is missing: any confidential
	// node, or one with the profile asked for.
	ErrConfidentialUnavailable = apiclient.ErrConfidentialUnavailable
	// ErrConfidentialUnsupported means the server is too old to know
	// CreateSandboxOptions.Confidential. It would make an ordinary sandbox,
	// so the client does not send the create.
	ErrConfidentialUnsupported = apiclient.ErrConfidentialUnsupported
	// ErrSealedEnv matches every error SealEnv returns for an env, a key or
	// a create it will not seal. Its texts never quote a name or a value
	// of the env.
	ErrSealedEnv = apiclient.ErrSealedEnv
)

// SealEnv seals env for a confidential create, so the sandbox's program
// gets it as its environment while the host never sees it. It puts the
// sealed box in opts.Confidential.SealedEnv, sets the "sealed" profile,
// and leaves opts.Env empty: plain env is refused on a confidential
// create.
//
// The env is sealed here, in this process, to the customer's KMS env key
// (ECC_NIST_P256, key usage KEY_AGREEMENT). Only the sandbox's measured
// guest opens it, after KMS checks the guest's attestation. No AerolVM
// server or worker can. envKey is that key's public half: the DER that KMS
// GetPublicKey returns, the base64 text `aws kms get-public-key --query
// PublicKey --output text` prints, or PEM. SealEnv asks the server
// (ConfidentialInfo) for the key's ARN and your owner, and refuses when the
// server names another key, so a server cannot swap in a key of its own.
//
// The box is bound to this create: its image digest (name the image as
// repo@sha256:... or set ImageDigest), its ContainerCommand, the sealed
// profile and your owner. So set those first, call SealEnv, then Create.
// Create sends the same box on every retry. Seal once per create: with
// CreateWithIdempotencyKey, a second SealEnv makes other bytes, which the
// same key refuses (idempotency_key_reused).
//
//	opts := sdktypes.CreateSandboxOptions{
//		Image:        "registry.example.com/app@sha256:...",
//		Confidential: &sdktypes.ConfidentialOptions{},
//	}
//	if err := client.SealEnv(ctx, &opts, envKeyDER, map[string]string{"API_TOKEN": token}); err != nil {
//		return err
//	}
//	sb, err := client.Create(ctx, opts)
func (c *Client) SealEnv(ctx context.Context, opts *sdktypes.CreateSandboxOptions, envKey []byte, env map[string]string) error {
	return c.inner.SealEnv(ctx, opts, envKey, env)
}

// ConfidentialInfo says whether a confidential create can be placed now
// (Available) and which profiles it can ask for. Any credential that may
// read sandboxes may call it. It is a read, so it is safe to retry, and it
// never names a node.
//
// Create calls it once by itself before the first create that sets
// Confidential, and stops with ErrConfidentialUnsupported on a server that
// does not know the field.
func (c *Client) ConfidentialInfo(ctx context.Context) (sdktypes.ConfidentialInfo, error) {
	return c.inner.ConfidentialInfo(ctx)
}
