// Package microvm is the Go client for AerolVM sandboxes. NewClient reads
// the server address and token from SB_API_URL and SB_PAT_TOKEN;
// NewClientWithConfig takes them directly. Client.Create starts a sandbox.
//
// # Confidential sandboxes: sealed env
//
// A confidential sandbox refuses plain Env, because the host would see it.
// Seal the env instead. SealEnv seals it in your process to your KMS env
// key, and only the sandbox's measured guest can open it. envKey is the
// key's public key, as aws kms get-public-key --query PublicKey --output
// text prints it (DER and PEM work too). The image must be named by its
// digest, or pinned with ImageDigest.
//
//	opts := sdktypes.CreateSandboxOptions{
//		Image:        "registry.example.com/team/app@sha256:<64 hex>",
//		Confidential: &sdktypes.ConfidentialOptions{},
//	}
//	if err := client.SealEnv(ctx, &opts, envKey, map[string]string{"API_TOKEN": token}); err != nil {
//		return err
//	}
//	sb, err := client.Create(ctx, opts)
//
// Seal once per create. With CreateWithIdempotencyKey, a second SealEnv
// makes other bytes, which the same key refuses (idempotency_key_reused):
// get the sandbox instead.
package microvm
