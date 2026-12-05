package apiclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// ErrSealedEnv matches every error SealEnv returns for an env, a key or a
// create it will not seal (envbox.ErrBox). Its texts never quote a name or
// a value of the env.
var ErrSealedEnv = envbox.ErrBox

// sha256DigestRE is a sha256 digest as the box's header names an image.
var sha256DigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// SealEnv seals env for a confidential create and puts the box in
// opts.Confidential.SealedEnv (pkg/envbox). Only the sandbox's measured
// guest opens it, with the customer's KMS env key: no AerolVM server or
// worker can. envKey is that key's public half, as the caller got it from
// KMS (GetPublicKey's DER, or the base64 text `aws kms get-public-key`
// prints, or PEM). The caller passes it so a server cannot swap in a key
// of its own: SealEnv asks the server (GET /v1/confidential) only for the
// key's ARN and the caller's owner, and refuses when the server names
// another key.
//
// Call it after opts names the image (by digest) and the command, and
// before Create: the box is bound to both. Create then sends opts as it
// is, on every retry, so seal once per create: a second seal makes other
// bytes, which the same Idempotency-Key refuses.
func (c *Client) SealEnv(ctx context.Context, opts *CreateOptions, envKey []byte, env map[string]string) error {
	if opts == nil || opts.Confidential == nil {
		return fmt.Errorf("%w: a sealed env needs a confidential create: set opts.Confidential before SealEnv", ErrSealedEnv)
	}
	if len(opts.Env) > 0 {
		return fmt.Errorf("%w: plain env on a confidential create would reach the host in the clear; pass it to SealEnv, which seals it", ErrSealedEnv)
	}
	profile := strings.ToLower(strings.TrimSpace(opts.Confidential.Profile))
	if profile != "" && profile != confidential.ProfileSealed {
		return fmt.Errorf("%w: a sealed env needs the %q profile: with %q the host can run commands in the guest and read the program's env",
			ErrSealedEnv, confidential.ProfileSealed, profile)
	}
	key, err := parseEnvKey(envKey)
	if err != nil {
		return err
	}
	// The env's own checks before any request, so a bad env costs no call.
	plain, err := envbox.EncodeEnv(env)
	clear(plain)
	if err != nil {
		return err
	}
	image, err := sealedImageDigest(opts)
	if err != nil {
		return err
	}
	info, err := c.sealedEnvInfo(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(info.EnvKey.PublicKey, key) {
		return fmt.Errorf("%w: the server's env key (%s) is not the key passed to SealEnv: seal with the public key of the key the server names, or fix the server's settings",
			ErrSealedEnv, info.EnvKey.KeyARN)
	}
	box, err := envbox.Seal(rand.Reader, key, envbox.Header{
		KeyARN:  info.EnvKey.KeyARN,
		Image:   image,
		Profile: confidential.ProfileSealed,
		Owner:   info.Owner,
		Command: confidential.CommandText(opts.ContainerCommand),
	}, env)
	if err != nil {
		return err
	}
	// A copy: the caller's Confidential may be shared with other options.
	sealed := *opts.Confidential
	sealed.Profile, sealed.SealedEnv = confidential.ProfileSealed, box
	opts.Confidential = &sealed
	return nil
}

// sealedEnvInfo reads the env key and the owner to seal for. Every seal
// asks: the owner depends on the credential, and the key can change. The
// answer also settles the check a confidential create makes first.
func (c *Client) sealedEnvInfo(ctx context.Context) (models.ConfidentialInfo, error) {
	info, err := c.ConfidentialInfo(ctx)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return info, fmt.Errorf("%w (GET %s/confidential: %v)", ErrConfidentialUnsupported, c.versionPrefix, err)
		}
		return info, err
	}
	c.confidentialSupported.Store(true)
	switch {
	case info.EnvKey == nil:
		return info, fmt.Errorf("%w: no node opens a sealed env now: GET %s/confidential names no env key", ErrConfidentialUnavailable, c.versionPrefix)
	case info.EnvKey.Alg != envbox.Version:
		return info, fmt.Errorf("%w: the server's env key is for %q; this SDK seals %s only: upgrade the SDK", ErrSealedEnv, info.EnvKey.Alg, envbox.Version)
	}
	return info, nil
}

// sealedImageDigest is the image digest the box's header names: the
// server checks it against the create's image once pinned
// (confidential.PulledDigest), so it comes from the same two fields.
func sealedImageDigest(opts *CreateOptions) (string, error) {
	image := strings.TrimSpace(opts.Image)
	pinned := strings.TrimSpace(opts.ImageDigest)
	if _, d, ok := strings.Cut(image, "@"); ok {
		if !sha256DigestRE.MatchString(d) {
			return "", fmt.Errorf("%w: the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it", ErrSealedEnv)
		}
		if pinned != "" && pinned != d {
			return "", fmt.Errorf("%w: the image names digest %s, and image_digest is %s", ErrSealedEnv, d, pinned)
		}
		return d, nil
	}
	if !sha256DigestRE.MatchString(pinned) {
		return "", fmt.Errorf("%w: the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it", ErrSealedEnv)
	}
	return pinned, nil
}

// pemPublicKey starts a PEM SubjectPublicKeyInfo.
const pemPublicKey = "-----BEGIN PUBLIC KEY-----"

// parseEnvKey reads the env key's public half in any form KMS's tools give
// it: DER (GetPublicKey), PEM, or the base64 text the AWS CLI prints. It
// returns the DER, checked as pkg/envbox checks it.
func parseEnvKey(raw []byte) ([]byte, error) {
	der := raw
	if len(raw) == 0 || raw[0] != 0x30 {
		text := bytes.TrimSpace(raw)
		if bytes.HasPrefix(text, []byte(pemPublicKey)) {
			block, rest := pem.Decode(text)
			if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
				return nil, fmt.Errorf("%w: the env key: not a SubjectPublicKeyInfo", ErrSealedEnv)
			}
			der = block.Bytes
		} else {
			decoded, err := base64.StdEncoding.DecodeString(string(bytes.Join(bytes.Fields(text), nil)))
			if err != nil {
				return nil, fmt.Errorf("%w: the env key: not a SubjectPublicKeyInfo", ErrSealedEnv)
			}
			der = decoded
		}
	}
	if _, err := envbox.ParsePublicKey(der); err != nil {
		return nil, fmt.Errorf("%w: the env key: %s", ErrSealedEnv, strings.TrimPrefix(err.Error(), ErrSealedEnv.Error()+": "))
	}
	return bytes.Clone(der), nil
}

// checkSealedEnvSandbox is checkConfidentialSandbox's part for a create
// that sent a sealed env: "" when the sandbox has it, else why not. A node
// on the way that drops the field would boot the program with no env.
func checkSealedEnvSandbox(asked *models.ConfidentialRequest, got *models.SandboxConfidential) string {
	if asked == nil || len(asked.SealedEnv) == 0 || got == nil {
		return ""
	}
	switch {
	case !got.SealedEnv:
		return "came back without its sealed env"
	case got.EnvDigest == "":
		// A server that keeps the box always names its digest.
		return "came back without its sealed env's digest"
	case got.EnvDigest != envbox.Digest(asked.SealedEnv):
		return "came back with another sealed env"
	}
	return ""
}
