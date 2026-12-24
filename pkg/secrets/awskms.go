package secrets

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
)

// kmsAPI is the subset of the AWS KMS client used by AWSKMS. Narrowed for tests.
type kmsAPI interface {
	Encrypt(ctx context.Context, params *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error)
	Decrypt(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
	DescribeKey(ctx context.Context, params *kms.DescribeKeyInput, optFns ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
}

// describeKeyTimeout bounds the extra call that tells a pending deletion from
// an outage; it must not stretch a failing create much past the KMS error.
const describeKeyTimeout = 2 * time.Second

// AWSKMS wraps DEKs with AWS KMS Encrypt/Decrypt. Ciphertext still lives in
// BlobStore; this only custodians the data key.
type AWSKMS struct {
	client kmsAPI
	keyID  string
	// decryptKeyIDs are other keys this node opens rows with and never
	// seals with (SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS): the old key, or the
	// next one, while a cell moves to another AWS KMS key. A KMS ciphertext
	// names its key, but Decrypt is always told which key to use, so a row
	// only ever opens with a key this node was given.
	decryptKeyIDs []string
}

// TagAWSKMS starts the name of the AWS KMS key a data key is wrapped under,
// "awskms:<key id>", in the form WrappedKeyVersion gives Vault and PKCS#11
// keys. The wrapped bytes do not carry it: an AWS ciphertext goes to KMS
// as it is, so the name rides next to it (WrappedUnder).
const TagAWSKMS = "awskms:"

// AWSKeyVersion names the AWS KMS key keyID points at, "awskms:<key id>",
// when keyID says it without a call: a key id or a key ARN. An alias can
// point at another key tomorrow, so it names none (ok false).
func AWSKeyVersion(keyID string) (string, bool) {
	id := strings.TrimSpace(keyID)
	if strings.HasPrefix(id, "arn:") {
		i := strings.Index(id, ":key/")
		if i < 0 {
			return "", false
		}
		id = id[i+len(":key/"):]
	}
	if id == "" || strings.ContainsAny(id, ":/") || strings.HasPrefix(id, "alias") {
		return "", false
	}
	return TagAWSKMS + id, true
}

// NewAWSKMS builds an AWSKMS from the default AWS config chain (env, shared
// config, IAM role). keyID is the CMK id/arn/alias (SB_SECRET_AWS_KMS_KEY_ID);
// decryptKeyIDs are keys it only opens with.
func NewAWSKMS(ctx context.Context, keyID string, decryptKeyIDs ...string) (*AWSKMS, error) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return nil, fmt.Errorf("SB_SECRET_AWS_KMS_KEY_ID is required when SB_SECRET_PROVIDER=awskms")
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: load aws config: %v", ErrProviderUnavailable, err)
	}
	return NewAWSKMSWithClient(kms.NewFromConfig(cfg), keyID, decryptKeyIDs...), nil
}

// NewAWSKMSWithClient is for tests that inject a fake kmsAPI.
func NewAWSKMSWithClient(client kmsAPI, keyID string, decryptKeyIDs ...string) *AWSKMS {
	a := &AWSKMS{client: client, keyID: strings.TrimSpace(keyID)}
	for _, id := range decryptKeyIDs {
		if id = strings.TrimSpace(id); id != "" && id != a.keyID {
			a.decryptKeyIDs = append(a.decryptKeyIDs, id)
		}
	}
	return a
}

// Wrap implements DataKeyWrapper via KMS Encrypt.
func (a *AWSKMS) Wrap(ctx context.Context, dek []byte, encCtx map[string]string) ([]byte, error) {
	wrapped, _, err := a.WrapNamed(ctx, dek, encCtx)
	return wrapped, err
}

// WrapNamed implements NamedWrapper: the key Encrypt used, from its answer,
// so an alias moved to another key names the new one.
func (a *AWSKMS) WrapNamed(ctx context.Context, dek []byte, encCtx map[string]string) ([]byte, string, error) {
	if a == nil || a.client == nil {
		return nil, "", fmt.Errorf("%w: aws kms client is not configured", ErrProviderUnavailable)
	}
	in := &kms.EncryptInput{
		KeyId:     aws.String(a.keyID),
		Plaintext: dek,
	}
	if len(encCtx) > 0 {
		in.EncryptionContext = encCtx
	}
	out, err := a.client.Encrypt(ctx, in)
	if err != nil {
		return nil, "", a.classify(ctx, a.keyID, err)
	}
	if out == nil || len(out.CiphertextBlob) == 0 {
		return nil, "", fmt.Errorf("%w: aws kms encrypt returned empty ciphertext", ErrProviderUnavailable)
	}
	under, _ := AWSKeyVersion(aws.ToString(out.KeyId))
	return out.CiphertextBlob, under, nil
}

// Unwrap implements DataKeyWrapper via KMS Decrypt: with the sealing key,
// then with each decrypt-only key while KMS says the row is under another
// key. Only a row under a listed key that is not the sealing one pays for
// more than one call, and only until the sweep moves it.
func (a *AWSKMS) Unwrap(ctx context.Context, wrapped []byte, encCtx map[string]string) ([]byte, error) {
	if a == nil || a.client == nil {
		return nil, fmt.Errorf("%w: aws kms client is not configured", ErrProviderUnavailable)
	}
	var err error
	for _, keyID := range append([]string{a.keyID}, a.decryptKeyIDs...) {
		var plain []byte
		if plain, err = a.decrypt(ctx, keyID, wrapped, encCtx); !isIncorrectKey(err) {
			return plain, err
		}
	}
	// Under a key this node does not list: like a Vault version below
	// min_decryption_version, the row is retired here, so the sweep counts
	// it and goes on instead of stopping the pass on it.
	return nil, fmt.Errorf("%w: aws kms: wrapped under a key that is neither SB_SECRET_AWS_KMS_KEY_ID nor listed in SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS: %v", ErrKeyVersionRetired, err)
}

func (a *AWSKMS) decrypt(ctx context.Context, keyID string, wrapped []byte, encCtx map[string]string) ([]byte, error) {
	in := &kms.DecryptInput{
		CiphertextBlob: wrapped,
		KeyId:          aws.String(keyID),
	}
	if len(encCtx) > 0 {
		in.EncryptionContext = encCtx
	}
	out, err := a.client.Decrypt(ctx, in)
	if isIncorrectKey(err) {
		return nil, err
	}
	if err != nil {
		return nil, a.classify(ctx, keyID, err)
	}
	if out == nil || len(out.Plaintext) == 0 {
		return nil, fmt.Errorf("%w: aws kms decrypt returned empty plaintext", ErrProviderUnavailable)
	}
	return out.Plaintext, nil
}

// isIncorrectKey: KMS refused the key Decrypt was told to use, because the
// ciphertext is under another one.
func isIncorrectKey(err error) bool {
	var incorrect *types.IncorrectKeyException
	if errors.As(err, &incorrect) {
		return true
	}
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "IncorrectKeyException"
}

// CurrentKeyVersion implements KeyVersioner, only while the node lists a
// decrypt-only key: that is a move to another key under way, and the rows
// and the server-key file need the sweep. With one key AWS KMS rotates in
// place and has no version to move off, so it stays unversioned as before:
// no row is rewrapped, and nothing changes for a cell that never moves.
// An alias costs one DescribeKey: it may point at another key since the
// last pass.
func (a *AWSKMS) CurrentKeyVersion(ctx context.Context) (string, error) {
	if a == nil || len(a.decryptKeyIDs) == 0 {
		return "", errNoKeyVersions
	}
	if v, ok := AWSKeyVersion(a.keyID); ok {
		return v, nil
	}
	dctx, cancel := context.WithTimeout(ctx, describeKeyTimeout)
	defer cancel()
	out, err := a.client.DescribeKey(dctx, &kms.DescribeKeyInput{KeyId: aws.String(a.keyID)})
	if err != nil {
		return "", mapAWSKMSError(err)
	}
	if out == nil || out.KeyMetadata == nil {
		return "", fmt.Errorf("%w: aws kms describe key %s returned no key", ErrProviderUnavailable, a.keyID)
	}
	v, ok := AWSKeyVersion(aws.ToString(out.KeyMetadata.Arn))
	if !ok {
		return "", fmt.Errorf("%w: aws kms describe key %s returned no key ARN", ErrProviderUnavailable, a.keyID)
	}
	return v, nil
}

// classify maps a KMS error to a provider class. KMSInvalidStateException
// covers both a key pending deletion (a deliberate revoke) and states such as
// a disconnected custom key store (an outage), so it costs one DescribeKey to
// tell them apart (plans/customer-key-custody.md §10). Only PendingDeletion
// counts as a revoke; anything else, including a failed DescribeKey, stays
// unavailable. keyID is the key the failed call used.
func (a *AWSKMS) classify(ctx context.Context, keyID string, err error) error {
	if !isInvalidState(err) {
		return mapAWSKMSError(err)
	}
	dctx, cancel := context.WithTimeout(ctx, describeKeyTimeout)
	defer cancel()
	out, derr := a.client.DescribeKey(dctx, &kms.DescribeKeyInput{KeyId: aws.String(keyID)})
	if derr == nil && out != nil && out.KeyMetadata != nil && out.KeyMetadata.KeyState == types.KeyStatePendingDeletion {
		return fmt.Errorf("%w: %v", ErrKeyRevoked, err)
	}
	return fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
}

func isInvalidState(err error) bool {
	var invalid *types.KMSInvalidStateException
	if errors.As(err, &invalid) {
		return true
	}
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "KMSInvalidStateException"
}

// mapAWSKMSError maps every KMS error except KMSInvalidStateException, which
// needs the key's state (see classify). A disabled or deleted key is a
// deliberate revoke; before key custody both mapped to unavailable/denied.
func mapAWSKMSError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException":
			return fmt.Errorf("%w: %v", ErrProviderThrottled, err)
		case "AccessDeniedException", "UnauthorizedOperation", "NotAuthorizedException":
			return fmt.Errorf("%w: %v", ErrProviderDenied, err)
		case "DisabledException", "NotFoundException":
			return fmt.Errorf("%w: %v", ErrKeyRevoked, err)
		case "KMSInvalidStateException", "KeyUnavailableException":
			return fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
		}
	}
	var notFound *types.NotFoundException
	if errors.As(err, &notFound) {
		return fmt.Errorf("%w: %v", ErrKeyRevoked, err)
	}
	var disabled *types.DisabledException
	if errors.As(err, &disabled) {
		return fmt.Errorf("%w: %v", ErrKeyRevoked, err)
	}
	return fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
}
