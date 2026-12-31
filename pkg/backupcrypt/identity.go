package backupcrypt

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

// maxIdentityFile bounds an identity file: a few lines of secret keys. A
// post-quantum key is about 2,500 characters.
const maxIdentityFile = 64 << 10

// ParseIdentity reads one --identity: awskms:<key ARN> for the operator's
// AWS KMS key, opened with this machine's AWS credentials (kms:Decrypt),
// or the path of a file of age secret keys, as age-keygen writes them
// (AGE-SECRET-KEY-PQ-1... post-quantum, or AGE-SECRET-KEY-1... X25519).
// The AWS client is made at the first open, so a KMS identity costs
// nothing when the archive turns out to be plain.
func ParseIdentity(ctx context.Context, spec string) ([]age.Identity, error) {
	if arn, ok := strings.CutPrefix(spec, KMSPrefix); ok {
		id, err := NewKMSIdentity(ctx, arn)
		if err != nil {
			return nil, err
		}
		return []age.Identity{id}, nil
	}
	f, err := os.Open(spec)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxIdentityFile+1))
	if err != nil {
		return nil, fmt.Errorf("identity %s: %w", spec, err)
	}
	if len(raw) > maxIdentityFile {
		return nil, fmt.Errorf("identity %s is over %d bytes: not an age identity file", spec, maxIdentityFile)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(raw))
	if err != nil {
		// age's error may quote the line, which is a secret key.
		return nil, fmt.Errorf("identity %s is not a file of age secret keys (AGE-SECRET-KEY-PQ-1... or AGE-SECRET-KEY-1..., from age-keygen)", spec)
	}
	return ids, nil
}
