package backupcrypt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// KMSStanzaType is the stanza an AWS KMS recipient writes into the age
// header:
//
//	-> aerolvm-kms-aes/1 <key id> <cell> <archive id>
//	<wrapped file key>
//
// Its parts:
//
//   - key id is the KMS key's id, the end of its ARN after "key/". An
//     identity finds its own stanza by it, with no call.
//   - cell is the cell's cluster id (sha256:<hex>, the hash of its CA).
//   - archive id is 16 random bytes in hex, new for each backup.
//   - The body is the KMS ciphertext of the 16-byte file key: kms:Encrypt
//     with a symmetric (AES-256) key and the encryption context
//     kmsContext(cell, archive id). kms:Decrypt opens it only with the same
//     context, so a wrapped key moved into another cell's or another
//     archive's stanza does not open, and a key policy can limit a role to
//     one cell (kms:EncryptionContext:aerolvm-cell).
//
// AES-256 holds against a quantum computer, so the stanza carries age's
// "postquantum" label when the other recipients are post-quantum, and
// none when they are classic X25519 keys: either is true of it.
//
// The /1 is this layout's version: another layout gets another type, and
// this one is never changed.
const KMSStanzaType = "aerolvm-kms-aes/1"

// KMSPrefix starts an AWS KMS key in SB_BACKUP_RECIPIENTS and in
// --identity: awskms:<key ARN>.
const KMSPrefix = "awskms:"

// fileKeySize is age's file key size.
const fileKeySize = 16

// maxWrappedKey bounds a stanza's body before it goes to KMS. A KMS
// ciphertext of 16 bytes is under 200.
const maxWrappedKey = 1024

// kmsCallTimeout bounds one KMS call.
const kmsCallTimeout = 30 * time.Second

// credentialsTimeout bounds the start-time check that this server has AWS
// credentials (CheckAWS).
const credentialsTimeout = 10 * time.Second

var (
	// keyIDShape is a KMS key id: a UUID, or mrk- and 32 hex digits for
	// a multi-Region key.
	keyIDShape = regexp.MustCompile(`^(mrk-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	// cellShape is a cluster id as a stanza carries it.
	cellShape = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// archiveShape is an archive id: 16 bytes in hex.
	archiveShape = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// errBadStanza: a stanza of this type, for this key, that is not the
// layout above. Fatal, not "not mine": a stanza that names the key and
// cannot be read was changed.
var errBadStanza = errors.New("malformed " + KMSStanzaType + " stanza")

// kmsContext is the encryption context of one archive's wrapped file key.
func kmsContext(cell, archive string) map[string]string {
	return map[string]string{"aerolvm-purpose": "backup-file-key", "aerolvm-cell": cell, "aerolvm-archive": archive}
}

// KMSAPI is the part of the AWS KMS client this package calls.
type KMSAPI interface {
	Encrypt(ctx context.Context, in *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error)
	Decrypt(ctx context.Context, in *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// loadAWSConfig is the AWS SDK's default chain (environment, shared
// config, EKS Pod Identity, IAM role), as pkg/secrets uses it, for the
// region of the key. newKMSAPI makes the client. Tests replace both
// (SetKMSForTest).
var (
	loadAWSConfig = func(ctx context.Context, region string) (aws.Config, error) {
		return awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	}
	newKMSAPI = func(cfg aws.Config) KMSAPI { return kms.NewFromConfig(cfg) }
)

// SetKMSForTest makes every KMS key made after it use api, until reset.
func SetKMSForTest(api KMSAPI) (reset func()) {
	load, mk := loadAWSConfig, newKMSAPI
	loadAWSConfig = func(context.Context, string) (aws.Config, error) { return aws.Config{}, nil }
	newKMSAPI = func(aws.Config) KMSAPI { return api }
	return func() { loadAWSConfig, newKMSAPI = load, mk }
}

// kmsKey is one AWS KMS key, with its client made at the first call that
// can make it: a failed load is tried again at the next backup, not kept
// for the life of the server.
type kmsKey struct {
	arn, id, region string
	mu              sync.Mutex
	api             KMSAPI
}

// parseKMSKey reads a KMS key ARN. Only a key ARN names one key for good:
// an alias can point at another key tomorrow.
func parseKMSKey(arn string) (*kmsKey, error) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "kms" || parts[3] == "" {
		return nil, fmt.Errorf("%q is not a KMS key ARN (arn:aws:kms:<region>:<account>:key/<key id>)", arn)
	}
	id, ok := strings.CutPrefix(parts[5], "key/")
	if !ok || !keyIDShape.MatchString(id) {
		return nil, fmt.Errorf("%q is not a KMS key ARN: an alias may point at another key later, so name the key itself (key/<key id>)", arn)
	}
	return &kmsKey{arn: arn, id: id, region: parts[3]}, nil
}

func (k *kmsKey) client(ctx context.Context) (KMSAPI, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.api == nil {
		cfg, err := loadAWSConfig(ctx, k.region)
		if err != nil {
			return nil, fmt.Errorf("load the AWS config for %s: %w", k.arn, err)
		}
		k.api = newKMSAPI(cfg)
	}
	return k.api, nil
}

// kmsRecipient wraps one archive's file key with the KMS key, for one cell
// and one archive id.
type kmsRecipient struct {
	key           *kmsKey
	ctx           context.Context
	cell, archive string
	postQuantum   bool
}

// newKMSRecipient binds k to one archive of cell, with a new archive id.
func newKMSRecipient(ctx context.Context, k *kmsKey, cell string, postQuantum bool) (*kmsRecipient, error) {
	if !cellShape.MatchString(cell) {
		return nil, fmt.Errorf("the AWS KMS recipient %s binds each backup to its cell, and this node has no cluster id (a CA bundle): %q", k.arn, cell)
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &kmsRecipient{key: k, ctx: ctx, cell: cell, archive: hex.EncodeToString(b), postQuantum: postQuantum}, nil
}

func (r *kmsRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	s, _, err := r.WrapWithLabels(fileKey)
	return s, err
}

// WrapWithLabels asks KMS to encrypt fileKey. A failed call fails the
// backup: it never goes on without this stanza.
func (r *kmsRecipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	api, err := r.key.client(r.ctx)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(r.ctx, kmsCallTimeout)
	defer cancel()
	out, err := api.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String(r.key.arn), Plaintext: fileKey,
		EncryptionContext: kmsContext(r.cell, r.archive)})
	if err != nil {
		return nil, nil, fmt.Errorf("KMS Encrypt with %s: %w", r.key.arn, err)
	}
	if n := len(out.CiphertextBlob); n == 0 || n > maxWrappedKey {
		return nil, nil, fmt.Errorf("KMS Encrypt with %s: a %d-byte ciphertext", r.key.arn, n)
	}
	var labels []string
	if r.postQuantum {
		labels = []string{"postquantum"}
	}
	return []*age.Stanza{{Type: KMSStanzaType, Args: []string{r.key.id, r.cell, r.archive}, Body: out.CiphertextBlob}}, labels, nil
}

// KMSIdentity opens the stanzas of one KMS key with kms:Decrypt.
type KMSIdentity struct {
	key *kmsKey
	ctx context.Context
}

// NewKMSIdentity is the identity of the KMS key keyARN. ctx bounds every
// call it makes; the client is made at the first.
func NewKMSIdentity(ctx context.Context, keyARN string) (*KMSIdentity, error) {
	k, err := parseKMSKey(keyARN)
	if err != nil {
		return nil, err
	}
	return &KMSIdentity{key: k, ctx: ctx}, nil
}

// Unwrap opens the stanza for this key, if the header has one. Every
// check of the stanza comes before the call to KMS.
func (i *KMSIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	for _, s := range stanzas {
		if s.Type == KMSStanzaType && len(s.Args) > 0 && s.Args[0] == i.key.id {
			return i.unwrap(s)
		}
	}
	return nil, age.ErrIncorrectIdentity
}

func (i *KMSIdentity) unwrap(s *age.Stanza) ([]byte, error) {
	if len(s.Args) != 3 || !cellShape.MatchString(s.Args[1]) || !archiveShape.MatchString(s.Args[2]) ||
		len(s.Body) == 0 || len(s.Body) > maxWrappedKey {
		return nil, errBadStanza
	}
	api, err := i.key.client(i.ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(i.ctx, kmsCallTimeout)
	defer cancel()
	// KeyId pins the key: KMS refuses a ciphertext of any other.
	out, err := api.Decrypt(ctx, &kms.DecryptInput{KeyId: aws.String(i.key.arn), CiphertextBlob: s.Body,
		EncryptionContext: kmsContext(s.Args[1], s.Args[2])})
	if err != nil {
		return nil, fmt.Errorf("KMS Decrypt with %s, for cell %s: %w", i.key.arn, s.Args[1], err)
	}
	if len(out.Plaintext) != fileKeySize {
		return nil, fmt.Errorf("%w: KMS gave a %d-byte file key", errBadStanza, len(out.Plaintext))
	}
	return out.Plaintext, nil
}

// CheckAWS is the start-time check for rs: a server whose recipients name
// an AWS KMS key must have AWS credentials, or every backup would fail.
// It makes no KMS call; with no KMS key it does nothing.
func CheckAWS(ctx context.Context, rs []Recipient) error {
	for _, r := range rs {
		if r.kms == nil {
			continue
		}
		cfg, err := loadAWSConfig(ctx, r.kms.region)
		if err == nil && cfg.Credentials == nil {
			err = errors.New("no credentials provider")
		}
		if err == nil {
			cctx, cancel := context.WithTimeout(ctx, credentialsTimeout)
			_, err = cfg.Credentials.Retrieve(cctx)
			cancel()
		}
		if err != nil {
			return fmt.Errorf("recipient %s is the AWS KMS key %s, and this server has no AWS credentials (%v). The operator key needs AWS; a cell without AWS names customer keys only", r.Name, r.kms.arn, err)
		}
	}
	return nil
}
