package backupcrypt

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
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
//     kmsContext(cell, archive id). kms:Decrypt needs the same context.
//
// What the context binds: the purpose (no other use of the key opens
// these), the cell (a key policy can let a server encrypt, and a role
// decrypt, only with its own cell: kms:EncryptionContext:aerolvm-cell), and
// what CloudTrail records with each call. It is no proof of origin: anyone
// who may call kms:Encrypt with a cell's context, or who holds a
// recipient's public key, can make an archive that opens. A restore pins
// the cell it expects (PinCell), and the backup's SHA-256 as the backup
// job recorded it says which file. A stanza copied whole from another
// archive gives that archive's file key; the header's MAC then refuses it,
// which stops only someone who does not hold that file key.
//
// AES-256 holds against a quantum computer, so the stanza carries age's
// "postquantum" label when the other recipients are post-quantum, and
// none when they are classic X25519 keys: either is true of it. The file
// key goes to KMS inside TLS, so the KMS client speaks only TLS 1.3 with a
// hybrid post-quantum key exchange (pqTLSConfig) to encrypt for a labelled
// stanza, and always to decrypt (AWS KMS offers it on every endpoint:
// https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html): a
// classical handshake fails the call, never quietly weakens the file.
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
	// kmsARNShape is a KMS key ARN as a whole.
	kmsARNShape = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/`)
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

// kmsKey is one AWS KMS key, with its clients made at the first call that
// can make them: a failed load is tried again at the next backup, not kept
// for the life of the server. pq is the client for a post-quantum file
// (pqTLSConfig); classic is Go's and the SDK's default.
type kmsKey struct {
	arn, id, region string
	mu              sync.Mutex
	classic, pq     KMSAPI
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
	// The rest as pkg/backupwire CheckRecipients reads it (the operator's
	// check): a partition, a region and a 12-digit account.
	if !kmsARNShape.MatchString(arn) {
		return nil, fmt.Errorf("%q is not a KMS key ARN (arn:aws:kms:<region>:<12-digit account>:key/<key id>)", arn)
	}
	return &kmsKey{arn: arn, id: id, region: parts[3]}, nil
}

// pqGroups are the TLS key exchanges a post-quantum file's KMS calls
// offer: hybrid ML-KEM groups only. Go applies CurvePreferences as a
// filter on its own list, so GODEBUG=tlsmlkem=0 leaves none, and the
// handshake fails rather than falling back to a classical one. AWS KMS
// takes X25519MLKEM768 on every endpoint, FIPS ones included
// (https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html);
// CloudTrail shows the group in
// tlsDetails.keyExchange.
var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// testRootCAs, when set, replaces the system roots for the post-quantum
// client: a test's TLS server. Never set outside tests.
var testRootCAs *x509.CertPool

// pqTLSConfig is TLS 1.3 with a hybrid post-quantum key exchange only. A
// TLS 1.2 or classical-only server (an older proxy, an inspecting hop, a
// build with the hybrids switched off) fails the handshake: the file key
// never crosses a link a quantum computer could open later.
func pqTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: pqGroups, RootCAs: testRootCAs}
}

// client is the KMS client for a call about a post-quantum file (pq) or
// not.
func (k *kmsKey) client(ctx context.Context, pq bool) (KMSAPI, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	have := &k.classic
	if pq {
		have = &k.pq
	}
	if *have == nil {
		cfg, err := loadAWSConfig(ctx, k.region)
		if err != nil {
			return nil, fmt.Errorf("load the AWS config for %s: %w", k.arn, err)
		}
		if pq {
			// After the SDK's own transport options, so its FIPS curve
			// list (P-256 to P-521 only) never replaces this one.
			cfg.HTTPClient = awshttp.NewBuildableClient().WithTransportOptions(func(tr *http.Transport) {
				tr.TLSClientConfig = pqTLSConfig()
			})
		}
		*have = newKMSAPI(cfg)
	}
	return *have, nil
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
	api, err := r.key.client(r.ctx, r.postQuantum)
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
	// cell, when set, is the only cell whose stanza this identity opens
	// (PinCell).
	cell string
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

// PinCell makes every KMS identity in ids open only a stanza for cell (a
// cluster id), and refuse one for any other. A restore that knows its cell
// (restore --bootstrap --cluster-id) pins it.
func PinCell(ids []age.Identity, cell string) {
	for _, id := range ids {
		if k, ok := id.(*KMSIdentity); ok {
			k.cell = cell
		}
	}
}

// hybridStanzaType is age's post-quantum stanza.
const hybridStanzaType = "mlkem768x25519"

// Unwrap opens a stanza for this key, if the header has one: each that
// names the key in turn (a multi-Region key has one id in every region),
// and the first error when none opens. Every check of a stanza comes
// before its call to KMS. The call is always post-quantum (pqTLSConfig):
// the header's stanza types say whether the file is, and nothing has
// checked the header yet, so they never choose a weaker link.
func (i *KMSIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	var first error
	for _, s := range stanzas {
		if s.Type != KMSStanzaType || len(s.Args) == 0 || s.Args[0] != i.key.id {
			continue
		}
		key, err := i.unwrap(s)
		if err == nil {
			return key, nil
		}
		if first == nil {
			first = err
		}
	}
	if first != nil {
		return nil, first
	}
	return nil, age.ErrIncorrectIdentity
}

func (i *KMSIdentity) unwrap(s *age.Stanza) ([]byte, error) {
	if len(s.Args) != 3 || !cellShape.MatchString(s.Args[1]) || !archiveShape.MatchString(s.Args[2]) ||
		len(s.Body) == 0 || len(s.Body) > maxWrappedKey {
		return nil, errBadStanza
	}
	if i.cell != "" && s.Args[1] != i.cell {
		return nil, fmt.Errorf("%w: its KMS stanza is for cell %s, not %s", ErrOtherCell, s.Args[1], i.cell)
	}
	api, err := i.key.client(i.ctx, true)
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
		return nil, fmt.Errorf("%w: KMS gave a file key of the wrong size", errBadStanza)
	}
	return out.Plaintext, nil
}

// CheckAWS is the start-time check for rs: a server whose recipients name
// an AWS KMS key must have AWS credentials, or every backup would fail.
// It makes no KMS call; with no KMS key it does nothing. A first failure is
// tried again, with backoff, for checkAWSWindow: on EKS the Pod Identity
// agent can answer late as a pod starts. Past it the server does not
// start, and Kubernetes starts it again.
func CheckAWS(ctx context.Context, rs []Recipient) error {
	for _, r := range rs {
		if r.kms == nil {
			continue
		}
		if err := waitForCredentials(ctx, r.kms.region); err != nil {
			return fmt.Errorf("recipient %s is the AWS KMS key %s, and this server has no AWS credentials (%v). The operator key needs AWS; a cell without AWS names customer keys only", r.Name, r.kms.arn, err)
		}
	}
	return nil
}

// checkAWSWindow is how long CheckAWS tries before it gives up.
var checkAWSWindow = time.Minute

// SetCheckAWSWindowForTest shortens checkAWSWindow until reset.
func SetCheckAWSWindowForTest(d time.Duration) (reset func()) {
	was := checkAWSWindow
	checkAWSWindow = d
	return func() { checkAWSWindow = was }
}

// waitForCredentials retrieves credentials for region until one try works,
// ctx ends, or checkAWSWindow is spent; it returns the last error.
func waitForCredentials(ctx context.Context, region string) error {
	deadline := time.Now().Add(checkAWSWindow)
	wait := checkAWSWindow / 60
	for {
		err := credentialsOnce(ctx, region)
		if err == nil {
			return nil
		}
		if time.Now().Add(wait).After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		wait = min(wait*2, checkAWSWindow/4)
	}
}

func credentialsOnce(ctx context.Context, region string) error {
	cfg, err := loadAWSConfig(ctx, region)
	if err != nil {
		return err
	}
	if cfg.Credentials == nil {
		return errors.New("no credentials provider")
	}
	cctx, cancel := context.WithTimeout(ctx, credentialsTimeout)
	defer cancel()
	_, err = cfg.Credentials.Retrieve(cctx)
	return err
}
