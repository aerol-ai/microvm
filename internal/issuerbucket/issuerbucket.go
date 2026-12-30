// Package issuerbucket keeps a cell's OIDC issuer documents in an S3
// bucket of the customer's own account, when the issuer is that bucket
// (cloudidentity.S3IssuerRegion; the EKS stack's SandboxCloudIdentity).
// AWS STS reads the discovery document and the JWKS there without a
// credential. The stack's bucket policy lets only its issuer roles write
// them, so only a principal that may change that policy can change which
// keys STS trusts. A remote cell's signer gateways hold the keys
// (internal/gatewaysigner) and write the two documents with a Publisher.
//
// A Publisher writes a document only when S3 does not hold its bytes. It
// reads the key before each write, and reads both keys at the start and
// then every CheckEvery, so a document that someone else changed or
// removed is written again within that time (a heal). A heal is a read
// that finds S3 no longer holds this node's last document there, whatever
// the node writes now: a key change of its own in the same pass never
// hides a foreign write.
//
// Two gateways write the same documents. Each writes what its own read
// of the signer Secret gives, and the two reads differ for at most a
// pass after a Secret write, so a gateway's check may put back the JWKS
// of the state just before. That JWKS still holds the active key: a key
// is in the JWKS for the next key's lead before it signs
// (cloudidentity.DefaultNextKeyLead). The gateway writes the newer one at
// its next pass, once its own read brings it. Each of those two writes
// over the other gateway's document counts as one heal on its writer.
package issuerbucket

import (
	"bytes"
	"context"
	"errors"
	"expvar"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
)

// The documents' keys: the issuer's paths, at the bucket's root.
var (
	DiscoveryKey = strings.TrimPrefix(cloudidentity.DiscoveryPath, "/")
	JWKSKey      = strings.TrimPrefix(cloudidentity.JWKSPath, "/")
)

const (
	// CheckEvery is how often a Publisher reads what S3 holds, so a
	// document someone else changed or removed comes back within it.
	CheckEvery = 5 * time.Minute
	// cacheControl is what the gateways send with the documents they serve
	// (pkg/api), so a cloud's cache treats both copies alike.
	cacheControl = "max-age=300"
	contentType  = "application/json"
	// maxDocument bounds a read: the documents are a few KB.
	maxDocument = 1 << 20
)

var (
	// puts is aerolvm_identity_issuer_bucket_puts_total{key=document}, the
	// document named as label names it:
	// the documents this node wrote, heals included.
	puts = expvar.NewMap("aerolvm_identity_issuer_bucket_puts_total")
	// heals is aerolvm_identity_issuer_bucket_heals_total{key=document}:
	// writes over a document that was no longer this node's last one
	// there (changed or gone). A key change can count once on each
	// gateway, when one writes in the pass before the other reads the
	// signer Secret (see the package doc). More than key changes explain
	// means something else writes the bucket
	// (SandboxdIdentityIssuerBucketHeals).
	heals = expvar.NewMap("aerolvm_identity_issuer_bucket_heals_total")
	// failures is aerolvm_identity_issuer_bucket_errors_total{key=op}: a
	// read ("get") or a write ("put") S3 refused or did not answer.
	failures = expvar.NewMap("aerolvm_identity_issuer_bucket_errors_total")
)

// API is the part of the S3 client a Publisher uses.
type API interface {
	GetObject(ctx context.Context, in *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	PutObject(ctx context.Context, in *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

// Document is one of the issuer's documents and its bytes.
type Document struct {
	Key  string
	Body []byte
}

// Result says what a Publish wrote: the keys written, and of those the
// ones it healed.
type Result struct {
	Put    []string
	Healed []string
}

// Publisher keeps the documents in one bucket. Its methods are safe to
// call from several goroutines; calls run one at a time.
type Publisher struct {
	api    API
	bucket string
	now    func() time.Time

	mu sync.Mutex
	// held is what S3 held at this node's last read or write of each key:
	// nil for no object. A key that is not in it is unknown.
	held map[string][]byte
	// own is this node's last document at each key that S3 held: what it
	// wrote, or found already there (a sibling gateway's write of the
	// same bytes). A read that finds other bytes before a write is a heal.
	own map[string][]byte
	// tried is a write that failed, so S3 may hold it or not. The next
	// read that finds it there makes it this node's own.
	tried map[string][]byte
	// checked is the last time both keys were read with no error. Zero
	// makes the next Publish read them first.
	checked time.Time
}

// New is a Publisher for bucket. It makes no call until Publish.
func New(api API, bucket string) *Publisher {
	return NewWithClock(api, bucket, time.Now)
}

// NewWithClock is New with now as its clock, for when a check is due.
func NewWithClock(api API, bucket string, now func() time.Time) *Publisher {
	return &Publisher{api: api, bucket: bucket, now: now,
		held: map[string][]byte{}, own: map[string][]byte{}, tried: map[string][]byte{}}
}

// Publish makes the bucket hold docs. It reads each key when the last
// check is CheckEvery old (or none ran, or the last call failed), and
// before each write. It writes a document only when what S3 holds
// differs from its bytes. It goes on past a key that fails, and answers
// every error, joined.
func (p *Publisher) Publish(ctx context.Context, docs []Document) (Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var res Result
	var errs []error
	now := p.now()
	check := p.checked.IsZero() || now.Sub(p.checked) >= CheckEvery
	for _, d := range docs {
		held, known := p.held[d.Key]
		write := !known || held == nil || !bytes.Equal(held, d.Body)
		heal := false
		if check || write {
			// A write reads first too: otherwise a document someone else
			// put there since this node's last read would go unseen, and
			// unhealed in the count, under this node's new one.
			got, err := p.get(ctx, d.Key)
			if err != nil {
				failures.Add("get", 1)
				errs = append(errs, fmt.Errorf("read s3://%s/%s: %w", p.bucket, d.Key, err))
				continue
			}
			p.held[d.Key] = got
			own, mine := p.own[d.Key]
			if t, ok := p.tried[d.Key]; ok {
				delete(p.tried, d.Key)
				if got != nil && bytes.Equal(got, t) {
					// The write that failed landed after all.
					own, mine = got, true
				}
			}
			if write = got == nil || !bytes.Equal(got, d.Body); !write {
				p.own[d.Key] = got
				continue
			}
			// S3 no longer holds this node's last document there,
			// whatever the node writes now.
			heal = mine && !bytes.Equal(got, own)
		}
		if !write {
			continue
		}
		if err := p.put(ctx, d); err != nil {
			failures.Add("put", 1)
			// The write may have landed: what S3 holds is unknown now.
			// own stays, so the next read still sees a foreign write.
			delete(p.held, d.Key)
			p.tried[d.Key] = bytes.Clone(d.Body)
			errs = append(errs, fmt.Errorf("write s3://%s/%s: %w", p.bucket, d.Key, err))
			continue
		}
		p.held[d.Key] = bytes.Clone(d.Body)
		p.own[d.Key] = p.held[d.Key]
		puts.Add(label(d.Key), 1)
		res.Put = append(res.Put, d.Key)
		if heal {
			heals.Add(label(d.Key), 1)
			res.Healed = append(res.Healed, d.Key)
		}
	}
	switch {
	case len(errs) > 0:
		p.checked = time.Time{}
	case check:
		p.checked = now
	}
	return res, errors.Join(errs...)
}

// Held is what S3 held at key at this Publisher's last read or write of
// it, and whether it knows: nil with true is no object. It waits for a
// Publish that is running.
func (p *Publisher) Held(key string) ([]byte, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.held[key]
	return bytes.Clone(b), ok
}

// get is what S3 holds at key: nil for no object.
func (p *Publisher) get(ctx context.Context, key string) ([]byte, error) {
	out, err := p.api.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(p.bucket), Key: aws.String(key)})
	if err != nil {
		if notFound(err) {
			return nil, nil
		}
		return nil, err
	}
	defer out.Body.Close()
	// An empty object is an object: io.ReadAll never answers nil, which
	// means none.
	return io.ReadAll(io.LimitReader(out.Body, maxDocument+1))
}

func (p *Publisher) put(ctx context.Context, d Document) error {
	_, err := p.api.PutObject(ctx, &s3.PutObjectInput{
		Bucket:       aws.String(p.bucket),
		Key:          aws.String(d.Key),
		Body:         bytes.NewReader(d.Body),
		ContentType:  aws.String(contentType),
		CacheControl: aws.String(cacheControl),
	})
	return err
}

// notFound is S3's answer for a key with no object. With s3:ListBucket on
// the bucket that is NoSuchKey (404); without it S3 answers 403, which is
// an error here, as a refused read is.
func notFound(err error) bool {
	var nsk *types.NoSuchKey
	if errors.As(err, &nsk) {
		return true
	}
	var api smithy.APIError
	return errors.As(err, &api) && (api.ErrorCode() == "NoSuchKey" || api.ErrorCode() == "NotFound")
}

// ErrNoWebIdentity is a write role with no web identity token to take it
// with.
var ErrNoWebIdentity = errors.New("SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN needs the pod's web identity token (AWS_WEB_IDENTITY_TOKEN_FILE): give the gateways' service account an IAM role")

// NewS3 is the S3 client for a bucket in region. With roleARN it writes
// as that role, taken with the pod's web identity token: the role in
// AWS_ROLE_ARN is the pod's account's own, which on EKS the workers share
// (config.IdentityIssuerBucketRole). With a role the default credential
// chain is never read, so the pod's own role can never write the bucket.
// It makes no call.
func NewS3(ctx context.Context, region, roleARN string) (*s3.Client, error) {
	opts := []func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(region)}
	file := ""
	if roleARN != "" {
		if file = os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE"); file == "" {
			return nil, ErrNoWebIdentity
		}
		// AssumeRoleWithWebIdentity is not signed: the token is the proof.
		opts = append(opts, awsconfig.WithCredentialsProvider(aws.AnonymousCredentials{}))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}
	if roleARN != "" {
		role := stscreds.NewWebIdentityRoleProvider(sts.NewFromConfig(cfg), roleARN, stscreds.IdentityTokenFile(file),
			func(o *stscreds.WebIdentityRoleOptions) { o.RoleSessionName = "aerolvm-issuer-bucket" })
		cfg.Credentials = aws.NewCredentialsCache(role)
	}
	return s3.NewFromConfig(cfg), nil
}

// label is a document's name in the metrics: the last part of its key,
// such as jwks.json.
func label(key string) string { return path.Base(key) }
