package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/aerol-ai/microvm/internal/issuerbucket"
)

// bucketFake is the issuer's bucket in memory, counting every call.
type bucketFake struct {
	mu      sync.Mutex
	objects map[string][]byte
	calls   int
	putErr  error
}

func (f *bucketFake) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	b, ok := f.objects[aws.ToString(in.Key)]
	if !ok {
		return nil, &types.NoSuchKey{}
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b))}, nil
}

func (f *bucketFake) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.putErr != nil {
		return nil, f.putErr
	}
	b, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	f.objects[aws.ToString(in.Key)] = b
	return &s3.PutObjectOutput{}, nil
}

func (f *bucketFake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *bucketFake) object(key string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objects[key]
}

// useBucketFake makes svc write the bucket through f, and counts the S3
// clients it makes.
func useBucketFake(svc *Service, f *bucketFake) *int {
	made := new(int)
	svc.gatewaySigning.bucket.newAPI = func(context.Context) (issuerbucket.API, error) {
		*made++
		return f, nil
	}
	return made
}

// TestIssuerBucketPass: a signer gateway whose issuer is a bucket writes
// the documents it serves there, and only when they change; a rotation's
// new JWKS goes out at the next pass.
func TestIssuerBucketPass(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	gw.cfg.IdentityIssuerBucket = "issuer"
	f := &bucketFake{objects: map[string][]byte{}}
	made := useBucketFake(gw, f)
	var logs bytes.Buffer
	gw.logger = slog.New(slog.NewTextHandler(&logs, nil))
	ctx := context.Background()

	// Before the first pass the gateway has no key: nothing is written.
	gw.issuerBucketPass(ctx)
	if *made != 0 || f.count() != 0 {
		t.Fatalf("with no key yet: %d clients, %d calls", *made, f.count())
	}

	gw.gatewaySigningPass(ctx)
	gw.issuerBucketPass(ctx)
	discovery, err := gw.IdentityDiscovery()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.object(issuerbucket.DiscoveryKey), discovery) || !bytes.Equal(f.object(issuerbucket.JWKSKey), jwksOf(t, gw)) {
		t.Fatalf("the bucket holds %q", f.objects)
	}
	if *made != 1 || !strings.Contains(logs.String(), "wrote the document to the bucket") {
		t.Fatalf("%d clients made; logs:\n%s", *made, logs.String())
	}

	// Nothing changed: no call.
	calls := f.count()
	gw.gatewaySigningPass(ctx)
	gw.issuerBucketPass(ctx)
	if f.count() != calls || *made != 1 {
		t.Fatalf("nothing changed, yet %d more calls and %d clients", f.count()-calls, *made)
	}

	// A rotation: the next pass writes the new JWKS.
	l, _ := c.secretIdentity()
	oldActive, _ := l.State.IdentityKeys.Active()
	c.nextKeyReady()
	gw.gatewaySigningPass(ctx)
	out, err := gw.RotateIdentityKey(ctx, oldActive.ID)
	if err != nil {
		t.Fatal(err)
	}
	gw.issuerBucketPass(ctx)
	if got := f.object(issuerbucket.JWKSKey); !bytes.Contains(got, []byte(out.NextKeyID)) || !bytes.Equal(got, jwksOf(t, gw)) {
		t.Fatalf("after the rotation the bucket's JWKS is %s", got)
	}
}

// TestIssuerBucketPassNoBucket: a gateway in a cell with no bucket set
// makes no S3 client and no S3 call, and neither does a worker of a cell
// that has one.
func TestIssuerBucketPassNoBucket(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	f := &bucketFake{objects: map[string][]byte{}}
	made := useBucketFake(gw, f)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	gw.issuerBucketPass(ctx)
	if *made != 0 || f.count() != 0 {
		t.Fatalf("no bucket set: %d clients, %d calls", *made, f.count())
	}

	c.worker.cfg.IdentityIssuerBucket = "issuer"
	wmade := useBucketFake(c.worker, f)
	c.worker.issuerBucketPass(ctx)
	if *wmade != 0 || f.count() != 0 {
		t.Fatalf("a worker: %d clients, %d calls", *wmade, f.count())
	}
	var nilSvc *Service
	if nilSvc.IdentityEnabled() {
		t.Fatal("a nil service has the issuer on")
	}
}

// TestIssuerBucketPassFailures: a client that cannot be made, or a
// bucket that refuses writes, is logged once per error and then every
// gatewaySignerLogEvery, and tried again each pass.
func TestIssuerBucketPassFailures(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	gw.cfg.IdentityIssuerBucket = "issuer"
	var logs bytes.Buffer
	gw.logger = slog.New(slog.NewTextHandler(&logs, nil))
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)

	tries := 0
	gw.gatewaySigning.bucket.newAPI = func(context.Context) (issuerbucket.API, error) {
		tries++
		return nil, issuerbucket.ErrNoWebIdentity
	}
	gw.issuerBucketPass(ctx)
	gw.issuerBucketPass(ctx)
	if tries != 2 || strings.Count(logs.String(), "could not write the issuer's documents") != 1 {
		t.Fatalf("%d tries; logs:\n%s", tries, logs.String())
	}

	f := &bucketFake{objects: map[string][]byte{}, putErr: errors.New("access denied")}
	useBucketFake(gw, f)
	logs.Reset()
	gw.issuerBucketPass(ctx)
	gw.issuerBucketPass(ctx)
	if n := refusedLines(logs.String()); n != 1 {
		t.Fatalf("logged the refused write %d times:\n%s", n, logs.String())
	}
	now := time.Now().Add(gatewaySignerLogEvery + time.Second)
	gw.serverSigning.now = func() time.Time { return now }
	gw.issuerBucketPass(ctx)
	if n := refusedLines(logs.String()); n != 2 {
		t.Fatalf("after gatewaySignerLogEvery it must log again; %d lines:\n%s", n, logs.String())
	}

	// It works again: the next failure logs at once.
	f.mu.Lock()
	f.putErr = nil
	f.mu.Unlock()
	gw.issuerBucketPass(ctx)
	if gw.gatewaySigning.bucket.lastErr != "" || len(f.object(issuerbucket.JWKSKey)) == 0 {
		t.Fatalf("after the bucket took the writes: lastErr %q", gw.gatewaySigning.bucket.lastErr)
	}

	// A document someone removed comes back at the next check, with a
	// warning.
	f.mu.Lock()
	delete(f.objects, issuerbucket.JWKSKey)
	f.mu.Unlock()
	logs.Reset()
	gw.issuerBucketPass(ctx)
	if len(f.object(issuerbucket.JWKSKey)) != 0 {
		t.Fatal("it read the bucket before the check was due")
	}
	now = now.Add(issuerbucket.CheckEvery)
	gw.issuerBucketPass(ctx)
	if !strings.Contains(logs.String(), "no longer held the document this gateway wrote") || !bytes.Equal(f.object(issuerbucket.JWKSKey), jwksOf(t, gw)) {
		t.Fatalf("the removed JWKS:\n%s", logs.String())
	}
}

// refusedLines counts the log lines that report a refused write. One
// line names every key that failed, so it is lines that count, not
// mentions of the error.
func refusedLines(logs string) int {
	n := 0
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "could not write the issuer's documents") && strings.Contains(line, "access denied") {
			n++
		}
	}
	return n
}
