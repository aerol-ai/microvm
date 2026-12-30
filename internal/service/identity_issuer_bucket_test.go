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

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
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

// TestIssuerBucketRotationWaitsForTheBucket: on a bucket issuer the rotate
// route makes the next key sign only once this gateway has seen it in the
// bucket's JWKS. Before then AWS STS would refuse every token it signs.
func TestIssuerBucketRotationWaitsForTheBucket(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	gw.cfg.IdentityIssuerBucket = "issuer"
	f := &bucketFake{objects: map[string][]byte{}, putErr: errors.New("access denied")}
	useBucketFake(gw, f)
	ctx := context.Background()
	// Before its first pass the gateway holds no keys: the route refuses
	// (503), with no word of the bucket.
	if _, err := gw.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityUnavailable) || strings.Contains(err.Error(), "issuer bucket") {
		t.Fatalf("rotate before the first pass: %v", err)
	}
	gw.gatewaySigningPass(ctx)
	gw.issuerBucketPass(ctx)
	l, _ := c.secretIdentity()
	oldActive, _ := l.State.IdentityKeys.Active()
	next, ok := l.State.IdentityKeys.Pending()
	if !ok {
		t.Fatal("no next key")
	}
	c.nextKeyReady()
	gw.gatewaySigningPass(ctx)

	// S3 refused the JWKS with the next key: no rotation, 409.
	_, err := gw.RotateIdentityKey(ctx, "")
	if !errors.Is(err, cloudidentity.ErrNextKeyNotReady) || !strings.Contains(err.Error(), "not in the issuer bucket's JWKS") || !strings.Contains(err.Error(), next.ID) {
		t.Fatalf("rotate before the bucket holds the next key: %v", err)
	}
	if l, _ := c.secretIdentity(); func() string { a, _ := l.State.IdentityKeys.Active(); return a.ID }() != oldActive.ID {
		t.Fatal("the active key changed")
	}
	// A retry for a key that is no longer active answers as before.
	if _, err := gw.RotateIdentityKey(ctx, "an-old-key"); err != nil {
		t.Fatalf("rotate for a key that is not active: %v", err)
	}

	// No pass for longer than FreshFor: the gateway's own view is stale, so
	// it holds no keys to check, while the rotation still reads the Secret
	// itself. The route refuses (503), and the rotation's own check, after
	// that read, refuses too when the route is skipped.
	gw.gatewaySigner().UseClock(func() time.Time { return time.Now().Add(gatewaysigner.FreshFor + time.Minute) })
	if _, err := gw.RotateIdentityKey(ctx, ""); !errors.Is(err, ErrIdentityUnavailable) {
		t.Fatalf("rotate with a stale view: %v", err)
	}
	if _, _, err := gw.gatewaySigner().RotateIdentity(ctx, ""); !errors.Is(err, cloudidentity.ErrNextKeyNotReady) || !strings.Contains(err.Error(), "not in the issuer bucket's JWKS") {
		t.Fatalf("the rotation's own check with a stale view: %v", err)
	}
	if l, _ := c.secretIdentity(); func() string { a, _ := l.State.IdentityKeys.Active(); return a.ID }() != oldActive.ID {
		t.Fatal("the active key changed with a stale view")
	}
	gw.gatewaySigner().UseClock(nil)
	gw.gatewaySigningPass(ctx)

	// S3 takes the write: the rotation goes through.
	f.mu.Lock()
	f.putErr = nil
	f.mu.Unlock()
	gw.issuerBucketPass(ctx)
	if !gw.issuerBucketHolds(next.ID) {
		t.Fatalf("the gateway did not see the next key in the bucket: %s", f.object(issuerbucket.JWKSKey))
	}
	out, err := gw.RotateIdentityKey(ctx, "")
	if err != nil || out.ActiveKeyID != next.ID {
		t.Fatalf("rotate once the bucket holds the next key: %+v, %v", out, err)
	}

	// A cell with no bucket rotates by the usual rules alone.
	gw.cfg.IdentityIssuerBucket = ""
	c.nextKeyReady()
	gw.gatewaySigningPass(ctx)
	if out2, err := gw.RotateIdentityKey(ctx, ""); err != nil || out2.ActiveKeyID != out.NextKeyID {
		t.Fatalf("rotate with no bucket: %+v, %v", out2, err)
	}
}

// Another gateway rotates between this gateway's last pass and a
// rotation here. The route checks this gateway's older view, whose next
// key is in the bucket, and hands the rotation that view's active key.
// The rotation finds that key replaced and answers with the Secret's set
// as it is: nothing is written. A rotation with no key to find meets the
// Secret's new next key instead, which this gateway has not seen in the
// bucket, and its own check, after its read, refuses it.
func TestIssuerBucketRotationAfterAnotherGatewayRotated(t *testing.T) {
	c := newIdentityCell(t)
	gw, other := c.gateway("gw-1"), c.gateway("gw-2")
	c.st.setGateways(gw, other)
	gw.cfg.IdentityIssuerBucket = "issuer"
	useBucketFake(gw, &bucketFake{objects: map[string][]byte{}})
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	c.nextKeyReady()
	gw.gatewaySigningPass(ctx)
	gw.issuerBucketPass(ctx)
	l, _ := c.secretIdentity()
	first, _ := l.State.IdentityKeys.Active()
	second, _ := l.State.IdentityKeys.Pending()
	if !gw.issuerBucketHolds(second.ID) {
		t.Fatal("the gateway did not see the next key in the bucket")
	}

	// The other gateway rotates, and its new next key's lead goes by.
	other.gatewaySigningPass(ctx)
	if _, err := other.RotateIdentityKey(ctx, first.ID); err != nil {
		t.Fatalf("the other gateway's rotation: %v", err)
	}
	c.nextKeyReady()
	l, _ = c.secretIdentity()
	third, _ := l.State.IdentityKeys.Pending()
	gen := l.State.Generation
	keys, err := gw.gatewaySigner().IdentityKeys()
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := keys.Active(); a.ID != first.ID {
		t.Fatalf("this gateway's view moved to active %s before its pass", a.ID)
	}

	out, err := gw.RotateIdentityKey(ctx, "")
	if err != nil || out.ActiveKeyID != second.ID || out.NextKeyID != third.ID {
		t.Fatalf("rotate after another gateway rotated = %+v, %v; want active %s, next %s, as they are", out, err, second.ID, third.ID)
	}
	if _, rotated, err := gw.gatewaySigner().RotateIdentity(ctx, ""); rotated || !errors.Is(err, cloudidentity.ErrNextKeyNotReady) || !strings.Contains(err.Error(), third.ID) {
		t.Fatalf("a rotation with no key to find: %v, %v; want %s refused", rotated, err, third.ID)
	}
	if l, _ := c.secretIdentity(); l.State.Generation != gen {
		t.Fatalf("the Secret moved from generation %d to %d", gen, l.State.Generation)
	}
}

// S3 held the next key, then someone put another JWKS there, and the
// gateway's write back failed. What S3 holds is unknown then, so the
// gateway keeps no key ids it saw before, and the rotation refuses until
// a write lands.
func TestIssuerBucketRotationAfterAFailedWrite(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	gw.cfg.IdentityIssuerBucket = "issuer"
	f := &bucketFake{objects: map[string][]byte{}}
	useBucketFake(gw, f)
	now := time.Now()
	gw.serverSigning.now = func() time.Time { return now }
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	c.nextKeyReady()
	gw.gatewaySigningPass(ctx)
	gw.issuerBucketPass(ctx)
	l, _ := c.secretIdentity()
	active, _ := l.State.IdentityKeys.Active()
	next, _ := l.State.IdentityKeys.Pending()
	if !gw.issuerBucketHolds(next.ID) {
		t.Fatal("the gateway did not see the next key in the bucket")
	}

	// At the next check the gateway reads the other JWKS, and its write
	// back fails.
	f.mu.Lock()
	f.objects[issuerbucket.JWKSKey] = []byte(`{"keys":[]}`)
	f.putErr = errors.New("access denied")
	f.mu.Unlock()
	now = now.Add(issuerbucket.CheckEvery)
	gw.issuerBucketPass(ctx)
	if gw.issuerBucketHolds(next.ID) {
		t.Fatal("after a failed write the gateway still says the bucket holds the next key")
	}
	if _, err := gw.RotateIdentityKey(ctx, ""); !errors.Is(err, cloudidentity.ErrNextKeyNotReady) || !strings.Contains(err.Error(), next.ID) {
		t.Fatalf("rotate after a failed write: %v", err)
	}
	if l, _ := c.secretIdentity(); func() string { a, _ := l.State.IdentityKeys.Active(); return a.ID }() != active.ID {
		t.Fatal("the active key changed after a failed write")
	}

	// The write lands: the rotation goes through.
	f.mu.Lock()
	f.putErr = nil
	f.mu.Unlock()
	gw.issuerBucketPass(ctx)
	if out, err := gw.RotateIdentityKey(ctx, ""); err != nil || out.ActiveKeyID != next.ID {
		t.Fatalf("rotate once the write landed: %+v, %v", out, err)
	}
}

// blockingBucket is an S3 that records the time left on each call's
// context. With block set, a read waits until its context ends.
type blockingBucket struct {
	mu    sync.Mutex
	block bool
	left  []time.Duration
}

func (f *blockingBucket) GetObject(ctx context.Context, _ *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	dl, ok := ctx.Deadline()
	if !ok {
		f.left = append(f.left, -1)
	} else {
		f.left = append(f.left, time.Until(dl))
	}
	block := f.block
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return nil, &types.NoSuchKey{}
}

func (f *blockingBucket) PutObject(ctx context.Context, _ *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	return &s3.PutObjectOutput{}, ctx.Err()
}

// TestIssuerBucketPassIsBounded: every S3 call of a pass runs under the
// pass's 20 s bound, and a pass whose reads never answer returns at that
// bound with the error, so the next signing pass is never held up.
func TestIssuerBucketPassIsBounded(t *testing.T) {
	setup := func(f *blockingBucket) *Service {
		c := newIdentityCell(t)
		gw := c.gateway("gw-1")
		c.st.setGateways(gw)
		gw.cfg.IdentityIssuerBucket = "issuer"
		gw.gatewaySigning.bucket.newAPI = func(context.Context) (issuerbucket.API, error) { return f, nil }
		gw.gatewaySigningPass(context.Background())
		return gw
	}

	f := &blockingBucket{}
	gw := setup(f)
	gw.issuerBucketPass(context.Background())
	if len(f.left) != 2 {
		t.Fatalf("%d reads, want both documents'", len(f.left))
	}
	for _, left := range f.left {
		if left <= issuerBucketTimeout-5*time.Second || left > issuerBucketTimeout {
			t.Fatalf("a read had %s left, want just under %s", left, issuerBucketTimeout)
		}
	}
	if issuerBucketTimeout != 20*time.Second {
		t.Fatalf("issuerBucketTimeout is %s, want 20 s", issuerBucketTimeout)
	}

	f = &blockingBucket{block: true}
	gw = setup(f)
	gw.gatewaySigning.bucket.timeout = 50 * time.Millisecond
	done := make(chan struct{})
	go func() {
		gw.issuerBucketPass(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a pass whose reads never answer did not return at its bound")
	}
	if !strings.Contains(gw.gatewaySigning.bucket.lastErr, context.DeadlineExceeded.Error()) {
		t.Fatalf("the pass's error is %q, want the bound's", gw.gatewaySigning.bucket.lastErr)
	}
}

// autoPromoteDue writes the Secret again as a ring promote or a
// rolled-back Secret leaves it, with the lead gone by: the gateways are to
// make the next key active on their own. It returns that key's id.
func (c *identityCell) autoPromoteDue() string {
	c.t.Helper()
	l, st := c.secretIdentity()
	next := l.State
	set := l.State.IdentityKeys.Clone()
	id := ""
	for i := range set.Keys {
		if set.Keys[i].Pending() {
			set.Keys[i].NotBeforeUnixNano = time.Now().Add(-time.Second).UnixNano()
			id = set.Keys[i].ID
		}
	}
	if id == "" {
		c.t.Fatal("no next key")
	}
	next.IdentityKeys, next.IdentityAutoPromote, next.Generation = &set, id, l.State.Generation+1
	if _, err := st.Save(context.Background(), l, next); err != nil {
		c.t.Fatal(err)
	}
	return id
}

// TestIssuerBucketAutoPromoteWaitsForTheBucket: the gateways' own promote
// of a next key (after a ring promote or a rolled-back Secret) waits, on a
// bucket issuer, until this gateway has seen the key in the bucket's
// JWKS: the same check the customer's rotation asks (identityPromoteCheck).
// AWS STS reads the keys only there. The gauge is 1 while it waits, and
// the log says so once each way.
func TestIssuerBucketAutoPromoteWaitsForTheBucket(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	gw.cfg.IdentityIssuerBucket = "issuer"
	f := &bucketFake{objects: map[string][]byte{}, putErr: errors.New("access denied")}
	useBucketFake(gw, f)
	var logs bytes.Buffer
	gw.logger = slog.New(slog.NewTextHandler(&logs, nil))
	ctx := context.Background()
	active := func() (string, string) {
		l, _ := c.secretIdentity()
		a, _ := l.State.IdentityKeys.Active()
		return a.ID, l.State.IdentityAutoPromote
	}
	gw.gatewaySigningPass(ctx)
	gw.issuerBucketPass(ctx)
	before, _ := active()
	next := c.autoPromoteDue()

	// S3 refuses the writes: pass after pass, the active key signs on.
	for range 3 {
		gw.gatewaySigningPass(ctx)
		gw.issuerBucketPass(ctx)
	}
	if a, due := active(); a != before || due != next {
		t.Fatalf("while the bucket lacks %s: active %s, promote %q", next, a, due)
	}
	if got := gw.gatewaySigner().Status().IdentityPromoteHeld; got != next || identityPromoteHeld.Value() != 1 {
		t.Fatalf("held %q, gauge %d; want %s and 1", got, identityPromoteHeld.Value(), next)
	}
	if kid, _, err := gw.gatewaySigner().IdentitySigner(); err != nil || kid != before {
		t.Fatalf("signs with %s (%v), want the active key %s", kid, err, before)
	}
	if n := strings.Count(logs.String(), "promote waits until the issuer bucket"); n != 1 {
		t.Fatalf("logged the hold %d times, want once:\n%s", n, logs.String())
	}

	// S3 takes the write: the next pass makes the key active.
	f.mu.Lock()
	f.putErr = nil
	f.mu.Unlock()
	gw.issuerBucketPass(ctx)
	gw.gatewaySigningPass(ctx)
	if a, due := active(); a != next || due != "" {
		t.Fatalf("once the bucket holds %s: active %s, promote %q", next, a, due)
	}
	if got := gw.gatewaySigner().Status().IdentityPromoteHeld; got != "" || identityPromoteHeld.Value() != 0 {
		t.Fatalf("held %q, gauge %d after the promote", got, identityPromoteHeld.Value())
	}
	if !strings.Contains(logs.String(), "no longer waits for the issuer bucket") {
		t.Fatalf("no log of the end of the hold:\n%s", logs.String())
	}

	// With no issuer bucket the gateways' JWKS is the cloud's: no wait.
	gw.cfg.IdentityIssuerBucket = ""
	next = c.autoPromoteDue()
	gw.gatewaySigningPass(ctx)
	if a, due := active(); a != next || due != "" || identityPromoteHeld.Value() != 0 {
		t.Fatalf("with no bucket: active %s, promote %q, gauge %d; want %s", a, due, identityPromoteHeld.Value(), next)
	}
}

// TestIssuerBucketFreshGatewayHoldsUntilItsOwnRead: a gateway that has
// not read the bucket since it started holds a due promote, even when the
// bucket already lists the key (another gateway wrote it). It knows only
// what it read itself, so a restart in the middle of a hold never lets a
// key through unseen. Its first bucket pass lets the key through.
func TestIssuerBucketFreshGatewayHoldsUntilItsOwnRead(t *testing.T) {
	c := newIdentityCell(t)
	gw := c.gateway("gw-1")
	c.st.setGateways(gw)
	gw.cfg.IdentityIssuerBucket = "issuer"
	f := &bucketFake{objects: map[string][]byte{}}
	useBucketFake(gw, f)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	gw.issuerBucketPass(ctx)
	active := func() (string, string) {
		l, _ := c.secretIdentity()
		a, _ := l.State.IdentityKeys.Active()
		return a.ID, l.State.IdentityAutoPromote
	}
	before, _ := active()
	next := c.autoPromoteDue()
	if !gw.issuerBucketHolds(next) {
		t.Fatalf("setup: gw-1 has not seen %s in the bucket", next)
	}

	// gw-2 starts now: it has read nothing from the bucket yet.
	gw2 := c.gateway("gw-2")
	gw2.cfg.IdentityIssuerBucket = "issuer"
	useBucketFake(gw2, f)
	c.st.setGateways(gw2, gw)
	gw2.gatewaySigningPass(ctx)
	if a, due := active(); a != before || due != next {
		t.Fatalf("a fresh gateway promoted before its own bucket read: active %s, promote %q", a, due)
	}
	if got := gw2.gatewaySigner().Status().IdentityPromoteHeld; got != next {
		t.Fatalf("the fresh gateway holds %q, want %s", got, next)
	}
	gw2.issuerBucketPass(ctx)
	gw2.gatewaySigningPass(ctx)
	if a, due := active(); a != next || due != "" {
		t.Fatalf("after its own bucket read: active %s, promote %q", a, due)
	}
}
