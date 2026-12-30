package issuerbucket

import (
	"bytes"
	"context"
	"errors"
	"expvar"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// fakeS3 is a bucket in memory that records each call.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	calls   []string
	getErr  map[string]error
	putErr  map[string]error
	// bodyErr breaks the read of an object's body, after S3 answered.
	bodyErr map[string]error
}

func newFake() *fakeS3 {
	return &fakeS3{objects: map[string][]byte{}, getErr: map[string]error{}, putErr: map[string]error{}}
}

func (f *fakeS3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := aws.ToString(in.Key)
	f.calls = append(f.calls, "get "+key)
	if aws.ToString(in.Bucket) != "issuer" {
		return nil, errors.New("another bucket")
	}
	if err := f.getErr[key]; err != nil {
		return nil, err
	}
	b, ok := f.objects[key]
	if !ok {
		return nil, &types.NoSuchKey{}
	}
	if err := f.bodyErr[key]; err != nil {
		return &s3.GetObjectOutput{Body: io.NopCloser(io.MultiReader(bytes.NewReader(b), iotest.ErrReader(err)))}, nil
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b))}, nil
}

func (f *fakeS3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := aws.ToString(in.Key)
	f.calls = append(f.calls, "put "+key)
	if aws.ToString(in.Bucket) != "issuer" || aws.ToString(in.ContentType) != "application/json" || aws.ToString(in.CacheControl) != "max-age=300" {
		return nil, errors.New("not the bucket, content type or cache control the documents need")
	}
	if err := f.putErr[key]; err != nil {
		return nil, err
	}
	b, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	f.objects[key] = b
	return &s3.PutObjectOutput{}, nil
}

// took is the calls since the last took, in order.
func (f *fakeS3) took() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	f.calls = nil
	return out
}

func (f *fakeS3) set(key, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = []byte(body)
}

func (f *fakeS3) drop(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objects, key)
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newPublisher(f *fakeS3) (*Publisher, *clock) {
	c := &clock{t: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)}
	p := New(f, "issuer")
	p.now = c.now
	return p, c
}

func docs(discovery, jwks string) []Document {
	return []Document{{Key: DiscoveryKey, Body: []byte(discovery)}, {Key: JWKSKey, Body: []byte(jwks)}}
}

var (
	getBoth = []string{"get " + DiscoveryKey, "get " + JWKSKey}
	putBoth = []string{"put " + DiscoveryKey, "put " + JWKSKey}
)

func counter(m *expvar.Map, key string) int64 {
	if v, ok := m.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

func publish(t *testing.T, p *Publisher, d []Document) Result {
	t.Helper()
	res, err := p.Publish(context.Background(), d)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	return res
}

// TestPublishWritesOnlyWhatS3Lacks: the first call reads both keys and
// writes what S3 lacks; later calls read and write only a document whose
// bytes changed, and make no call at all when none did.
func TestPublishWritesOnlyWhatS3Lacks(t *testing.T) {
	f := newFake()
	// What the stack seeds: the same discovery document, an empty JWKS.
	f.set(DiscoveryKey, `{"issuer":"x"}`)
	f.set(JWKSKey, `{"keys":[]}`)
	p, c := newPublisher(f)
	putsBefore := counter(puts, "jwks.json")

	res := publish(t, p, docs(`{"issuer":"x"}`, `{"keys":[1]}`))
	if got, want := f.took(), append(slices.Clone(getBoth), "put "+JWKSKey); !slices.Equal(got, want) {
		t.Fatalf("first call: %v, want %v", got, want)
	}
	if !slices.Equal(res.Put, []string{JWKSKey}) || len(res.Healed) != 0 {
		t.Fatalf("first call: %+v", res)
	}
	if got := counter(puts, "jwks.json") - putsBefore; got != 1 {
		t.Fatalf("puts{jwks.json} went up by %d, want 1", got)
	}

	c.t = c.t.Add(time.Minute)
	if res := publish(t, p, docs(`{"issuer":"x"}`, `{"keys":[1]}`)); len(res.Put) != 0 {
		t.Fatalf("nothing changed, yet it wrote %v", res.Put)
	}
	if got := f.took(); len(got) != 0 {
		t.Fatalf("nothing changed and no check was due, yet it called S3: %v", got)
	}

	c.t = c.t.Add(time.Minute)
	publish(t, p, docs(`{"issuer":"x"}`, `{"keys":[1,2]}`))
	if got := f.took(); !slices.Equal(got, []string{"get " + JWKSKey, "put " + JWKSKey}) {
		t.Fatalf("a new JWKS: %v, want a read of it, then its write", got)
	}
	if string(f.objects[JWKSKey]) != `{"keys":[1,2]}` || string(f.objects[DiscoveryKey]) != `{"issuer":"x"}` {
		t.Fatalf("the bucket holds %q", f.objects)
	}
}

// TestPublishHeals: a check every CheckEvery finds a document that
// someone else changed or removed, and writes it again, counted as a
// heal. A document another gateway already brought to these bytes is
// left as it is.
func TestPublishHeals(t *testing.T) {
	f := newFake()
	p, c := newPublisher(f)
	publish(t, p, docs("d1", "j1"))
	if got := f.took(); !slices.Equal(got, []string{getBoth[0], putBoth[0], getBoth[1], putBoth[1]}) {
		t.Fatalf("an empty bucket: %v", got)
	}
	healsBefore := counter(heals, "jwks.json") + counter(heals, "openid-configuration")

	f.set(JWKSKey, `{"keys":[]}`)
	f.drop(DiscoveryKey)
	c.t = c.t.Add(CheckEvery - time.Second)
	publish(t, p, docs("d1", "j1"))
	if got := f.took(); len(got) != 0 {
		t.Fatalf("before the check is due: %v", got)
	}

	c.t = c.t.Add(time.Second)
	res := publish(t, p, docs("d1", "j1"))
	if got := f.took(); !slices.Equal(got, []string{"get " + DiscoveryKey, "put " + DiscoveryKey, "get " + JWKSKey, "put " + JWKSKey}) {
		t.Fatalf("the check: %v", got)
	}
	if !slices.Equal(res.Healed, []string{DiscoveryKey, JWKSKey}) || !slices.Equal(res.Put, res.Healed) {
		t.Fatalf("the check: %+v, want both healed", res)
	}
	if got := counter(heals, "jwks.json") + counter(heals, "openid-configuration") - healsBefore; got != 2 {
		t.Fatalf("heals went up by %d, want 2", got)
	}
	if string(f.objects[JWKSKey]) != "j1" || string(f.objects[DiscoveryKey]) != "d1" {
		t.Fatalf("the bucket holds %q", f.objects)
	}

	// Another gateway wrote the JWKS this one now wants: no write, and
	// those bytes are this node's own from now on.
	f.set(JWKSKey, "j2")
	c.t = c.t.Add(CheckEvery)
	if res := publish(t, p, docs("d1", "j2")); len(res.Put) != 0 || len(res.Healed) != 0 {
		t.Fatalf("S3 already holds it: %+v", res)
	}
	f.took()

	// Changed under it while its own JWKS changed too: still a heal.
	f.set(JWKSKey, "other")
	c.t = c.t.Add(CheckEvery)
	if res := publish(t, p, docs("d1", "j3")); !slices.Equal(res.Put, []string{JWKSKey}) || !slices.Equal(res.Healed, res.Put) {
		t.Fatalf("a new JWKS over another: %+v, want a heal", res)
	}

	// Its own JWKS changed, S3 still holding its last one: a write, no heal.
	f.took()
	c.t = c.t.Add(time.Second)
	if res := publish(t, p, docs("d1", "j4")); !slices.Equal(res.Put, []string{JWKSKey}) || len(res.Healed) != 0 {
		t.Fatalf("a key change: %+v, want a write and no heal", res)
	}
	if got := f.took(); !slices.Equal(got, []string{"get " + JWKSKey, "put " + JWKSKey}) {
		t.Fatalf("a key change: %v, want a read of the JWKS, then its write", got)
	}
}

// TestPublishHealsForeignWritesBetweenChecks: a foreign document is seen,
// and counted, whenever the node writes over it, a check due or not, and
// whatever the node writes then (the review of #2688).
func TestPublishHealsForeignWritesBetweenChecks(t *testing.T) {
	f := newFake()
	p, c := newPublisher(f)
	healsBefore := counter(heals, "jwks.json")
	publish(t, p, docs("d", "J1"))

	// A foreign write, then the node's check and a key change of its own
	// in one pass.
	c.t = c.t.Add(time.Minute)
	f.set(JWKSKey, "EVIL")
	c.t = c.t.Add(CheckEvery - time.Minute)
	if res := publish(t, p, docs("d", "J2")); !slices.Equal(res.Healed, []string{JWKSKey}) {
		t.Fatalf("a check with a key change over a foreign JWKS: %+v, want it healed", res)
	}

	// Another, then a key change with no check due: the read before the
	// write still sees it.
	c.t = c.t.Add(time.Minute)
	f.set(JWKSKey, "EVIL2")
	f.took()
	c.t = c.t.Add(time.Minute)
	if res := publish(t, p, docs("d", "J3")); !slices.Equal(res.Healed, []string{JWKSKey}) {
		t.Fatalf("a key change over a foreign JWKS, no check due: %+v, want it healed", res)
	}
	if got := f.took(); !slices.Equal(got, []string{"get " + JWKSKey, "put " + JWKSKey}) {
		t.Fatalf("no check due: %v, want a read of the JWKS before its write", got)
	}
	if got := counter(heals, "jwks.json") - healsBefore; got != 2 {
		t.Fatalf("heals{jwks.json} went up by %d, want 2", got)
	}
	if string(f.objects[JWKSKey]) != "J3" {
		t.Fatalf("the bucket holds %q", f.objects[JWKSKey])
	}
}

// TestPublishSiblingGatewayLag: two gateways, one key change. B reads the
// signer Secret a pass after A, and B's check lands in that pass. Each
// writes over the other's JWKS once, so each counts one heal, and the
// bucket ends with the new JWKS.
func TestPublishSiblingGatewayLag(t *testing.T) {
	f := newFake()
	a, c := newPublisher(f)
	b := New(f, "issuer")
	b.now = c.now
	healsBefore := counter(heals, "jwks.json")
	publish(t, a, docs("d", "J1"))
	publish(t, b, docs("d", "J1"))

	c.t = c.t.Add(30 * time.Second)
	if res := publish(t, a, docs("d", "J2")); len(res.Healed) != 0 {
		t.Fatalf("A's key change over its own JWKS: %+v, want no heal", res)
	}
	c.t = c.t.Add(CheckEvery - 30*time.Second)
	if res := publish(t, b, docs("d", "J1")); !slices.Equal(res.Healed, []string{JWKSKey}) {
		t.Fatalf("B's check, its Secret read a pass old: %+v, want one heal", res)
	}
	c.t = c.t.Add(30 * time.Second)
	if res := publish(t, a, docs("d", "J2")); !slices.Equal(res.Healed, []string{JWKSKey}) {
		t.Fatalf("A's check: %+v, want one heal", res)
	}
	c.t = c.t.Add(30 * time.Second)
	if res := publish(t, b, docs("d", "J2")); len(res.Put) != 0 {
		t.Fatalf("B, once its read brings J2: %+v, want no write", res)
	}
	if got := counter(heals, "jwks.json") - healsBefore; got != 2 {
		t.Fatalf("heals{jwks.json} went up by %d, want one on each gateway", got)
	}
	if string(f.objects[JWKSKey]) != "J2" {
		t.Fatalf("the bucket holds %q", f.objects[JWKSKey])
	}
}

// TestPublishFailedWrite: a write that failed may have landed. If it did,
// those bytes are the node's own, so its next key change is no heal; if it
// did not, a foreign document under it is still a heal.
func TestPublishFailedWrite(t *testing.T) {
	for _, tc := range []struct {
		name   string
		landed bool
		then   string
		heal   bool
	}{
		{name: "landed, then a key change", landed: true, then: "J3"},
		{name: "landed, the same JWKS", landed: true, then: "J2"},
		{name: "did not land, over the node's own", then: "J2"},
		{name: "did not land, over a foreign JWKS", then: "J2", heal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			p, c := newPublisher(f)
			publish(t, p, docs("d", "J1"))
			if tc.heal {
				f.set(JWKSKey, "EVIL")
			}
			f.putErr[JWKSKey] = errors.New("timeout")
			c.t = c.t.Add(time.Second)
			if _, err := p.Publish(context.Background(), docs("d", "J2")); err == nil {
				t.Fatal("the write did not fail")
			}
			delete(f.putErr, JWKSKey)
			if tc.landed {
				f.set(JWKSKey, "J2")
			}
			c.t = c.t.Add(time.Second)
			res := publish(t, p, docs("d", tc.then))
			if got := len(res.Healed) != 0; got != tc.heal {
				t.Fatalf("%+v, want heal %v", res, tc.heal)
			}
			if string(f.objects[JWKSKey]) != tc.then {
				t.Fatalf("the bucket holds %q, want %q", f.objects[JWKSKey], tc.then)
			}
		})
	}
}

// TestPublishErrors: a failed read or write stops only its own document,
// every error is answered, and the next call reads both keys again
// before it writes.
func TestPublishErrors(t *testing.T) {
	denied := &smithy.GenericAPIError{Code: "AccessDenied", Message: "denied"}
	f := newFake()
	p, c := newPublisher(f)
	f.getErr[DiscoveryKey] = denied
	getsBefore := counter(failures, "get")
	res, err := p.Publish(context.Background(), docs("d1", "j1"))
	if err == nil || !strings.Contains(err.Error(), "read s3://issuer/"+DiscoveryKey) || !errors.Is(err, denied) {
		t.Fatalf("Publish error = %v, want the refused read", err)
	}
	if !slices.Equal(res.Put, []string{JWKSKey}) {
		t.Fatalf("the JWKS must still be written: %+v", res)
	}
	if got := counter(failures, "get") - getsBefore; got != 1 {
		t.Fatalf("errors{get} went up by %d, want 1", got)
	}
	f.took()

	// The next call checks again at once, though CheckEvery has not passed.
	delete(f.getErr, DiscoveryKey)
	f.putErr[DiscoveryKey] = errors.New("slow down")
	putsBefore := counter(failures, "put")
	c.t = c.t.Add(time.Second)
	if _, err := p.Publish(context.Background(), docs("d1", "j1")); err == nil || !strings.Contains(err.Error(), "write s3://issuer/"+DiscoveryKey) {
		t.Fatalf("Publish error = %v, want the refused write", err)
	}
	if got := f.took(); !slices.Equal(got, append(slices.Clone(getBoth[:1]), "put "+DiscoveryKey, "get "+JWKSKey)) {
		t.Fatalf("after a failed read: %v", got)
	}
	if got := counter(failures, "put") - putsBefore; got != 1 {
		t.Fatalf("errors{put} went up by %d, want 1", got)
	}

	// After a failed write it reads again, then writes.
	delete(f.putErr, DiscoveryKey)
	c.t = c.t.Add(time.Second)
	publish(t, p, docs("d1", "j1"))
	if got := f.took(); !slices.Equal(got, []string{"get " + DiscoveryKey, "put " + DiscoveryKey, "get " + JWKSKey}) {
		t.Fatalf("after a failed write: %v", got)
	}
	c.t = c.t.Add(time.Second)
	publish(t, p, docs("d1", "j1"))
	if got := f.took(); len(got) != 0 {
		t.Fatalf("all written: %v", got)
	}
}

// TestPublishReads: what a read finds, compared byte for byte. NotFound
// (a HEAD-style answer) is no object as NoSuchKey is; an empty or an
// oversized object is not the document.
func TestPublishReads(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(f *fakeS3)
		want  []string
	}{
		{name: "NotFound is no object", setup: func(f *fakeS3) {
			f.getErr[JWKSKey] = &smithy.GenericAPIError{Code: "NotFound"}
			f.set(DiscoveryKey, "d1")
		}, want: []string{"put " + JWKSKey}},
		{name: "an empty object", setup: func(f *fakeS3) {
			f.set(DiscoveryKey, "")
			f.set(JWKSKey, "j1")
		}, want: []string{"put " + DiscoveryKey}},
		{name: "an oversized object", setup: func(f *fakeS3) {
			f.set(DiscoveryKey, "d1"+strings.Repeat(" ", maxDocument))
			f.set(JWKSKey, "j1")
		}, want: []string{"put " + DiscoveryKey}},
		{name: "the same bytes", setup: func(f *fakeS3) {
			f.set(DiscoveryKey, "d1")
			f.set(JWKSKey, "j1")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			tc.setup(f)
			p, _ := newPublisher(f)
			res := publish(t, p, docs("d1", "j1"))
			var wrote []string
			for _, call := range f.took() {
				if strings.HasPrefix(call, "put ") {
					wrote = append(wrote, call)
				}
			}
			if !slices.Equal(wrote, tc.want) || len(res.Put) != len(tc.want) {
				t.Fatalf("wrote %v (%+v), want %v", wrote, res, tc.want)
			}
		})
	}
}

// TestPublishBrokenRead: S3 answered, but its body broke off. That is a
// failed read, as a refused one is: no write over what S3 may hold, the
// error names the document, and nothing is known of it.
func TestPublishBrokenRead(t *testing.T) {
	f := newFake()
	f.bodyErr = map[string]error{DiscoveryKey: errors.New("connection reset")}
	f.set(DiscoveryKey, "d0")
	p, _ := newPublisher(f)
	getsBefore := counter(failures, "get")
	res, err := p.Publish(context.Background(), docs("d1", "j1"))
	if err == nil || !strings.Contains(err.Error(), "read s3://issuer/"+DiscoveryKey+": connection reset") {
		t.Fatalf("Publish error = %v, want the broken read", err)
	}
	if !slices.Equal(res.Put, []string{JWKSKey}) || string(f.objects[DiscoveryKey]) != "d0" {
		t.Fatalf("wrote %+v, and the discovery document is %q; want the JWKS alone", res, string(f.objects[DiscoveryKey]))
	}
	if got := counter(failures, "get") - getsBefore; got != 1 {
		t.Fatalf("errors{get} went up by %d, want 1", got)
	}
	if _, ok := p.Held(DiscoveryKey); ok {
		t.Fatal("known after a broken read")
	}
}

// TestHeld: what S3 held at the last read or write, and nothing known
// before the first or after a failed write. The answer is a copy.
func TestHeld(t *testing.T) {
	f := newFake()
	p, c := newPublisher(f)
	if _, ok := p.Held(JWKSKey); ok {
		t.Fatal("known before any read")
	}
	f.set(DiscoveryKey, "d1")
	publish(t, p, docs("d1", "j1"))
	if b, ok := p.Held(JWKSKey); !ok || string(b) != "j1" {
		t.Fatalf("after its write: %q %v", b, ok)
	}
	b, _ := p.Held(DiscoveryKey)
	b[0] = 'x'
	if again, _ := p.Held(DiscoveryKey); string(again) != "d1" {
		t.Fatalf("a caller changed what it holds: %q", again)
	}
	f.putErr[JWKSKey] = errors.New("timeout")
	c.t = c.t.Add(time.Second)
	if _, err := p.Publish(context.Background(), docs("d1", "j2")); err == nil {
		t.Fatal("the write did not fail")
	}
	if _, ok := p.Held(JWKSKey); ok {
		t.Fatal("known after a failed write")
	}
	if b, ok := p.Held(DiscoveryKey); !ok || string(b) != "d1" {
		t.Fatalf("the discovery document: %q %v", b, ok)
	}
}

// TestNotFound: S3's answers for a key with no object, and others.
func TestNotFound(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&types.NoSuchKey{}, true},
		{&smithy.GenericAPIError{Code: "NoSuchKey"}, true},
		{&smithy.GenericAPIError{Code: "NotFound"}, true},
		{&smithy.GenericAPIError{Code: "AccessDenied"}, false},
		{errors.New("connection reset"), false},
	} {
		if got := notFound(tc.err); got != tc.want {
			t.Errorf("notFound(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// TestNewS3: a client for the region, with no call made. A write role
// needs the pod's web identity token, or the gateways would write as the
// account's own role, which the workers share.
func TestNewS3(t *testing.T) {
	dir := t.TempDir()
	for k, v := range map[string]string{
		"AWS_CONFIG_FILE":             filepath.Join(dir, "config"),
		"AWS_SHARED_CREDENTIALS_FILE": filepath.Join(dir, "credentials"),
		"AWS_PROFILE":                 "",
		"AWS_REGION":                  "",
		"AWS_ROLE_ARN":                "",
		"AWS_WEB_IDENTITY_TOKEN_FILE": "",
	} {
		t.Setenv(k, v)
	}
	ctx := context.Background()
	c, err := NewS3(ctx, "eu-west-1", "")
	if err != nil || c.Options().Region != "eu-west-1" {
		t.Fatalf("NewS3 = %v, %v; want a client in eu-west-1", c, err)
	}
	role := "arn:aws:iam::" + strings.Repeat("0", 12) + ":role/writer"
	if _, err := NewS3(ctx, "eu-west-1", role); !errors.Is(err, ErrNoWebIdentity) {
		t.Fatalf("a role with no token: %v, want ErrNoWebIdentity", err)
	}
	// The token file alone, with no AWS_ROLE_ARN: the default chain would
	// refuse that, but with a role it is never read.
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", filepath.Join(dir, "token"))
	c, err = NewS3(ctx, "eu-west-1", role)
	if err != nil || c.Options().Region != "eu-west-1" || c.Options().Credentials == nil {
		t.Fatalf("NewS3 with a role = %v, %v", c, err)
	}
	if _, err := NewS3(ctx, "eu-west-1", ""); err == nil {
		t.Fatal("with no role, the default chain reads the token file and needs AWS_ROLE_ARN")
	}
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	t.Setenv("AWS_PROFILE", "aerolvm-missing")
	if _, err := NewS3(ctx, "eu-west-1", ""); err == nil {
		t.Fatal("a profile that does not exist must fail")
	}
}

func TestLabel(t *testing.T) {
	if label(JWKSKey) != "jwks.json" || label(DiscoveryKey) != "openid-configuration" {
		t.Fatalf("labels %q, %q", label(JWKSKey), label(DiscoveryKey))
	}
}
