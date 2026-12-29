package auditexport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Every backend that leaves the node holds the stream, and file and
// stdout do too; noop does not, so a gateway with no export runs none.
var (
	_ ActionLogStream = (*s3Backend)(nil)
	_ ActionLogStream = (*fileBackend)(nil)
	_ ActionLogStream = (*webhookBackend)(nil)
	_ ActionLogStream = (*busBackend)(nil)
)

func alObject(seq uint64, hash string) ActionLogObject {
	return ActionLogObject{Cell: "cell-1", Seq: seq, Hash: hash, Body: []byte(`{"cell":"cell-1","hash":"` + hash + `"}`)}
}

func TestActionLogKeys(t *testing.T) {
	if got := ActionLogKey("audit/", "cell-1", 42); got != "audit/action-log/cell=cell-1/00000000000000000042.json" {
		t.Fatalf("key = %q", got)
	}
	if got := ActionLogKey("", " a/b:c ", 1); got != "action-log/cell=a_b_c/00000000000000000001.json" {
		t.Fatalf("a cell id with separators = %q", got)
	}
	for _, cell := range []string{"", ".", ".."} {
		if got := ActionLogKey("", cell, 1); !strings.Contains(got, "cell=unknown/") {
			t.Fatalf("cell %q = %q, want one safe segment", cell, got)
		}
	}
	if got := ActionLogForkKey("p", "cell-1", "gen/2", 7, "0123456789abcdef0123"); got != "p/action-log/cell=cell-1/forks/gen_2/00000000000000000007-0123456789abcdef.json" {
		t.Fatalf("fork key = %q", got)
	}
	if got := ActionLogForkKey("", "c", "g", 7, "ab"); got != "action-log/cell=c/forks/g/00000000000000000007-ab.json" {
		t.Fatalf("fork key with a short hash = %q", got)
	}
	fork := alObject(7, "h7")
	fork.Fork = "g"
	if fork.objectKey("p") != ActionLogForkKey("p", "cell-1", "g", 7, "h7") || alObject(7, "h7").objectKey("p") != ActionLogKey("p", "cell-1", 7) {
		t.Fatal("objectKey does not pick the fork key for a fork copy")
	}
	if got := ActionLogEventKey("p", "cell-1", 7, "0123456789abcdef0123"); got != "p/action-log/cell=cell-1/00000000000000000007-0123456789abcdef.json" {
		t.Fatalf("event key = %q", got)
	}
	if fork.writeOnlyKey("p") != ActionLogForkKey("p", "cell-1", "g", 7, "h7") || alObject(7, "h7").writeOnlyKey("p") != ActionLogEventKey("p", "cell-1", 7, "h7") {
		t.Fatal("writeOnlyKey does not pick the fork key for a fork copy, or the event key else")
	}
}

// fakeS3Server is enough of S3 for the stream, behind the real SDK client:
// GET and PUT of objects, If-None-Match: *, and the 403 S3 answers for a
// missing key to a reader without s3:ListBucket.
type fakeS3Server struct {
	mu        sync.Mutex
	objects   map[string][]byte
	puts      int
	inmHeader []string
	// noList: a GET of a missing key answers 403. noGet: every GET does.
	noList, noGet bool
	// ignoreINM: a store that ignores If-None-Match and overwrites.
	ignoreINM bool
	// beforePut runs before a PUT is decided: another gateway's write.
	beforePut func(key string)
	// failGet and failPut answer 500.
	failGet, failPut bool
}

func (f *fakeS3Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	s3Err := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "<Error><Code>"+code+"</Code></Error>")
	}
	switch r.Method {
	case http.MethodGet:
		f.mu.Lock()
		body, ok := f.objects[key]
		noGet, noList, fail := f.noGet, f.noList, f.failGet
		f.mu.Unlock()
		switch {
		case fail:
			s3Err(http.StatusInternalServerError, "InternalError")
		case noGet || (!ok && noList):
			s3Err(http.StatusForbidden, "AccessDenied")
		case !ok:
			s3Err(http.StatusNotFound, "NoSuchKey")
		default:
			_, _ = w.Write(body)
		}
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		before := f.beforePut
		f.mu.Unlock()
		if before != nil {
			before(key)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.inmHeader = append(f.inmHeader, r.Header.Get("If-None-Match"))
		if f.failPut {
			s3Err(http.StatusInternalServerError, "InternalError")
			return
		}
		if _, taken := f.objects[key]; taken && r.Header.Get("If-None-Match") == "*" && !f.ignoreINM {
			s3Err(http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		f.objects[key] = body
		f.puts++
		w.Header().Set("ETag", `"e"`)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *fakeS3Server) put(key string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = body
}

func (f *fakeS3Server) get(key string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objects[key]
}

func newS3Stream(t *testing.T) (*s3Backend, *fakeS3Server) {
	t.Helper()
	fake := &fakeS3Server{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	client := s3.New(s3.Options{
		Region:                     "us-east-1",
		BaseEndpoint:               aws.String(srv.URL),
		UsePathStyle:               true,
		Credentials:                credentials.NewStaticCredentialsProvider("a", "b", ""),
		RetryMaxAttempts:           1,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
	})
	return newS3Backend(client, S3Config{Bucket: "bucket", Prefix: "audit"}), fake
}

func TestS3ActionLogStream(t *testing.T) {
	ctx := context.Background()
	b, fake := newS3Stream(t)
	key := ActionLogKey("audit", "cell-1", 1)

	if put, err := b.PutActionLog(ctx, alObject(1, "h1")); err != nil || put != ActionLogPutWritten {
		t.Fatalf("first write = %v, %v", put, err)
	}
	if !bytes.Equal(fake.get(key), alObject(1, "h1").Body) || fake.inmHeader[0] != "*" {
		t.Fatalf("object %q (If-None-Match %q)", fake.get(key), fake.inmHeader[0])
	}
	if put, err := b.PutActionLog(ctx, alObject(1, "h1")); err != nil || put != ActionLogPutSame {
		t.Fatalf("the same event again = %v, %v", put, err)
	}
	if put, err := b.PutActionLog(ctx, alObject(1, "other")); err != nil || put != ActionLogPutOther {
		t.Fatalf("another event under the key = %v, %v", put, err)
	}
	if fake.puts != 1 {
		t.Fatalf("%d puts, want 1: a taken key is never written again", fake.puts)
	}
	fork := alObject(1, "other")
	fork.Fork = "gen-2"
	if put, err := b.PutActionLog(ctx, fork); err != nil || put != ActionLogPutWritten || fake.get(ActionLogForkKey("audit", "cell-1", "gen-2", 1, "other")) == nil {
		t.Fatalf("fork copy = %v, %v", put, err)
	}
	if !bytes.Equal(fake.get(key), alObject(1, "h1").Body) {
		t.Fatal("the fork overwrote the first event")
	}

	if hash, ok, err := b.ActionLogHash(ctx, "cell-1", 1); err != nil || !ok || hash != "h1" {
		t.Fatalf("hash at 1 = %q %v %v", hash, ok, err)
	}
	if _, ok, err := b.ActionLogHash(ctx, "cell-1", 2); err != nil || ok {
		t.Fatalf("hash at a missing key = %v %v, want none", ok, err)
	}
	fake.noList = true
	if _, ok, err := b.ActionLogHash(ctx, "cell-1", 2); err != nil || ok {
		t.Fatalf("hash at a missing key without s3:ListBucket = %v %v, want none", ok, err)
	}
	// Without s3:ListBucket the first read sees 403, and the conditional
	// write decides.
	if put, err := b.PutActionLog(ctx, alObject(2, "h2")); err != nil || put != ActionLogPutWritten {
		t.Fatalf("a write without s3:ListBucket = %v, %v", put, err)
	}
	fake.put(ActionLogKey("audit", "cell-1", 3), []byte("not json"))
	if _, ok, err := b.ActionLogHash(ctx, "cell-1", 3); err == nil || ok {
		t.Fatalf("hash of an object that is not JSON = %v %v, want an error", ok, err)
	}
	if put, err := b.PutActionLog(ctx, alObject(3, "h3")); err != nil || put != ActionLogPutOther {
		t.Fatalf("a write over an object that is not this stream's = %v, %v; want a fork", put, err)
	}
}

// Two gateways write one key at once: the read finds nothing, another
// gateway's put lands, and this one's conditional put answers 412. The
// read after it says whether that was the same event.
func TestS3ActionLogStreamRace(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, theirs string
		want         ActionLogPut
	}{
		{"same event", "h1", ActionLogPutSame},
		{"another event", "h-other", ActionLogPutOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, fake := newS3Stream(t)
			fake.beforePut = func(key string) { fake.put(key, alObject(1, tc.theirs).Body) }
			if put, err := b.PutActionLog(ctx, alObject(1, "h1")); err != nil || put != tc.want {
				t.Fatalf("put = %v, %v; want %v", put, err, tc.want)
			}
		})
	}
	t.Run("no s3:GetObject", func(t *testing.T) {
		b, fake := newS3Stream(t)
		fake.noGet = true
		fake.beforePut = func(key string) { fake.put(key, alObject(1, "h1").Body) }
		_, err := b.PutActionLog(ctx, alObject(1, "h1"))
		if !IsTemporary(err) || !strings.Contains(err.Error(), "s3:GetObject on bucket/audit/action-log/*") {
			t.Fatalf("a taken key the gateway cannot read = %v, want a retry that names s3:GetObject", err)
		}
	})
	t.Run("a store that ignores If-None-Match", func(t *testing.T) {
		b, fake := newS3Stream(t)
		fake.ignoreINM = true
		fake.put(ActionLogKey("audit", "cell-1", 1), alObject(1, "h-old").Body)
		if put, err := b.PutActionLog(ctx, alObject(1, "h1")); err != nil || put != ActionLogPutOther {
			t.Fatalf("put = %v, %v; want the read to find the event first", put, err)
		}
		if fake.puts != 0 {
			t.Fatal("the stream wrote over an exported event")
		}
	})
}

func TestS3ActionLogStreamFailures(t *testing.T) {
	ctx := context.Background()
	b, fake := newS3Stream(t)
	fake.failGet = true
	if _, err := b.PutActionLog(ctx, alObject(1, "h1")); !IsTemporary(err) {
		t.Fatalf("a failed read = %v, want a retry", err)
	}
	if _, _, err := b.ActionLogHash(ctx, "cell-1", 1); err == nil {
		t.Fatal("a failed hash read answered")
	}
	fake.failGet, fake.failPut = false, true
	if _, err := b.PutActionLog(ctx, alObject(1, "h1")); !IsTemporary(err) || b.Healthy(ctx) == nil {
		t.Fatalf("a failed put = %v (healthy %v), want a retry and an unhealthy backend", err, b.Healthy(ctx))
	}

	putOnly := newS3Backend(&fakeS3{}, S3Config{Bucket: "bucket"})
	if _, err := putOnly.PutActionLog(ctx, alObject(1, "h1")); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("a client with no read = %v", err)
	}
	if _, _, err := putOnly.ActionLogHash(ctx, "cell-1", 1); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("a hash read with no read = %v", err)
	}
}

// fakeGetBody is an S3 client whose object body fails mid-read.
type fakeGetBody struct{ fakeS3 }

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
func (failingBody) Close() error             { return nil }

func (f *fakeGetBody) GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	return &s3.GetObjectOutput{Body: failingBody{}}, nil
}

func TestS3ActionLogStreamTornRead(t *testing.T) {
	b := newS3Backend(&fakeGetBody{}, S3Config{Bucket: "bucket"})
	if _, err := b.PutActionLog(context.Background(), alObject(1, "h1")); !IsTemporary(err) {
		t.Fatalf("a read that fails mid-body = %v, want a retry", err)
	}
}

func TestFileActionLogStream(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	b, err := newFileBackend(BackendFile, filepath.Join(dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, filepath.FromSlash(ActionLogKey("", "cell-1", 1)))
	if put, err := b.PutActionLog(ctx, alObject(1, "h1")); err != nil || put != ActionLogPutWritten {
		t.Fatalf("first write = %v, %v", put, err)
	}
	if raw, err := os.ReadFile(key); err != nil || !bytes.Equal(raw, alObject(1, "h1").Body) {
		t.Fatalf("object = %q, %v", raw, err)
	}
	if put, _ := b.PutActionLog(ctx, alObject(1, "h1")); put != ActionLogPutSame {
		t.Fatalf("the same event again = %v", put)
	}
	if put, _ := b.PutActionLog(ctx, alObject(1, "other")); put != ActionLogPutOther {
		t.Fatalf("another event under the key = %v", put)
	}
	fork := alObject(1, "other")
	fork.Fork = "gen-2"
	if put, err := b.PutActionLog(ctx, fork); err != nil || put != ActionLogPutWritten {
		t.Fatalf("fork copy = %v, %v", put, err)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(ActionLogForkKey("", "cell-1", "gen-2", 1, "other")))); err != nil {
		t.Fatalf("fork copy not on disk: %v", err)
	}
	if hash, ok, err := b.ActionLogHash(ctx, "cell-1", 1); err != nil || !ok || hash != "h1" {
		t.Fatalf("hash at 1 = %q %v %v", hash, ok, err)
	}
	if _, ok, err := b.ActionLogHash(ctx, "cell-1", 9); err != nil || ok {
		t.Fatalf("hash at a missing key = %v %v", ok, err)
	}
	torn := filepath.Join(dir, filepath.FromSlash(ActionLogKey("", "cell-1", 5)))
	if err := os.WriteFile(torn, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := b.ActionLogHash(ctx, "cell-1", 5); err == nil || ok {
		t.Fatalf("hash of a torn object = %v %v", ok, err)
	}
	if put, _ := b.PutActionLog(ctx, alObject(5, "h5")); put != ActionLogPutOther {
		t.Fatalf("a write over an object that is not this stream's = %v, want a fork", put)
	}
	if entries, _ := os.ReadDir(filepath.Dir(key)); len(entries) != 3 {
		t.Fatalf("stream folder holds %d entries, want objects 1 and 5 and the forks folder (no temporary files)", len(entries))
	}
}

func TestFileActionLogStreamFailures(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	b, err := newFileBackend(BackendFile, filepath.Join(dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// A file where the stream's folder must go.
	if err := os.WriteFile(filepath.Join(dir, "action-log"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.PutActionLog(ctx, alObject(1, "h1")); !IsTemporary(err) {
		t.Fatalf("a folder that cannot be made = %v", err)
	}
	if _, _, err := b.ActionLogHash(ctx, "cell-1", 1); err == nil {
		t.Fatal("a hash read under a file answered")
	}
}

// The link step alone: a key another writer took since the read is found
// and compared, never replaced; a link that fails for another reason is a
// retry.
func TestFileActionLogLink(t *testing.T) {
	dir := t.TempDir()
	b, err := newFileBackend(BackendFile, filepath.Join(dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, ".tmp-1")
	if err := os.WriteFile(tmp, alObject(1, "h1").Body, 0o600); err != nil {
		t.Fatal(err)
	}
	taken := filepath.Join(dir, "taken.json")
	if err := os.WriteFile(taken, alObject(1, "h1").Body, 0o600); err != nil {
		t.Fatal(err)
	}
	if put, err := b.linkActionLog(tmp, taken, alObject(1, "h1")); err != nil || put != ActionLogPutSame {
		t.Fatalf("a key taken by the same event = %v, %v", put, err)
	}
	if put, err := b.linkActionLog(tmp, taken, alObject(1, "other")); err != nil || put != ActionLogPutOther {
		t.Fatalf("a key taken by another event = %v, %v", put, err)
	}
	if raw, _ := os.ReadFile(taken); !bytes.Equal(raw, alObject(1, "h1").Body) {
		t.Fatal("the link replaced a taken key")
	}
	if _, err := b.linkActionLog(tmp, t.TempDir(), alObject(1, "h1")); !IsTemporary(err) {
		t.Fatalf("a key taken by something unreadable = %v", err)
	}
	if _, err := b.linkActionLog(filepath.Join(dir, "missing"), filepath.Join(dir, "new.json"), alObject(1, "h1")); !IsTemporary(err) {
		t.Fatalf("a failed link = %v", err)
	}
}

// Permission failures: an object this node cannot read is never written
// past, and a folder it cannot write to is a retry. Root reads and writes
// past modes, so these run as another user only.
func TestFileActionLogStreamPermissions(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes")
	}
	ctx := context.Background()
	dir := t.TempDir()
	b, err := newFileBackend(BackendFile, filepath.Join(dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.PutActionLog(ctx, alObject(1, "h1")); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, filepath.FromSlash(ActionLogKey("", "cell-1", 1)))
	if err := os.Chmod(key, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(key, 0o600) })
	if _, err := b.PutActionLog(ctx, alObject(1, "h1")); !IsTemporary(err) {
		t.Fatalf("an object this node cannot read = %v, want a retry", err)
	}
	stream := filepath.Dir(key)
	if err := os.Chmod(stream, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stream, 0o700) })
	if _, err := b.PutActionLog(ctx, alObject(2, "h2")); !IsTemporary(err) {
		t.Fatalf("a folder this node cannot write = %v, want a retry", err)
	}
}

func TestStdoutActionLogStream(t *testing.T) {
	var out bytes.Buffer
	b, err := newFileBackend(BackendStdout, "-", &out)
	if err != nil {
		t.Fatal(err)
	}
	if put, err := b.PutActionLog(context.Background(), alObject(1, "h1")); err != nil || put != ActionLogPutWritten {
		t.Fatalf("stdout write = %v, %v", put, err)
	}
	if out.String() != string(alObject(1, "h1").Body)+"\n" {
		t.Fatalf("stdout = %q", out.String())
	}
	if _, _, err := b.ActionLogHash(context.Background(), "cell-1", 1); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("stdout hash read = %v", err)
	}
	broken, _ := newFileBackend(BackendStdout, "-", errWriter{})
	if _, err := broken.PutActionLog(context.Background(), alObject(1, "h1")); !IsTemporary(err) {
		t.Fatalf("a failed stdout write = %v", err)
	}
}

func TestWebhookActionLogStream(t *testing.T) {
	var (
		mu     sync.Mutex
		status = http.StatusOK
		got    []*http.Request
		bodies [][]byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, bodies = append(got, r), append(bodies, body)
		code := status
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer srv.Close()
	be, err := Open(Config{Backend: BackendWebhook, Webhook: WebhookConfig{URL: srv.URL, BearerToken: "tok", HMACKey: "k"}})
	if err != nil {
		t.Fatal(err)
	}
	b := be.(*webhookBackend)
	ctx := context.Background()
	if put, err := b.PutActionLog(ctx, alObject(7, "h7")); err != nil || put != ActionLogPutWritten {
		t.Fatalf("write = %v, %v", put, err)
	}
	r, body := got[0], bodies[0]
	// The number and the hash: a receiver's dedup never drops another
	// event under number 7.
	key := ActionLogEventKey("", "cell-1", 7, "h7")
	if r.Header.Get(HeaderActionLogKey) != key || r.Header.Get("Idempotency-Key") != key || r.Header.Get(HeaderBatchID) != key ||
		r.Header.Get(HeaderActionLogSeq) != "7" || r.Header.Get(HeaderActionLogHash) != "h7" || r.Header.Get(HeaderActionLogCell) != "cell-1" ||
		r.Header.Get(HeaderActionLogFork) != "" || r.Header.Get("Authorization") != "Bearer tok" ||
		!VerifySignature("k", body, r.Header.Get(HeaderSignature)) || string(body) != string(alObject(7, "h7").Body)+"\n" {
		t.Fatalf("headers %v body %q", r.Header, body)
	}
	fork := alObject(7, "h7")
	fork.Fork = "gen-2"
	if _, err := b.PutActionLog(ctx, fork); err != nil || got[1].Header.Get(HeaderActionLogFork) != "gen-2" ||
		got[1].Header.Get(HeaderActionLogKey) != ActionLogForkKey("", "cell-1", "gen-2", 7, "h7") {
		t.Fatalf("fork copy: %v, headers %v", err, got[1].Header)
	}
	other := alObject(7, "other-hash")
	if _, err := b.PutActionLog(ctx, other); err != nil || got[2].Header.Get("Idempotency-Key") == key {
		t.Fatalf("another event under number 7 sent the same idempotency key: %v", err)
	}
	// A 409 is the receiver's "this key is in flight": a retry, never a
	// fork, so the event is never dropped.
	for _, tc := range []struct {
		code      int
		temporary bool
	}{
		{http.StatusConflict, true},
		{http.StatusServiceUnavailable, true},
		{http.StatusTooManyRequests, true},
		{http.StatusBadRequest, false},
	} {
		mu.Lock()
		status = tc.code
		mu.Unlock()
		put, err := b.PutActionLog(ctx, alObject(8, "h8"))
		if put != 0 || err == nil || IsTemporary(err) != tc.temporary {
			t.Fatalf("receiver %d = %v, %v", tc.code, put, err)
		}
	}
	if _, _, err := b.ActionLogHash(ctx, "cell-1", 7); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("webhook hash read = %v", err)
	}
	b.cfg.URL = "http://127.0.0.1:1/unreachable"
	if _, err := b.PutActionLog(ctx, alObject(9, "h9")); !IsTemporary(err) {
		t.Fatalf("an unreachable receiver = %v", err)
	}
	b.cfg.URL = "://bad"
	if _, err := b.PutActionLog(ctx, alObject(9, "h9")); err == nil || IsTemporary(err) {
		t.Fatalf("a bad URL = %v", err)
	}
}

func TestBusActionLogStream(t *testing.T) {
	fb := &fakeBus{}
	b := &busBackend{topic: "audit", pub: fb, h: newHealth(BackendBus)}
	if put, err := b.PutActionLog(context.Background(), alObject(3, "h3")); err != nil || put != ActionLogPutWritten {
		t.Fatalf("publish = %v, %v", put, err)
	}
	if fb.topic != "audit" || fb.key != ActionLogEventKey("", "cell-1", 3, "h3") || string(fb.payload) != string(alObject(3, "h3").Body)+"\n" {
		t.Fatalf("published %q %q %q", fb.topic, fb.key, fb.payload)
	}
	// A compacted topic keeps the last message per key: another event
	// under number 3 has its own key, so it never replaces this one.
	if _, err := b.PutActionLog(context.Background(), alObject(3, "other")); err != nil || fb.key == ActionLogEventKey("", "cell-1", 3, "h3") {
		t.Fatalf("another event under number 3 = key %q, %v", fb.key, err)
	}
	fb.err = errors.New("broker down")
	if _, err := b.PutActionLog(context.Background(), alObject(3, "h3")); !IsTemporary(err) {
		t.Fatalf("a failed publish = %v", err)
	}
	if _, _, err := b.ActionLogHash(context.Background(), "cell-1", 3); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("bus hash read = %v", err)
	}
}
