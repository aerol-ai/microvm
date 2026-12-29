package backuppush

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// fakeS3 is a bucket that keeps multipart uploads in memory and checks
// each part's SHA-256 as S3 does.
type fakeS3 struct {
	mu       sync.Mutex
	next     int
	uploads  map[string]*fakeUpload
	objects  map[string]fakeObject
	aborted  []string
	partSize []int

	failCreate, failComplete, failAbort error
	noUploadID                          bool
	// failPart fails that part number.
	failPart int32
	// onPart runs before each part is kept.
	onPart func(num int32)
}

type fakeUpload struct {
	in    *s3.CreateMultipartUploadInput
	parts map[int32][]byte
	sums  map[int32]string
}

type fakeObject struct {
	in    *s3.CreateMultipartUploadInput
	data  []byte
	parts int
}

func newFakeS3() *fakeS3 {
	return &fakeS3{uploads: map[string]*fakeUpload{}, objects: map[string]fakeObject{}}
}

func (f *fakeS3) CreateMultipartUpload(_ context.Context, in *s3.CreateMultipartUploadInput, _ ...func(*s3.Options)) (*s3.CreateMultipartUploadOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failCreate != nil {
		return nil, f.failCreate
	}
	if f.noUploadID {
		return &s3.CreateMultipartUploadOutput{}, nil
	}
	f.next++
	id := fmt.Sprintf("upload-%d", f.next)
	f.uploads[id] = &fakeUpload{in: in, parts: map[int32][]byte{}, sums: map[int32]string{}}
	return &s3.CreateMultipartUploadOutput{UploadId: aws.String(id)}, nil
}

func (f *fakeS3) UploadPart(ctx context.Context, in *s3.UploadPartInput, _ ...func(*s3.Options)) (*s3.UploadPartOutput, error) {
	num := aws.ToInt32(in.PartNumber)
	if f.onPart != nil {
		f.onPart(num)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.failPart == num {
		return nil, errors.New("part refused")
	}
	u := f.uploads[aws.ToString(in.UploadId)]
	if u == nil {
		return nil, errors.New("NoSuchUpload")
	}
	b, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	if got := base64.StdEncoding.EncodeToString(sum[:]); got != aws.ToString(in.ChecksumSHA256) || int64(len(b)) != aws.ToInt64(in.ContentLength) {
		return nil, errors.New("BadDigest")
	}
	u.parts[num], u.sums[num] = b, aws.ToString(in.ChecksumSHA256)
	f.partSize = append(f.partSize, len(b))
	return &s3.UploadPartOutput{ETag: aws.String("etag-" + strconv.Itoa(int(num)))}, nil
}

func (f *fakeS3) CompleteMultipartUpload(ctx context.Context, in *s3.CompleteMultipartUploadInput, _ ...func(*s3.Options)) (*s3.CompleteMultipartUploadOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.failComplete != nil {
		return nil, f.failComplete
	}
	u := f.uploads[aws.ToString(in.UploadId)]
	if u == nil {
		return nil, errors.New("NoSuchUpload")
	}
	var data []byte
	for i, p := range in.MultipartUpload.Parts {
		num := int32(i + 1)
		if aws.ToInt32(p.PartNumber) != num || aws.ToString(p.ETag) != "etag-"+strconv.Itoa(i+1) || aws.ToString(p.ChecksumSHA256) != u.sums[num] {
			return nil, fmt.Errorf("InvalidPart %d", num)
		}
		data = append(data, u.parts[num]...)
	}
	if len(in.MultipartUpload.Parts) != len(u.parts) {
		return nil, errors.New("InvalidPart: parts left out")
	}
	f.objects[aws.ToString(in.Key)] = fakeObject{in: u.in, data: data, parts: len(u.parts)}
	delete(f.uploads, aws.ToString(in.UploadId))
	return &s3.CompleteMultipartUploadOutput{}, nil
}

func (f *fakeS3) AbortMultipartUpload(ctx context.Context, in *s3.AbortMultipartUploadInput, _ ...func(*s3.Options)) (*s3.AbortMultipartUploadOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.failAbort != nil {
		return nil, f.failAbort
	}
	delete(f.uploads, aws.ToString(in.UploadId))
	f.aborted = append(f.aborted, aws.ToString(in.UploadId))
	return &s3.AbortMultipartUploadOutput{}, nil
}

// leftovers is what an upload that did not complete left in the bucket.
func (f *fakeS3) leftovers() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.uploads)
}

// server is one backup route: it sends archive as node, unless status is
// set, and with the headers mangle leaves it.
type server struct {
	node    string
	archive []byte
	status  int
	// tokens is the one token it takes; any when empty.
	token  string
	mangle func(h http.Header)
	// body replaces what is sent after the headers.
	body  func(w http.ResponseWriter)
	calls int
	mu    sync.Mutex
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.EscapedPath() != backupwire.Path(s.node) {
		http.Error(w, "wrong route "+r.URL.Path, http.StatusNotFound)
		return
	}
	if s.token != "" && r.Header.Get("Authorization") != "Bearer "+s.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if s.status != 0 {
		http.Error(w, "busy", s.status)
		return
	}
	sum := sha256.Sum256(s.archive)
	h := w.Header()
	h.Set("Content-Type", backupwire.ContentType)
	h.Set("Content-Length", strconv.Itoa(len(s.archive)))
	h.Set(backupwire.HeaderSHA256, hex.EncodeToString(sum[:]))
	h.Set(backupwire.HeaderNode, s.node)
	h.Set(backupwire.HeaderRaftIndex, "42")
	h.Set(backupwire.HeaderRaftTerm, "3")
	if s.mangle != nil {
		s.mangle(h)
	}
	if s.body != nil {
		s.body(w)
		return
	}
	w.WriteHeader(http.StatusOK)
	w.Write(s.archive)
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func start(t *testing.T, s *server) Server {
	t.Helper()
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return Server{Node: s.node, URL: ts.URL}
}

var when = time.Date(2026, 12, 29, 17, 40, 54, 0, time.UTC)

func options(f *fakeS3, servers ...Server) Options {
	return Options{
		Servers:   servers,
		Tokens:    []string{"tok"},
		Namespace: "aerolvm-cell-7",
		Bucket:    "aerol-backups-eu-west-1",
		KMSKeyID:  "arn:aws:kms:eu-west-1:111122223333:key/backup",
		PartSize:  MinPartSize,
		S3:        f,
		Now:       func() time.Time { return when },
	}
}

func TestPushStoresTheArchive(t *testing.T) {
	archive := randomBytes(t, 2*MinPartSize+1234)
	f := newFakeS3()
	var log bytes.Buffer
	o := options(f, start(t, &server{node: "aerolvm-server-0", archive: archive}))
	o.Log = &log
	res, err := Push(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	key := "cells/aerolvm-cell-7/20261229T174054Z-aerolvm-server-0.tar.gz"
	sum := sha256.Sum256(archive)
	want := Result{Node: "aerolvm-server-0", Bucket: o.Bucket, Key: key, SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(archive)), Parts: 3, RaftIndex: 42, RaftTerm: 3}
	if res != want {
		t.Fatalf("result %+v, want %+v", res, want)
	}
	obj, ok := f.objects[key]
	if !ok || !bytes.Equal(obj.data, archive) || obj.parts != 3 {
		t.Fatalf("stored %v (%d bytes, %d parts), want the archive in 3 parts", ok, len(obj.data), obj.parts)
	}
	in := obj.in
	if in.ServerSideEncryption != types.ServerSideEncryptionAwsKms || aws.ToString(in.SSEKMSKeyId) != o.KMSKeyID {
		t.Fatalf("encryption %q with key %q, want aws:kms with %q", in.ServerSideEncryption, aws.ToString(in.SSEKMSKeyId), o.KMSKeyID)
	}
	if in.ChecksumAlgorithm != types.ChecksumAlgorithmSha256 || aws.ToString(in.ContentType) != backupwire.ContentType {
		t.Fatalf("checksum %q, type %q", in.ChecksumAlgorithm, aws.ToString(in.ContentType))
	}
	wantMeta := map[string]string{"sha256": want.SHA256, "node": "aerolvm-server-0", "raft-index": "42", "raft-term": "3"}
	if fmt.Sprint(in.Metadata) != fmt.Sprint(wantMeta) {
		t.Fatalf("metadata %v, want %v", in.Metadata, wantMeta)
	}
	// One part in memory at a time, each of the part size but the last.
	if fmt.Sprint(f.partSize) != fmt.Sprint([]int{MinPartSize, MinPartSize, 1234}) {
		t.Fatalf("part sizes %v", f.partSize)
	}
	if f.leftovers() != 0 || len(f.aborted) != 0 {
		t.Fatalf("left %d uploads, aborted %v", f.leftovers(), f.aborted)
	}
	if !strings.Contains(log.String(), "stored s3://"+o.Bucket+"/"+key) {
		t.Fatalf("log: %s", log.String())
	}
}

// A server that cannot send one now is passed over for the next; a token
// it refuses, for the next token.
func TestPushTriesTheNextServerAndToken(t *testing.T) {
	archive := randomBytes(t, 100)
	busy := &server{node: "aerolvm-server-0", status: http.StatusConflict}
	down := Server{Node: "aerolvm-server-1", URL: "http://127.0.0.1:1"}
	other := &server{node: "aerolvm-server-2", archive: archive, mangle: func(h http.Header) { h.Set(backupwire.HeaderNode, "aerolvm-server-0") }}
	noSum := &server{node: "aerolvm-server-3", archive: archive, mangle: func(h http.Header) { h.Del(backupwire.HeaderSHA256) }}
	good := &server{node: "aerolvm-server-4", archive: archive, token: "admin"}
	f := newFakeS3()
	var log bytes.Buffer
	o := options(f, start(t, busy), down, start(t, other), start(t, noSum), start(t, good))
	o.Tokens = []string{"operator", "admin"}
	o.Log = &log
	res, err := Push(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Node != "aerolvm-server-4" || len(f.objects) != 1 {
		t.Fatalf("stored %+v, %d objects", res, len(f.objects))
	}
	if busy.calls != 1 {
		t.Fatalf("a busy server was asked %d times, want once (another token changes nothing)", busy.calls)
	}
	for _, want := range []string{"aerolvm-server-0: 409 Conflict: busy", "aerolvm-server-1: ", `node "aerolvm-server-0" answered for "aerolvm-server-2"`, "aerolvm-server-3: the answer has no SHA-256", "aerolvm-server-4: token 1 of 2 refused (401 Unauthorized)"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("log has no %q:\n%s", want, log.String())
		}
	}
}

func TestPushNoServerSends(t *testing.T) {
	f := newFakeS3()
	refuses := &server{node: "aerolvm-server-0", token: "other"}
	o := options(f, start(t, refuses), start(t, &server{node: "aerolvm-server-1", status: http.StatusServiceUnavailable}))
	o.Tokens = []string{"a", "b"}
	_, err := Push(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "no server sent a backup (aerolvm-server-0: 401 Unauthorized: unauthorized; aerolvm-server-1: 503 Service Unavailable: busy)") {
		t.Fatalf("err %v", err)
	}
	if refuses.calls != 2 {
		t.Fatalf("both tokens tried: %d calls", refuses.calls)
	}
	if f.next != 0 {
		t.Fatal("an upload was started with nothing to store")
	}
}

// Every way an upload can fail ends with it aborted: no object and no
// parts left in the bucket.
func TestPushAbortsOnEveryFailure(t *testing.T) {
	archive := randomBytes(t, MinPartSize+10)
	cut := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusOK)
		w.Write(archive[:MinPartSize+5])
	}
	reset := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusOK)
		w.Write(archive[:MinPartSize+5])
		w.(http.Flusher).Flush()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}
	other := randomBytes(t, len(archive))
	for _, tc := range []struct {
		name string
		srv  *server
		s3   func(*fakeS3)
		ctx  func(context.CancelFunc) func(int32)
		want string
	}{
		{name: "sha mismatch", srv: &server{body: func(w http.ResponseWriter) { w.WriteHeader(http.StatusOK); w.Write(other) }}, want: "the archive's SHA-256 is " + hexSum(other)},
		{name: "cut short", srv: &server{body: cut}, want: fmt.Sprintf("got %d of the archive's %d bytes", MinPartSize+5, len(archive))},
		{name: "connection lost", srv: &server{body: reset}},
		{name: "no length and cut short", srv: &server{body: cut, mangle: func(h http.Header) { h.Del("Content-Length") }}, want: "the archive's SHA-256 is "},
		{name: "part refused", srv: &server{}, s3: func(f *fakeS3) { f.failPart = 2 }, want: "upload part 2: part refused"},
		{name: "complete refused", srv: &server{}, s3: func(f *fakeS3) { f.failComplete = errors.New("InternalError") }, want: "complete the upload: InternalError"},
		{name: "canceled", srv: &server{}, ctx: func(cancel context.CancelFunc) func(int32) {
			return func(num int32) {
				if num == 2 {
					cancel()
				}
			}
		}, want: "context canceled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.srv.node, tc.srv.archive = "aerolvm-server-0", archive
			f := newFakeS3()
			if tc.s3 != nil {
				tc.s3(f)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.ctx != nil {
				f.onPart = tc.ctx(cancel)
			}
			var log bytes.Buffer
			o := options(f, start(t, tc.srv))
			o.Log = &log
			_, err := Push(ctx, o)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "store the backup of aerolvm-server-0 as s3://") {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if len(f.objects) != 0 || f.leftovers() != 0 || len(f.aborted) != 1 {
				t.Fatalf("%d objects, %d uploads left, aborted %v: want none, none, one", len(f.objects), f.leftovers(), f.aborted)
			}
			if !strings.Contains(log.String(), "aborted the upload of cells/aerolvm-cell-7/") {
				t.Fatalf("log: %s", log.String())
			}
		})
	}
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestPushStartAndAbortFailures(t *testing.T) {
	archive := randomBytes(t, 10)
	srv := &server{node: "aerolvm-server-0", archive: archive}
	f := newFakeS3()
	f.failCreate = errors.New("AccessDenied")
	if _, err := Push(context.Background(), options(f, start(t, srv))); err == nil || !strings.Contains(err.Error(), "start the upload: AccessDenied") {
		t.Fatalf("create refused: %v", err)
	}
	f = newFakeS3()
	f.noUploadID = true
	if _, err := Push(context.Background(), options(f, start(t, srv))); err == nil || !strings.Contains(err.Error(), "S3 sent no upload id") {
		t.Fatalf("no upload id: %v", err)
	}
	// An abort that fails says so, and names the backstop.
	f = newFakeS3()
	f.failComplete, f.failAbort = errors.New("InternalError"), errors.New("SlowDown")
	_, err := Push(context.Background(), options(f, start(t, srv)))
	if err == nil || !strings.Contains(err.Error(), "complete the upload: InternalError") || !strings.Contains(err.Error(), "abort the upload upload-1 (the bucket's lifecycle rule ends it): SlowDown") {
		t.Fatalf("abort refused: %v", err)
	}
	// An empty archive is never stored.
	f = newFakeS3()
	empty := &server{node: "aerolvm-server-0", archive: []byte{}}
	if _, err := Push(context.Background(), options(f, start(t, empty))); err == nil || !strings.Contains(err.Error(), "empty archive") || f.leftovers() != 0 || len(f.aborted) != 1 {
		t.Fatalf("empty: %v, %d left", err, f.leftovers())
	}
}

func TestPushTooManyParts(t *testing.T) {
	defer func(n int) { maxParts = n }(maxParts)
	maxParts = 2
	f := newFakeS3()
	o := options(f, start(t, &server{node: "aerolvm-server-0", archive: randomBytes(t, 2*MinPartSize+1)}))
	if _, err := Push(context.Background(), o); err == nil || !strings.Contains(err.Error(), "over 2 parts") || f.leftovers() != 0 || len(f.aborted) != 1 {
		t.Fatalf("err %v, %d left", err, f.leftovers())
	}
}

func TestPushUsage(t *testing.T) {
	f := newFakeS3()
	good := options(f, Server{Node: "aerolvm-server-0", URL: "http://x"})
	for _, tc := range []struct {
		name string
		edit func(*Options)
		want string
	}{
		{"no server", func(o *Options) { o.Servers = nil }, "no server"},
		{"no token", func(o *Options) { o.Tokens = nil }, "no API token"},
		{"no bucket", func(o *Options) { o.Bucket = "" }, "no bucket"},
		{"no key", func(o *Options) { o.KMSKeyID = "" }, "no KMS key id"},
		{"small parts", func(o *Options) { o.PartSize = MinPartSize - 1 }, "a part is at least"},
		{"no client", func(o *Options) { o.S3 = nil }, "no S3 client"},
		{"bad namespace", func(o *Options) { o.Namespace = "../x" }, "not a Kubernetes namespace"},
		{"bad node", func(o *Options) { o.Servers = []Server{{Node: "a/b", URL: "http://x"}} }, "cannot name a backup object"},
		{"bad url", func(o *Options) { o.Servers = []Server{{Node: "a", URL: "x:1"}} }, "not an http(s) address"},
	} {
		o := good
		tc.edit(&o)
		if _, err := Push(context.Background(), o); !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// Defaults: part size, clock, client and log.
	srv := start(t, &server{node: "aerolvm-server-0", archive: []byte("x")})
	o := Options{Servers: []Server{srv}, Tokens: []string{"t"}, Namespace: "cell", Bucket: "b", KMSKeyID: "k", S3: f}
	res, err := Push(context.Background(), o)
	if err != nil || !strings.HasPrefix(res.Key, "cells/cell/") {
		t.Fatalf("defaults: %+v, %v", res, err)
	}
	if _, err := Push(context.Background(), Options{Servers: []Server{{Node: "a", URL: "http://bad host"}}, Tokens: []string{"t"}, Namespace: "cell", Bucket: "b", KMSKeyID: "k", S3: f}); err == nil {
		t.Fatal("a URL that makes no request")
	}
}

func TestReadTokens(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	toks, err := ReadTokens([]string{filepath.Join(dir, "missing"), write("empty", " \n"), write("op", "op-token\n"), write("admin", "admin-token")})
	if err != nil || fmt.Sprint(toks) != "[op-token admin-token]" {
		t.Fatalf("%v, %v", toks, err)
	}
	if _, err := ReadTokens([]string{dir}); err == nil {
		t.Fatal("a folder read as a token")
	}
}
