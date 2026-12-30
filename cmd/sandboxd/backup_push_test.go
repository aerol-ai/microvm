package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/aerol-ai/microvm/internal/backuppush"
	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// memS3 keeps one bucket's completed objects in memory.
type memS3 struct {
	parts   [][]byte
	objects map[string][]byte
	kmsKey  string
	aborted int
}

func (m *memS3) CreateMultipartUpload(_ context.Context, in *s3.CreateMultipartUploadInput, _ ...func(*s3.Options)) (*s3.CreateMultipartUploadOutput, error) {
	m.parts, m.kmsKey = nil, aws.ToString(in.SSEKMSKeyId)
	return &s3.CreateMultipartUploadOutput{UploadId: aws.String("u")}, nil
}

func (m *memS3) UploadPart(_ context.Context, in *s3.UploadPartInput, _ ...func(*s3.Options)) (*s3.UploadPartOutput, error) {
	b, err := io.ReadAll(in.Body)
	m.parts = append(m.parts, b)
	return &s3.UploadPartOutput{ETag: aws.String("e")}, err
}

func (m *memS3) CompleteMultipartUpload(_ context.Context, in *s3.CompleteMultipartUploadInput, _ ...func(*s3.Options)) (*s3.CompleteMultipartUploadOutput, error) {
	m.objects[aws.ToString(in.Key)] = bytes.Join(m.parts, nil)
	return &s3.CompleteMultipartUploadOutput{}, nil
}

func (m *memS3) AbortMultipartUpload(context.Context, *s3.AbortMultipartUploadInput, ...func(*s3.Options)) (*s3.AbortMultipartUploadOutput, error) {
	m.aborted++
	return &s3.AbortMultipartUploadOutput{}, nil
}

func (m *memS3) GetObjectAttributes(context.Context, *s3.GetObjectAttributesInput, ...func(*s3.Options)) (*s3.GetObjectAttributesOutput, error) {
	return nil, errors.New("NoSuchKey")
}

// euKey is a region key in eu-west-1, by its ARN.
const euKey = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

// backupRoute answers one server's backup route with archive, or with
// status when it is set.
func backupRoute(t *testing.T, node string, archive []byte, status int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != backupwire.Path(node) || r.Header.Get("Authorization") != "Bearer op-token" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		if status != 0 {
			http.Error(w, "busy", status)
			return
		}
		sum := sha256.Sum256(archive)
		w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
		w.Header().Set(backupwire.HeaderSHA256, hex.EncodeToString(sum[:]))
		w.Header().Set(backupwire.HeaderNode, node)
		w.Write(archive)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestBackupPushCLI(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("op-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mem := &memS3{objects: map[string][]byte{}}
	var gotCfg backuppush.S3Config
	defer func(f func(backuppush.S3Config) (backuppush.S3API, error)) { backupPushS3 = f }(backupPushS3)
	backupPushS3 = func(cfg backuppush.S3Config) (backuppush.S3API, error) {
		gotCfg = cfg
		return mem, nil
	}
	archive := []byte("a gzipped tar")
	busy := backupRoute(t, "cell-server-0", nil, http.StatusConflict)
	good := backupRoute(t, "cell-server-1", archive, 0)
	result := filepath.Join(dir, "termination-log")
	args := []string{
		"--server", "cell-server-0=" + busy, "--server", "cell-server-1=" + good,
		"--token-file", filepath.Join(dir, "no-operator-token"), "--token-file", tok,
		"--namespace", "cell", "--bucket", "backups", "--region", "eu-west-1",
		"--kms-key-id", euKey, "--result", result,
		"--s3-endpoint", "https://bucket.vpce-1.s3.eu-west-1.vpce.amazonaws.com", "--s3-path-style",
	}
	var stdout, stderr bytes.Buffer
	if code := runBackupPushCLI(args, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if gotCfg != (backuppush.S3Config{Region: "eu-west-1", Endpoint: "https://bucket.vpce-1.s3.eu-west-1.vpce.amazonaws.com", PathStyle: true}) {
		t.Fatalf("S3 config %+v", gotCfg)
	}
	var res backuppush.Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil || res.Node != "cell-server-1" || !strings.HasPrefix(res.Key, "cells/cell/") {
		t.Fatalf("stdout %q: %v", stdout.String(), err)
	}
	if !bytes.Equal(mem.objects[res.Key], archive) || mem.kmsKey != euKey {
		t.Fatalf("stored %q with key %q", mem.objects[res.Key], mem.kmsKey)
	}
	if b, _ := os.ReadFile(result); !bytes.Contains(b, []byte(`"key":"`+res.Key+`"`)) {
		t.Fatalf("result file %s", b)
	}
	if !strings.Contains(stderr.String(), "cell-server-0: 409 Conflict: busy") {
		t.Fatalf("stderr %s", stderr.String())
	}

	// A push that fails exits 1 and says why in the result file.
	stdout.Reset()
	stderr.Reset()
	fail := []string{"--server", "cell-server-0=" + busy, "--token-file", tok, "--namespace", "cell", "--bucket", "backups", "--region", "eu-west-1", "--kms-key-id", euKey, "--result", result}
	if code := runBackupPushCLI(fail, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "no server sent a backup") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if b, _ := os.ReadFile(result); !bytes.Contains(b, []byte(`{"error":"no server sent a backup`)) {
		t.Fatalf("result file %s", b)
	}
	// A result file that cannot be written loses only the status line.
	stderr.Reset()
	ok := append(append([]string{}, args[:len(args)-5]...), "--result", filepath.Join(dir, "none", "log"))
	if code := runBackupPushCLI(ok, &stdout, &stderr); code != 0 || !strings.Contains(stderr.String(), "write the result") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
}

func TestBackupPushCLIRefusals(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func(f func(backuppush.S3Config) (backuppush.S3API, error)) { backupPushS3 = f }(backupPushS3)
	var s3err error
	backupPushS3 = func(backuppush.S3Config) (backuppush.S3API, error) {
		return &memS3{objects: map[string][]byte{}}, s3err
	}
	base := []string{"--server", "n=http://x", "--namespace", "cell", "--bucket", "b", "--region", "eu-west-1", "--kms-key-id", euKey}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }
	for _, tc := range []struct {
		name  string
		args  []string
		s3err error
		code  int
		want  string
	}{
		{"help", []string{"--help"}, nil, 0, "usage: sandboxd backup-push"},
		{"bad server", []string{"--server", "nourl"}, nil, 2, `--server "nourl" is not <node>=<url>`},
		{"argument", with("--token-file", tok, "extra"), nil, 2, `unexpected argument "extra"`},
		{"no token file", base, nil, 2, "--token-file is required"},
		{"no region", []string{"--token-file", tok}, nil, 2, "--region is required"},
		{"no timeout", with("--token-file", tok, "--timeout", "0s"), nil, 2, "--timeout must be more than zero"},
		{"tiny parts", with("--token-file", tok, "--part-size-mib", "0"), nil, 2, "--part-size-mib must be from 5 to 1024"},
		{"small parts", with("--token-file", tok, "--part-size-mib", "4"), nil, 2, "a part is at least"},
		{"key id", with("--token-file", tok, "--kms-key-id", "1234abcd-12ab-34cd-56ef-1234567890ab"), nil, 2, "is not a key ARN"},
		{"key in another region", with("--token-file", tok, "--kms-key-id", "arn:aws:kms:us-east-1:111122223333:key/k"), nil, 2, "--kms-key-id is a key in us-east-1, not in --region eu-west-1"},
		{"no token", with("--token-file", filepath.Join(dir, "gone")), nil, 2, "no API token"},
		{"token folder", with("--token-file", dir), nil, 1, "is a directory"},
		{"bad endpoint", with("--token-file", tok), backuppush.ErrUsage, 2, "usage"},
		{"no pod identity", with("--token-file", tok), backuppush.ErrNoPodIdentity, 1, "no EKS Pod Identity credentials"},
	} {
		var stdout, stderr bytes.Buffer
		s3err = tc.s3err
		// Every refusal writes its result, as the operator passes
		// --result: last, so a flag that does not parse comes before it.
		result := filepath.Join(dir, "result-"+strings.ReplaceAll(tc.name, " ", "-"))
		code := runBackupPushCLI(append(append([]string{}, tc.args...), "--result", result), &stdout, &stderr)
		if code != tc.code || !strings.Contains(stdout.String()+stderr.String(), tc.want) {
			t.Errorf("%s: exit %d, want %d with %q:\n%s%s", tc.name, code, tc.code, tc.want, stdout.String(), stderr.String())
		}
		b, err := os.ReadFile(result)
		if tc.code == 0 {
			if err == nil {
				t.Errorf("%s: wrote a result: %s", tc.name, b)
			}
			continue
		}
		var got backupPushFailure
		if err != nil || json.Unmarshal(b, &got) != nil || !strings.Contains(got.Error, tc.want) || (tc.code == 2) != strings.HasPrefix(got.Error, "usage: ") {
			t.Errorf("%s: result %q, %v; want an error with %q", tc.name, b, err, tc.want)
		}
	}
	// --help writes none, wherever --result is.
	result := filepath.Join(dir, "result-help")
	if code := runBackupPushCLI([]string{"--result", result, "--help"}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("help: exit %d", code)
	}
	if _, err := os.Stat(result); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("help wrote a result: %v", err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--result", "a"}, "a"},
		{[]string{"--server", "x", "-result=b"}, "b"},
		{[]string{"--result=c", "--result", "d"}, "c"},
		{[]string{"--", "--result", "e"}, ""},
		{[]string{"--result"}, ""},
	} {
		if got := resultArg(tc.args); got != tc.want {
			t.Errorf("resultArg(%q) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

// The job's real client takes Pod Identity and nothing else.
func TestBackupPushS3TakesPodIdentityOnly(t *testing.T) {
	t.Setenv(backuppush.EnvPodIdentityURI, "")
	t.Setenv(backuppush.EnvPodIdentityToken, "")
	if _, err := backupPushS3(backuppush.S3Config{Region: "r"}); !errors.Is(err, backuppush.ErrNoPodIdentity) {
		t.Fatalf("no agent: %v", err)
	}
	t.Setenv(backuppush.EnvPodIdentityURI, "http://169.254.170.23/v1/credentials")
	t.Setenv(backuppush.EnvPodIdentityToken, "/var/run/token")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA")
	if _, err := backupPushS3(backuppush.S3Config{Region: "r"}); !errors.Is(err, backuppush.ErrNoPodIdentity) {
		t.Fatalf("a static key: %v", err)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	if c, err := backupPushS3(backuppush.S3Config{Region: "r"}); err != nil || c == nil {
		t.Fatalf("the agent: %v", err)
	}
}

// Servers on a release without online backup answer 404 to the route,
// whoever asks. When every server does, the push exits 3 and its result
// says not_supported, with the servers; the operator reports that and
// asks again at the next run. A 404 with any other answer is a failure.
func TestBackupPushCLINotSupported(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("op-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mem := &memS3{objects: map[string][]byte{}}
	defer func(f func(backuppush.S3Config) (backuppush.S3API, error)) { backupPushS3 = f }(backupPushS3)
	backupPushS3 = func(backuppush.S3Config) (backuppush.S3API, error) { return mem, nil }
	old := httptest.NewServer(http.NewServeMux())
	defer old.Close()
	result := filepath.Join(dir, "termination-log")
	args := func(servers ...string) []string {
		a := []string{"--token-file", tok, "--namespace", "cell", "--bucket", "backups", "--region", "eu-west-1", "--kms-key-id", euKey, "--result", result}
		for _, s := range servers {
			a = append(a, "--server", s)
		}
		return a
	}
	var stdout, stderr bytes.Buffer
	if code := runBackupPushCLI(args("cell-server-0="+old.URL), &stdout, &stderr); code != 3 || !strings.Contains(stderr.String(), "no server has the backup route yet: cell-server-0 answered 404 or 405") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	var got struct {
		Error        string   `json:"error"`
		NotSupported bool     `json:"not_supported"`
		Servers      []string `json:"servers"`
	}
	if b, err := os.ReadFile(result); err != nil || json.Unmarshal(b, &got) != nil || !got.NotSupported ||
		fmt.Sprint(got.Servers) != "[cell-server-0]" || !strings.Contains(got.Error, "404 Not Found") {
		t.Fatalf("result %+v, %v", got, err)
	}

	stderr.Reset()
	busy := backupRoute(t, "cell-server-1", nil, http.StatusConflict)
	if code := runBackupPushCLI(args("cell-server-0="+old.URL, "cell-server-1="+busy), &stdout, &stderr); code != 1 {
		t.Fatalf("a 404 and a 409: exit %d: %s", code, stderr.String())
	}
	if b, _ := os.ReadFile(result); bytes.Contains(b, []byte("not_supported")) || bytes.Contains(b, []byte("servers")) {
		t.Fatalf("a failure's result %s", b)
	}
	if mem.aborted != 0 || len(mem.objects) != 0 {
		t.Fatal("an upload was started")
	}
}

// A server that sends the headers and then stalls is cut off by
// --timeout: the push exits 1 and aborts the upload it started.
func TestBackupPushCLITimeout(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("op-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mem := &memS3{objects: map[string][]byte{}}
	defer func(f func(backuppush.S3Config) (backuppush.S3API, error)) { backupPushS3 = f }(backupPushS3)
	backupPushS3 = func(backuppush.S3Config) (backuppush.S3API, error) { return mem, nil }
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.Header().Set(backupwire.HeaderSHA256, strings.Repeat("a", 64))
		w.Header().Set(backupwire.HeaderNode, "cell-server-0")
		w.Write([]byte("the first bytes"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer stall.Close()
	args := []string{"--server", "cell-server-0=" + stall.URL, "--token-file", tok, "--namespace", "cell", "--bucket", "backups",
		"--region", "eu-west-1", "--kms-key-id", euKey, "--timeout", "500ms"}
	var stdout, stderr bytes.Buffer
	start := time.Now()
	code := runBackupPushCLI(args, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "context deadline exceeded") || time.Since(start) > 20*time.Second {
		t.Fatalf("exit %d after %s: %s", code, time.Since(start), stderr.String())
	}
	if mem.aborted != 1 || len(mem.objects) != 0 {
		t.Fatalf("aborted %d, stored %d", mem.aborted, len(mem.objects))
	}
}

// TestBackupPushCLIStop: a stop (SIGTERM, Ctrl-C) that came before the
// push writes the result and reaches no server and no bucket. The signal
// context is taken before anything else, so a stop during the parse, the
// token read or the S3 set-up is caught too, not the process's end.
func TestBackupPushCLIStop(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("op-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var order []string
	defer func(f func() (context.Context, context.CancelFunc)) { upgradeSignalContext = f }(upgradeSignalContext)
	upgradeSignalContext = func() (context.Context, context.CancelFunc) {
		order = append(order, "signals")
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // the stop has come already
		return ctx, cancel
	}
	mem := &memS3{objects: map[string][]byte{}}
	defer func(f func(backuppush.S3Config) (backuppush.S3API, error)) { backupPushS3 = f }(backupPushS3)
	backupPushS3 = func(backuppush.S3Config) (backuppush.S3API, error) {
		order = append(order, "s3")
		return mem, nil
	}
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	result := filepath.Join(dir, "result.json")
	args := []string{"--server", "cell-server-0=" + srv.URL, "--token-file", tok, "--namespace", "cell", "--bucket", "backups",
		"--region", "eu-west-1", "--kms-key-id", euKey, "--result", result}
	var stdout, stderr bytes.Buffer
	if code := runBackupPushCLI(args, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "stopped before the push: context canceled") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	raw, err := os.ReadFile(result)
	if err != nil || string(raw) != `{"error":"stopped before the push: context canceled"}` {
		t.Fatalf("result %q, %v", raw, err)
	}
	if hits != 0 || len(mem.parts) != 0 || mem.aborted != 0 || strings.Join(order, ",") != "signals,s3" {
		t.Fatalf("server hits %d, parts %d, aborts %d, order %v", hits, len(mem.parts), mem.aborted, order)
	}
	// The signal context comes first on every path, a usage error's too.
	order = nil
	if code := runBackupPushCLI([]string{"--result", result, "--nope"}, &stdout, &stderr); code != 2 || strings.Join(order, ",") != "signals" {
		t.Fatalf("a usage error: exit %d, order %v", code, order)
	}
}

// TestBackupPushCLIPanic: a panic writes the result, then goes on as the
// same panic.
func TestBackupPushCLIPanic(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("op-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func(f func(backuppush.S3Config) (backuppush.S3API, error)) { backupPushS3 = f }(backupPushS3)
	backupPushS3 = func(backuppush.S3Config) (backuppush.S3API, error) { panic("the S3 set-up broke") }
	result := filepath.Join(dir, "result.json")
	args := []string{"--server", "cell-server-0=http://127.0.0.1:1", "--token-file", tok, "--namespace", "cell", "--bucket", "backups",
		"--region", "eu-west-1", "--kms-key-id", euKey, "--result", result}
	var got any
	func() {
		defer func() { got = recover() }()
		var stdout, stderr bytes.Buffer
		runBackupPushCLI(args, &stdout, &stderr)
	}()
	if got != "the S3 set-up broke" {
		t.Fatalf("the panic went on as %v", got)
	}
	raw, err := os.ReadFile(result)
	if err != nil || string(raw) != `{"error":"panic: string (the job's log has its value and stack)"}` {
		t.Fatalf("result %q, %v", raw, err)
	}

	// A panic before the parse set --result: the path comes from the raw
	// arguments, here in its --result=<path> form.
	defer func(f func() (context.Context, context.CancelFunc)) { upgradeSignalContext = f }(upgradeSignalContext)
	upgradeSignalContext = func() (context.Context, context.CancelFunc) { panic(errors.New("the signals broke: token=secret")) }
	early := filepath.Join(dir, "early.json")
	got = nil
	func() {
		defer func() { got = recover() }()
		var stdout, stderr bytes.Buffer
		runBackupPushCLI([]string{"--token-file", tok, "--result=" + early, "--region", "eu-west-1"}, &stdout, &stderr)
	}()
	if e, ok := got.(error); !ok || e.Error() != "the signals broke: token=secret" {
		t.Fatalf("the early panic went on as %v", got)
	}
	raw, err = os.ReadFile(early)
	if err != nil || string(raw) != `{"error":"panic: *errors.errorString (the job's log has its value and stack)"}` || strings.Contains(string(raw), "secret") {
		t.Fatalf("early result %q, %v", raw, err)
	}
}
