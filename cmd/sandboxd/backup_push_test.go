package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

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
		"--kms-key-id", "key-1", "--result", result,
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
	if !bytes.Equal(mem.objects[res.Key], archive) || mem.kmsKey != "key-1" {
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
	fail := []string{"--server", "cell-server-0=" + busy, "--token-file", tok, "--namespace", "cell", "--bucket", "backups", "--region", "r", "--kms-key-id", "k", "--result", result}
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
	base := []string{"--server", "n=http://x", "--namespace", "cell", "--bucket", "b", "--region", "r", "--kms-key-id", "k"}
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
		{"no token", with("--token-file", filepath.Join(dir, "gone")), nil, 2, "no API token"},
		{"token folder", with("--token-file", dir), nil, 1, "is a directory"},
		{"bad endpoint", with("--token-file", tok), backuppush.ErrUsage, 2, "usage"},
		{"no pod identity", with("--token-file", tok), backuppush.ErrNoPodIdentity, 1, "no EKS Pod Identity credentials"},
	} {
		var stdout, stderr bytes.Buffer
		s3err = tc.s3err
		code := runBackupPushCLI(tc.args, &stdout, &stderr)
		if code != tc.code || !strings.Contains(stdout.String()+stderr.String(), tc.want) {
			t.Errorf("%s: exit %d, want %d with %q:\n%s%s", tc.name, code, tc.code, tc.want, stdout.String(), stderr.String())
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
