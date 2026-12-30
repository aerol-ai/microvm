package backuppush

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestPodIdentityEndpoint(t *testing.T) {
	agent := map[string]string{
		EnvPodIdentityURI:   "http://169.254.170.23/v1/credentials",
		EnvPodIdentityToken: "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
	}
	with := func(extra map[string]string) func(string) string {
		env := map[string]string{}
		for k, v := range agent {
			env[k] = v
		}
		for k, v := range extra {
			env[k] = v
		}
		return func(k string) string { return env[k] }
	}
	uri, tok, err := PodIdentityEndpoint(with(nil))
	if err != nil || uri != agent[EnvPodIdentityURI] || tok != agent[EnvPodIdentityToken] {
		t.Fatalf("%q %q %v", uri, tok, err)
	}
	if _, _, err := PodIdentityEndpoint(with(map[string]string{EnvPodIdentityURI: "http://[fd00:ec2::23]/v1/credentials"})); err != nil {
		t.Fatalf("the IPv6 agent: %v", err)
	}
	for name, extra := range map[string]map[string]string{
		"static key":      {"AWS_ACCESS_KEY_ID": "AKIA"},
		"static secret":   {"AWS_SECRET_ACCESS_KEY": "x"},
		"session token":   {"AWS_SESSION_TOKEN": "x"},
		"no agent":        {EnvPodIdentityURI: ""},
		"no token file":   {EnvPodIdentityToken: ""},
		"ECS endpoint":    {EnvPodIdentityURI: "http://169.254.170.2/v2/credentials"},
		"https agent":     {EnvPodIdentityURI: "https://169.254.170.23/v1/credentials"},
		"other host":      {EnvPodIdentityURI: "http://attacker.example/v1/credentials"},
		"not a URL":       {EnvPodIdentityURI: "http://[::1"},
		"node's own IMDS": {EnvPodIdentityURI: "http://169.254.169.254/latest/meta-data/iam"},
	} {
		if _, _, err := PodIdentityEndpoint(with(extra)); !errors.Is(err, ErrNoPodIdentity) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// s3Wire is a bucket that speaks enough of S3's REST API for a multipart
// upload, and keeps the headers each call came with.
type s3Wire struct {
	mu   sync.Mutex
	seen map[string]http.Header
	body []byte
}

func (s *s3Wire) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	call := r.Method
	switch {
	case r.Method == http.MethodPost && q.Has("uploads"):
		call = "create"
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><InitiateMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><UploadId>up-1</UploadId></InitiateMultipartUploadResult>`)
	case r.Method == http.MethodPut && q.Get("uploadId") == "up-1":
		call = "part " + q.Get("partNumber")
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.body = append(s.body, b...)
		s.mu.Unlock()
		w.Header().Set("ETag", `"etag-`+q.Get("partNumber")+`"`)
	case r.Method == http.MethodPost && q.Get("uploadId") == "up-1":
		call = "complete"
		io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><ETag>"x"</ETag></CompleteMultipartUploadResult>`)
	case r.Method == http.MethodDelete:
		call = "abort"
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "unexpected", http.StatusBadRequest)
	}
	s.mu.Lock()
	s.seen[call+" "+r.URL.Path] = r.Header.Clone()
	s.mu.Unlock()
}

// TestNewS3OnTheWire stores a backup through the real SDK, with
// credentials from a stand-in Pod Identity agent, and checks what reached
// the bucket: SSE-KMS with the key named, each part's SHA-256, and the
// signature of the agent's key.
func TestNewS3OnTheWire(t *testing.T) {
	// The agent is called through podIdentityTransport, which never takes
	// a proxy from the env.
	if tr, ok := podIdentityTransport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatalf("the Pod Identity transport %T may use a proxy", podIdentityTransport)
	}
	var viaOurs atomic.Int64
	defer func(rt http.RoundTripper) { podIdentityTransport = rt }(podIdentityTransport)
	podIdentityTransport = countingTransport{base: podIdentityTransport, n: &viaOurs}
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokPath, []byte("pod-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var agentAuth []string
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agentAuth = append(agentAuth, r.Header.Get("Authorization"))
		fmt.Fprint(w, `{"AccessKeyId":"AKIAPODIDENTITY","SecretAccessKey":"secret","Token":"session","Expiration":"2099-01-01T00:00:00Z"}`)
	}))
	defer agent.Close()
	bucket := &s3Wire{seen: map[string]http.Header{}}
	store := httptest.NewServer(bucket)
	defer store.Close()
	client, err := NewS3(S3Config{Region: "eu-west-1", Endpoint: store.URL, PathStyle: true}, agent.URL, tokPath)
	if err != nil {
		t.Fatal(err)
	}
	archive := randomBytes(t, MinPartSize+7)
	o := options(nil, start(t, &server{node: "aerolvm-server-0", archive: archive}))
	o.S3, o.Bucket = client, "b"
	res, err := Push(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	key := "/b/" + res.Key
	create := bucket.seen["create "+key]
	if create == nil {
		t.Fatalf("no create for %s: %v", key, bucket.seen)
	}
	for h, want := range map[string]string{
		"X-Amz-Server-Side-Encryption":                "aws:kms",
		"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id": o.KMSKeyID,
		"X-Amz-Checksum-Algorithm":                    "SHA256",
		"X-Amz-Meta-Sha256":                           res.SHA256,
		"X-Amz-Meta-Node":                             "aerolvm-server-0",
		"X-Amz-Security-Token":                        "session",
	} {
		if got := create.Get(h); got != want {
			t.Errorf("create %s = %q, want %q", h, got, want)
		}
	}
	if auth := create.Get("Authorization"); !strings.Contains(auth, "Credential=AKIAPODIDENTITY/") {
		t.Errorf("signed with %q, not the agent's key", auth)
	}
	for _, part := range []string{"part 1 ", "part 2 "} {
		h := bucket.seen[part+key]
		if h == nil || h.Get("X-Amz-Checksum-Sha256") == "" || strings.Contains(h.Get("Content-Encoding"), "aws-chunked") {
			t.Errorf("%s: %v", part, h)
		}
	}
	if bucket.seen["complete "+key] == nil || string(bucket.body) != string(archive) {
		t.Fatalf("complete %v, %d bytes stored", bucket.seen["complete "+key] != nil, len(bucket.body))
	}
	if got := bucket.seen["complete "+key].Get("If-None-Match"); got != "*" {
		t.Errorf("complete If-None-Match %q, want *: never over an object", got)
	}
	if len(agentAuth) == 0 || agentAuth[0] != "pod-token" {
		t.Fatalf("the agent got %v, want the pod's token", agentAuth)
	}
	if got := viaOurs.Load(); got != int64(len(agentAuth)) {
		t.Fatalf("%d of %d calls to the agent went through the no-proxy transport", got, len(agentAuth))
	}
}

func TestNewS3Refusals(t *testing.T) {
	for name, cfg := range map[string]S3Config{
		"no region":   {},
		"plain http":  {Region: "r", Endpoint: "http://s3.example"},
		"no host":     {Region: "r", Endpoint: "https://"},
		"bad address": {Region: "r", Endpoint: "https://[::1"},
	} {
		if _, err := NewS3(cfg, "http://169.254.170.23/v1/credentials", "/t"); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, ep := range []string{"", "https://bucket.vpce-1.s3.eu-west-1.vpce.amazonaws.com", "http://localhost:9000"} {
		if _, err := NewS3(S3Config{Region: "r", Endpoint: ep}, "http://169.254.170.23/v1/credentials", "/t"); err != nil {
			t.Errorf("%q: %v", ep, err)
		}
	}
	if _, err := tokenFile(filepath.Join(t.TempDir(), "gone")).GetToken(); err == nil {
		t.Fatal("a missing token file read")
	}
}

// countingTransport counts the calls it carries.
type countingTransport struct {
	base http.RoundTripper
	n    *atomic.Int64
}

func (c countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.base.RoundTrip(r)
}
