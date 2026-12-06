package microvm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/envbox"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// TestConfidential covers the public surface: ConfidentialInfo, the create
// option, Sandbox.Confidential, and the two sentinels.
func TestConfidential(t *testing.T) {
	infoStatus := http.StatusOK
	var sent sdktypes.CreateSandboxOptions
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/confidential":
			if infoStatus != http.StatusOK {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(`{"available":true,"profiles":["sealed"]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			_ = json.NewDecoder(r.Body).Decode(&sent)
			if sent.Confidential != nil && sent.Confidential.Profile == "open" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"confidential_unavailable: no node runs confidential sandboxes with the \"open\" profile","code":"confidential_unavailable"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"sb-c","runtime":"firecracker-nitro","confidential":{"profile":"sealed"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClientWithConfig(&sdktypes.MicroVMConfig{PATToken: "avm_tenant", APIUrl: server.URL})
	if err != nil {
		t.Fatalf("NewClientWithConfig: %v", err)
	}
	ctx := context.Background()
	image := "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	info, err := client.ConfidentialInfo(ctx)
	if err != nil || !info.Available || !slices.Equal(info.Profiles, []string{"sealed"}) {
		t.Fatalf("ConfidentialInfo = %+v, %v", info, err)
	}
	sb, err := client.Create(ctx, sdktypes.CreateSandboxOptions{Image: image, Confidential: &sdktypes.ConfidentialOptions{Profile: "sealed"}})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sb.Confidential == nil || sb.Confidential.Profile != "sealed" || sent.Runtime != "firecracker-nitro" {
		t.Fatalf("sandbox confidential %+v, sent runtime %q", sb.Confidential, sent.Runtime)
	}
	_, err = client.Create(ctx, sdktypes.CreateSandboxOptions{Image: image, Confidential: &sdktypes.ConfidentialOptions{Profile: "open"}})
	if !errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("open profile = %v, want ErrConfidentialUnavailable", err)
	}

	// A server without the route: a fresh client stops before the create.
	infoStatus = http.StatusNotFound
	fresh, err := NewClientWithConfig(&sdktypes.MicroVMConfig{PATToken: "avm_tenant", APIUrl: server.URL})
	if err != nil {
		t.Fatalf("NewClientWithConfig: %v", err)
	}
	sent = sdktypes.CreateSandboxOptions{}
	if _, err := fresh.Create(ctx, sdktypes.CreateSandboxOptions{Image: image, Confidential: &sdktypes.ConfidentialOptions{}}); !errors.Is(err, ErrConfidentialUnsupported) {
		t.Fatalf("old server = %v, want ErrConfidentialUnsupported", err)
	}
	if sent.Image != "" {
		t.Fatal("the create was sent to a server that would drop the field")
	}
}

// TestSealEnv covers the public SealEnv: it fills the create's sealed env
// from the key the caller passes, Create sends it with no plain env, and a
// refusal matches ErrSealedEnv.
func TestSealEnv(t *testing.T) {
	raw, err := os.ReadFile("../../../../pkg/envbox/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Public string `json:"env_key_public_key"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var sent sdktypes.CreateSandboxOptions
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/confidential":
			_, _ = w.Write([]byte(`{"available":true,"profiles":["sealed"],"owner":"team:acme","env_key":{"key_arn":"arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0","public_key":"` + v.Public + `","alg":"aerolvm-envbox/1"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			_ = json.NewDecoder(r.Body).Decode(&sent)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"sb-s","runtime":"firecracker-nitro","confidential":{"profile":"sealed","sealed_env":true,"env_digest":"` + envbox.Digest(sent.Confidential.SealedEnv) + `"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClientWithConfig(&sdktypes.MicroVMConfig{PATToken: "avm_tenant", APIUrl: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	opts := sdktypes.CreateSandboxOptions{
		Image:        "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Confidential: &sdktypes.ConfidentialOptions{},
	}
	if err := client.SealEnv(ctx, &opts, []byte(v.Public), map[string]string{"API_TOKEN": "canary-public-seal"}); err != nil {
		t.Fatal(err)
	}
	sb, err := client.Create(ctx, opts)
	if err != nil || sb.Confidential == nil || !sb.Confidential.SealedEnv {
		t.Fatalf("Create = %+v, %v", sb, err)
	}
	if sent.Env != nil || sent.Confidential == nil || len(sent.Confidential.SealedEnv) == 0 || sent.Confidential.Profile != "sealed" {
		t.Fatalf("sent env %v, confidential %+v", sent.Env, sent.Confidential)
	}
	bad := sdktypes.CreateSandboxOptions{Image: opts.Image, Confidential: &sdktypes.ConfidentialOptions{}}
	if err := client.SealEnv(ctx, &bad, []byte("not a key"), map[string]string{"K": "v"}); !errors.Is(err, ErrSealedEnv) {
		t.Fatalf("a bad key = %v, want ErrSealedEnv", err)
	}
}
