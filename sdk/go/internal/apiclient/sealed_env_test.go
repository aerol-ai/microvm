package apiclient

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The env key and ARN the fake server names: pkg/envbox's test vectors'
// key, so pkg/envbox and the guest's init open what these tests write.
const sealedEnvKeyARN = "arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"

const sealedEnvImage = "registry.example.com/team/app@sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac"

const repoTestdata = "../../../../pkg"

type envKeyFixture struct {
	priv   *ecdh.PrivateKey
	der    []byte
	base64 string
	pem    string
}

func readEnvKey(t *testing.T) envKeyFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoTestdata, "envbox", "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Private string `json:"env_key_private_key"`
		Public  string `json:"env_key_public_key"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	d, _ := hex.DecodeString(v.Private)
	priv, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(v.Public)
	return envKeyFixture{priv: priv, der: der, base64: v.Public,
		pem: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

// open opens box as the guest does, with Z from the env key's private half.
func (k envKeyFixture) open(t *testing.T, box []byte) (envbox.Header, map[string]string) {
	t.Helper()
	h, err := envbox.ParseHeader(box)
	if err != nil {
		t.Fatal(err)
	}
	epk, err := envbox.ParsePublicKey(h.EphemeralKey)
	if err != nil {
		t.Fatal(err)
	}
	z, err := k.priv.ECDH(epk)
	if err != nil {
		t.Fatal(err)
	}
	h, env, err := envbox.Open(box, z)
	if err != nil {
		t.Fatal(err)
	}
	return h, env
}

// sealedEnvServer answers GET /v1/confidential with info (or infoStatus)
// and POST /v1/sandboxes with a sandbox that has the box it got (or
// reply), failing the first failPosts creates with a 503. It keeps every
// create's raw body and Idempotency-Key.
type sealedEnvServer struct {
	mu         sync.Mutex
	info       string
	infoStatus int
	reply      func(box []byte) string
	failPosts  int
	infoCalls  int
	bodies     [][]byte
	keys       []string
	deletes    []string
}

func (s *sealedEnvServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/confidential":
		s.infoCalls++
		if s.infoStatus != 0 {
			w.WriteHeader(s.infoStatus)
			_, _ = w.Write([]byte(`{"error":"no"}`))
			return
		}
		_, _ = w.Write([]byte(s.info))
	case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
		body, _ := io.ReadAll(r.Body)
		s.bodies = append(s.bodies, body)
		s.keys = append(s.keys, r.Header.Get(HeaderIdempotencyKey))
		if s.failPosts > 0 {
			s.failPosts--
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"try again"}`))
			return
		}
		var req models.CreateSandboxRequest
		_ = json.Unmarshal(body, &req)
		var box []byte
		if req.Confidential != nil {
			box = req.Confidential.SealedEnv
		}
		w.WriteHeader(http.StatusCreated)
		if s.reply != nil {
			_, _ = w.Write([]byte(s.reply(box)))
			return
		}
		_, _ = fmt.Fprintf(w, `{"id":"sb-sealed","runtime":"firecracker-nitro","confidential":{"profile":"sealed","sealed_env":true,"env_digest":%q}}`, envbox.Digest(box))
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/sandboxes/"):
		s.deletes = append(s.deletes, strings.TrimPrefix(r.URL.Path, "/v1/sandboxes/"))
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func sealedEnvInfoJSON(k envKeyFixture, owner string) string {
	return fmt.Sprintf(`{"available":true,"profiles":["sealed"],"env_key":{"key_arn":%q,"public_key":%q,"alg":"aerolvm-envbox/1"},"owner":%q}`,
		sealedEnvKeyARN, k.base64, owner)
}

func newSealedEnvClient(t *testing.T, s *sealedEnvServer, retries int) *Client {
	t.Helper()
	server := httptest.NewServer(s)
	t.Cleanup(server.Close)
	one := 1
	return NewClient(server.URL, ClientOptions{PATToken: "pat", HTTPClient: server.Client(),
		Retry: &RetryConfig{MaxRetries: &retries, BaseDelayMs: &one, MaxDelayMs: &one}})
}

// sdkBoxScenario is one create of pkg/envbox's testdata/sdk/<sdk>.json:
// every SDK runs the same two (pkg/envbox sdk_boxes_test.go).
type sdkBoxScenario struct {
	name    string
	owner   string
	opts    func() CreateOptions
	envKey  func(envKeyFixture) []byte
	env     map[string]string
	profile string
}

func sdkBoxScenarios() []sdkBoxScenario {
	return []sdkBoxScenario{
		{
			name: "the image's own command, a team's sandbox, the env key as base64 DER", owner: "team:acme",
			opts: func() CreateOptions {
				return CreateOptions{Image: sealedEnvImage, Confidential: &models.ConfidentialRequest{}}
			},
			envKey: func(k envKeyFixture) []byte { return []byte(k.base64) },
			env:    map[string]string{"API_TOKEN": "canary-sdk-go", "MODE": "prod"},
		},
		{
			name: "a container_command, an operator's sandbox, the env key as PEM", owner: "",
			opts: func() CreateOptions {
				return CreateOptions{Image: sealedEnvImage, ContainerCommand: []string{"/http-echo", "-text=awake", "-listen=:8080"},
					Confidential: &models.ConfidentialRequest{Profile: "sealed"}}
			},
			envKey: func(k envKeyFixture) []byte { return []byte(k.pem) },
			env: map[string]string{"DB_URL": "postgres://u:p@db/x?a=1&b=<2>", "MULTI": "line one\nline\ttwo \"quoted\" back\\slash",
				"UNICODE": "café ☃ 😀", "SEP": "a\u2028b", "EMPTY": ""},
		},
	}
}

// TestSealEnvSDKBoxes runs the two scenarios every SDK runs through
// SealEnv and Create, checks what was sent, and with
// ENVBOX_WRITE_SDK_BOXES=1 writes pkg/envbox/testdata/sdk/go.json, which
// pkg/envbox TestSDKBoxes and the guest's init open.
func TestSealEnvSDKBoxes(t *testing.T) {
	k := readEnvKey(t)
	type create struct {
		Name    string            `json:"name"`
		Owner   string            `json:"owner"`
		KeyARN  string            `json:"key_arn"`
		Env     map[string]string `json:"env"`
		Request json.RawMessage   `json:"request"`
	}
	var creates []create
	for _, sc := range sdkBoxScenarios() {
		s := &sealedEnvServer{info: sealedEnvInfoJSON(k, sc.owner)}
		client := newSealedEnvClient(t, s, 0)
		opts := sc.opts()
		if err := client.SealEnv(context.Background(), &opts, sc.envKey(k), sc.env); err != nil {
			t.Fatalf("%s: SealEnv: %v", sc.name, err)
		}
		sb, _, err := client.Create(context.Background(), opts)
		if err != nil || sb.Confidential == nil || !sb.Confidential.SealedEnv {
			t.Fatalf("%s: Create = %+v, %v", sc.name, sb, err)
		}
		if s.infoCalls != 1 || len(s.bodies) != 1 {
			t.Fatalf("%s: %d info calls and %d creates, want 1 and 1", sc.name, s.infoCalls, len(s.bodies))
		}
		body := s.bodies[0]
		for _, v := range sc.env {
			if len(v) >= 6 && bytes.Contains(body, []byte(v)) {
				t.Fatalf("%s: the create body holds an env value in the clear", sc.name)
			}
		}
		var sent models.CreateSandboxRequest
		if err := json.Unmarshal(body, &sent); err != nil {
			t.Fatal(err)
		}
		if len(sent.Env) != 0 || sent.Confidential == nil || sent.Confidential.Profile != "sealed" || sent.Runtime != models.RuntimeFirecrackerNitro {
			t.Fatalf("%s: sent env %v confidential %+v runtime %q", sc.name, sent.Env, sent.Confidential, sent.Runtime)
		}
		h, env := k.open(t, sent.Confidential.SealedEnv)
		if !maps.Equal(env, sc.env) || h.KeyARN != sealedEnvKeyARN || h.Owner != sc.owner || h.Profile != "sealed" ||
			h.Image != confidential.PulledDigest(sealedEnvImage) || h.Command != confidential.CommandText(sent.ContainerCommand) {
			t.Fatalf("%s: opened header %+v, %d names", sc.name, h, len(env))
		}
		creates = append(creates, create{Name: sc.name, Owner: sc.owner, KeyARN: sealedEnvKeyARN, Env: sc.env, Request: body})
	}
	path := filepath.Join(repoTestdata, "envbox", "testdata", "sdk", "go.json")
	if os.Getenv("ENVBOX_WRITE_SDK_BOXES") == "1" {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"comment": "Boxes made by sdk/go's create path (SealEnv, then Create) against a fake server (sdk/go/internal/apiclient sealed_env_test.go). " +
				"pkg/envbox TestSDKBoxes and cmd/aerolvm-guest-init TestEnvBoxSDKBoxes open them. Rewrite: ENVBOX_WRITE_SDK_BOXES=1 go test -run TestSealEnvSDKBoxes ./sdk/go/internal/apiclient/",
			"sdk":     "go",
			"creates": creates,
		}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The committed file: the same scenarios, and boxes that open.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v: write it with ENVBOX_WRITE_SDK_BOXES=1", err)
	}
	var committed struct {
		Creates []create `json:"creates"`
	}
	if err := json.Unmarshal(raw, &committed); err != nil || len(committed.Creates) != len(creates) {
		t.Fatalf("%s: %d creates, %v", path, len(committed.Creates), err)
	}
	for i, c := range committed.Creates {
		var req models.CreateSandboxRequest
		if err := json.Unmarshal(c.Request, &req); err != nil || req.Confidential == nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if _, env := k.open(t, req.Confidential.SealedEnv); c.Name != creates[i].Name || !maps.Equal(env, c.Env) {
			t.Fatalf("%s: the committed box does not open to its env", c.Name)
		}
	}
}

// TestSealEnvKeyForms: the env key in each form KMS's tools give it, and
// every key pkg/envbox's go_vectors.json refuses.
func TestSealEnvKeyForms(t *testing.T) {
	k := readEnvKey(t)
	for name, raw := range map[string][]byte{
		"DER": k.der, "base64": []byte(k.base64), "base64 with a newline": []byte(k.base64 + "\n"),
		"PEM": []byte(k.pem), "PEM with spaces around": []byte("  \n" + k.pem + "\n "),
		"base64 wrapped": []byte(k.base64[:40] + "\n" + k.base64[40:]),
	} {
		got, err := parseEnvKey(raw)
		if err != nil || !bytes.Equal(got, k.der) {
			t.Fatalf("%s: parseEnvKey = %x, %v", name, got, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(repoTestdata, "envbox", "testdata", "go_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		RefusedKeys []struct {
			Name    string   `json:"name"`
			Key     string   `json:"key"`
			WantAny []string `json:"want_any"`
		} `json:"refused_keys"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.RefusedKeys) == 0 {
		t.Fatalf("go_vectors.json: %v", err)
	}
	refused := map[string][]byte{
		"PEM of another type": pem.EncodeToMemory(&pem.Block{Type: "EC PUBLIC KEY", Bytes: k.der}),
		"PEM with text after": []byte(k.pem + "x"),
		"not base64":          []byte("not base64!"),
	}
	for _, r := range v.RefusedKeys {
		der, _ := base64.StdEncoding.DecodeString(r.Key)
		refused[r.Name] = der
	}
	for name, raw := range refused {
		if _, err := parseEnvKey(raw); err == nil || !errors.Is(err, ErrSealedEnv) || !strings.Contains(err.Error(), "sealed env: the env key: ") {
			t.Fatalf("%s: parseEnvKey = %v, want a refusal", name, err)
		}
	}
	for _, r := range v.RefusedKeys {
		der, _ := base64.StdEncoding.DecodeString(r.Key)
		_, err := parseEnvKey(der)
		ok := false
		for _, want := range r.WantAny {
			ok = ok || strings.Contains(err.Error(), want)
		}
		if !ok {
			t.Fatalf("%s: %v, want one of %q", r.Name, err, r.WantAny)
		}
	}
}

// TestSealEnvRefuses: every refusal before a request is made, then the
// refusals the server's answer causes. None quotes the env.
func TestSealEnvRefuses(t *testing.T) {
	k := readEnvKey(t)
	const canary = "canary-sealed-env-refusal"
	env := map[string]string{"API_TOKEN": canary}
	base := func() CreateOptions {
		return CreateOptions{Image: sealedEnvImage, Confidential: &models.ConfidentialRequest{}}
	}
	for _, tc := range []struct {
		name string
		opts func() *CreateOptions
		key  []byte
		env  map[string]string
		want string
	}{
		{"no options", func() *CreateOptions { return nil }, k.der, env, "needs a confidential create"},
		{"not a confidential create", func() *CreateOptions { o := base(); o.Confidential = nil; return &o }, k.der, env, "needs a confidential create"},
		{"plain env too", func() *CreateOptions { o := base(); o.Env = map[string]string{"A": canary}; return &o }, k.der, env, "plain env on a confidential create"},
		{"the open profile", func() *CreateOptions { o := base(); o.Confidential.Profile = "open"; return &o }, k.der, env, `needs the "sealed" profile`},
		{"no key", func() *CreateOptions { o := base(); return &o }, nil, env, "the env key: not a SubjectPublicKeyInfo"},
		{"a bad key", func() *CreateOptions { o := base(); return &o }, []byte("nope"), env, "the env key: not a SubjectPublicKeyInfo"},
		{"an empty env", func() *CreateOptions { o := base(); return &o }, k.der, map[string]string{}, "an env of 0 names"},
		{"a reserved name", func() *CreateOptions { o := base(); return &o }, k.der, map[string]string{"SB_" + canary: canary}, "AerolVM's own"},
		{"an image by tag", func() *CreateOptions { o := base(); o.Image = "registry.example.com/team/app:1"; return &o }, k.der, env, "named by its digest"},
		{"an image by another digest", func() *CreateOptions { o := base(); o.Image = "app@sha512:" + strings.Repeat("a", 128); return &o }, k.der, env, "named by its digest"},
		{"image_digest disagrees", func() *CreateOptions {
			o := base()
			o.ImageDigest = "sha256:" + strings.Repeat("e", 64)
			return &o
		}, k.der, env, "and image_digest is"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &sealedEnvServer{info: sealedEnvInfoJSON(k, "team:acme")}
			client := newSealedEnvClient(t, s, 0)
			err := client.SealEnv(context.Background(), tc.opts(), tc.key, tc.env)
			if err == nil || !errors.Is(err, ErrSealedEnv) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), canary) {
				t.Fatalf("SealEnv = %v, want %q", err, tc.want)
			}
			if s.infoCalls != 0 || len(s.bodies) != 0 {
				t.Fatalf("%d info calls, %d creates: a refusal made a request", s.infoCalls, len(s.bodies))
			}
		})
	}

	// image_digest pins a tagged image: the box names that digest.
	s := &sealedEnvServer{info: sealedEnvInfoJSON(k, "team:acme")}
	opts := CreateOptions{Image: "registry.example.com/team/app:1", ImageDigest: confidential.PulledDigest(sealedEnvImage), Confidential: &models.ConfidentialRequest{}}
	if err := newSealedEnvClient(t, s, 0).SealEnv(context.Background(), &opts, k.der, env); err != nil {
		t.Fatalf("a tagged image with image_digest: %v", err)
	}
	if h, _ := k.open(t, opts.Confidential.SealedEnv); h.Image != opts.ImageDigest {
		t.Fatalf("the box names image %s, want %s", h.Image, opts.ImageDigest)
	}

	otherKey := ecdhPublicDER(t)
	for _, tc := range []struct {
		name       string
		info       string
		infoStatus int
		want       error
		text       string
	}{
		{"an old server", "", http.StatusNotFound, ErrConfidentialUnsupported, "does not support confidential sandboxes"},
		{"no node opens a sealed env", `{"available":true,"profiles":["sealed"],"owner":"team:acme"}`, 0, ErrConfidentialUnavailable, "names no env key"},
		{"another format", strings.Replace(sealedEnvInfoJSON(k, "team:acme"), "aerolvm-envbox/1", "aerolvm-envbox/2", 1), 0, ErrSealedEnv, `for "aerolvm-envbox/2"`},
		{"another key", strings.Replace(sealedEnvInfoJSON(k, "team:acme"), k.base64, base64.StdEncoding.EncodeToString(otherKey), 1), 0, ErrSealedEnv, "is not the key passed to SealEnv"},
		{"an owner the box cannot name", sealedEnvInfoJSON(k, "team: acme"), 0, ErrSealedEnv, "the owner is longer"},
		{"a refused read", "", http.StatusForbidden, ErrAuth, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &sealedEnvServer{info: tc.info, infoStatus: tc.infoStatus}
			client := newSealedEnvClient(t, s, 0)
			opts := base()
			err := client.SealEnv(context.Background(), &opts, k.der, env)
			if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) || strings.Contains(err.Error(), canary) {
				t.Fatalf("SealEnv = %v, want %v %q", err, tc.want, tc.text)
			}
			if len(opts.Confidential.SealedEnv) != 0 || len(s.bodies) != 0 {
				t.Fatal("a refused seal changed the options or sent a create")
			}
		})
	}
}

func ecdhPublicDER(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestSealEnvOncePerCreate: Create's automatic retry resends the same box
// under the same Idempotency-Key; a second SealEnv makes another box; the
// caller's shared Confidential is not changed.
func TestSealEnvOncePerCreate(t *testing.T) {
	k := readEnvKey(t)
	s := &sealedEnvServer{info: sealedEnvInfoJSON(k, "team:acme"), failPosts: 1}
	client := newSealedEnvClient(t, s, 2)
	shared := &models.ConfidentialRequest{}
	opts := CreateOptions{Image: sealedEnvImage, Confidential: shared}
	if err := client.SealEnv(context.Background(), &opts, k.der, map[string]string{"K": "v"}); err != nil {
		t.Fatal(err)
	}
	if len(shared.SealedEnv) != 0 || shared.Profile != "" {
		t.Fatalf("SealEnv changed the caller's shared Confidential: %+v", shared)
	}
	if _, _, err := client.Create(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if len(s.bodies) != 2 || !bytes.Equal(s.bodies[0], s.bodies[1]) || s.keys[0] == "" || s.keys[0] != s.keys[1] {
		t.Fatalf("%d attempts; the retry must resend the same body and key", len(s.bodies))
	}
	// SealEnv answered the support check: Create does not ask again.
	if s.infoCalls != 1 {
		t.Fatalf("%d GET /v1/confidential, want 1", s.infoCalls)
	}
	first := opts.Confidential.SealedEnv
	again := CreateOptions{Image: sealedEnvImage, Confidential: &models.ConfidentialRequest{}}
	if err := client.SealEnv(context.Background(), &again, k.der, map[string]string{"K": "v"}); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, again.Confidential.SealedEnv) || s.infoCalls != 2 {
		t.Fatalf("a second seal made the same box, or did not ask the server (%d calls)", s.infoCalls)
	}
}

// TestSealEnvSandboxCheck: a sandbox that comes back without the sealed
// env, without its digest, or with another one fails the create, as a
// sandbox that comes back ordinary does. It is deleted only when the
// client minted the Idempotency-Key, so the sandbox is this call's; under
// the caller's own key it is left alone and the error names it.
func TestSealEnvSandboxCheck(t *testing.T) {
	k := readEnvKey(t)
	for _, tc := range []struct {
		name   string
		reply  func(box []byte) string
		key    string
		want   string
		delete bool
	}{
		{"no sealed env", func([]byte) string {
			return `{"id":"sb-noenv","confidential":{"profile":"sealed"}}`
		}, "", "sandbox sb-noenv came back without its sealed env", true},
		{"another sealed env", func([]byte) string {
			return `{"id":"sb-other","confidential":{"profile":"sealed","sealed_env":true,"env_digest":"sha256:` + strings.Repeat("0", 64) + `"}}`
		}, "", "sandbox sb-other came back with another sealed env", true},
		{"no digest in the answer", func([]byte) string {
			return `{"id":"sb-nodigest","confidential":{"profile":"sealed","sealed_env":true}}`
		}, "", "sandbox sb-nodigest came back without its sealed env's digest", true},
		{"the caller's own key: not deleted", func([]byte) string {
			return `{"id":"sb-theirs","confidential":{"profile":"sealed"}}`
		}, "my-key", "sandbox sb-theirs came back without its sealed env", false},
		{"its own box", func(box []byte) string {
			return `{"id":"sb-ok","confidential":{"profile":"sealed","sealed_env":true,"env_digest":"` + envbox.Digest(box) + `"}}`
		}, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &sealedEnvServer{info: sealedEnvInfoJSON(k, "team:acme"), reply: tc.reply}
			client := newSealedEnvClient(t, s, 0)
			opts := CreateOptions{Image: sealedEnvImage, Confidential: &models.ConfidentialRequest{}}
			if err := client.SealEnv(context.Background(), &opts, k.der, map[string]string{"K": "v"}); err != nil {
				t.Fatal(err)
			}
			sb, _, err := client.CreateWithIdempotencyKey(context.Background(), opts, tc.key)
			if tc.want == "" {
				if err != nil || sb.ID != "sb-ok" || len(s.deletes) != 0 {
					t.Fatalf("Create = %+v, %v, deletes %v", sb, err, s.deletes)
				}
				return
			}
			if !errors.Is(err, ErrConfidentialUnsupported) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Create = %v; want %q", err, tc.want)
			}
			if tc.delete {
				if len(s.deletes) != 1 || !strings.Contains(err.Error(), "It was deleted") {
					t.Fatalf("Create = %v, deletes %v; want a delete", err, s.deletes)
				}
				return
			}
			if len(s.deletes) != 0 || !strings.Contains(err.Error(), "It was not deleted") {
				t.Fatalf("Create = %v, deletes %v; under the caller's key nothing is deleted", err, s.deletes)
			}
		})
	}
}
