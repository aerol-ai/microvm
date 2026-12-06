package agenttoolstest

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestFakeConfidentialInfo: GET /v1/confidential is 404 until a test sets
// the knob, like a server that predates confidential sandboxes, and then
// names the env key a client must seal to.
func TestFakeConfidentialInfo(t *testing.T) {
	s := New(t)
	if code, _ := do(t, s, http.MethodGet, "/v1/confidential", nil, Token); code != http.StatusNotFound {
		t.Fatalf("no knob = %d, want 404", code)
	}
	key := NewEnvKey(t)
	s.Observe(func(sv *Server) { sv.Confidential = key.Info("team:a") })
	code, body := do(t, s, http.MethodGet, "/v1/confidential", nil, Token)
	var got models.ConfidentialInfo
	if err := json.Unmarshal([]byte(body), &got); err != nil || code != http.StatusOK {
		t.Fatalf("info = %d %s (%v)", code, body, err)
	}
	if !got.Available || got.Owner != "team:a" || got.EnvKey == nil || got.EnvKey.KeyARN != EnvKeyARN ||
		string(got.EnvKey.PublicKey) != string(key.PublicKey) || got.EnvKey.Alg != envbox.Version {
		t.Fatalf("info = %+v", got)
	}
}

// fakeDigestImage is an image named by its digest; seal seals for it.
var fakeDigestImage = "registry.example.com/app@sha256:" + strings.Repeat("a", 64)

// TestFakeConfidentialCreate: the fake checks a confidential create as
// sandboxd does (models.NormalizeConfidentialCreate, then what its nodes
// run, from the Confidential knob, then the identity option's own rules,
// then the node's create rule for the kind ConfidentialKMS picks), answers
// each refusal with sandboxd's status, code and text, and stores what
// sandboxd stores: the profile, only the sealed env's digest, and the
// identity.
func TestFakeConfidentialCreate(t *testing.T) {
	key := NewEnvKey(t)
	box := seal(t, key, EnvKeyARN, "team:a", map[string]string{"TOKEN": "fake-canary"})
	otherARN := seal(t, key, EnvKeyARN+"-old", "team:a", map[string]string{"TOKEN": "fake-canary"})
	otherOwner := seal(t, key, EnvKeyARN, "team:b", map[string]string{"TOKEN": "fake-canary"})
	noEnvKey := key.Info("team:a")
	noEnvKey.EnvKey = nil
	open := models.NewConfidentialInfo([]string{confidential.ProfileOpen})
	none := models.NewConfidentialInfo(nil)
	sealed := func(b []byte) *models.ConfidentialRequest {
		return &models.ConfidentialRequest{Profile: confidential.ProfileSealed, SealedEnv: b}
	}
	role := &models.IdentityRequest{RoleTag: RoleTag, AWSRoleARN: RoleARN}
	azure := &models.IdentityRequest{RoleTag: RoleTag, AWSRoleARN: RoleARN,
		AzureClientID: "11111111-2222-3333-4444-555555555555", AzureTenantID: "11111111-2222-3333-4444-666666666666"}
	stop := &models.Lifecycle{StopIfIdleFor: time.Minute, DestroyIfIdleFor: time.Hour}
	for _, tc := range []struct {
		name      string
		info      *models.ConfidentialInfo // the knob; nil leaves it unset
		kms       bool
		image     string // "" is fakeDigestImage
		runtime   string
		req       *models.ConfidentialRequest
		env       map[string]string
		identity  *models.IdentityRequest
		lifecycle *models.Lifecycle
		code      int
		errCode   string // the refusal's code; "" for none
		text      string // in the refusal's text
		want      *models.SandboxConfidential
	}{
		{name: "ordinary create", image: "img", code: http.StatusCreated},
		{name: "ordinary create with an identity", image: "img", identity: role, code: http.StatusCreated},
		{name: "an identity without a role tag", image: "img", identity: &models.IdentityRequest{AWSRoleARN: RoleARN},
			code: http.StatusBadRequest, text: "role_tag"},
		{name: "a role that is no role ARN", image: "img", identity: &models.IdentityRequest{RoleTag: RoleTag, AWSRoleARN: "admin"},
			code: http.StatusBadRequest, text: "not an IAM role ARN"},
		{name: "no profile, no knob", req: &models.ConfidentialRequest{}, code: http.StatusCreated,
			want: &models.SandboxConfidential{Profile: confidential.ProfileSealed}},
		{name: "no profile takes the deployment's first", info: &open, req: &models.ConfidentialRequest{}, code: http.StatusCreated,
			want: &models.SandboxConfidential{Profile: confidential.ProfileOpen}},
		{name: "sealed env keeps its digest", info: key.Info("team:a"), kms: true, req: sealed(box), identity: role, code: http.StatusCreated,
			want: &models.SandboxConfidential{Profile: confidential.ProfileSealed, SealedEnv: true, EnvDigest: envbox.Digest(box)}},
		{name: "plain env", req: &models.ConfidentialRequest{}, env: map[string]string{"TOKEN": "fake-canary"},
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialRefused, text: models.ErrConfidentialPlainEnv.Error()},
		{name: "image by tag", image: "python:3.12", req: &models.ConfidentialRequest{}, code: http.StatusBadRequest},
		{name: "another runtime", runtime: models.RuntimeDocker, req: &models.ConfidentialRequest{}, code: http.StatusBadRequest},
		{name: "unknown profile", req: &models.ConfidentialRequest{Profile: "secret"}, code: http.StatusBadRequest},
		{name: "no confidential node", info: &none, req: &models.ConfidentialRequest{},
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialUnavailable},
		{name: "a profile no node runs", info: &open, req: &models.ConfidentialRequest{Profile: confidential.ProfileSealed},
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialUnavailable},
		{name: "no node opens a sealed env", info: noEnvKey, kms: true, req: sealed(box), identity: role,
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialUnavailable},
		{name: "a node without KMS opens no sealed env", info: key.Info("team:a"), req: sealed(box),
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialUnavailable, text: "KMS key"},
		{name: "sealed to another env key", info: key.Info("team:a"), kms: true, req: sealed(otherARN), identity: role,
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialUnavailable},
		{name: "sealed for another owner", info: key.Info("team:a"), kms: true, req: sealed(otherOwner), identity: role, code: http.StatusBadRequest},
		{name: "KMS: no identity", info: key.Info("team:a"), kms: true, req: sealed(box),
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialRefused, text: "the create needs identity with aws_role_arn"},
		{name: "KMS: a role tag and no AWS role", info: key.Info("team:a"), kms: true, req: &models.ConfidentialRequest{},
			identity: &models.IdentityRequest{RoleTag: RoleTag}, code: http.StatusConflict, errCode: models.ErrorCodeConfidentialRefused, text: "aws_role_arn"},
		{name: "KMS: Azure", info: key.Info("team:a"), kms: true, req: &models.ConfidentialRequest{}, identity: azure,
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialRefused, text: "AWS only"},
		{name: "KMS: an idle stop", info: key.Info("team:a"), kms: true, req: &models.ConfidentialRequest{}, identity: role, lifecycle: stop,
			code: http.StatusCreated, want: &models.SandboxConfidential{Profile: confidential.ProfileSealed}},
		{name: "no KMS: an identity", info: key.Info("team:a"), req: &models.ConfidentialRequest{}, identity: role,
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialRefused, text: "cloud identity needs"},
		{name: "no KMS: an idle stop", info: key.Info("team:a"), req: &models.ConfidentialRequest{}, lifecycle: stop,
			code: http.StatusConflict, errCode: models.ErrorCodeConfidentialRefused, text: "stop timers"},
		{name: "no KMS: a destroy timer", info: key.Info("team:a"), req: &models.ConfidentialRequest{}, lifecycle: &models.Lifecycle{DestroyIfIdleFor: time.Hour},
			code: http.StatusCreated, want: &models.SandboxConfidential{Profile: confidential.ProfileSealed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(t)
			s.Observe(func(sv *Server) { sv.Confidential, sv.ConfidentialKMS = tc.info, tc.kms })
			image := tc.image
			if image == "" {
				image = fakeDigestImage
			}
			code, body := doJSON(t, s, http.MethodPost, "/v1/sandboxes", models.CreateSandboxRequest{
				Name: "box", Image: image, Runtime: tc.runtime, Env: tc.env, Confidential: tc.req, Identity: tc.identity, Lifecycle: tc.lifecycle})
			if code != tc.code {
				t.Fatalf("create = %d %s, want %d", code, body, tc.code)
			}
			if strings.Contains(body, "fake-canary") {
				t.Fatalf("the reply names an env value: %s", body)
			}
			if code != http.StatusCreated {
				var e models.ErrorResponse
				if err := json.Unmarshal([]byte(body), &e); err != nil || e.Code != tc.errCode || !strings.Contains(e.Error, tc.text) || s.Count() != 0 {
					t.Fatalf("refusal = %s (%v), count %d, want code %q naming %q and no row", body, err, s.Count(), tc.errCode, tc.text)
				}
				return
			}
			var row models.Sandbox
			if err := json.Unmarshal([]byte(body), &row); err != nil {
				t.Fatal(err)
			}
			if (row.Confidential == nil) != (tc.want == nil) || (tc.want != nil && *row.Confidential != *tc.want) {
				t.Fatalf("row confidential = %+v, want %+v", row.Confidential, tc.want)
			}
			if tc.want != nil && row.Runtime != models.RuntimeFirecrackerNitro {
				t.Fatalf("row runtime = %q, want %q", row.Runtime, models.RuntimeFirecrackerNitro)
			}
			if got := row.Identity; (got == nil) != (tc.identity == nil) ||
				got != nil && (got.RoleTag != tc.identity.RoleTag || got.AWSRoleARN != tc.identity.AWSRoleARN || got.Audience != cloudidentity.DefaultAudience) {
				t.Fatalf("row identity = %+v, want %+v", got, tc.identity)
			}
		})
	}
}

// TestEnvKeyOpen: Open plays the guest, so it opens what was sealed to its
// key and nothing else.
func TestEnvKeyOpen(t *testing.T) {
	key, other := NewEnvKey(t), NewEnvKey(t)
	box := seal(t, key, EnvKeyARN, "team:a", map[string]string{"TOKEN": "fake-canary"})
	h, env, err := key.Open(box)
	if err != nil || env["TOKEN"] != "fake-canary" || h.KeyARN != EnvKeyARN {
		t.Fatalf("open = %+v %v %v", h, len(env), err)
	}
	for _, tc := range []struct {
		name string
		key  *EnvKey
		box  []byte
	}{
		{"not a box", key, []byte("not a box")},
		{"another key", other, box},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := tc.key.Open(tc.box); !errors.Is(err, envbox.ErrBox) {
				t.Fatalf("open = %v, want envbox.ErrBox", err)
			}
		})
	}
}

// seal seals env to key for fakeDigestImage, naming keyARN and owner in
// the header.
func seal(t *testing.T, key *EnvKey, keyARN, owner string, env map[string]string) []byte {
	t.Helper()
	box, err := envbox.Seal(rand.Reader, key.PublicKey, envbox.Header{
		KeyARN: keyARN, Image: confidential.PulledDigest(fakeDigestImage),
		Profile: confidential.ProfileSealed, Owner: owner, Command: envbox.CommandImage,
	}, env)
	if err != nil {
		t.Fatal(err)
	}
	return box
}
