package agenttoolstest

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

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

// TestFakeConfidentialCreate: the fake stores what sandboxd stores for the
// create's confidential field (the profile, and only the sealed env's
// digest), and refuses plain env on such a create as sandboxd does.
func TestFakeConfidentialCreate(t *testing.T) {
	key := NewEnvKey(t)
	box := seal(t, key, map[string]string{"TOKEN": "fake-canary"})
	for _, tc := range []struct {
		name     string
		profiles []string // the knob's profiles; nil leaves the knob unset
		req      *models.ConfidentialRequest
		env      map[string]string
		code     int
		want     *models.SandboxConfidential
	}{
		{name: "ordinary create", code: http.StatusCreated},
		{name: "no profile, no knob", req: &models.ConfidentialRequest{}, code: http.StatusCreated,
			want: &models.SandboxConfidential{Profile: confidential.ProfileSealed}},
		{name: "no profile takes the deployment's first", profiles: []string{confidential.ProfileOpen},
			req: &models.ConfidentialRequest{}, code: http.StatusCreated,
			want: &models.SandboxConfidential{Profile: confidential.ProfileOpen}},
		{name: "sealed env keeps its digest", req: &models.ConfidentialRequest{Profile: confidential.ProfileSealed, SealedEnv: box},
			code: http.StatusCreated,
			want: &models.SandboxConfidential{Profile: confidential.ProfileSealed, SealedEnv: true, EnvDigest: envbox.Digest(box)}},
		{name: "plain env is refused", req: &models.ConfidentialRequest{Profile: confidential.ProfileSealed},
			env: map[string]string{"TOKEN": "fake-canary"}, code: http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(t)
			if tc.profiles != nil {
				info := models.NewConfidentialInfo(tc.profiles)
				s.Observe(func(sv *Server) { sv.Confidential = &info })
			}
			code, body := doJSON(t, s, http.MethodPost, "/v1/sandboxes",
				models.CreateSandboxRequest{Name: "box", Image: "img", Env: tc.env, Confidential: tc.req})
			if code != tc.code {
				t.Fatalf("create = %d %s, want %d", code, body, tc.code)
			}
			if strings.Contains(body, "fake-canary") {
				t.Fatalf("the reply names an env value: %s", body)
			}
			if code != http.StatusCreated {
				var e models.ErrorResponse
				if err := json.Unmarshal([]byte(body), &e); err != nil || e.Code != models.ErrorCodeConfidentialRefused || s.Count() != 0 {
					t.Fatalf("refusal = %s (%v), count %d, want confidential_refused and no row", body, err, s.Count())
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
		})
	}
}

// TestEnvKeyOpen: Open plays the guest, so it opens what was sealed to its
// key and nothing else.
func TestEnvKeyOpen(t *testing.T) {
	key, other := NewEnvKey(t), NewEnvKey(t)
	box := seal(t, key, map[string]string{"TOKEN": "fake-canary"})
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

func seal(t *testing.T, key *EnvKey, env map[string]string) []byte {
	t.Helper()
	box, err := envbox.Seal(rand.Reader, key.PublicKey, envbox.Header{
		KeyARN: EnvKeyARN, Image: "sha256:" + strings.Repeat("a", 64),
		Profile: confidential.ProfileSealed, Owner: "team:a", Command: envbox.CommandImage,
	}, env)
	if err != nil {
		t.Fatal(err)
	}
	return box
}
