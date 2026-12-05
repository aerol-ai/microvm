package agentmcp

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/pkg/models"
)

// mcpCanary stands in for a secret the model passes as env.
const mcpCanary = "bank-canary-mcp"

const mcpDigestImage = "registry.example.com/app@sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac"

// connectWithEnvKey is connect for Tools that seal to envKey, the way
// `aerolvm mcp` builds them from the user's settings.
func connectWithEnvKey(t *testing.T, fake *agenttoolstest.Server, envKey []byte, opts Options) *env {
	t.Helper()
	tools, err := agenttools.New(agenttools.Config{APIURL: fake.URL, Token: agenttoolstest.Token, Source: agenttools.SourceMCP, EnvKey: envKey})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(tools, opts, "test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e := connectServer(t, srv)
	e.fake = fake
	return e
}

// TestSandboxCreateConfidential: the local server seals the model's env on
// this machine to the key it started with. The env reaches the guest
// (EnvKey.Open) and nothing else: not the create in the clear, not the
// tool's result. Without a key the tool says how the user sets one, and
// an unknown profile is refused by the schema.
func TestSandboxCreateConfidential(t *testing.T) {
	key := agenttoolstest.NewEnvKey(t)
	fake := agenttoolstest.New(t)
	fake.Confidential = key.Info("team:a")
	e := connectWithEnvKey(t, fake, key.PublicKey, Options{})

	env := map[string]any{"API_TOKEN": mcpCanary}
	r := e.call("sandbox_create", map[string]any{"name": "vault", "image": mcpDigestImage, "confidential": "sealed", "env": env})
	if r.isError || r.data["created"] != true || r.data["confidential"] != "sealed" || r.data["runtime"] != models.RuntimeFirecrackerNitro {
		t.Fatalf("create = %+v", r)
	}
	raw, _ := json.Marshal(r.data)
	if strings.Contains(r.text, mcpCanary) || strings.Contains(string(raw), mcpCanary) {
		t.Fatalf("the result holds the env value: %s", r.text)
	}
	fake.Observe(func(s *agenttoolstest.Server) {
		if len(s.LastCreate.Env) != 0 || s.LastCreate.Confidential == nil {
			t.Fatalf("sent env %v confidential %+v", s.LastCreate.Env, s.LastCreate.Confidential)
		}
		_, opened, err := key.Open(s.LastCreate.Confidential.SealedEnv)
		if err != nil || !maps.Equal(opened, map[string]string{"API_TOKEN": mcpCanary}) {
			t.Fatalf("the guest opened %d names: %v", len(opened), err)
		}
	})

	// The same server without a key: refused, with the way to set one.
	keyless := connectWithEnvKey(t, fake, nil, Options{})
	r = keyless.call("sandbox_create", map[string]any{"name": "vault2", "image": mcpDigestImage, "confidential": "sealed", "env": env})
	if !r.isError || !strings.Contains(r.text, "[code: invalid_argument]") || !strings.Contains(r.text, agenttools.EnvKeyFileVar) || strings.Contains(r.text, mcpCanary) {
		t.Fatalf("keyless create = %+v", r)
	}
	if r := e.call("sandbox_create", map[string]any{"name": "vault3", "image": mcpDigestImage, "confidential": "secret"}); !r.isError || !strings.Contains(r.text, "confidential") {
		t.Fatalf("an unknown profile must be rejected by the schema: %+v", r)
	}
}

// TestSandboxCreateSchemaTakesNoKey: the model can ask for a confidential
// sandbox but never name the key its env is sealed to (owner decision 17:
// a server that could choose the key could read the env).
func TestSandboxCreateSchemaTakesNoKey(t *testing.T) {
	e := newEnv(t, Options{})
	res, err := e.client.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name != "sandbox_create" {
			continue
		}
		raw, _ := json.Marshal(tool.InputSchema)
		var schema struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		if _, ok := schema.Properties["confidential"]; !ok {
			t.Fatalf("sandbox_create has no confidential: %s", raw)
		}
		for name := range schema.Properties {
			if strings.Contains(name, "key") {
				t.Fatalf("sandbox_create takes %q: the key must come from the user's settings", name)
			}
		}
		return
	}
	t.Fatal("no sandbox_create tool")
}

// TestRemoteServerRefusesConfidentialEnv: a server built for the remote
// endpoint gets server-side Tools from New itself, whatever key the Tools
// it was handed hold, so its creates refuse a confidential env before
// asking for a key or sending anything. A confidential create without env
// still works there.
func TestRemoteServerRefusesConfidentialEnv(t *testing.T) {
	key := agenttoolstest.NewEnvKey(t)
	fake := agenttoolstest.New(t)
	fake.Confidential = key.Info("team:a")
	tools, err := agenttools.New(agenttools.Config{APIURL: fake.URL, Token: agenttoolstest.Token, Source: agenttools.SourceMCP, EnvKey: key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	remote, err := New(tools, Options{Remote: true, Sandbox: "pinned"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	spec := agenttools.CreateSpec{Name: "vault", Image: mcpDigestImage, Env: map[string]string{"API_TOKEN": mcpCanary}, Confidential: &agenttools.Confidential{}}
	_, err = remote.tools.GetOrCreate(context.Background(), spec)
	if !agenttools.IsCode(err, agenttools.CodeConfidentialRefused) || strings.Contains(err.Error(), mcpCanary) {
		t.Fatalf("remote confidential env = %v, want confidential_refused", err)
	}
	if hint := agenttools.Classify(err).Hint; !strings.Contains(hint, "SDK") || !strings.Contains(hint, "aerolvm mcp") {
		t.Fatalf("hint %q must point to an SDK or the local aerolvm mcp", hint)
	}
	fake.Observe(func(s *agenttoolstest.Server) {
		if s.CreatePosts != 0 || strings.Contains(strings.Join(s.Requests, " "), "/confidential") {
			t.Fatalf("the remote server sent %d creates, requests %v", s.CreatePosts, s.Requests)
		}
	})
	spec.Env = nil
	if res, err := remote.tools.GetOrCreate(context.Background(), spec); err != nil || res.Sandbox.Confidential == nil {
		t.Fatalf("remote confidential create without env = %+v %v", res, err)
	}

	// The same Tools on a local server still seal.
	local, err := New(tools, Options{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	spec.Name, spec.Env = "vault-local", map[string]string{"API_TOKEN": mcpCanary}
	if _, err := local.tools.GetOrCreate(context.Background(), spec); err != nil {
		t.Fatalf("local confidential env = %v", err)
	}
}

// TestCreateCapChecksExistingConfidential: at the create cap an existing
// name is answered without a create, and that answer makes the same
// confidential check as a reuse below the cap. An ordinary sandbox handed
// back for a confidential ask would be trusted with secrets.
func TestCreateCapChecksExistingConfidential(t *testing.T) {
	e := newEnv(t, Options{MaxCreates: 1})
	if r := e.call("sandbox_create", nil); r.isError {
		t.Fatalf("first create: %s", r.text)
	}
	e.fake.AddSandbox(models.Sandbox{Name: "plain"})
	e.fake.AddSandbox(models.Sandbox{Name: "vault", Runtime: models.RuntimeFirecrackerNitro,
		Confidential: &models.SandboxConfidential{Profile: "sealed"}})
	for _, tc := range []struct {
		name, sandbox, profile, want string
	}{
		{"ordinary sandbox", "plain", "sealed", "is not confidential"},
		{"other profile", "vault", "open", `runs the "sealed" profile, not "open"`},
		{"same profile", "vault", "sealed", ""},
		{"ordinary ask", "plain", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"name": tc.sandbox}
			if tc.profile != "" {
				args["confidential"] = tc.profile
			}
			r := e.call("sandbox_create", args)
			if tc.want == "" {
				if r.isError || r.data["created"] != false {
					t.Fatalf("existing %s at the cap = %+v", tc.sandbox, r)
				}
				return
			}
			if !r.isError || !strings.Contains(r.text, "[code: conflict]") || !strings.Contains(r.text, tc.want) {
				t.Fatalf("existing %s at the cap = %+v, want a conflict naming %q", tc.sandbox, r, tc.want)
			}
		})
	}
}
