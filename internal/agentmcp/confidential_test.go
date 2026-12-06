package agentmcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/pkg/models"
)

// mcpCanary stands in for a secret the model passes as env.
const mcpCanary = "bank-canary-mcp"

const mcpDigestImage = "registry.example.com/app@sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac"

// roleOpts are the options of a local server started with an AWS role
// (`aerolvm mcp --role-tag ... --aws-role-arn ...`), as a confidential
// create on a KMS node needs.
func roleOpts(o Options) Options {
	o.RoleTag, o.AWSRoleARN = agenttoolstest.RoleTag, agenttoolstest.RoleARN
	return o
}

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

// TestSandboxCreateConfidential: end to end against a node with KMS, as
// a sealed env needs, the local server seals the model's env on this
// machine to the key it started with, and sends the AWS role it started
// with. The env reaches the guest (EnvKey.Open) and nothing else: not the
// create in the clear, not the tool's result. The sandbox can stop there,
// so the default idle stop stays. Without a key the tool says how the
// user sets one, and an unknown profile is refused by the schema.
func TestSandboxCreateConfidential(t *testing.T) {
	key := agenttoolstest.NewEnvKey(t)
	fake := agenttoolstest.New(t)
	fake.Confidential, fake.ConfidentialKMS = key.Info("team:a"), true
	e := connectWithEnvKey(t, fake, key.PublicKey, roleOpts(Options{}))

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
		sent := s.LastCreate
		if len(sent.Env) != 0 || sent.Confidential == nil || sent.Identity == nil || *sent.Identity != (models.IdentityRequest{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: agenttoolstest.RoleARN}) {
			t.Fatalf("sent env %v confidential %+v identity %+v", sent.Env, sent.Confidential, sent.Identity)
		}
		if lc := sent.Lifecycle; lc == nil || lc.StopIfIdleFor != DefaultStopIfIdle || lc.DestroyIfIdleFor != DefaultDestroyIfIdle {
			t.Fatalf("lifecycle %+v, want the defaults: a sandbox with an AWS role on a KMS node stops", lc)
		}
		_, opened, err := key.Open(s.LastCreate.Confidential.SealedEnv)
		if err != nil || !maps.Equal(opened, map[string]string{"API_TOKEN": mcpCanary}) {
			t.Fatalf("the guest opened %d names: %v", len(opened), err)
		}
	})
	if r.data["env_not_applied"] != nil {
		t.Fatalf("a create that made the sandbox says its env was not applied: %+v", r.data)
	}

	// Again: the sandbox exists, so this env goes nowhere, and the result
	// says so in words, not only by created: false.
	r = e.call("sandbox_create", map[string]any{"name": "vault", "image": mcpDigestImage, "confidential": "sealed", "env": map[string]any{"API_TOKEN": "other-" + mcpCanary}})
	if note, _ := r.data["env_not_applied"].(string); r.isError || r.data["created"] != false || !strings.Contains(note, "not applied") || strings.Contains(r.text, mcpCanary) {
		t.Fatalf("re-create = %+v", r)
	}

	// The same server without a key: refused, with the way to set one.
	keyless := connectWithEnvKey(t, fake, nil, roleOpts(Options{}))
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
	props := createInputProps(t, newEnv(t, Options{}))
	if p, ok := props["confidential"]; !ok || len(p.Enum) != len(agenttools.ConfidentialProfiles) {
		t.Fatalf("sandbox_create's confidential = %+v, want the profile enum", p)
	}
	for name := range props {
		if strings.Contains(name, "key") {
			t.Fatalf("sandbox_create takes %q: the key must come from the user's settings", name)
		}
	}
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
	if hint := agenttools.Classify(err).Hint; !strings.Contains(hint, "SDK") || !strings.Contains(hint, "aerolvm mcp") || !strings.Contains(hint, "--aws-role-arn") {
		t.Fatalf("hint %q must point to an SDK or the local aerolvm mcp, with the role it needs", hint)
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

	// The same Tools on a local server still seal, with an AWS role, on a
	// node with KMS (the only kind that opens a sealed env).
	local, err := New(tools, Options{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	fake.Observe(func(s *agenttoolstest.Server) { s.ConfidentialKMS = true })
	spec.Name, spec.Env = "vault-local", map[string]string{"API_TOKEN": mcpCanary}
	spec.Identity = &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: agenttoolstest.RoleARN}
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
	e.fake.AddSandbox(models.Sandbox{Name: "vault-env", Runtime: models.RuntimeFirecrackerNitro,
		Confidential: &models.SandboxConfidential{Profile: "sealed", SealedEnv: true, EnvDigest: "sha256:" + strings.Repeat("a", 64)}})
	for _, tc := range []struct {
		name, sandbox, profile, want string
		env                          bool
	}{
		{name: "ordinary sandbox", sandbox: "plain", profile: "sealed", want: "is not confidential"},
		{name: "other profile", sandbox: "vault", profile: "open", want: `runs the "sealed" profile, not "open"`},
		{name: "no sealed env", sandbox: "vault", profile: "sealed", env: true, want: "has no sealed env"},
		{name: "same profile", sandbox: "vault", profile: "sealed"},
		{name: "same profile with env", sandbox: "vault-env", profile: "sealed", env: true},
		{name: "ordinary ask", sandbox: "plain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"name": tc.sandbox}
			if tc.profile != "" {
				args["confidential"] = tc.profile
			}
			if tc.env {
				args["env"] = map[string]any{"API_TOKEN": mcpCanary}
			}
			r := e.call("sandbox_create", args)
			if strings.Contains(r.text, mcpCanary) {
				t.Fatalf("the result holds the env value: %s", r.text)
			}
			if tc.want == "" {
				// The env of a call that created nothing went nowhere,
				// and the result says so.
				if note, _ := r.data["env_not_applied"].(string); r.isError || r.data["created"] != false || (note != "") != tc.env {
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

// TestSandboxCreateArgsCannotPickTheKey: whatever the model passes, the
// env is sealed to the key the server started with, never to one a call
// names. The fake plays a taken-over server that names its own env key,
// so the SDK refuses every seal (owner decision 17), unless an argument
// could swap in that same key. Each free-text argument sandbox_create
// takes (whatever its name, including ones added later) is set in turn to
// that key, and no call may seal or send a create.
func TestSandboxCreateArgsCannotPickTheKey(t *testing.T) {
	user, taken := agenttoolstest.NewEnvKey(t), agenttoolstest.NewEnvKey(t)
	fake := agenttoolstest.New(t)
	fake.Confidential, fake.ConfidentialKMS = taken.Info("team:a"), true
	e := connectWithEnvKey(t, fake, user.PublicKey, roleOpts(Options{}))
	takenKey := base64.StdEncoding.EncodeToString(taken.PublicKey)

	base := func(name string) map[string]any {
		return map[string]any{"name": name, "image": mcpDigestImage, "confidential": "sealed", "env": map[string]any{"API_TOKEN": mcpCanary}}
	}
	if r := e.call("sandbox_create", base("vault")); !r.isError || !strings.Contains(r.text, "is not the key passed") {
		t.Fatalf("a server naming another key = %+v, want the SDK's refusal", r)
	}
	tried := 0
	for prop, schema := range createInputProps(t, e) {
		if _, set := base("")[prop]; set || schema.Enum != nil {
			continue
		}
		var v any
		switch {
		case schema.has("string"):
			v = takenKey
		case schema.has("array"):
			v = []any{takenKey}
		case schema.has("object"):
			v = map[string]any{"key": takenKey, "env_key": takenKey, "recipient": takenKey}
		default:
			continue
		}
		args := base("vault-" + strings.ReplaceAll(prop, "_", "-"))
		args[prop] = v
		if r := e.call("sandbox_create", args); !r.isError {
			t.Fatalf("with %s set to another key the create went through: %+v", prop, r)
		}
		tried++
	}
	if tried == 0 {
		t.Fatal("sandbox_create has no free-text argument to try")
	}
	if n := createPosts(fake); n != 0 {
		t.Fatalf("posted %d creates sealed to a key the user did not set", n)
	}
}

// propSchema is the part of an input property's JSON Schema the key test
// reads: its type (one, or a list such as ["null", "array"]) and enum.
type propSchema struct {
	Type any   `json:"type"`
	Enum []any `json:"enum"`
}

func (p propSchema) has(typ string) bool {
	switch v := p.Type.(type) {
	case string:
		return v == typ
	case []any:
		for _, x := range v {
			if x == typ {
				return true
			}
		}
	}
	return false
}

// createInputProps lists sandbox_create's input properties as the client
// sees them.
func createInputProps(t *testing.T, e *env) map[string]propSchema {
	t.Helper()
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
			Properties map[string]propSchema `json:"properties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		return schema.Properties
	}
	t.Fatal("no sandbox_create tool")
	return nil
}

func createPosts(fake *agenttoolstest.Server) (n int) {
	fake.Observe(func(s *agenttoolstest.Server) { n = s.CreatePosts })
	return n
}

// TestSandboxCreateArgsCannotPickTheRole: which AWS role a confidential
// sandbox runs as is the user's choice, made when the server starts, never
// the model's. The schema has no argument for it, and each free-text
// argument sandbox_create takes (whatever its name, including ones added
// later), set in turn to another role, changes nothing: every create sent
// carries the role the server started with, and a server started with
// none sends none. The server holds an env key, so env set to role names
// is sealed and sent: a role read from the tool's env would show up in
// the create, or, for a server started with none, as a create at all (a
// sealed env with no role is refused before any request).
func TestSandboxCreateArgsCannotPickTheRole(t *testing.T) {
	const otherRole = "arn:aws:iam::000000000000:role/test-other"
	for name := range createInputProps(t, newEnv(t, Options{})) {
		if strings.Contains(name, "role") || strings.Contains(name, "identity") || strings.Contains(name, "arn") {
			t.Fatalf("sandbox_create takes %q: the role must come from the user's settings", name)
		}
	}
	for _, tc := range []struct {
		name string
		opts Options
		kms  bool
		want *models.IdentityRequest
		// envPosts: whether the call with env set sends a create.
		envPosts bool
	}{
		{"started with a role", roleOpts(Options{}), true, &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: agenttoolstest.RoleARN}, true},
		{"started with none", Options{}, false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := agenttoolstest.NewEnvKey(t)
			fake := agenttoolstest.New(t)
			fake.Confidential, fake.ConfidentialKMS = key.Info("team:a"), tc.kms
			e := connectWithEnvKey(t, fake, key.PublicKey, tc.opts)
			base := func(name string) map[string]any {
				return map[string]any{"name": name, "image": mcpDigestImage, "confidential": "sealed"}
			}
			tried, posts, envPosted := 0, 0, false
			for prop, schema := range createInputProps(t, e) {
				if _, set := base("")[prop]; set || schema.Enum != nil {
					continue
				}
				var v any
				switch {
				case schema.has("string"):
					v = otherRole
				case schema.has("array"):
					v = []any{otherRole}
				case schema.has("object"):
					v = map[string]any{"aws_role_arn": otherRole, "role_tag": "other", "AWS_ROLE_ARN": otherRole, "ROLE_TAG": "other"}
				default:
					continue
				}
				args := base("box-" + strings.ReplaceAll(prop, "_", "-"))
				args[prop] = v
				r := e.call("sandbox_create", args)
				tried++
				fake.Observe(func(s *agenttoolstest.Server) {
					if s.CreatePosts == posts {
						return
					}
					posts = s.CreatePosts
					envPosted = envPosted || prop == "env"
					if got := s.LastCreate.Identity; (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
						t.Fatalf("with %s set to another role the create carried identity %+v (result %+v)", prop, got, r)
					}
				})
			}
			if tried == 0 || posts == 0 || envPosted != tc.envPosts {
				t.Fatalf("tried %d arguments, %d creates sent, env sent %v (want %v): nothing checked", tried, posts, envPosted, tc.envPosts)
			}
		})
	}
}

// TestSandboxCreateConfidentialLifecycle: the server's default idle stop
// is left out of a confidential create only where no node that takes the
// create would take it: no AWS role means a node without KMS, which
// refuses stop timers. A stop the user set is sent as set, and refused
// there with the node's reason; `--stop-if-idle 0` turns the idle stop
// off for every create. Ordinary creates get the defaults and no role.
// A KMS node's refusal of a create with no role names the role settings.
func TestSandboxCreateConfidentialLifecycle(t *testing.T) {
	minutes := func(m int) *time.Duration { d := time.Duration(m) * time.Minute; return &d }
	defaults := &models.Lifecycle{StopIfIdleFor: DefaultStopIfIdle, DestroyIfIdleFor: DefaultDestroyIfIdle}
	noStop := &models.Lifecycle{DestroyIfIdleFor: DefaultDestroyIfIdle}
	for _, tc := range []struct {
		name         string
		opts         Options
		kms          bool
		confidential bool
		want         *models.Lifecycle // what the create sent
		role         bool              // the create carried the server's role
		refused      string            // "" is created
		roleHint     bool              // the refusal names the role settings
	}{
		{name: "no KMS: the default stop is left out", confidential: true, want: noStop},
		{name: "no KMS: a stop the user set is sent and refused", opts: Options{StopIfIdle: minutes(10)}, confidential: true,
			want: &models.Lifecycle{StopIfIdleFor: 10 * time.Minute, DestroyIfIdleFor: DefaultDestroyIfIdle}, refused: "stop timers"},
		// No node without KMS takes a role, so the default stop stays;
		// the node names the first rule the create breaks (its stop).
		{name: "no KMS: a role is refused", opts: roleOpts(Options{}), confidential: true, want: defaults, role: true, refused: "refused for a confidential sandbox"},
		{name: "KMS: the defaults stay", opts: roleOpts(Options{}), kms: true, confidential: true, want: defaults, role: true},
		{name: "KMS: no role is refused", kms: true, confidential: true, want: noStop, refused: "aws_role_arn", roleHint: true},
		{name: "ordinary: the defaults, no role", opts: roleOpts(Options{}), want: defaults},
		{name: "stop off", opts: Options{StopIfIdle: minutes(0)}, want: noStop},
		{name: "stop off, confidential", opts: Options{StopIfIdle: minutes(0)}, confidential: true, want: noStop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := agenttoolstest.New(t)
			info := models.NewConfidentialInfo(agenttools.ConfidentialProfiles)
			fake.Confidential, fake.ConfidentialKMS = &info, tc.kms
			e := connectWithEnvKey(t, fake, nil, tc.opts)
			args := map[string]any{"name": "box", "image": mcpDigestImage}
			if tc.confidential {
				args["confidential"] = "open"
			}
			r := e.call("sandbox_create", args)
			if tc.refused == "" && r.isError || tc.refused != "" && (!r.isError || !strings.Contains(r.text, "[code: confidential_refused]") || !strings.Contains(r.text, tc.refused)) {
				t.Fatalf("create = %+v, want refused naming %q", r, tc.refused)
			}
			// Only a KMS node's refusal of a create with no role says where
			// the role is set: the node cannot name this server's settings.
			if named := strings.Contains(r.text, "Next: pass --role-tag and --aws-role-arn") &&
				strings.Contains(r.text, agenttools.AWSRoleARNVar); named != tc.roleHint {
				t.Fatalf("create = %+v, role hint %v, want %v", r, named, tc.roleHint)
			}
			fake.Observe(func(s *agenttoolstest.Server) {
				sent := s.LastCreate
				if lc := sent.Lifecycle; (lc == nil) != (tc.want == nil) || lc != nil && *lc != *tc.want {
					t.Fatalf("sent lifecycle %+v, want %+v", lc, tc.want)
				}
				if (sent.Identity != nil) != tc.role {
					t.Fatalf("sent identity %+v, want the server's role: %v", sent.Identity, tc.role)
				}
			})
		})
	}
}
