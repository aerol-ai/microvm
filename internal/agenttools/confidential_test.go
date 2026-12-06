package agenttools

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/models"
)

// envCanary stands in for a secret. It must reach only the sealed box:
// never a request in the clear, an error, a warning or a result.
const envCanary = "bank-canary-3nv"

// digestImage is an image named by its digest, as a sealed env needs.
const digestImage = "registry.example.com/app@sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac"

// newConfidentialTools is newTestTools whose fake runs sealed confidential
// nodes with KMS that open env sealed to key, and whose Tools seal to
// envKey. Such a node takes a confidential create only with an AWS role
// (awsIdentity).
func newConfidentialTools(t *testing.T, key *agenttoolstest.EnvKey, envKey []byte) (*Tools, *agenttoolstest.Server, *[]string) {
	t.Helper()
	fake := agenttoolstest.New(t)
	fake.Confidential, fake.ConfidentialKMS = key.Info("team:a"), true
	var warnings []string
	tools, err := New(Config{APIURL: fake.URL, Token: agenttoolstest.Token, EnvKey: envKey, Warn: func(s string) { warnings = append(warnings, s) }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return tools, fake, &warnings
}

// awsIdentity is the identity a confidential create needs on a KMS node.
func awsIdentity() *models.IdentityRequest {
	return &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: agenttoolstest.RoleARN}
}

// assertNoCanary fails if the env value shows up anywhere but the box.
func assertNoCanary(t *testing.T, fake *agenttoolstest.Server, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if strings.Contains(s, envCanary) {
			t.Fatalf("the env value leaked: %q", s)
		}
	}
	fake.Observe(func(s *agenttoolstest.Server) {
		raw, _ := json.Marshal(s.LastCreate)
		if strings.Contains(string(raw), envCanary) || strings.Contains(strings.Join(s.Requests, " "), envCanary) {
			t.Fatalf("the env value reached the server in the clear: %s", raw)
		}
	})
}

// TestGetOrCreateSealsConfidentialEnv: a confidential create's env leaves
// only as a box sealed to the env key, for this create's image, profile
// and owner; the guest (EnvKey.Open) gets the env back.
func TestGetOrCreateSealsConfidentialEnv(t *testing.T) {
	ctx := context.Background()
	key := agenttoolstest.NewEnvKey(t)
	tools, fake, warnings := newConfidentialTools(t, key, key.PublicKey)
	env := map[string]string{"API_TOKEN": envCanary, "REGION": "eu-west-1"}

	res, err := tools.GetOrCreate(ctx, CreateSpec{Name: "vault", Image: digestImage, Env: env, Confidential: &Confidential{}, Identity: awsIdentity()})
	if err != nil {
		t.Fatalf("GetOrCreate: %v", err)
	}
	if !res.Created || res.Sandbox.Confidential == nil || !res.Sandbox.Confidential.SealedEnv {
		t.Fatalf("result %+v, want a created sandbox with a sealed env", res.Sandbox.Confidential)
	}
	sent := lastCreate(fake)
	if len(sent.Env) != 0 || sent.Confidential == nil || sent.Runtime != models.RuntimeFirecrackerNitro || sent.Identity == nil || sent.Identity.AWSRoleARN != agenttoolstest.RoleARN {
		t.Fatalf("sent env %d names, confidential %+v, runtime %q, identity %+v", len(sent.Env), sent.Confidential, sent.Runtime, sent.Identity)
	}
	h, opened, err := key.Open(sent.Confidential.SealedEnv)
	if err != nil {
		t.Fatalf("the guest cannot open the box: %v", err)
	}
	if !maps.Equal(opened, env) || h.KeyARN != agenttoolstest.EnvKeyARN || h.Owner != "team:a" ||
		h.Profile != confidential.ProfileSealed || h.Command != confidential.CommandText(nil) {
		t.Fatalf("box header %+v holds %d names", h, len(opened))
	}
	assertNoCanary(t, fake, *warnings...)

	// A retry finds the sandbox by name: it is reused, and nothing new is
	// sent.
	again, err := tools.GetOrCreate(ctx, CreateSpec{Name: "vault", Image: digestImage, Env: env, Confidential: &Confidential{Profile: "Sealed"}, Identity: awsIdentity()})
	if err != nil || again.Created || again.Sandbox.ID != res.Sandbox.ID {
		t.Fatalf("retry = %+v %v", again, err)
	}
	if n := createPosts(fake); n != 1 {
		t.Fatalf("creates posted = %d, want 1", n)
	}
}

// TestGetOrCreateConfidentialWithoutEnv: no env, no seal: the field is
// sent with the profile asked for, and no env key is needed, not even on
// the server side. With no AWS role it needs a node without KMS.
func TestGetOrCreateConfidentialWithoutEnv(t *testing.T) {
	ctx := context.Background()
	key := agenttoolstest.NewEnvKey(t)
	tools, fake, _ := newConfidentialTools(t, key, nil)
	fake.Observe(func(s *agenttoolstest.Server) {
		s.Confidential.Profiles, s.ConfidentialKMS = ConfidentialProfiles, false
	})
	res, err := tools.ServerSide().GetOrCreate(ctx, CreateSpec{Name: "open-box", Image: digestImage, Confidential: &Confidential{Profile: " open "}})
	if err != nil {
		t.Fatalf("GetOrCreate: %v", err)
	}
	if res.Sandbox.Confidential == nil || res.Sandbox.Confidential.Profile != confidential.ProfileOpen || res.Sandbox.Confidential.SealedEnv {
		t.Fatalf("sandbox confidential = %+v", res.Sandbox.Confidential)
	}
	if got := lastCreate(fake).Confidential; got == nil || got.Profile != confidential.ProfileOpen || len(got.SealedEnv) != 0 {
		t.Fatalf("sent %+v", got)
	}
}

// TestGetOrCreateConfidentialEnvRefusals: every way a confidential env
// cannot be sealed here is refused before the create is sent, and no
// refusal names the value. The server side refuses before it even asks
// for the key: the env has reached a server in the clear.
func TestGetOrCreateConfidentialEnvRefusals(t *testing.T) {
	key, other := agenttoolstest.NewEnvKey(t), agenttoolstest.NewEnvKey(t)
	noEnvKey := key.Info("team:a")
	noEnvKey.EnvKey = nil
	env := map[string]string{"API_TOKEN": envCanary}
	for _, tc := range []struct {
		name       string
		envKey     []byte
		serverSide bool
		info       *models.ConfidentialInfo
		spec       CreateSpec
		code       string
		want       string
		// asked: whether GET /v1/confidential was called.
		asked bool
		hint  string // in the refusal's hint
	}{
		{name: "server side", envKey: key.PublicKey, serverSide: true, info: key.Info("team:a"),
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{}, Identity: awsIdentity()}, code: CodeConfidentialRefused, want: "this MCP endpoint runs on a server"},
		{name: "no env key", info: key.Info("team:a"),
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{}}, code: CodeInvalidArgument, want: "no env key is set"},
		{name: "unknown profile", envKey: key.PublicKey, info: key.Info("team:a"),
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{Profile: "secret"}, Identity: awsIdentity()}, code: CodeInvalidArgument, want: `"secret"`},
		{name: "open profile", envKey: key.PublicKey, info: key.Info("team:a"),
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{Profile: "open"}, Identity: awsIdentity()}, code: CodeInvalidArgument, want: "needs the \"sealed\" profile"},
		{name: "image by tag", envKey: key.PublicKey, info: key.Info("team:a"),
			spec: CreateSpec{Image: "python:3.12", Env: env, Confidential: &Confidential{}, Identity: awsIdentity()}, code: CodeInvalidArgument, want: "named by its digest"},
		{name: "not a key", envKey: []byte("not a key"), info: key.Info("team:a"),
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{}, Identity: awsIdentity()}, code: CodeInvalidArgument, want: "the env key"},
		{name: "server names another key", envKey: key.PublicKey, info: other.Info("team:a"), asked: true,
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{}, Identity: awsIdentity()}, code: CodeInvalidArgument, want: "is not the key passed"},
		{name: "old server", envKey: key.PublicKey, asked: true,
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{}, Identity: awsIdentity()}, code: CodeServerUnsupported, want: "does not support confidential"},
		{name: "no node opens env", envKey: key.PublicKey, info: noEnvKey, asked: true,
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{}, Identity: awsIdentity()}, code: CodeConfidentialUnavailable, want: "no node opens a sealed env"},
		{name: "env names reserved", envKey: key.PublicKey, info: key.Info("team:a"),
			spec: CreateSpec{Image: digestImage, Env: map[string]string{"SB_TOKEN": envCanary}, Confidential: &Confidential{}, Identity: awsIdentity()}, code: CodeInvalidArgument, want: "AerolVM's own"},
		{name: "no AWS role", envKey: key.PublicKey, info: key.Info("team:a"),
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{}}, code: CodeConfidentialRefused, want: "needs identity with aws_role_arn", hint: "--aws-role-arn"},
		{name: "a role tag and no AWS role", envKey: key.PublicKey, info: key.Info("team:a"),
			spec: CreateSpec{Image: digestImage, Env: env, Confidential: &Confidential{}, Identity: &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag}},
			code: CodeConfidentialRefused, want: "needs identity with aws_role_arn", hint: AWSRoleARNVar},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools, fake, _ := newConfidentialTools(t, key, tc.envKey)
			fake.Observe(func(s *agenttoolstest.Server) { s.Confidential = tc.info })
			if tc.serverSide {
				tools = tools.ServerSide()
			}
			tc.spec.Name = "vault"
			_, err := tools.GetOrCreate(context.Background(), tc.spec)
			if !IsCode(err, tc.code) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v (code %s), want %s naming %q", err, Classify(err).Code, tc.code, tc.want)
			}
			e := Classify(err)
			if !strings.Contains(e.Hint, tc.hint) {
				t.Fatalf("hint %q, want it to name %q", e.Hint, tc.hint)
			}
			assertNoCanary(t, fake, e.Message, e.Hint)
			if n := createPosts(fake); n != 0 {
				t.Fatalf("a refused confidential env still posted %d creates", n)
			}
			if asked := len(requestsMatching(fake, "GET /v1/confidential")) > 0; asked != tc.asked {
				t.Fatalf("asked the server for its env key = %v, want %v", asked, tc.asked)
			}
		})
	}
}

// TestServerSideDropsEnvKey: the server-side copy holds no key and is
// marked, and the original is unchanged.
func TestServerSideDropsEnvKey(t *testing.T) {
	key := agenttoolstest.NewEnvKey(t)
	tools, _, _ := newConfidentialTools(t, key, key.PublicKey)
	remote := tools.ServerSide()
	if !remote.serverSide || remote.envKey != nil || remote.Client() != tools.Client() {
		t.Fatalf("server side copy = %+v", remote)
	}
	if tools.serverSide || len(tools.envKey) == 0 {
		t.Fatal("ServerSide changed the original")
	}
}

// TestGetOrCreateConfidentialExisting: a name that already exists is
// reused only when it is what the confidential create asked for. An
// ordinary sandbox, another profile, another AWS role (none included), or
// no sealed env for an env ask is a conflict, so the caller never takes
// it for a confidential one. Another role tag with the same AWS role is
// reused with a warning: the guest does not measure the tag. No message
// or warning names a role.
func TestGetOrCreateConfidentialExisting(t *testing.T) {
	const otherRole = "arn:aws:iam::000000000000:role/test-other"
	sealedWithEnv := &models.SandboxConfidential{Profile: confidential.ProfileSealed, SealedEnv: true, EnvDigest: "sha256:" + strings.Repeat("a", 64)}
	for _, tc := range []struct {
		name     string
		existing *models.SandboxConfidential
		// existingRole and role: the existing sandbox's AWS role and the
		// one the create asks for; "" is none. existingTag is the existing
		// sandbox's role tag; "" is agenttoolstest.RoleTag.
		existingRole, role, existingTag string
		spec                            Confidential
		env                             bool
		want                            string // in the conflict; "" reuses
		warn                            string // in a warning; "" is no identity warning
	}{
		{name: "ordinary", want: "is not confidential"},
		{name: "other profile", existing: &models.SandboxConfidential{Profile: confidential.ProfileOpen}, spec: Confidential{Profile: "sealed"},
			want: `runs the "open" profile, not "sealed"`},
		{name: "no sealed env", existing: &models.SandboxConfidential{Profile: confidential.ProfileSealed}, existingRole: agenttoolstest.RoleARN,
			role: agenttoolstest.RoleARN, env: true, want: "has no sealed env"},
		{name: "same", existing: sealedWithEnv, existingRole: agenttoolstest.RoleARN, role: agenttoolstest.RoleARN, spec: Confidential{Profile: "sealed"}, env: true},
		{name: "any profile", existing: &models.SandboxConfidential{Profile: confidential.ProfileOpen}},
		{name: "another role", existing: sealedWithEnv, existingRole: otherRole, role: agenttoolstest.RoleARN, env: true, want: "runs as another AWS role"},
		{name: "no role on it", existing: sealedWithEnv, role: agenttoolstest.RoleARN, env: true, want: "runs as another AWS role"},
		{name: "a role on it, none asked", existing: sealedWithEnv, existingRole: agenttoolstest.RoleARN, want: "runs as another AWS role"},
		{name: "same role, another tag", existing: sealedWithEnv, existingRole: agenttoolstest.RoleARN, role: agenttoolstest.RoleARN,
			existingTag: "other-tag", env: true, warn: "another cloud identity than requested"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := agenttoolstest.NewEnvKey(t)
			tools, fake, warnings := newConfidentialTools(t, key, key.PublicKey)
			existing := models.Sandbox{ID: "sb-00000000000000aa", Name: "vault", Image: digestImage, Confidential: tc.existing}
			if tc.existingRole != "" {
				tag := cmp.Or(tc.existingTag, agenttoolstest.RoleTag)
				existing.Identity = &models.SandboxIdentity{RoleTag: tag, AWSRoleARN: tc.existingRole}
			}
			fake.AddSandbox(existing)
			spec := CreateSpec{Name: "vault", Image: digestImage, Confidential: &tc.spec}
			if tc.role != "" {
				spec.Identity = &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: tc.role}
			}
			if tc.env {
				spec.Env = map[string]string{"API_TOKEN": envCanary}
			}
			res, err := tools.GetOrCreate(context.Background(), spec)
			switch {
			case tc.want == "" && (err != nil || res.Created || res.Sandbox.ID != "sb-00000000000000aa"):
				t.Fatalf("reuse = %+v %v", res, err)
			case tc.want != "" && (!IsCode(err, CodeConflict) || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err = %v, want a conflict naming %q", err, tc.want)
			case err != nil && strings.Contains(err.Error(), "arn:"):
				t.Fatalf("the conflict names a role: %v", err)
			}
			warned := strings.Join(*warnings, "\n")
			if got := strings.Contains(warned, "another cloud identity"); got != (tc.warn != "") || !strings.Contains(warned, tc.warn) || strings.Contains(warned, "arn:") {
				t.Fatalf("warnings %q, want an identity warning naming %q (and no role)", warned, tc.warn)
			}
			if n := createPosts(fake); n != 0 {
				t.Fatalf("posted %d creates for an existing name", n)
			}
		})
	}
	// Without the field an existing sandbox is reused as before, whatever
	// it is.
	tools, fake, _ := newTestTools(t, SourceCLI)
	fake.AddSandbox(models.Sandbox{ID: "sb-00000000000000bb", Name: "plain"})
	if res, err := tools.GetOrCreate(context.Background(), CreateSpec{Name: "plain"}); err != nil || res.Created {
		t.Fatalf("plain reuse = %+v %v", res, err)
	}
}

func createPosts(fake *agenttoolstest.Server) (n int) {
	fake.Observe(func(s *agenttoolstest.Server) { n = s.CreatePosts })
	return n
}

func lastCreate(fake *agenttoolstest.Server) (req models.CreateSandboxRequest) {
	fake.Observe(func(s *agenttoolstest.Server) { req = s.LastCreate })
	return req
}

// TestGetOrCreateSealedEnvLooksUpFirst: a confidential create with env
// looks its name up before it asks the server for the env key. A re-run
// for a sandbox that exists returns it even when sealing would now fail
// (the env key rotated, no node opens a sealed env for now, an old
// server), and says the env was not applied. Only a miss seals.
func TestGetOrCreateSealedEnvLooksUpFirst(t *testing.T) {
	key, rotated := agenttoolstest.NewEnvKey(t), agenttoolstest.NewEnvKey(t)
	noEnvKey := key.Info("team:a")
	noEnvKey.EnvKey = nil
	env := map[string]string{"API_TOKEN": envCanary}
	for _, tc := range []struct {
		name   string
		info   *models.ConfidentialInfo
		exists bool
		// noLookup: the server ignores ?name=, so no lookup can be trusted.
		noLookup bool
		code     string // the miss's error code; "" seals and creates
	}{
		{name: "hit, key rotated", info: rotated.Info("team:a"), exists: true},
		{name: "hit, no node opens a sealed env", info: noEnvKey, exists: true},
		{name: "hit, old server", exists: true},
		{name: "miss, key rotated", info: rotated.Info("team:a"), code: CodeInvalidArgument},
		{name: "miss, no node opens a sealed env", info: noEnvKey, code: CodeConfidentialUnavailable},
		{name: "miss, same key", info: key.Info("team:a")},
		{name: "no trustworthy lookup", info: key.Info("team:a"), noLookup: true, code: CodeServerUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools, fake, _ := newConfidentialTools(t, key, key.PublicKey)
			fake.Observe(func(s *agenttoolstest.Server) { s.Confidential = tc.info })
			if tc.noLookup {
				fake.AddSandbox(models.Sandbox{Name: "a"})
				fake.AddSandbox(models.Sandbox{Name: "b"})
				fake.Observe(func(s *agenttoolstest.Server) { s.IgnoreNameFilter = true })
			}
			if tc.exists {
				fake.AddSandbox(models.Sandbox{ID: "sb-00000000000000aa", Name: "vault", Image: digestImage, Runtime: models.RuntimeFirecrackerNitro,
					Confidential: &models.SandboxConfidential{Profile: confidential.ProfileSealed, SealedEnv: true, EnvDigest: "sha256:" + strings.Repeat("a", 64)},
					Identity:     &models.SandboxIdentity{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: agenttoolstest.RoleARN}})
			}
			res, err := tools.GetOrCreate(context.Background(), CreateSpec{Name: "vault", Image: digestImage, Env: env, Confidential: &Confidential{}, Identity: awsIdentity()})
			asked := len(requestsMatching(fake, "GET /v1/confidential")) > 0
			switch {
			case tc.exists:
				if err != nil || res.Created || res.Sandbox.ID != "sb-00000000000000aa" || !res.SealedEnvNotApplied || asked || createPosts(fake) != 0 {
					t.Fatalf("re-run = %+v %v (asked for the key %v, posts %d), want the sandbox back, env not applied, nothing sealed", res, err, asked, createPosts(fake))
				}
			case tc.code != "":
				if !IsCode(err, tc.code) || createPosts(fake) != 0 || (tc.noLookup && asked) {
					t.Fatalf("miss = %v, posts %d, want %s and no create", err, createPosts(fake), tc.code)
				}
			default:
				if err != nil || !res.Created || res.SealedEnvNotApplied || !asked {
					t.Fatalf("miss = %+v %v, want a sealed create", res, err)
				}
				if _, opened, err := key.Open(lastCreate(fake).Confidential.SealedEnv); err != nil || !maps.Equal(opened, env) {
					t.Fatalf("the guest opened %d names: %v", len(opened), err)
				}
			}
			if err != nil {
				assertNoCanary(t, fake, Classify(err).Message)
			}
		})
	}
}

// TestGetOrCreateSealedEnvLosesARace: a sandbox of the name that appears
// after the lookups and before the POST (another caller won) makes the
// POST a 409; the SDK reads the winner, which comes back through the same
// checks, with the env not applied.
func TestGetOrCreateSealedEnvLosesARace(t *testing.T) {
	key := agenttoolstest.NewEnvKey(t)
	tools, fake, _ := newConfidentialTools(t, key, key.PublicKey)
	gate := make(chan struct{})
	fake.Observe(func(s *agenttoolstest.Server) { s.CreateGate = gate })
	type result struct {
		res CreateResult
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := tools.GetOrCreate(context.Background(), CreateSpec{Name: "vault", Image: digestImage,
			Env: map[string]string{"API_TOKEN": envCanary}, Confidential: &Confidential{}, Identity: awsIdentity()})
		done <- result{res, err}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for createPosts(fake) == 0 {
		if time.Now().After(deadline) {
			close(gate)
			t.Fatal("the create never reached the server")
		}
		time.Sleep(time.Millisecond)
	}
	winner := fake.AddSandbox(models.Sandbox{Name: "vault", Image: digestImage, Runtime: models.RuntimeFirecrackerNitro,
		Confidential: &models.SandboxConfidential{Profile: confidential.ProfileSealed, SealedEnv: true, EnvDigest: "sha256:" + strings.Repeat("b", 64)},
		Identity:     &models.SandboxIdentity{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: agenttoolstest.RoleARN}})
	close(gate)
	got := <-done
	if got.err != nil || got.res.Created || got.res.Sandbox.ID != winner.ID || !got.res.SealedEnvNotApplied {
		t.Fatalf("lost race = %+v %v, want the winner, env not applied", got.res, got.err)
	}
	if n := createPosts(fake); n != 1 {
		t.Fatalf("posts = %d, want the one that lost", n)
	}
}

// TestNewIgnoresEnvKeyFileVar: only a front end sets the env key, from
// the user's settings (Config.EnvKey). New never falls back to
// AEROLVM_ENV_KEY_FILE, as it does for APIURL and Token: sandboxd builds
// Tools for its remote endpoint, and its environment is not the user's.
func TestNewIgnoresEnvKeyFileVar(t *testing.T) {
	key := agenttoolstest.NewEnvKey(t)
	path := filepath.Join(t.TempDir(), "env-key.der")
	if err := os.WriteFile(path, key.PublicKey, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvKeyFileVar, path)
	tools, fake, _ := newConfidentialTools(t, key, nil)
	_, err := tools.GetOrCreate(context.Background(), CreateSpec{Name: "vault", Image: digestImage,
		Env: map[string]string{"API_TOKEN": envCanary}, Confidential: &Confidential{}})
	if !IsCode(err, CodeInvalidArgument) || !strings.Contains(err.Error(), "no env key is set") || len(tools.envKey) != 0 {
		t.Fatalf("err = %v, key %d bytes; want no env key, whatever %s names", err, len(tools.envKey), EnvKeyFileVar)
	}
	if n := createPosts(fake); n != 0 {
		t.Fatalf("posted %d creates", n)
	}
}

// TestStopTimersAllowed: a front end leaves its default idle stop out of a
// create exactly where the node rule (models.RefuseConfidentialCreate)
// refuses a stop timer on every kind of node that takes the create's
// identity. If that rule changes (a node without KMS learns to stop), this
// test says so.
func TestStopTimersAllowed(t *testing.T) {
	stop := &models.Lifecycle{StopIfIdleFor: 30 * time.Minute, DestroyIfIdleFor: 24 * time.Hour}
	for _, tc := range []struct {
		name string
		spec CreateSpec
		want bool
	}{
		{"ordinary", CreateSpec{}, true},
		{"ordinary with a role", CreateSpec{Identity: awsIdentity()}, true},
		{"confidential, no identity", CreateSpec{Confidential: &Confidential{}}, false},
		{"confidential, a role tag only", CreateSpec{Confidential: &Confidential{}, Identity: &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag}}, false},
		{"confidential, a blank role", CreateSpec{Confidential: &Confidential{}, Identity: &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: " "}}, false},
		{"confidential, an AWS role", CreateSpec{Confidential: &Confidential{}, Identity: awsIdentity()}, true},
	} {
		if got := tc.spec.StopTimersAllowed(); got != tc.want {
			t.Errorf("%s: StopTimersAllowed = %v, want %v", tc.name, got, tc.want)
		}
		if tc.spec.Confidential == nil {
			continue
		}
		for _, kms := range []bool{true, false} {
			req := models.CreateSandboxRequest{Identity: tc.spec.Identity}
			if models.RefuseConfidentialCreate(&req, kms) != nil {
				continue // this kind of node takes no such create at all
			}
			req.Lifecycle = stop
			if takes := models.RefuseConfidentialCreate(&req, kms) == nil; takes != tc.want {
				t.Errorf("%s: a node (kms %v) takes the stop timer: %v, want %v", tc.name, kms, takes, tc.want)
			}
		}
	}
}

// TestGetOrCreateIdentity: an ordinary create sends the identity as given
// (the SDK's general option). Reusing a sandbox with another identity, or
// none, says so in a warning that names no role; the same one is quiet.
func TestGetOrCreateIdentity(t *testing.T) {
	ctx := context.Background()
	tools, fake, warnings := newTestTools(t, SourceCLI)
	res, err := tools.GetOrCreate(ctx, CreateSpec{Name: "worker", Image: "alpine", Identity: awsIdentity()})
	if err != nil || !res.Created || res.Sandbox.Identity == nil || res.Sandbox.Identity.AWSRoleARN != agenttoolstest.RoleARN {
		t.Fatalf("create = %+v %v", res, err)
	}
	if got := lastCreate(fake).Identity; got == nil || *got != *awsIdentity() {
		t.Fatalf("sent identity %+v", got)
	}
	if _, err := tools.GetOrCreate(ctx, CreateSpec{Name: "worker", Identity: awsIdentity()}); err != nil || len(*warnings) != 0 {
		t.Fatalf("same identity: %v, warnings %q", err, *warnings)
	}
	fake.AddSandbox(models.Sandbox{Name: "plain"})
	for _, tc := range []struct {
		name, sandbox string
		identity      *models.IdentityRequest
	}{
		{"another role", "worker", &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: "arn:aws:iam::000000000000:role/test-other"}},
		{"another role tag", "worker", &models.IdentityRequest{RoleTag: "other", AWSRoleARN: agenttoolstest.RoleARN}},
		{"none on it", "plain", awsIdentity()},
	} {
		*warnings = nil
		res, err := tools.GetOrCreate(ctx, CreateSpec{Name: tc.sandbox, Identity: tc.identity})
		if err != nil || res.Created || len(*warnings) != 1 || !strings.Contains((*warnings)[0], "another cloud identity") || strings.Contains((*warnings)[0], "arn:") {
			t.Fatalf("%s: %+v %v, warnings %q", tc.name, res, err, *warnings)
		}
	}
	if n := createPosts(fake); n != 1 {
		t.Fatalf("posts = %d, want 1", n)
	}
}

// TestGetOrCreateRoleRefusalHint: a confidential create with no env and no
// AWS role is sent, since only the node knows whether it has KMS. A KMS
// node's refusal then gets the hint that names the role settings, on this
// side and the server side alike. Other refusals of a create with no role
// (a node without KMS refusing a stop timer) and a refusal of a create
// with a role do not.
func TestGetOrCreateRoleRefusalHint(t *testing.T) {
	stop := &models.Lifecycle{StopIfIdleFor: time.Minute}
	for _, tc := range []struct {
		name       string
		kms        bool
		serverSide bool
		identity   *models.IdentityRequest
		lifecycle  *models.Lifecycle
		want       string // in the refusal
		hint       string // the refusal's hint
	}{
		{name: "KMS node, no role", kms: true, want: models.ConfidentialNeedsAWSRole, hint: roleHint},
		{name: "KMS node, a role tag only", kms: true, identity: &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag},
			want: models.ConfidentialNeedsAWSRole, hint: roleHint},
		{name: "KMS node, server side", kms: true, serverSide: true, want: models.ConfidentialNeedsAWSRole, hint: roleHint},
		{name: "no KMS, a stop timer", lifecycle: stop, want: "stop timers"},
		{name: "no KMS, a role", identity: awsIdentity(), want: "cloud identity needs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := agenttoolstest.NewEnvKey(t)
			tools, fake, _ := newConfidentialTools(t, key, nil)
			fake.Observe(func(s *agenttoolstest.Server) { s.ConfidentialKMS = tc.kms })
			if tc.serverSide {
				tools = tools.ServerSide()
			}
			_, err := tools.GetOrCreate(context.Background(), CreateSpec{Name: "box", Image: digestImage, Confidential: &Confidential{},
				Identity: tc.identity, Lifecycle: tc.lifecycle})
			e := Classify(err)
			if !IsCode(err, CodeConfidentialRefused) || !strings.Contains(e.Message, tc.want) || e.Hint != tc.hint {
				t.Fatalf("err = %v (hint %q), want confidential_refused naming %q with hint %q", err, e.Hint, tc.want, tc.hint)
			}
			if n := createPosts(fake); n != 1 {
				t.Fatalf("posted %d creates, want the one the node refused", n)
			}
		})
	}
}
