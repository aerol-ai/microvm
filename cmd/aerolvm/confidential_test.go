package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/pkg/models"
)

// cliCanary stands in for a secret: it may reach the sealed box only.
const cliCanary = "bank-canary-cli"

const cliDigestImage = "registry.example.com/app@sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac"

// roleArgs give a create the AWS role a confidential sandbox needs on a
// node with KMS, the only kind that opens a sealed env.
var roleArgs = []string{"--role-tag", agenttoolstest.RoleTag, "--aws-role-arn", agenttoolstest.RoleARN}

// confidentialHarness is a harness whose fake runs sealed confidential
// nodes with KMS that open env sealed to the returned key, written to
// keyFile as the base64 text `aws kms get-public-key` prints.
func confidentialHarness(t *testing.T) (h *harness, key *agenttoolstest.EnvKey, keyFile string) {
	t.Helper()
	h = newHarness(t)
	key = agenttoolstest.NewEnvKey(t)
	h.fake.Observe(func(s *agenttoolstest.Server) { s.Confidential, s.ConfidentialKMS = key.Info("team:a"), true })
	keyFile = filepath.Join(t.TempDir(), "env-key.txt")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(key.PublicKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return h, key, keyFile
}

// sealedEnvOf opens the last create's box as the guest would.
func sealedEnvOf(t *testing.T, h *harness, key *agenttoolstest.EnvKey) (sent models.CreateSandboxRequest, env map[string]string) {
	t.Helper()
	h.fake.Observe(func(s *agenttoolstest.Server) { sent = s.LastCreate })
	if sent.Confidential == nil {
		t.Fatalf("the create had no confidential field: %+v", sent)
	}
	_, env, err := key.Open(sent.Confidential.SealedEnv)
	if err != nil {
		t.Fatalf("the guest cannot open the box: %v", err)
	}
	return sent, env
}

// TestCreateSealedEnv: end to end against a node with KMS, as a sealed
// env needs: --sealed-env K reads the value from this shell and K=V takes
// it as given; both reach only the box, sealed to the key from
// --env-key-file or AEROLVM_ENV_KEY_FILE, and the guest opens it. The
// create carries the AWS role from --role-tag and --aws-role-arn. Nothing
// printed holds a value.
func TestCreateSealedEnv(t *testing.T) {
	for _, tc := range []struct {
		name    string
		viaFlag bool
		json    bool
	}{
		{"flag", true, false},
		{"environment variable", false, false},
		{"json", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, key, keyFile := confidentialHarness(t)
			h.env["API_TOKEN"] = cliCanary
			args := []string{"create", "--name", "vault", "--image", cliDigestImage, "--confidential=sealed", "--sealed-env", "API_TOKEN", "--sealed-env", "REGION=eu-west-1"}
			args = append(args, roleArgs...)
			if tc.viaFlag {
				args = append(args, "--env-key-file", keyFile)
			} else {
				h.env[agenttools.EnvKeyFileVar] = keyFile
			}
			if tc.json {
				args = append(args, "--json")
			}
			if code := h.run(args...); code != exitOK {
				t.Fatalf("create = %d, stderr %q", code, h.stderr.String())
			}
			out := h.stdout.String() + h.stderr.String()
			if strings.Contains(out, cliCanary) {
				t.Fatalf("output holds the env value:\n%s", out)
			}
			sent, env := sealedEnvOf(t, h, key)
			if id := sent.Identity; id == nil || id.RoleTag != agenttoolstest.RoleTag || id.AWSRoleARN != agenttoolstest.RoleARN {
				t.Fatalf("sent identity %+v", id)
			}
			if len(sent.Env) != 0 || !maps.Equal(env, map[string]string{"API_TOKEN": cliCanary, "REGION": "eu-west-1"}) {
				t.Fatalf("plain env %d names; the box holds %d names", len(sent.Env), len(env))
			}
			raw, _ := json.Marshal(sent)
			if strings.Contains(string(raw), cliCanary) {
				t.Fatal("the create carried the env value in the clear")
			}
			if tc.json {
				var got map[string]any
				if err := json.Unmarshal([]byte(h.stdout.String()), &got); err != nil || got["created"] != true || got["confidential"] == nil || got["sealed_env_applied"] != true {
					t.Fatalf("json = %s (%v)", h.stdout.String(), err)
				}
				return
			}
			if !strings.Contains(h.stderr.String(), "created confidential sandbox vault (") || !strings.Contains(h.stderr.String(), "): profile sealed, sealed env") {
				t.Fatalf("stderr = %q", h.stderr.String())
			}
		})
	}
}

// TestCreateConfidentialWithoutEnv: bare --confidential asks for the
// node's profile and needs no key; a second create of the name reuses it.
// With no role it goes to a node without KMS.
func TestCreateConfidentialWithoutEnv(t *testing.T) {
	h, _, _ := confidentialHarness(t)
	h.fake.Observe(func(s *agenttoolstest.Server) { s.ConfidentialKMS = false })
	h.env[agenttools.EnvKeyFileVar] = filepath.Join(t.TempDir(), "missing")
	if code := h.run("create", "--name", "box", "--image", cliDigestImage, "--confidential"); code != exitOK {
		t.Fatalf("create = %d %q", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "created confidential sandbox box (") || !strings.HasSuffix(strings.TrimSpace(h.stderr.String()), "profile sealed") {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
	h.fake.Observe(func(s *agenttoolstest.Server) {
		if c := s.LastCreate.Confidential; c == nil || c.Profile != "" || len(c.SealedEnv) != 0 {
			t.Fatalf("sent %+v", c)
		}
	})
	if code := h.run("create", "--name", "box", "--image", cliDigestImage, "--confidential"); code != exitOK || !strings.Contains(h.stderr.String(), "using existing confidential sandbox box") {
		t.Fatalf("reuse = %d %q", code, h.stderr.String())
	}
}

// TestCreateConfidentialRefusals: flag mixes that would send a secret in
// the clear, or could not seal it, stop before any request; bad key files
// and a key the server does not name stop before the create. No message
// holds the value, even when the shell expanded it where a name belongs.
func TestCreateConfidentialRefusals(t *testing.T) {
	dir := t.TempDir()
	empty, big, junk := filepath.Join(dir, "empty"), filepath.Join(dir, "big"), filepath.Join(dir, "junk")
	for path, data := range map[string]string{empty: " \n", big: strings.Repeat("A", maxEnvKeyFile+1), junk: "not a key"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := []string{"create", "--name", "vault", "--image", cliDigestImage}
	for _, tc := range []struct {
		name string
		args []string
		// keyFile: use the harness's good key file.
		keyFile bool
		code    int
		want    string
	}{
		{"sealed env without confidential", []string{"--sealed-env", "API_TOKEN"}, true, exitUsage, "--sealed-env needs --confidential"},
		{"plain env with confidential", []string{"--confidential", "--env", "API_TOKEN=" + cliCanary}, true, exitUsage, "--env sends its values to the server in the clear"},
		{"no name", []string{"--confidential", "--sealed-env", "=" + cliCanary}, true, exitUsage, "--sealed-env #1 has no name"},
		{"value where a name belongs", []string{"--confidential", "--sealed-env", "A=1", "--sealed-env", cliCanary}, true, exitUsage, "--sealed-env #2 names a variable that is empty or not set"},
		{"no key", []string{"--confidential", "--sealed-env", "API_TOKEN"}, false, exitUsage, "needs your env key's public half"},
		{"profile after a space", []string{"--confidential", "sealed"}, true, exitUsage, "write --confidential=sealed"},
		{"value after a space", []string{"--confidential", "--sealed-env", "API_TOKEN", cliCanary}, true, exitUsage, "the first one that is not a flag; not shown"},
		{"unknown profile", []string{"--confidential=secret"}, true, exitUsage, "--confidential takes sealed or open"},
		{"a secret as the profile", []string{"--confidential=API_TOKEN=" + cliCanary}, true, exitUsage, "the value given is not shown"},
		{"K=V without its flag", []string{"--confidential", "API_TOKEN=" + cliCanary}, true, exitUsage, "the first one that is not a flag; not shown"},
		{"K=V without its flag, ordinary create", []string{"API_TOKEN=" + cliCanary}, true, exitUsage, "the first one that is not a flag; not shown"},
		{"missing key file", []string{"--confidential", "--sealed-env", "API_TOKEN", "--env-key-file", filepath.Join(dir, "nope")}, false, exitError, "--env-key-file: open"},
		{"empty key file", []string{"--confidential", "--sealed-env", "API_TOKEN", "--env-key-file", empty}, false, exitError, "is empty"},
		{"huge key file", []string{"--confidential", "--sealed-env", "API_TOKEN", "--env-key-file", big}, false, exitError, "too large to be a public key"},
		{"not a key", []string{"--confidential", "--sealed-env", "API_TOKEN", "--env-key-file", junk}, false, exitError, "the env key"},
		{"open profile", []string{"--confidential=open", "--sealed-env", "API_TOKEN"}, true, exitError, `needs the "sealed" profile`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, keyFile := confidentialHarness(t)
			h.env["API_TOKEN"] = cliCanary
			if tc.keyFile {
				h.env[agenttools.EnvKeyFileVar] = keyFile
			}
			code := h.run(append(append(append([]string{}, base...), roleArgs...), tc.args...)...)
			out := h.stdout.String() + h.stderr.String()
			if code != tc.code || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d, output %q; want %d naming %q", code, out, tc.code, tc.want)
			}
			if strings.Contains(out, cliCanary) {
				t.Fatalf("the refusal shows the env value: %q", out)
			}
			h.fake.Observe(func(s *agenttoolstest.Server) {
				if s.CreatePosts != 0 {
					t.Fatalf("a refused create posted %d creates", s.CreatePosts)
				}
			})
		})
	}

	// A key the server does not name: the SDK stops before the create.
	h, _, _ := confidentialHarness(t)
	other := agenttoolstest.NewEnvKey(t)
	otherFile := filepath.Join(dir, "other.der")
	if err := os.WriteFile(otherFile, other.PublicKey, 0o600); err != nil {
		t.Fatal(err)
	}
	h.env["API_TOKEN"] = cliCanary
	code := h.run(append(append(append([]string{}, base...), roleArgs...), "--confidential", "--sealed-env", "API_TOKEN", "--env-key-file", otherFile, "--json")...)
	var envelope struct {
		Error agenttools.Error `json:"error"`
	}
	if err := json.Unmarshal([]byte(h.stderr.String()), &envelope); err != nil || code != exitError ||
		envelope.Error.Code != agenttools.CodeInvalidArgument || !strings.Contains(envelope.Error.Message, "is not the key passed") {
		t.Fatalf("another key = %d %q (%v)", code, h.stderr.String(), err)
	}
	h.fake.Observe(func(s *agenttoolstest.Server) {
		if s.CreatePosts != 0 {
			t.Fatalf("posted %d creates with another key", s.CreatePosts)
		}
	})
}

// TestConfidentialFlagValues: the flag's text forms, and that --sealed-env
// prints names only, never values (flag defaults and errors call String).
func TestConfidentialFlagValues(t *testing.T) {
	for _, tc := range []struct {
		set, want string
		on        bool
	}{
		{"true", "true", true},
		{"false", "false", false},
		{" Sealed ", "sealed", true},
		{"open", "open", true},
	} {
		var f confidentialFlag
		if err := f.Set(tc.set); err != nil || f.String() != tc.want || f.on != tc.on || (f.spec() != nil) != tc.on || f.problem != "" {
			t.Fatalf("Set(%q) = %q on=%v (%v)", tc.set, f.String(), f.on, err)
		}
	}
	// A bad value is no error the flag package would quote: it is kept,
	// unnamed, for after the parse.
	for _, bad := range []string{"secret", "API_TOKEN=" + cliCanary, ""} {
		var f confidentialFlag
		if err := f.Set(bad); err != nil || !f.on || f.problem == "" || strings.Contains(f.problem, cliCanary) || strings.Contains(f.String(), cliCanary) {
			t.Fatalf("Set(bad) = %v, on=%v, problem %q", err, f.on, f.problem)
		}
	}
	s := &sealedEnv{getenv: func(string) string { return cliCanary }}
	for _, arg := range []string{"B=" + cliCanary, "A"} {
		if err := s.Set(arg); err != nil {
			t.Fatal(err)
		}
	}
	if got := s.String(); got != "A,B" || !maps.Equal(s.vars, map[string]string{"A": cliCanary, "B": cliCanary}) {
		t.Fatalf("String() = %q, vars %d", got, len(s.vars))
	}
	// After the first problem, later entries are not read.
	_ = s.Set("=x")
	_ = s.Set("C=1")
	if !strings.Contains(s.problem, "#3") || len(s.vars) != 2 || (&sealedEnv{}).orNil() != nil {
		t.Fatalf("problem %q, vars %d", s.problem, len(s.vars))
	}
}

// TestMCPSealsWithStartupKey: end to end against a node with KMS,
// `aerolvm mcp` reads the env key and the AWS role once at start, from
// its own settings (here the environment variables), and sandbox_create
// seals to that key and sends that role; the guest opens the box. A key
// file it cannot read stops it before it serves anything.
func TestMCPSealsWithStartupKey(t *testing.T) {
	h, key, keyFile := confidentialHarness(t)
	h.env[agenttools.EnvKeyFileVar] = keyFile
	h.env[agenttools.RoleTagVar], h.env[agenttools.AWSRoleARNVar] = agenttoolstest.RoleTag, agenttoolstest.RoleARN
	rpc, done := runMCPInProcess(t, h)
	rpc.send(mcpHandshake[0])
	rpc.waitFor(1)
	rpc.send(mcpHandshake[1])
	rpc.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"name":"vault","image":%q,"confidential":"sealed","env":{"API_TOKEN":%q}}}}`, cliDigestImage, cliCanary))
	res := rpc.waitFor(2)
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), cliCanary) || !strings.Contains(string(raw), `\"confidential\": \"sealed\"`) {
		t.Fatalf("sandbox_create = %s", raw)
	}
	_ = rpc.in.Close()
	if code := waitExit(t, done); code != exitOK {
		t.Fatalf("exit = %d %q", code, h.stderr.String())
	}
	if sent, env := sealedEnvOf(t, h, key); env["API_TOKEN"] != cliCanary || sent.Identity == nil || sent.Identity.AWSRoleARN != agenttoolstest.RoleARN {
		t.Fatalf("the box holds %d names; identity %+v", len(env), sent.Identity)
	}

	h = newHarness(t)
	if code := h.run("mcp", "--env-key-file", filepath.Join(t.TempDir(), "nope")); code != exitError || !strings.Contains(h.stderr.String(), "--env-key-file") {
		t.Fatalf("mcp with a missing key file = %d %q", code, h.stderr.String())
	}
	if code := h.run("mcp", "config", "claude-code", "--env-key-file", keyFile); code != exitOK || !strings.Contains(h.stdout.String(), "--env-key-file "+keyFile) {
		t.Fatalf("mcp config = %d %q", code, h.stdout.String())
	}
}

// TestCreateSealedEnvNotApplied: --sealed-env for a name that already
// exists goes nowhere (that sandbox keeps the env it was made with), and
// the CLI says so plainly in both output modes, not only by "using
// existing".
func TestCreateSealedEnvNotApplied(t *testing.T) {
	h, _, keyFile := confidentialHarness(t)
	h.env["API_TOKEN"] = cliCanary
	h.env[agenttools.EnvKeyFileVar] = keyFile
	args := []string{"create", "--name", "vault", "--image", cliDigestImage, "--confidential", "--sealed-env", "API_TOKEN"}
	args = append(args, roleArgs...)
	if code := h.run(args...); code != exitOK || strings.Contains(h.stderr.String(), "not applied") {
		t.Fatalf("first create = %d %q", code, h.stderr.String())
	}
	for _, asJSON := range []bool{false, true} {
		run := args
		if asJSON {
			run = append(append([]string{}, args...), "--json")
		}
		code := h.run(run...)
		out := h.stdout.String() + h.stderr.String()
		if code != exitOK || !strings.Contains(h.stderr.String(), "--sealed-env was not applied: sandbox vault already existed") || strings.Contains(out, cliCanary) {
			t.Fatalf("re-create (json %v) = %d %q", asJSON, code, out)
		}
		if asJSON {
			var got map[string]any
			if err := json.Unmarshal([]byte(h.stdout.String()), &got); err != nil || got["created"] != false || got["sealed_env_applied"] != false {
				t.Fatalf("json = %s (%v)", h.stdout.String(), err)
			}
		}
	}
	h.fake.Observe(func(s *agenttoolstest.Server) {
		if s.CreatePosts != 1 {
			t.Fatalf("posted %d creates, want 1", s.CreatePosts)
		}
	})
}

// TestMCPEnvKeyFileVarOnlyWarns: a bad AEROLVM_ENV_KEY_FILE does not stop
// `aerolvm mcp` (a shell can carry it into every agent host's config): it
// warns, without the file's contents, and runs without a key, so a
// confidential create with env is refused and every other tool works. A
// bad --env-key-file, which the user gave on purpose, stops it
// (TestMCPSealsWithStartupKey).
func TestMCPEnvKeyFileVarOnlyWarns(t *testing.T) {
	h, _, _ := confidentialHarness(t)
	notAKey := filepath.Join(t.TempDir(), "not-a-key")
	if err := os.WriteFile(notAKey, []byte(strings.Repeat(cliCanary, maxEnvKeyFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(t.TempDir(), "missing"), notAKey} {
		h.env[agenttools.EnvKeyFileVar] = path
		h.stderr.Reset()
		rpc, done := runMCPInProcess(t, h)
		rpc.send(mcpHandshake[0])
		rpc.waitFor(1)
		rpc.send(mcpHandshake[1])
		rpc.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"name":"vault","image":%q,"confidential":"sealed","env":{"API_TOKEN":%q}}}}`, cliDigestImage, cliCanary))
		raw, _ := json.Marshal(rpc.waitFor(2))
		if !strings.Contains(string(raw), "no env key is set") || strings.Contains(string(raw), cliCanary) {
			t.Fatalf("sandbox_create without a key = %s", raw)
		}
		_ = rpc.in.Close()
		if code := waitExit(t, done); code != exitOK {
			t.Fatalf("exit = %d %q", code, h.stderr.String())
		}
		if errOut := h.stderr.String(); !strings.Contains(errOut, "aerolvm mcp: warning: "+agenttools.EnvKeyFileVar) ||
			!strings.Contains(errOut, "running without an env key") || strings.Contains(errOut, cliCanary) {
			t.Fatalf("stderr = %q", errOut)
		}
	}
	h.fake.Observe(func(s *agenttoolstest.Server) {
		if s.CreatePosts != 0 {
			t.Fatalf("posted %d creates", s.CreatePosts)
		}
	})
}

// TestCreateRole: --role-tag and --aws-role-arn give any create a cloud
// identity, as the SDK's IdentityOptions do. An AWS role without its tag
// is a usage error; a sealed env without an AWS role is refused before any
// request, with the flags to pass; a confidential create without env and
// without a role reaches a KMS node, which refuses it.
func TestCreateRole(t *testing.T) {
	ordinary := []string{"create", "--name", "worker", "--image", "alpine"}
	sealed := []string{"create", "--name", "vault", "--image", cliDigestImage, "--confidential", "--sealed-env", "API_TOKEN"}
	for _, tc := range []struct {
		name  string
		args  []string
		code  int
		want  string                  // in the output
		sent  *models.IdentityRequest // the identity the create carried; nil for none
		posts int
	}{
		{name: "ordinary create with a role", args: append(append([]string{}, ordinary...), roleArgs...),
			sent: &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: agenttoolstest.RoleARN}, posts: 1},
		{name: "ordinary create with a role tag", args: append(append([]string{}, ordinary...), "--role-tag", " "+agenttoolstest.RoleTag+" "),
			sent: &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag}, posts: 1},
		{name: "ordinary create without", args: ordinary, posts: 1},
		{name: "an AWS role without its tag", args: append(append([]string{}, ordinary...), "--aws-role-arn", agenttoolstest.RoleARN),
			code: exitUsage, want: "--aws-role-arn needs --role-tag"},
		{name: "sealed env without a role", args: sealed, code: exitError, want: "hint: pass --role-tag and --aws-role-arn"},
		{name: "sealed env with a role tag only", args: append(append([]string{}, sealed...), "--role-tag", agenttoolstest.RoleTag),
			code: exitError, want: "needs identity with aws_role_arn"},
		{name: "confidential without env or role on a KMS node", args: []string{"create", "--name", "box", "--image", cliDigestImage, "--confidential"},
			code: exitError, want: "the create needs identity with aws_role_arn\nhint: pass --role-tag and --aws-role-arn", posts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, keyFile := confidentialHarness(t)
			h.env["API_TOKEN"] = cliCanary
			h.env[agenttools.EnvKeyFileVar] = keyFile
			code := h.run(tc.args...)
			out := h.stdout.String() + h.stderr.String()
			if code != tc.code || !strings.Contains(out, tc.want) || strings.Contains(out, cliCanary) {
				t.Fatalf("exit %d, output %q; want %d naming %q", code, out, tc.code, tc.want)
			}
			// The role is no secret, but it carries the account's ID: no
			// output names it, the usage error included.
			if strings.Contains(out, agenttoolstest.RoleARN) || strings.Contains(out, "arn:aws") {
				t.Fatalf("the output names the role: %q", out)
			}
			h.fake.Observe(func(s *agenttoolstest.Server) {
				if s.CreatePosts != tc.posts {
					t.Fatalf("posted %d creates, want %d", s.CreatePosts, tc.posts)
				}
				if got := s.LastCreate.Identity; tc.posts > 0 && ((got == nil) != (tc.sent == nil) || got != nil && *got != *tc.sent) {
					t.Fatalf("sent identity %+v, want %+v", got, tc.sent)
				}
			})
		})
	}
}

// TestMCPRoleSettings: `aerolvm mcp` takes the AWS role of its
// confidential creates from its flags, or else from both
// AEROLVM_ROLE_TAG and AEROLVM_AWS_ROLE_ARN. Flags win over the variables.
// Half a pair of variables only warns, naming no value, and the server
// runs with no role; half a pair of flags stops it. `mcp config` carries
// the flags.
func TestMCPRoleSettings(t *testing.T) {
	const otherRole = "arn:aws:iam::000000000000:role/test-other"
	flagRole := &models.IdentityRequest{RoleTag: agenttoolstest.RoleTag, AWSRoleARN: agenttoolstest.RoleARN}
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		want *models.IdentityRequest // the identity sandbox_create sent
		warn string                  // in stderr
	}{
		{name: "flags", args: roleArgs, want: flagRole},
		{name: "flags win", args: roleArgs, env: map[string]string{agenttools.RoleTagVar: "other", agenttools.AWSRoleARNVar: otherRole}, want: flagRole},
		{name: "variables", env: map[string]string{agenttools.RoleTagVar: " other ", agenttools.AWSRoleARNVar: otherRole},
			want: &models.IdentityRequest{RoleTag: "other", AWSRoleARN: otherRole}},
		{name: "half a pair of variables", env: map[string]string{agenttools.AWSRoleARNVar: otherRole},
			warn: "aerolvm mcp: warning: " + agenttools.RoleTagVar + " and " + agenttools.AWSRoleARNVar + " go together"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _ := confidentialHarness(t)
			maps.Copy(h.env, tc.env)
			rpc, done := runMCPInProcess(t, h, tc.args...)
			rpc.send(mcpHandshake[0])
			rpc.waitFor(1)
			rpc.send(mcpHandshake[1])
			rpc.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"name":"box","image":%q,"confidential":"sealed"}}}`, cliDigestImage))
			raw, _ := json.Marshal(rpc.waitFor(2))
			if tc.want == nil && !strings.Contains(string(raw), "aws_role_arn") {
				t.Fatalf("sandbox_create without a role on a KMS node = %s", raw)
			}
			_ = rpc.in.Close()
			if code := waitExit(t, done); code != exitOK {
				t.Fatalf("exit = %d %q", code, h.stderr.String())
			}
			if errOut := h.stderr.String(); !strings.Contains(errOut, tc.warn) || strings.Contains(errOut, otherRole) {
				t.Fatalf("stderr = %q, want %q and no role", errOut, tc.warn)
			}
			h.fake.Observe(func(s *agenttoolstest.Server) {
				if got := s.LastCreate.Identity; (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
					t.Fatalf("sent identity %+v, want %+v", got, tc.want)
				}
			})
		})
	}

	h := newHarness(t)
	if code := h.run("mcp", "--aws-role-arn", agenttoolstest.RoleARN); code != exitUsage || !strings.Contains(h.stderr.String(), "--aws-role-arn: needs role_tag too") {
		t.Fatalf("mcp with an AWS role alone = %d %q", code, h.stderr.String())
	}
	if code := h.run(append([]string{"mcp", "config", "claude-code"}, roleArgs...)...); code != exitOK || !strings.Contains(h.stdout.String(), "--role-tag "+agenttoolstest.RoleTag) || !strings.Contains(h.stdout.String(), "--aws-role-arn "+agenttoolstest.RoleARN) {
		t.Fatalf("mcp config = %d %q", code, h.stdout.String())
	}
}

// TestMCPStopIfIdleZero: `aerolvm mcp --stop-if-idle 0` turns the idle
// stop off (before, 0 meant the default); the destroy default stays.
func TestMCPStopIfIdleZero(t *testing.T) {
	h := newHarness(t)
	rpc, done := runMCPInProcess(t, h, "--stop-if-idle", "0")
	rpc.send(mcpHandshake[0])
	rpc.waitFor(1)
	rpc.send(mcpHandshake[1])
	rpc.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"name":"box","image":"alpine"}}}`)
	rpc.waitFor(2)
	_ = rpc.in.Close()
	if code := waitExit(t, done); code != exitOK {
		t.Fatalf("exit = %d %q", code, h.stderr.String())
	}
	h.fake.Observe(func(s *agenttoolstest.Server) {
		if lc := s.LastCreate.Lifecycle; lc == nil || lc.StopIfIdleFor != 0 || lc.DestroyIfIdleFor != 24*time.Hour {
			t.Fatalf("sent lifecycle %+v, want no idle stop and the 24h destroy", lc)
		}
	})
}
