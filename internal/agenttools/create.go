package agenttools

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// CreateSpec is a get-or-create request. Zero fields take the server default.
type CreateSpec struct {
	// Name is the sandbox name. Empty generates "agent-<12 base32>" before
	// the first attempt, so every retry targets the same name.
	Name     string
	Image    string
	Runtime  string
	CPU      float64
	MemoryMB int
	Env      map[string]string
	Tags     map[string]string
	// Lifecycle sets idle stop/destroy timers. The MCP server passes its
	// defaults here (stop after 30m idle, destroy after 24h, eng review D7).
	Lifecycle    *models.Lifecycle
	BlockNetwork bool
	// AllowOut limits outbound traffic to these hosts, *.domain wildcards,
	// host:port pairs and CIDRs; everything else is refused
	// (plans/egress-domain-filtering.md P2-3).
	AllowOut []string
	// Confidential asks for a confidential sandbox (plans/security-gaps-
	// m1-m4.md §5, M3). Nil is an ordinary create. With it, Env is never
	// sent as plain env: it is sealed here to the env key (Config.EnvKey).
	Confidential *Confidential
}

// SealsEnv reports whether the create has env to seal: a confidential
// create with env.
func (s CreateSpec) SealsEnv() bool { return s.Confidential != nil && len(s.Env) > 0 }

// Confidential is a confidential create's settings.
type Confidential struct {
	// Profile is the guest profile the sandbox must run: "sealed" (the
	// host gets no exec or files), "open", or empty for the profile of
	// the node it lands on. A sealed env needs "sealed" or empty.
	Profile string
}

// ConfidentialProfiles are the profiles a confidential create can name.
var ConfidentialProfiles = []string{confidential.ProfileSealed, confidential.ProfileOpen}

// HostList is a repeatable egress-destination flag (CreateSpec.AllowOut) that
// also takes a comma list, so the flags a printed MCP client config carries
// parse back the same.
type HostList []string

func (l *HostList) String() string { return strings.Join(*l, ",") }

// Set appends each non-empty comma-separated entry.
func (l *HostList) Set(s string) error {
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*l = append(*l, part)
		}
	}
	return nil
}

// CreateResult reports which sandbox a get-or-create landed on.
type CreateResult struct {
	Sandbox *microvm.Sandbox
	// Created is true only when this call's POST created the sandbox. A
	// name that already existed, or a 409 that resolved to the same name,
	// reports false.
	Created bool
	// SealedEnvNotApplied is true when the create had env to seal
	// (CreateSpec.SealsEnv) and landed on a sandbox that already existed:
	// that sandbox keeps the env it was made with, and this env was not
	// sent. Front ends say so, so the caller does not think it took.
	SealedEnvNotApplied bool
}

// GetOrCreate returns the caller's sandbox called spec.Name, creating it if
// it doesn't exist. It is safe to retry and to run concurrently (§5.4):
//
//	create(name?)
//	  name := given ?: "agent-" + rand12                     (D5: before any attempt)
//	  reject reserved names (owner: prefix, sb-<16 hex>)     (D9, D12)
//	  GET ?name=name ── hit ──► {created:false}  (warn if the image or runtime differs)
//	        │ miss
//	  POST {name, tags + aerolvm.created_by}                  (C6)
//	        ├─ 201 ──────────────► {created:true}
//	        ├─ 409 ─► GET ?name= ─► the caller's sandbox   (names are unique per owner, D4)
//	        └─ lost reply ─► SDK retries the same POST ─► 201, or 409 as above
//
// A confidential create with env looks the name up first and seals only
// on a miss (prepareConfidential); a hit, here or after a 409, keeps the
// env it was made with (CreateResult.SealedEnvNotApplied).
//
// A plain create retried after a lost reply would make a duplicate; keying
// every create by name is what makes the retry land on the same row. A
// server that ignores ?name= fails with server_unsupported: without a
// trustworthy lookup the create can't be made idempotent.
func (t *Tools) GetOrCreate(ctx context.Context, spec CreateSpec) (CreateResult, error) {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		generated, err := t.newName()
		if err != nil {
			return CreateResult{}, Classify(err)
		}
		name = generated
	}
	if err := models.ValidateSandboxName(name); err != nil {
		return CreateResult{}, &Error{Code: CodeInvalidArgument, Message: err.Error(), cause: err}
	}

	opts := t.createOptions(name, spec)
	if err := t.prepareConfidential(&opts, spec); err != nil {
		return CreateResult{}, err
	}
	if spec.SealsEnv() {
		// Look the name up before sealing. Sealing asks the server for its
		// env key, and the answer can change (a key rotation, no node that
		// opens a sealed env for now). A re-run for a sandbox that exists
		// must still return it, so only a miss seals. The SDK's
		// GetOrCreate below looks again, which covers a create that lands
		// in between.
		existing, err := t.client.GetByName(ctx, name)
		switch {
		case err == nil:
			return t.reuse(existing, spec)
		case !errors.Is(err, microvm.ErrNotFound):
			return CreateResult{}, Classify(err)
		}
		if err := t.client.SealEnv(ctx, &opts, t.envKey, spec.Env); err != nil {
			return CreateResult{}, Classify(err)
		}
	}
	// The lookup, create and 409-then-lookup flow lives in the SDK
	// (Client.GetOrCreate, plan S4), so the CLI, MCP and SDK callers share
	// one implementation of the race handling. The SDK sends opts as they
	// are on each retry of the POST, so a sealed env is sealed once.
	sb, created, err := t.client.GetOrCreate(ctx, name, opts)
	if err != nil {
		return CreateResult{}, Classify(err)
	}
	if !created {
		return t.reuse(sb, spec)
	}
	return CreateResult{Sandbox: sb, Created: true}, nil
}

// reuse is GetOrCreate's answer for a name that already exists.
func (t *Tools) reuse(sb *microvm.Sandbox, spec CreateSpec) (CreateResult, error) {
	if err := CheckExistingConfidential(sb, spec); err != nil {
		return CreateResult{}, err
	}
	t.warnIfDifferent(sb, spec)
	return CreateResult{Sandbox: sb, SealedEnvNotApplied: spec.SealsEnv()}, nil
}

// EnvKeyFileVar names the file with the env key's public half when no
// --env-key-file flag does: the CLI's create and its local MCP server read
// it at start, never from a request (Config.EnvKey).
const EnvKeyFileVar = "AEROLVM_ENV_KEY_FILE"

// prepareConfidential fills in a confidential create's field and makes the
// refusals that need nothing from the server, before anything is sent.
// The env leaves this process only sealed (GetOrCreate seals it, after a
// name lookup misses), to the env key on the user's machine, or not at all.
//
//	confidential? ─no─► ordinary create (env as plain env)
//	   │ yes: profile known? ─no─► invalid_argument
//	   ├─ no env ─────────────────► create with the field
//	   ├─ ServerSide ─────────────► confidential_refused (use an SDK or the local CLI)
//	   ├─ no env key ─────────────► invalid_argument (set AEROLVM_ENV_KEY_FILE)
//	   └─ GetOrCreate: name exists? ─yes─► reuse (env not applied)
//	        └─ no: SealEnv (refuses a key the server does not name) ─► create with the box
func (t *Tools) prepareConfidential(opts *sdktypes.CreateSandboxOptions, spec CreateSpec) error {
	if spec.Confidential == nil {
		return nil
	}
	profile := strings.ToLower(strings.TrimSpace(spec.Confidential.Profile))
	if profile != "" && !slices.Contains(ConfidentialProfiles, profile) {
		return newError(CodeInvalidArgument, "confidential profile %q: want %s", spec.Confidential.Profile, strings.Join(ConfidentialProfiles, " or "))
	}
	opts.Confidential = &sdktypes.ConfidentialOptions{Profile: profile}
	if len(spec.Env) == 0 {
		return nil
	}
	switch {
	case t.serverSide:
		return &Error{
			Code:    CodeConfidentialRefused,
			Message: "a confidential sandbox takes env only sealed on your own machine, and this MCP endpoint runs on a server, so it refuses env for one",
			Hint:    "use an SDK, or the aerolvm CLI on your machine (aerolvm create --confidential --sealed-env, or a local aerolvm mcp), which seal env before it leaves; or create the sandbox here without env",
		}
	case len(t.envKey) == 0:
		return &Error{
			Code:    CodeInvalidArgument,
			Message: "a confidential sandbox's env is sealed on this machine to your env key, and no env key is set",
			Hint:    "set " + EnvKeyFileVar + " or --env-key-file to a file with the env key's public half (aws kms get-public-key --query PublicKey --output text); a tool call cannot set it",
		}
	}
	return nil
}

// CheckExistingConfidential refuses an existing sandbox that lacks what a
// confidential create asked for. A different image is only a warning, but
// handing back an ordinary sandbox for a confidential ask would let the
// caller trust it with secrets as if it were one. The env given now was
// not used either way: an existing sandbox keeps the env it was made with.
// GetOrCreate runs it; a front end that answers with an existing sandbox
// by itself (agentmcp at its create cap) must run it too.
func CheckExistingConfidential(sb *microvm.Sandbox, spec CreateSpec) error {
	if spec.Confidential == nil || sb == nil {
		return nil
	}
	got, profile := sb.Confidential, strings.ToLower(strings.TrimSpace(spec.Confidential.Profile))
	var why string
	switch {
	case got == nil:
		why = "is not confidential"
	case profile != "" && got.Profile != profile:
		why = fmt.Sprintf("runs the %q profile, not %q", got.Profile, profile)
	case len(spec.Env) > 0 && !got.SealedEnv:
		why = "has no sealed env"
	default:
		return nil
	}
	return &Error{
		Code:    CodeConflict,
		Message: fmt.Sprintf("sandbox %q already exists and %s", sb.Name, why),
		Hint:    "pick another name, or destroy that sandbox first",
	}
}

func (t *Tools) createOptions(name string, spec CreateSpec) sdktypes.CreateSandboxOptions {
	tags := make(map[string]string, len(spec.Tags)+1)
	for k, v := range spec.Tags {
		tags[k] = v
	}
	if _, set := tags[CreatedByTag]; !set {
		tags[CreatedByTag] = string(t.source)
	}
	env := spec.Env
	if spec.Confidential != nil {
		// Sealed or refused by prepareConfidential: never plain env.
		env = nil
	}
	return sdktypes.CreateSandboxOptions{
		Name:            name,
		Image:           strings.TrimSpace(spec.Image),
		Runtime:         strings.TrimSpace(spec.Runtime),
		CPU:             spec.CPU,
		MemoryMB:        spec.MemoryMB,
		Env:             env,
		Tags:            tags,
		Lifecycle:       spec.Lifecycle,
		NetworkBlockAll: spec.BlockNetwork,
		NetworkAllowOut: spec.AllowOut,
	}
}

func (t *Tools) warnIfDifferent(existing *microvm.Sandbox, spec CreateSpec) {
	if existing == nil {
		return
	}
	if image := strings.TrimSpace(spec.Image); image != "" && image != existing.Image {
		t.warn(fmt.Sprintf("sandbox %q already exists with image %s (requested %s); using the existing sandbox", existing.Name, existing.Image, image))
	}
	if rt := strings.TrimSpace(spec.Runtime); rt != "" && existing.Runtime != "" && rt != existing.Runtime {
		t.warn(fmt.Sprintf("sandbox %q already exists with runtime %s (requested %s); using the existing sandbox", existing.Name, existing.Runtime, rt))
	}
}

// autoName returns "agent-" plus 12 random lowercase base32 characters: 60
// bits, so two agents racing to auto-name never collide in practice.
func autoName() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate sandbox name: %w", err)
	}
	encoded := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf))
	return "agent-" + encoded[:12], nil
}

// DefaultMCPLifecycle is the cleanup policy for sandboxes the MCP server
// creates (eng review D7): stop after 30 minutes idle (files are kept), and
// destroy after 24 hours idle. The server-side timers are the cleanup
// guarantee; MCP hosts often SIGKILL their servers, so process exit is not.
func DefaultMCPLifecycle() *models.Lifecycle {
	return &models.Lifecycle{
		StopIfIdleFor:    30 * time.Minute,
		DestroyIfIdleFor: 24 * time.Hour,
	}
}
