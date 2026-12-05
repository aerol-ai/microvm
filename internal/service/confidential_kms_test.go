package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/attestbox"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// The two endpoints a guest of releaseKey (eu-west-1) reaches at boot.
var kmsHosts = []string{"sts.eu-west-1.amazonaws.com", "kms.eu-west-1.amazonaws.com"}

// releasingFC is a confidential Nitro node's driver whose guests get their
// disk key from KMS: at Create it does what the driver does, a nonce, an
// attestation on it, the release, and opens the sealed token.
type releasingFC struct {
	confidentialFC
	svc *Service
	f   *releaseFixture

	mu       sync.Mutex
	released []map[string]any // the claims of each token the guest got
	pending  []bool           // whether the create was expected when its guest asked
	agent    *fakeAgent
}

func (r *releasingFC) Create(ctx context.Context, req models.CreateSandboxRequest, id, tok string, binds []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	_, expected := r.svc.guestRelease.pending.Load(id)
	nonce, err := r.svc.GuestReleaseNonce(ctx, id)
	if err != nil {
		return nil, err
	}
	rel, err := r.svc.ReleaseGuestToken(ctx, id, nonce, r.f.doc(id, runtime.CreateOwner(ctx), nonce, nil))
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.released = append(r.released, r.f.tokenClaims(rel.Sealed))
	r.pending = append(r.pending, expected)
	r.mu.Unlock()
	return r.confidentialFC.Create(ctx, req, id, tok, binds)
}

// newKMSHarness is a confidential Nitro node with SB_CONFIDENTIAL_KMS_KEY_ARN:
// the Firecracker fake, the egress gateway, cloud identity on with the
// payments team's "deploy" tag allowed, and a deployment that releases to
// the fixture's guests.
func newKMSHarness(t *testing.T) (*Service, *releasingFC, *policyRuntime) {
	t.Helper()
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.cfg.IdentityIssuerURL = testIssuer
	f := newReleaseFixture(t)
	f.on(svc)
	if _, err := svc.PutIdentityRole(adminCtx(), "payments", "deploy", models.IdentityRoleRequest{MinRole: "runner"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.EnsureIdentityKeysReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	fc := &releasingFC{confidentialFC: confidentialFC{firewalledFC{rt}}, svc: svc, f: f}
	svc.SetFirecrackerRuntime(fc)
	fc.agent = &fakeAgent{f: f}
	svc.identity.confidentialCall = fc.agent.call
	svc.identity.deliver = func(context.Context, *models.Sandbox, string) error {
		fc.agent.mu.Lock()
		defer fc.agent.mu.Unlock()
		fc.agent.plaintext++
		return nil
	}
	return svc, fc, rt
}

// fakeAgent is a confidential guest's agent: its attested token routes,
// with the fixture's guest key and documents.
type fakeAgent struct {
	f *releaseFixture

	mu        sync.Mutex
	attests   int
	sandboxes []string // whose token each sealed delivery held
	errs      []error
	plaintext int // tokens pushed in the clear: must stay 0
	fail      error
}

func (a *fakeAgent) call(_ context.Context, sb *models.Sandbox, path string, body, out any) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return a.fail
	}
	in := body.(map[string]string)
	switch path {
	case identityAttestPath:
		a.attests++
		nonce, _ := base64.StdEncoding.DecodeString(in["nonce"])
		raw, _ := json.Marshal(map[string]string{"key_id": "k1",
			"document": base64.StdEncoding.EncodeToString(a.f.doc(sb.ID, sb.OwnerRef, nonce, nil))})
		return json.Unmarshal(raw, out)
	case identitySealedTokenPath:
		sealed, _ := base64.StdEncoding.DecodeString(in["sealed"])
		tok, err := attestbox.Open(a.f.key, sealed)
		if err != nil || in["key_id"] != "k1" {
			a.errs = append(a.errs, fmt.Errorf("sealed token %q: %v", in["key_id"], err))
			return err
		}
		parts := strings.Split(string(tok), ".")
		claims := map[string]any{}
		if len(parts) == 3 {
			b, _ := base64.RawURLEncoding.DecodeString(parts[1])
			_ = json.Unmarshal(b, &claims)
		}
		a.sandboxes = append(a.sandboxes, fmt.Sprint(claims["sandbox"]))
		return nil
	}
	return fmt.Errorf("no route %s", path)
}

func (a *fakeAgent) delivered() ([]string, int, []error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.sandboxes), a.plaintext, slices.Clone(a.errs)
}

func kmsCreateRequest(f *releaseFixture) models.CreateSandboxRequest {
	return models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: f.image,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: releaseRole}}
}

func paymentsCtx() context.Context {
	return controlplane.ContextWithAccess(context.Background(), paymentsToken())
}

// On a KMS node a confidential create takes its identity: the guest gets
// its token while it boots, sealed to its attested key, checked against
// the create in flight (the row does not exist yet). The identity gives
// the guest no env. The workload's token comes the same way, never in the
// clear: the first one after the create, and each refresh. Its policy
// keeps STS and KMS open (block-all becomes an allow list of just them),
// and a stop timer is taken.
func TestConfidentialKMSCreate(t *testing.T) {
	svc, fc, rt := newKMSHarness(t)
	req := kmsCreateRequest(fc.f)
	req.NetworkBlockAll = true
	req.Lifecycle = &models.Lifecycle{StopIfIdleFor: time.Minute}
	resp, err := svc.CreateSandbox(paymentsCtx(), req)
	if err != nil {
		t.Fatalf("a KMS confidential create: %v", err)
	}
	if len(fc.released) != 1 || fc.released[0]["sandbox"] != resp.ID || !fc.pending[0] {
		t.Fatalf("released %v (expected %v)", fc.released, fc.pending)
	}
	if _, ok := svc.guestRelease.pending.Load(resp.ID); ok {
		t.Fatal("the create's expectation outlived it")
	}
	if got := rt.lastCreateReq; got.Identity == nil || got.Identity.AWSRoleARN != releaseRole || len(got.Env) != 0 {
		t.Fatalf("the driver got identity %+v and env %v", got.Identity, got.Env)
	}
	// The guest boots behind the block-all (gateway mode): the driver lifts
	// it for STS and KMS only when the gateway has the sandbox
	// (TestConfidentialKMSCreateReachesSTSAndKMS).
	if got := rt.lastCreateReq; !got.NetworkBlockAll || len(got.NetworkAllowOut) != 0 || len(got.NetworkDenyOut) != 0 {
		t.Fatalf("the driver got block-all %v, allow %v, deny %v", got.NetworkBlockAll, got.NetworkAllowOut, got.NetworkDenyOut)
	}
	ctx := context.Background()
	row, err := svc.store.Get(ctx, resp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.NetworkBlockAll || !slices.Equal(row.NetworkAllowOut, kmsHosts) || len(row.Env) != 0 {
		t.Fatalf("row: block-all %v, allow %v, env %v", row.NetworkBlockAll, row.NetworkAllowOut, row.Env)
	}
	if row.Lifecycle.StopIfIdleFor != time.Minute {
		t.Fatalf("the stop timer was not kept: %+v", row.Lifecycle)
	}
	if _, err := svc.store.GetSandboxIdentity(ctx, resp.ID); err != nil {
		t.Fatalf("identity row: %v", err)
	}
	// The create's first token, sealed to the agent's attested key.
	waitAttested(t, svc, fc.agent, resp.ID, 1)
	idrow, _ := svc.store.GetSandboxIdentity(ctx, resp.ID)
	if idrow.TokenExpiresUnix <= fc.f.now.Unix() || idrow.TokenKeyID == "" {
		t.Fatalf("the row does not record the token: %+v", idrow)
	}
	// A refresh: a new attestation, a new release.
	if !svc.refreshOne(ctx, idrow) {
		t.Fatal("the refresh did not deliver")
	}
	waitAttested(t, svc, fc.agent, resp.ID, 2)
}

// waitAttested waits until the agent has n sealed tokens for id, all its
// own, and none came in the clear.
func waitAttested(t *testing.T, svc *Service, a *fakeAgent, id string, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got, plain, errs := a.delivered()
		_, busy := svc.identity.inflight.Load(id)
		if len(errs) > 0 || plain != 0 {
			t.Fatalf("agent errors %v, %d plaintext tokens", errs, plain)
		}
		if len(got) >= n && !busy {
			for _, sb := range got {
				if sb != id {
					t.Fatalf("a token for %s", sb)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d sealed tokens, want %d", len(got), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A refresh the agent or a server refuses delivers nothing and is
// recorded on the row; the next pass tries again.
func TestConfidentialKMSRefreshFails(t *testing.T) {
	svc, fc, _ := newKMSHarness(t)
	resp, err := svc.CreateSandbox(paymentsCtx(), kmsCreateRequest(fc.f))
	if err != nil {
		t.Fatal(err)
	}
	waitAttested(t, svc, fc.agent, resp.ID, 1)
	ctx := context.Background()
	idrow, _ := svc.store.GetSandboxIdentity(ctx, resp.ID)
	keyARN := svc.cfg.ConfidentialKMSKeyARN
	// Each case fails one step of the release, from a clean start, so
	// one case never fails for the reason of another.
	for _, tc := range []struct {
		name, want string
		edit       func()
	}{
		{"the agent is too old", "too old", func() { fc.agent.fail = errIdentityToolboxTooOld }},
		{"the agent answers junk", "not a document", func() {
			svc.identity.confidentialCall = func(_ context.Context, _ *models.Sandbox, _ string, _, out any) error {
				return json.Unmarshal([]byte(`{"document":"!!","key_id":""}`), out)
			}
		}},
		{"a server refuses the document", "attestation was refused", func() {
			// The agent attests on a nonce no server gave it.
			svc.identity.confidentialCall = func(ctx context.Context, sb *models.Sandbox, path string, _, out any) error {
				return fc.agent.call(ctx, sb, path, map[string]string{"nonce": base64.StdEncoding.EncodeToString([]byte("another nonce"))}, out)
			}
		}},
		{"the agent refuses the sealed token", "key is gone", func() {
			svc.identity.confidentialCall = func(ctx context.Context, sb *models.Sandbox, path string, body, out any) error {
				if path == identitySealedTokenPath {
					return errors.New("the agent's key is gone")
				}
				return fc.agent.call(ctx, sb, path, body, out)
			}
		}},
		{"no nonce", "a nonce", func() { svc.cfg.ConfidentialKMSKeyARN = "" }},
	} {
		fc.agent.fail = nil
		svc.identity.confidentialCall = fc.agent.call
		svc.cfg.ConfidentialKMSKeyARN = keyARN
		if err := svc.store.RecordIdentityTokenFailed(ctx, resp.ID, ""); err != nil {
			t.Fatal(err)
		}
		tc.edit()
		if svc.refreshOne(ctx, idrow) {
			t.Errorf("%s: the refresh delivered", tc.name)
		}
		if row, _ := svc.store.GetSandboxIdentity(ctx, resp.ID); !strings.Contains(row.LastError, tc.want) {
			t.Errorf("%s: recorded %q, want %q", tc.name, row.LastError, tc.want)
		}
	}
	if got, _, _ := fc.agent.delivered(); len(got) != 1 {
		t.Fatalf("a failed refresh delivered a token: %v", got)
	}
}

// What a KMS node still refuses at create, before the driver: no role to
// assume, an Azure identity, env, inspect and inject.
func TestConfidentialKMSCreateRefuses(t *testing.T) {
	inject := []models.EgressRule{{Host: "api.example.com", Inject: &models.EgressInject{Header: "Authorization", SecretRef: "env:API_KEY"}}}
	for _, tc := range []struct {
		name string
		edit func(*models.CreateSandboxRequest)
		want string
	}{
		{"no identity", func(r *models.CreateSandboxRequest) { r.Identity = nil }, "aws_role_arn"},
		{"Azure", func(r *models.CreateSandboxRequest) {
			r.Identity.AzureClientID = "11111111-2222-3333-4444-555555555555"
			r.Identity.AzureTenantID = "11111111-2222-3333-4444-666666666666"
		}, "AWS only"},
		{"env", func(r *models.CreateSandboxRequest) { r.Env = map[string]string{"K": confidentialCanary} }, "pass it as a sealed env"},
		{"inject", func(r *models.CreateSandboxRequest) {
			r.Env = map[string]string{"API_KEY": confidentialCanary}
			r.NetworkEgressRules = inject
		}, "credential injection"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, fc, rt := newKMSHarness(t)
			req := kmsCreateRequest(fc.f)
			tc.edit(&req)
			_, err := svc.CreateSandbox(paymentsCtx(), req)
			if !errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), confidentialCanary) {
				t.Fatalf("create = %v, want %q", err, tc.want)
			}
			if rt.createCalls != 0 || len(fc.released) != 0 {
				t.Fatal("a refused create reached the driver")
			}
		})
	}
}

// The create-time rules with KMS and without, side by side.
func TestRefuseConfidentialCreateWithKMS(t *testing.T) {
	aws := &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: releaseRole}
	stop := &models.Lifecycle{StopIfIdleFor: time.Minute, Serverless: true, RestartOnFailure: true}
	for _, tc := range []struct {
		name       string
		req        models.CreateSandboxRequest
		kms, plain string // "" is no refusal
	}{
		{"an AWS identity", models.CreateSandboxRequest{Identity: aws}, "", "cloud identity needs"},
		{"no identity", models.CreateSandboxRequest{}, "aws_role_arn", ""},
		{"an identity with no role", models.CreateSandboxRequest{Identity: &models.IdentityRequest{RoleTag: "deploy"}}, "aws_role_arn", "cloud identity needs"},
		{"stop, serverless, restart", models.CreateSandboxRequest{Identity: aws, Lifecycle: stop}, "", "stop timers"},
		{"env", models.CreateSandboxRequest{Identity: aws, Env: map[string]string{"K": "v"}}, "pass it as a sealed env", "cloud identity needs"},
	} {
		for kms, want := range map[bool]string{true: tc.kms, false: tc.plain} {
			req := tc.req
			err := refuseConfidentialCreate(&req, kms)
			if want == "" && err != nil || want != "" && (!errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s (kms %v): %v, want %q", tc.name, kms, err, want)
			}
		}
	}
}

// On a KMS node a confidential sandbox stops and starts, by every path
// that stops or starts any sandbox; only a pause is refused, since it
// promises the memory back.
func TestConfidentialKMSStopAndStart(t *testing.T) {
	svc, fc, rt := newKMSHarness(t)
	ctx := paymentsCtx()
	resp, err := svc.CreateSandbox(ctx, kmsCreateRequest(fc.f))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PauseSandbox(ctx, resp.ID); !errors.Is(err, errConfidentialPause) {
		t.Fatalf("pause = %v", err)
	}
	if _, err := svc.StopSandbox(ctx, resp.ID); err != nil || len(rt.stopRefs) != 1 {
		t.Fatalf("stop = %v (%d driver stops)", err, len(rt.stopRefs))
	}
	if _, err := svc.StartSandbox(ctx, resp.ID); err != nil || len(rt.startRefs) != 1 {
		t.Fatalf("start = %v (%d driver starts)", err, len(rt.startRefs))
	}
	if _, err := svc.StopSandbox(ctx, resp.ID); err != nil {
		t.Fatal(err)
	}
	if sb, err := svc.ResumeSandbox(ctx, resp.ID); err != nil || sb.Status != models.SandboxStatusStarted {
		t.Fatalf("resume = %v", err)
	}
	if _, err := svc.UpdateLifecycle(ctx, resp.ID, models.Lifecycle{StopIfIdleFor: time.Minute, Serverless: true}); err != nil {
		t.Fatalf("stop timers = %v", err)
	}
	// The sweep stops it when the server's idle timeout says so.
	svc.cfg.IdleTimeoutMinutes = 30
	row, _ := svc.store.Get(context.Background(), resp.ID)
	row.Lifecycle, row.LastActiveAt = models.Lifecycle{}, time.Now().Add(-time.Hour)
	if act, _ := svc.sweepDecision(row, time.Now(), svc.cfg.IdleTimeout(), time.Time{}); act != lifecycleStop {
		t.Fatalf("sweepDecision = %v, want a stop", act)
	}
	// A fleet suspend stops it like any other.
	stops := len(rt.stopRefs)
	if err := svc.StopByOwner(context.Background(), "team:payments"); err != nil {
		t.Fatal(err)
	}
	if st, suspended := statusOf(t, svc, resp.ID); st != models.SandboxStatusStopped || !suspended || len(rt.stopRefs) != stops+1 {
		t.Fatalf("after a fleet suspend: %s, suspended %v", st, suspended)
	}
}

// withConfidentialKMSEgress opens the two endpoints only where the policy
// would shut them, and only once.
func TestWithConfidentialKMSEgress(t *testing.T) {
	svc, _, _ := newKMSHarness(t)
	plus := func(list ...string) []string { return append(list, kmsHosts...) }
	for _, tc := range []struct {
		name      string
		req       models.CreateSandboxRequest
		blockAll  bool
		allow     []string
		deny      []string
		learnMode bool
	}{
		{name: "no policy"},
		{name: "learn mode", req: models.CreateSandboxRequest{NetworkEgressMode: models.NetworkEgressModeLearn}, learnMode: true},
		// A deny list lets the two out by default, but as names they pass
		// the gateway even when their addresses are in a denied range.
		{name: "a deny list alone", req: models.CreateSandboxRequest{NetworkDenyOut: []string{"10.0.0.0/8"}}, allow: kmsHosts, deny: []string{"10.0.0.0/8"}},
		{name: "the private-range default", req: models.CreateSandboxRequest{NetworkDenyOut: privateDefaultDeny, NetworkAllowOut: []string{"10.0.0.2/32"}},
			allow: plus("10.0.0.2/32"), deny: privateDefaultDeny},
		{name: "block-all", req: models.CreateSandboxRequest{NetworkBlockAll: true, NetworkDenyOut: []string{"10.0.0.0/8"}}, allow: kmsHosts},
		{name: "deny every IPv4 address", req: models.CreateSandboxRequest{NetworkDenyOut: []string{"0.0.0.0/0"}}, allow: kmsHosts, deny: []string{"0.0.0.0/0"}},
		{name: "deny every IPv6 address", req: models.CreateSandboxRequest{NetworkDenyOut: []string{" ::/0"}}, allow: kmsHosts, deny: []string{" ::/0"}},
		{name: "an allow list", req: models.CreateSandboxRequest{NetworkAllowOut: []string{"api.example.com"}}, allow: plus("api.example.com")},
		{name: "already open", req: models.CreateSandboxRequest{NetworkAllowOut: plus("api.example.com")}, allow: plus("api.example.com")},
		{name: "profiles", req: models.CreateSandboxRequest{EgressProfiles: []string{"pypi"}}, allow: kmsHosts},
	} {
		req := tc.req
		svc.withConfidentialKMSEgress(&req)
		if req.NetworkBlockAll != tc.blockAll || !slices.Equal(req.NetworkAllowOut, tc.allow) || !slices.Equal(req.NetworkDenyOut, tc.deny) ||
			(req.NetworkEgressMode == models.NetworkEgressModeLearn) != tc.learnMode {
			t.Errorf("%s: block-all %v, allow %v, deny %v", tc.name, req.NetworkBlockAll, req.NetworkAllowOut, req.NetworkDenyOut)
		}
	}
	// A key ARN the config would not take adds nothing.
	svc.cfg.ConfidentialKMSKeyARN = "alias/not-an-arn"
	req := models.CreateSandboxRequest{NetworkBlockAll: true}
	if svc.withConfidentialKMSEgress(&req); !req.NetworkBlockAll || len(req.NetworkAllowOut) != 0 {
		t.Fatalf("a bad key ARN changed the policy: %+v", req)
	}
}

// A live policy change on a KMS node keeps the two endpoints open, so the
// next start's guest still reaches them; clearing the policy needs nothing.
func TestConfidentialKMSPolicyUpdate(t *testing.T) {
	svc, fc, _ := newKMSHarness(t)
	ctx := paymentsCtx()
	resp, err := svc.CreateSandbox(ctx, kmsCreateRequest(fc.f))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		req      models.NetworkPolicyRequest
		blockAll bool
		allow    []string
	}{
		{"block-all", models.NetworkPolicyRequest{NetworkBlockAll: true}, false, kmsHosts},
		{"an allow list", models.NetworkPolicyRequest{NetworkAllowOut: []string{"api.example.com"}}, false, append([]string{"api.example.com"}, kmsHosts...)},
		{"nothing", models.NetworkPolicyRequest{}, false, nil},
	} {
		if _, err := svc.UpdateNetworkPolicy(ctx, resp.ID, tc.req); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		row, _ := svc.store.Get(context.Background(), resp.ID)
		if row.NetworkBlockAll != tc.blockAll || !slices.Equal(row.NetworkAllowOut, tc.allow) {
			t.Fatalf("%s: block-all %v, allow %v", tc.name, row.NetworkBlockAll, row.NetworkAllowOut)
		}
	}
}

// The identity's env is never added to a confidential create, on any
// confidential node; elsewhere it is, as before.
func TestPrepareCreateIdentityConfidentialEnv(t *testing.T) {
	svc, _, _ := newKMSHarness(t)
	req := models.CreateSandboxRequest{Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: releaseRole}}
	if err := svc.prepareCreateIdentity(paymentsCtx(), &req, "team:payments", models.RuntimeFirecrackerNitro); err != nil || len(req.Env) != 0 {
		t.Fatalf("confidential: %v, env %v", err, req.Env)
	}
	if err := svc.prepareCreateIdentity(paymentsCtx(), &req, "team:payments", models.RuntimeDocker); err != nil || req.Env["AWS_ROLE_ARN"] != releaseRole {
		t.Fatalf("docker: %v, env %v", err, req.Env)
	}
}
