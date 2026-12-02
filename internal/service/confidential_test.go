package service

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// confidentialFC is a firewalled Firecracker runtime on a Nitro node in
// confidential mode (runtime.ConfidentialReporter).
type confidentialFC struct{ firewalledFC }

func (confidentialFC) Confidential() bool { return true }

// confidentialCanary stands in for a secret: it must never reach the
// driver, an error or a row on a confidential node.
const confidentialCanary = "bank-canary-c0nf1d"

// A confidential node refuses, before any work, each create that would
// hand the guest a secret through the host in the clear: env, an inject
// rule, an inspect rule. The driver never runs, no row is written, and the
// error says why without naming the secret. The same create on a node that
// is not confidential is answered as before (env delivered; rules 501).
func TestConfidentialCreateRefusesPlaintextSecrets(t *testing.T) {
	inject := []models.EgressRule{{Host: "api.example.com", Inject: &models.EgressInject{Header: "Authorization", SecretRef: "env:API_KEY"}}}
	inspect := []models.EgressRule{{Host: "api.example.com", Inspect: true}}
	for _, tc := range []struct {
		name   string
		req    models.CreateSandboxRequest
		reason string
		// plain is what a node that is not confidential answers: nil
		// (created), or the sentinel it refuses with.
		plain error
	}{
		{"env", models.CreateSandboxRequest{Env: map[string]string{"BANK_SECRET": confidentialCanary}}, "env is not supported yet", nil},
		{"inject rule", models.CreateSandboxRequest{Env: map[string]string{"API_KEY": confidentialCanary}, NetworkEgressRules: inject}, "credential injection", models.ErrRuntimeNotImplemented},
		{"inspect rule", models.CreateSandboxRequest{NetworkEgressRules: inspect}, "TLS inspection", models.ErrRuntimeNotImplemented},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			req := tc.req
			req.Runtime, req.Image = models.RuntimeFirecracker, "docker://alpine"

			svc, _, rt := newPolicyHarness(t)
			svc.cfg.EnableFirecracker = true
			svc.admitter = nil
			svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
			_, err := svc.CreateSandbox(ctx, cloneCreate(req))
			if !errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("confidential create = %v, want the %q refusal", err, tc.reason)
			}
			if strings.Contains(err.Error(), confidentialCanary) {
				t.Fatalf("the refusal names the secret: %v", err)
			}
			if rt.createCalls != 0 {
				t.Fatalf("the driver ran %d times for a refused create", rt.createCalls)
			}
			if rows, err := svc.store.List(ctx); err != nil || len(rows) != 0 {
				t.Fatalf("a refused create left rows %v (%v)", rows, err)
			}

			// The same create where the node is not confidential.
			svc.SetFirecrackerRuntime(firewalledFC{rt})
			_, err = svc.CreateSandbox(ctx, cloneCreate(req))
			switch {
			case tc.plain == nil && err != nil:
				t.Fatalf("not confidential: %v", err)
			case tc.plain == nil && !maps.Equal(rt.lastCreateReq.Env, req.Env):
				t.Fatalf("not confidential: the driver got env %v, want %v", rt.lastCreateReq.Env, req.Env)
			case tc.plain != nil && (!errors.Is(err, tc.plain) || errors.Is(err, ErrConfidentialRefused)):
				t.Fatalf("not confidential: %v, want %v", err, tc.plain)
			}
		})
	}
}

// cloneCreate copies the maps a create may write to, so one request can be
// sent twice.
func cloneCreate(req models.CreateSandboxRequest) models.CreateSandboxRequest {
	req.Env = maps.Clone(req.Env)
	return req
}

// A confidential node still creates a sandbox that carries no secret, and
// a live policy change on it is refused for inspect and inject with the
// confidential reason, before the generic refusal of rules.
func TestConfidentialSandboxWithoutSecretsAndItsPolicy(t *testing.T) {
	ctx := context.Background()
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
	resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine",
		NetworkAllowOut: []string{"1.1.1.0/24"}})
	if err != nil {
		t.Fatalf("a confidential create without secrets: %v", err)
	}
	if rt.createCalls != 1 || len(rt.lastCreateReq.Env) != 0 {
		t.Fatalf("driver calls %d, env %v", rt.createCalls, rt.lastCreateReq.Env)
	}
	row, _ := svc.store.Get(ctx, resp.ID)
	row.Status = models.SandboxStatusStarted
	if err := svc.store.Upsert(ctx, row); err != nil {
		t.Fatal(err)
	}
	_, err = svc.UpdateNetworkPolicy(ctx, resp.ID, models.NetworkPolicyRequest{NetworkAllowOut: []string{"1.1.1.0/24"},
		NetworkEgressRules: []models.EgressRule{{Host: "1.1.1.1", Inspect: true}}})
	if !errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), "TLS inspection") {
		t.Fatalf("live inspect = %v, want the confidential refusal", err)
	}
	// A rule that decrypts nothing gets the runtime's own answer.
	_, err = svc.UpdateNetworkPolicy(ctx, resp.ID, models.NetworkPolicyRequest{NetworkAllowOut: []string{"1.1.1.0/24"},
		NetworkEgressRules: []models.EgressRule{{Host: "1.1.1.1"}}})
	if !errors.Is(err, models.ErrRuntimeNotImplemented) || errors.Is(err, ErrConfidentialRefused) {
		t.Fatalf("live plain rule = %v, want 501", err)
	}
	// Lists still change live.
	if _, err := svc.UpdateNetworkPolicy(ctx, resp.ID, models.NetworkPolicyRequest{NetworkAllowOut: []string{"8.8.8.0/24"}}); err != nil {
		t.Fatalf("live list change: %v", err)
	}
}

// refuseConfidentialCreate names the first path that would carry a secret,
// in a fixed order: identity, inject, inspect, env. Identity and inject come
// first because each brings env keys of its own.
func TestRefuseConfidentialCreateOrder(t *testing.T) {
	identity := &models.IdentityRequest{RoleTag: "reader"}
	inject := []models.EgressRule{{Host: "a.example", Inject: &models.EgressInject{Header: "X-Key", SecretRef: "env:K"}}}
	inspect := []models.EgressRule{{Host: "a.example", Inspect: true}}
	env := map[string]string{"K": confidentialCanary}
	for _, tc := range []struct {
		name string
		req  models.CreateSandboxRequest
		want string // "" is no refusal
	}{
		{"nothing secret", models.CreateSandboxRequest{NetworkEgressRules: []models.EgressRule{{Host: "a.example"}}}, ""},
		{"identity with its env", models.CreateSandboxRequest{Identity: identity, Env: env}, "cloud identity"},
		{"inject with its env", models.CreateSandboxRequest{Env: env, NetworkEgressRules: inject}, "credential injection"},
		{"inspect and env", models.CreateSandboxRequest{Env: env, NetworkEgressRules: inspect}, "TLS inspection"},
		{"env alone", models.CreateSandboxRequest{Env: env}, "env is not supported yet"},
	} {
		err := refuseConfidentialCreate(&tc.req)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v, want none", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), confidentialCanary) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// Only a registered driver that says so makes the node confidential.
func TestFirecrackerConfidential(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	if svc.firecrackerConfidential() {
		t.Fatal("no Firecracker driver, yet confidential")
	}
	svc.SetFirecrackerRuntime(firewalledFC{rt})
	if svc.firecrackerConfidential() {
		t.Fatal("a driver that is not confidential")
	}
	svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
	if !svc.firecrackerConfidential() {
		t.Fatal("a confidential driver")
	}
}

// Lifecycle options that stop or start a sandbox are refused for a
// confidential one; destroy timers are not.
func TestRefuseConfidentialLifecycle(t *testing.T) {
	for _, tc := range []struct {
		l    *models.Lifecycle
		want string
	}{
		{nil, ""},
		{&models.Lifecycle{DestroyIfIdleFor: time.Hour, DestroyAtAge: time.Hour}, ""},
		{&models.Lifecycle{StopIfIdleFor: time.Minute}, "stop timers"},
		{&models.Lifecycle{StopAtAge: time.Hour}, "stop timers"},
		{&models.Lifecycle{Serverless: true}, "serverless"},
		{&models.Lifecycle{RestartOnFailure: true}, "restart_on_failure"},
	} {
		err := refuseConfidentialCreate(&models.CreateSandboxRequest{Lifecycle: tc.l})
		if tc.want == "" && err != nil || tc.want != "" && (!errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%+v: %v, want %q", tc.l, err, tc.want)
		}
	}
}

// On a confidential node, Stop and Pause of a started sandbox and Start
// and Resume of a stopped one answer 409 and change nothing; a call that
// changes nothing is answered as before. The same calls on a node that is
// not confidential reach the driver.
func TestConfidentialSandboxRefusesStopAndStart(t *testing.T) {
	ctx := context.Background()
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
	resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"})
	if err != nil {
		t.Fatal(err)
	}
	setStatus := func(st models.SandboxStatus) {
		row, _ := svc.store.Get(ctx, resp.ID)
		row.Status = st
		if err := svc.store.Upsert(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	setStatus(models.SandboxStatusStarted)
	stops := len(rt.stopRefs)
	for name, call := range map[string]func() (*models.Sandbox, error){
		"stop":  func() (*models.Sandbox, error) { return svc.StopSandbox(ctx, resp.ID) },
		"pause": func() (*models.Sandbox, error) { return svc.PauseSandbox(ctx, resp.ID) },
	} {
		if _, err := call(); !errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), "delete it instead") {
			t.Errorf("%s of a started confidential sandbox = %v", name, err)
		}
	}
	if len(rt.stopRefs) != stops {
		t.Fatal("a refused stop reached the driver")
	}
	// Starting a started one changes nothing: answered as before.
	if _, err := svc.StartSandbox(ctx, resp.ID); errors.Is(err, ErrConfidentialRefused) {
		t.Fatalf("start of a started sandbox = %v", err)
	}
	if sb, err := svc.ResumeSandbox(ctx, resp.ID); err != nil || sb.Status != models.SandboxStatusStarted {
		t.Fatalf("resume of a started sandbox = %v", err)
	}
	// A stopped one (its VM ended) cannot start again.
	setStatus(models.SandboxStatusStopped)
	starts := len(rt.startRefs)
	for name, call := range map[string]func() (*models.Sandbox, error){
		"start":  func() (*models.Sandbox, error) { return svc.StartSandbox(ctx, resp.ID) },
		"resume": func() (*models.Sandbox, error) { return svc.ResumeSandbox(ctx, resp.ID) },
	} {
		if _, err := call(); !errors.Is(err, ErrConfidentialRefused) {
			t.Errorf("%s of a stopped confidential sandbox = %v", name, err)
		}
	}
	if len(rt.startRefs) != starts {
		t.Fatal("a refused start reached the driver")
	}
	// The same node, not confidential: the calls go through.
	svc.SetFirecrackerRuntime(firewalledFC{rt})
	if _, err := svc.StartSandbox(ctx, resp.ID); errors.Is(err, ErrConfidentialRefused) {
		t.Fatalf("start on a node that is not confidential = %v", err)
	}
	// A row that cannot be read is answered by the call itself.
	if _, err := svc.StopSandbox(ctx, "sb-missing"); errors.Is(err, ErrConfidentialRefused) || err == nil {
		t.Fatalf("stop of a missing sandbox = %v", err)
	}
}

// RefuseConfidentialCreate answers for a cluster create on this node as
// the local create does, and only for its confidential Firecracker.
func TestRefuseConfidentialCreateForACluster(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	env := map[string]string{"K": confidentialCanary}
	if err := svc.RefuseConfidentialCreate(models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Env: env}); err != nil {
		t.Fatalf("no Firecracker driver: %v", err)
	}
	svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
	for name, req := range map[string]models.CreateSandboxRequest{
		"firecracker":       {Runtime: models.RuntimeFirecracker, Env: env},
		"firecracker-nitro": {Runtime: models.RuntimeFirecrackerNitro, Env: env},
		"a template":        {TemplateID: "tpl", Env: env},
		"stop timers":       {Runtime: models.RuntimeFirecracker, Lifecycle: &models.Lifecycle{StopIfIdleFor: time.Minute}},
	} {
		if err := svc.RefuseConfidentialCreate(req); !errors.Is(err, ErrConfidentialRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := svc.RefuseConfidentialCreate(models.CreateSandboxRequest{Runtime: models.RuntimeDocker, Env: env}); err != nil {
		t.Errorf("docker on a confidential node: %v", err)
	}
	svc.cfg.Runtime = models.RuntimeFirecracker
	if err := svc.RefuseConfidentialCreate(models.CreateSandboxRequest{Env: env}); !errors.Is(err, ErrConfidentialRefused) {
		t.Errorf("the node's default runtime: %v", err)
	}
}
