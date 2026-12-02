package service

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"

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
