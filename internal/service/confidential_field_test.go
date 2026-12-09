package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fieldImage is an image named by its digest, as a create with the
// confidential field needs.
const fieldImage = "docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// newConfidentialFieldHarness is a node whose Firecracker guests are
// confidential with the given profile, or a plain Firecracker node when
// profile is "".
func newConfidentialFieldHarness(t *testing.T, profile string) (*Service, *policyRuntime) {
	t.Helper()
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	if profile == "" {
		svc.SetFirecrackerRuntime(firewalledFC{rt})
		return svc, rt
	}
	svc.cfg.FirecrackerNitroProfile = profile
	svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
	return svc, rt
}

// TestCheckConfidentialCreate: the node's own check of the field. It takes
// the field only where this node's guests are confidential with the profile
// asked for, and says what is missing otherwise. A create without the field
// is never touched.
func TestCheckConfidentialCreate(t *testing.T) {
	field := func(profile string) *models.ConfidentialRequest { return &models.ConfidentialRequest{Profile: profile} }
	for _, tc := range []struct {
		name     string
		node     string
		req      models.CreateSandboxRequest
		wantErr  error
		wantText string
	}{
		{name: "no field on a plain node", node: "", req: models.CreateSandboxRequest{Image: "alpine", Env: map[string]string{"A": "b"}}},
		{name: "no field on a confidential node", node: "sealed", req: models.CreateSandboxRequest{Image: "alpine"}},
		{name: "the node's profile", node: "sealed", req: models.CreateSandboxRequest{Image: fieldImage, Confidential: field("sealed")}},
		{name: "any profile", node: "open", req: models.CreateSandboxRequest{Image: fieldImage, Confidential: field("")}},
		{name: "another profile", node: "sealed", req: models.CreateSandboxRequest{Image: fieldImage, Confidential: field("open")},
			wantErr: models.ErrConfidentialUnavailable, wantText: `with the "open" profile`},
		{name: "a plain node", node: "", req: models.CreateSandboxRequest{Image: fieldImage, Confidential: field("sealed")},
			wantErr: models.ErrConfidentialUnavailable, wantText: "no node runs confidential sandboxes"},
		{name: "plain env", node: "sealed", req: models.CreateSandboxRequest{Image: fieldImage, Env: map[string]string{"K": confidentialCanary}, Confidential: field("")},
			wantErr: ErrConfidentialRefused, wantText: "the SDK seals"},
		{name: "a tagged image", node: "sealed", req: models.CreateSandboxRequest{Image: "alpine:3.20", Confidential: field("")},
			wantErr: models.ErrInvalidConfidential, wantText: "named by its digest"},
		{name: "another runtime", node: "sealed", req: models.CreateSandboxRequest{Image: fieldImage, Runtime: models.RuntimeDocker, Confidential: field("")},
			wantErr: models.ErrInvalidConfidential, wantText: `not "docker"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := newConfidentialFieldHarness(t, tc.node)
			req := tc.req
			runtimeBefore := req.Runtime
			err := svc.checkConfidentialCreate(&req, "")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.wantText) {
					t.Fatalf("err = %v, want %v containing %q", err, tc.wantErr, tc.wantText)
				}
				if strings.Contains(err.Error(), confidentialCanary) {
					t.Fatalf("the refusal names the secret: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			want := runtimeBefore
			if tc.req.Confidential != nil {
				want = models.RuntimeFirecrackerNitro
			}
			if req.Runtime != want {
				t.Fatalf("runtime = %q, want %q", req.Runtime, want)
			}
		})
	}
}

// TestCreateSandboxConfidentialField: a create with the field runs on a
// confidential node, as firecracker-nitro, and its row and response say so.
// Any Firecracker sandbox on that node records its profile too. On a plain
// node the field is refused before any work, and a plain sandbox records
// nothing.
func TestCreateSandboxConfidentialField(t *testing.T) {
	ctx := context.Background()

	t.Run("confidential node", func(t *testing.T) {
		svc, rt := newConfidentialFieldHarness(t, "sealed")
		resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: fieldImage, Confidential: &models.ConfidentialRequest{Profile: "Sealed"}})
		if err != nil {
			t.Fatalf("create with the field: %v", err)
		}
		if resp.Runtime != models.RuntimeFirecrackerNitro || resp.Confidential == nil || resp.Confidential.Profile != "sealed" {
			t.Fatalf("response runtime %q confidential %+v, want firecracker-nitro sealed", resp.Runtime, resp.Confidential)
		}
		if rt.createCalls != 1 {
			t.Fatalf("driver calls = %d, want 1", rt.createCalls)
		}
		row, err := svc.store.Get(ctx, resp.ID)
		if err != nil || row.Confidential == nil || row.Confidential.Profile != "sealed" {
			t.Fatalf("row confidential = %+v (%v), want sealed", row, err)
		}

		// Without the field, a Firecracker sandbox here is confidential
		// all the same, and its record says so.
		plain, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"})
		if err != nil {
			t.Fatalf("create without the field: %v", err)
		}
		if plain.Confidential == nil || plain.Confidential.Profile != "sealed" {
			t.Fatalf("a Firecracker sandbox on a confidential node records %+v, want sealed", plain.Confidential)
		}

		// A profile this node does not run is refused before the driver.
		_, err = svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: fieldImage, Confidential: &models.ConfidentialRequest{Profile: "open"}})
		if !errors.Is(err, models.ErrConfidentialUnavailable) {
			t.Fatalf("another profile = %v, want confidential_unavailable", err)
		}
		if rt.createCalls != 2 {
			t.Fatalf("driver calls = %d after a refused create, want 2", rt.createCalls)
		}
	})

	t.Run("plain node", func(t *testing.T) {
		svc, rt := newConfidentialFieldHarness(t, "")
		_, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: fieldImage, Confidential: &models.ConfidentialRequest{}})
		if !errors.Is(err, models.ErrConfidentialUnavailable) {
			t.Fatalf("the field on a plain node = %v, want confidential_unavailable", err)
		}
		if rt.createCalls != 0 {
			t.Fatalf("the driver ran %d times for a refused create", rt.createCalls)
		}
		if rows, err := svc.store.List(ctx); err != nil || len(rows) != 0 {
			t.Fatalf("a refused create left rows %v (%v)", rows, err)
		}
		resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"})
		if err != nil {
			t.Fatalf("a plain create: %v", err)
		}
		if resp.Confidential != nil {
			t.Fatalf("a plain sandbox records %+v", resp.Confidential)
		}
	})
}

// TestConfidentialInfoSingleNode: a single node answers from its own
// driver, and marks the firecracker-nitro row in GET /v1/runtimes.
func TestConfidentialInfoSingleNode(t *testing.T) {
	svc := &Service{cfg: config.Config{}}
	if got := svc.ConfidentialInfo(context.Background()); got.Available || len(got.Profiles) != 0 {
		t.Fatalf("no Firecracker driver: %+v", got)
	}
	rt := &policyRuntime{holdRuntime: &holdRuntime{recordingRuntime: &recordingRuntime{}}}
	svc.SetFirecrackerRuntime(firewalledFC{rt})
	if got := svc.ConfidentialInfo(context.Background()); got.Available {
		t.Fatalf("a plain Firecracker node: %+v", got)
	}
	assertNitroMarked(t, svc.ListRuntimes(false), false)

	svc.cfg.FirecrackerNitroProfile = "open"
	svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
	if got := svc.ConfidentialInfo(context.Background()); !got.Available || !slices.Equal(got.Profiles, []string{"open"}) {
		t.Fatalf("a confidential node: %+v, want open", got)
	}
	assertNitroMarked(t, svc.ListRuntimes(false), true)
}

// TestConfidentialInfoCluster: a cluster node answers from the members'
// heartbeats, as GET /v1/runtimes does. Only a member that reports a
// profile makes the field available (placement sends the field nowhere
// else); an older confidential member still marks the runtime row. No node
// name is in the answer.
func TestConfidentialInfoCluster(t *testing.T) {
	confidential := func(id, profile string) cluster.Member {
		m := offerMember(id, "worker", models.RuntimeFirecrackerNitro)
		m.Capacity.ConfidentialGuests, m.Capacity.ConfidentialProfile = true, profile
		return m
	}
	stale := confidential("stale", "open")
	stale.CapacityStale = true
	for _, tc := range []struct {
		name      string
		members   []cluster.Member
		want      []string
		wantRowOn bool
	}{
		{"no confidential member", []cluster.Member{offerMember("w1", "worker", models.RuntimeDocker)}, []string{}, false},
		{"an older confidential member", []cluster.Member{confidential("old", "")}, []string{}, true},
		{"two profiles", []cluster.Member{confidential("a", "sealed"), confidential("b", "open"), confidential("c", "sealed"), stale},
			[]string{"open", "sealed"}, true},
		{"a drained one does not count", []cluster.Member{confidential("drained", "sealed")}, []string{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &runtimeOffersServer{
				runtimeOffersCluster: &runtimeOffersCluster{Noop: cluster.NewNoop("srv", "http://srv", ""), members: tc.members},
				drained:              map[string]bool{"drained": true},
			}
			svc := &Service{cfg: config.Config{EnableCluster: true}}
			svc.AttachCluster(stub)
			got := svc.ConfidentialInfo(context.Background())
			if got.Available != (len(tc.want) > 0) || !slices.Equal(got.Profiles, tc.want) {
				t.Fatalf("info = %+v, want profiles %v", got, tc.want)
			}
			assertNitroMarked(t, svc.ListRuntimes(true), tc.wantRowOn)
			// Both answers came from one Members() read.
			if n := stub.reads.Load(); n != 1 {
				t.Fatalf("Members() reads = %d, want 1 (cached)", n)
			}
		})
	}
}

func assertNitroMarked(t *testing.T, resp models.ListRuntimesResponse, want bool) {
	t.Helper()
	found := false
	for _, e := range resp.Runtimes {
		if e.Name == models.RuntimeFirecrackerNitro {
			found = true
			if e.Features.Confidential != want {
				t.Fatalf("firecracker-nitro confidential = %v, want %v", e.Features.Confidential, want)
			}
		} else if e.Features.Confidential {
			t.Fatalf("%s is marked confidential", e.Name)
		}
	}
	if !found {
		t.Fatal("no firecracker-nitro row")
	}
}

// TestCreateSandboxPlainNitro: the node's own check of a firecracker-nitro
// create without the confidential field (refuseNitroPlainCreate). Such a
// create runs only in direct mode, whose guest starts no command, so a
// command on it is a 400; and a confidential node takes only confidential
// creates, so it is a 409 there. Both are refused before the driver and
// leave no row. A replayed spec (a failover recreate or a move) is not
// refused: placement chose its node, and refusing would lose the sandbox.
func TestCreateSandboxPlainNitro(t *testing.T) {
	ctx := context.Background()
	cmd := []string{"python", "app.py"}
	nitro := func(edit func(*models.CreateSandboxRequest)) models.CreateSandboxRequest {
		req := models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Image: fieldImage}
		if edit != nil {
			edit(&req)
		}
		return req
	}
	withCmd := func(r *models.CreateSandboxRequest) { r.ContainerCommand = cmd }
	for _, tc := range []struct {
		name    string
		node    string // "" for a node in direct mode, else its confidential profile
		req     models.CreateSandboxRequest
		replay  bool
		wantErr error
		text    string
	}{
		{name: "direct node, a command", req: nitro(withCmd), wantErr: models.ErrContainerCommandUnsupported, text: "runs no container_command"},
		{name: "direct node, no command", req: nitro(nil)},
		{name: "direct node, a KVM create with a command", req: models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine", ContainerCommand: cmd}},
		{name: "direct node, Docker with a command", req: models.CreateSandboxRequest{Runtime: models.RuntimeDocker, Image: "docker://alpine", ContainerCommand: cmd}},
		{name: "confidential node, no field", node: "sealed", req: nitro(nil), wantErr: models.ErrPlacementUnsatisfiable, text: models.NitroConfidentialOnly},
		{name: "confidential node, no field and a command: the command first", node: "sealed", req: nitro(withCmd),
			wantErr: models.ErrContainerCommandUnsupported, text: "Use a confidential create"},
		{name: "confidential node, the field and a command", node: "sealed",
			req: nitro(func(r *models.CreateSandboxRequest) { withCmd(r); r.Confidential = &models.ConfidentialRequest{} })},
		{name: "confidential node, a replayed spec", node: "sealed", req: nitro(nil), replay: true},
		{name: "direct node, a replayed spec with a command", req: nitro(withCmd), replay: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt := newConfidentialFieldHarness(t, tc.node)
			var err error
			if tc.replay {
				_, err = svc.CreateSandboxWithID(contextWithStoredSpecReplay(ctx), tc.req, "sb-replay")
			} else {
				_, err = svc.CreateSandbox(ctx, tc.req)
			}
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("create: %v", err)
				}
				if rt.createCalls != 1 {
					t.Fatalf("driver calls = %d, want 1", rt.createCalls)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("err = %v, want %v naming %q", err, tc.wantErr, tc.text)
			}
			if rt.createCalls != 0 {
				t.Fatalf("the driver ran %d times for a refused create", rt.createCalls)
			}
			if rows, err := svc.store.List(ctx); err != nil || len(rows) != 0 {
				t.Fatalf("a refused create left rows %v (%v)", rows, err)
			}
		})
	}
}

// TestRefuseConfidentialCreatePlainNitro: the cluster create's early check
// on the node placement chose (before its secrets are sealed and sent to
// peers) gives the local create's answer for a plain firecracker-nitro
// create, ahead of the secret it carries.
func TestRefuseConfidentialCreatePlainNitro(t *testing.T) {
	for _, tc := range []struct {
		name    string
		node    string
		req     models.CreateSandboxRequest
		wantErr error
	}{
		{"confidential node, plain env", "sealed", models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Image: fieldImage, Env: map[string]string{"K": confidentialCanary}},
			models.ErrPlacementUnsatisfiable},
		{"confidential node, the field and plain env", "sealed", models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Image: fieldImage,
			Env: map[string]string{"K": confidentialCanary}, Confidential: &models.ConfidentialRequest{}}, ErrConfidentialRefused},
		{"direct node, a command", "", models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Image: fieldImage, ContainerCommand: []string{"sleep", "60"}},
			models.ErrContainerCommandUnsupported},
		{"direct node, plain env", "", models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Image: fieldImage, Env: map[string]string{"K": "v"}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := newConfidentialFieldHarness(t, tc.node)
			err := svc.RefuseConfidentialCreate(tc.req)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), confidentialCanary) {
				t.Fatalf("the refusal names the secret: %v", err)
			}
		})
	}
}
