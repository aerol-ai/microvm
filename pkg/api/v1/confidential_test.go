package v1

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

func confidentialWorker(id, profile string) cluster.Member {
	m := runtimesWorker(id, models.RuntimeFirecrackerNitro)
	m.Capacity.ConfidentialGuests, m.Capacity.ConfidentialProfile = true, profile
	return m
}

// TestConfidentialInfoRoute: GET /v1/confidential says whether a create
// with the confidential field can be placed, and which profiles it can ask
// for, and the caller's owner a sealed env names. A cluster answers from
// the members' heartbeats and names no node;
// GET /v1/runtimes marks the firecracker-nitro row from the same read. It
// reads with sandbox.read, so a sandbox token may not call it.
func TestConfidentialInfoRoute(t *testing.T) {
	tenant := controlplane.Access{
		Identity:  controlplane.Identity{OwnerRef: controlplane.TeamOwnerRef("payments")},
		Role:      controlplane.RoleViewer,
		Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_team"},
	}
	for _, tc := range []struct {
		name     string
		members  []cluster.Member
		access   controlplane.Access
		wantCode int
		wantBody string
		marked   bool
	}{
		{name: "single node without confidential guests", access: tenant, wantCode: http.StatusOK,
			wantBody: `{"available":false,"profiles":[],"owner":"team:payments"}`},
		{name: "cluster without confidential members", access: tenant, wantCode: http.StatusOK,
			members:  []cluster.Member{runtimesWorker("w-1", models.RuntimeDocker)},
			wantBody: `{"available":false,"profiles":[],"owner":"team:payments"}`},
		{name: "cluster with confidential members", access: tenant, wantCode: http.StatusOK,
			members: []cluster.Member{
				runtimesWorker("w-1", models.RuntimeDocker),
				confidentialWorker("w-sealed", "sealed"),
				confidentialWorker("w-open", "open"),
				confidentialWorker("w-drained", "sealed"),
			},
			wantBody: `{"available":true,"profiles":["open","sealed"],"owner":"team:payments"}`, marked: true},
		{name: "an older confidential member is not a target", access: tenant, wantCode: http.StatusOK,
			members:  []cluster.Member{confidentialWorker("w-old", "")},
			wantBody: `{"available":false,"profiles":[],"owner":"team:payments"}`, marked: true},
		{name: "sandbox token", access: controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalSandboxToken, ID: "sbt"}},
			wantCode: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			access := tc.access
			h := newRuntimesMux(t, nil, tc.members, &access)
			rr := do(t, h, http.MethodGet, "/v1/confidential", nil)
			if rr.Code != tc.wantCode {
				t.Fatalf("GET /v1/confidential = %d %s, want %d", rr.Code, rr.Body.String(), tc.wantCode)
			}
			if tc.wantCode != http.StatusOK {
				return
			}
			if body := strings.TrimSpace(rr.Body.String()); body != tc.wantBody {
				t.Fatalf("body = %s, want %s", body, tc.wantBody)
			}
			for _, m := range tc.members {
				if strings.Contains(rr.Body.String(), m.NodeID) || strings.Contains(rr.Body.String(), m.NodeName) {
					t.Fatalf("the body names a node (%s): %s", m.NodeID, rr.Body.String())
				}
			}
			runtimes, body := getRuntimes(t, h)
			for _, e := range runtimes.Runtimes {
				if want := tc.marked && e.Name == models.RuntimeFirecrackerNitro; e.Features.Confidential != want {
					t.Fatalf("%s confidential = %v, want %v: %s", e.Name, e.Features.Confidential, want, body)
				}
			}
		})
	}
}
