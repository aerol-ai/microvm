package cluster

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Regression tests for the create's confidential field: placement sends
// such a create only to a node that runs confidential guests on a build
// that takes the field (capacity.Snapshot.ConfidentialProfile), with the
// profile asked for, and never falls back to an ordinary node.

// confidentialWorker is a roomy firecracker-nitro worker whose confidential
// guests run profile ("" for a node that is not confidential, or a build
// older than the field that still says it runs confidential guests).
func confidentialWorker(nodeID, profile string, guests bool) Member {
	m := slotWorker(nodeID, 16, []string{models.RuntimeFirecrackerNitro, models.RuntimeDocker})
	m.Capacity.ConfidentialGuests = guests
	m.Capacity.ConfidentialProfile = profile
	return m
}

func confidentialRequest(profile string) capacity.Request {
	return capacity.Request{CPU: 0.5, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro, NeedsConfidential: true, ConfidentialProfile: profile}
}

func TestSelectPlacementFiltersConfidentialBeforePowerOfTwo(t *testing.T) {
	c := slotCluster(
		confidentialWorker("worker-sealed", "sealed", true),
		confidentialWorker("worker-open", "open", true),
		// A build older than the field: confidential guests, no profile.
		confidentialWorker("worker-old", "", true),
		// A Nitro node in direct mode, the emptiest: without the filter
		// power-of-two-choices would pick it often.
		func() Member {
			m := confidentialWorker("worker-direct", "", false)
			m.Capacity.CPUBudget, m.Capacity.AvailableCPU = 96, 96
			return m
		}(),
	)
	for _, tc := range []struct {
		profile string
		allow   map[string]bool
	}{
		{"", map[string]bool{"worker-sealed": true, "worker-open": true}},
		{"sealed", map[string]bool{"worker-sealed": true}},
		{"open", map[string]bool{"worker-open": true}},
	} {
		t.Run("profile="+tc.profile, func(t *testing.T) {
			for i := range 40 {
				target, cands, err := c.SelectPlacementWithCandidates(confidentialRequest(tc.profile))
				if err != nil {
					t.Fatalf("iter %d: %v", i, err)
				}
				if !tc.allow[target.NodeID] {
					t.Fatalf("iter %d placed on %s", i, target.NodeID)
				}
				if !reflect.DeepEqual(candidateIDs(cands), tc.allow) {
					t.Fatalf("candidates %v, want exactly %v", candidateIDs(cands), tc.allow)
				}
			}
		})
	}
	// Without the field every nitro node is a candidate, as before.
	_, cands, err := c.SelectPlacementWithCandidates(capacity.Request{CPU: 0.5, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro})
	if err != nil || len(cands) != 4 {
		t.Fatalf("no field: candidates=%d err=%v, want all 4", len(cands), err)
	}
}

// No node that can take it: 409 naming what is missing, never the
// retryable 503, and never an ordinary node.
func TestSelectPlacementConfidentialUnavailable(t *testing.T) {
	before := expvarCount(schedulerCandidateRejects.Get("confidential"))
	plain := slotCluster(confidentialWorker("worker-direct", "", false), confidentialWorker("worker-old", "", true))
	_, err := plain.SelectPlacement(confidentialRequest(""))
	if !errors.Is(err, ErrConfidentialUnavailable) || errors.Is(err, ErrNoPlacementTarget) {
		t.Fatalf("no confidential node = %v, want ErrConfidentialUnavailable only", err)
	}
	if !strings.Contains(err.Error(), "no node runs confidential sandboxes") {
		t.Fatalf("message %q", err)
	}
	if after := expvarCount(schedulerCandidateRejects.Get("confidential")); after != before+2 {
		t.Fatalf("confidential rejects = %d, want %d", after, before+2)
	}
	_, err = slotCluster(confidentialWorker("worker-sealed", "sealed", true)).SelectPlacement(confidentialRequest("open"))
	if !errors.Is(err, ErrConfidentialUnavailable) || !strings.Contains(err.Error(), `"open" profile`) {
		t.Fatalf("no node with the profile = %v, want ErrConfidentialUnavailable naming it", err)
	}
}

// A confidential create with an AWS role and restricted egress also needs a
// ready gateway on a confidential node (NeedsEgressGatewayIfConfidential,
// from main). The two rules meet in noPlacementTargetError: a fitting
// confidential node without a gateway is a gateway refusal (the node runs
// the right guests, it cannot reach KMS), and no fitting node at all is
// still the 409. Never a fallback to an ordinary node.
func TestSelectPlacementConfidentialFieldWithTheKMSGateway(t *testing.T) {
	req := confidentialRequest("sealed")
	req.NeedsEgressGatewayIfConfidential = true
	gateway := func(m Member, ready bool) Member {
		m.Capacity.EgressGatewayReady = ready
		return m
	}

	c := slotCluster(
		gateway(confidentialWorker("sealed-no-gw", "sealed", true), false),
		gateway(confidentialWorker("sealed-gw", "sealed", true), true),
		gateway(confidentialWorker("plain-gw", "", false), true),
	)
	for i := 0; i < 50; i++ {
		target, err := c.SelectPlacement(req)
		if err != nil || target.NodeID != "sealed-gw" {
			t.Fatalf("iter %d: %+v %v, want sealed-gw", i, target, err)
		}
	}

	_, err := slotCluster(
		gateway(confidentialWorker("sealed-no-gw", "sealed", true), false),
		gateway(confidentialWorker("plain-gw", "", false), true),
	).SelectPlacement(req)
	if !errors.Is(err, ErrNoEgressGatewayTarget) || errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("the only sealed node has no gateway = %v, want ErrNoEgressGatewayTarget", err)
	}

	_, err = slotCluster(
		gateway(confidentialWorker("open-gw", "open", true), true),
		gateway(confidentialWorker("plain-gw", "", false), true),
	).SelectPlacement(req)
	if !errors.Is(err, ErrConfidentialUnavailable) || errors.Is(err, ErrNoEgressGatewayTarget) {
		t.Fatalf("no sealed node at all = %v, want ErrConfidentialUnavailable", err)
	}
}

// A confidential node that is busy, stale or drained is a capacity wait:
// retryable, never 409.
func TestSelectPlacementConfidentialNodeUnavailableIsNotRefused(t *testing.T) {
	full := confidentialWorker("worker-full", "sealed", true)
	full.Capacity.ReservedCPU = full.Capacity.CPUBudget
	stale := confidentialWorker("worker-stale", "sealed", true)
	stale.CapacityStale = true
	drained := confidentialWorker("worker-drained", "sealed", true)
	other := confidentialWorker("worker-direct", "", false)
	req := confidentialRequest("sealed")
	req.CPU = 1
	if _, err := slotCluster(full, other).SelectPlacement(req); !errors.Is(err, ErrClusterAtCapacity) {
		t.Fatalf("confidential node full = %v, want ErrClusterAtCapacity", err)
	}
	if _, err := slotCluster(stale, other).SelectPlacement(req); !errors.Is(err, ErrNoPlacementTarget) || errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("confidential node with a stale heartbeat = %v, want a retryable ErrNoPlacementTarget", err)
	}
	c := slotCluster(drained, other)
	c.fsm.drainedNodes["worker-drained"] = true
	if _, err := c.SelectPlacement(req); !errors.Is(err, ErrNoPlacementTarget) || errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("confidential node drained = %v, want a retryable ErrNoPlacementTarget", err)
	}
}

// A placement rule no node satisfies is named first: it is the rule the
// caller wrote.
func TestSelectPlacementConfidentialAfterLabels(t *testing.T) {
	m := confidentialWorker("worker-sealed", "sealed", true)
	m.Capacity.Labels = zoneLabels("zone-a")
	req := confidentialRequest("sealed")
	req.Labels = zoneLabels("zone-b")
	if _, err := slotCluster(m).SelectPlacement(req); !errors.Is(err, ErrPlacementUnsatisfiable) {
		t.Fatalf("err = %v, want ErrPlacementUnsatisfiable", err)
	}
}

func TestCapacityRequestFromSpecCarriesConfidential(t *testing.T) {
	spec := &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Confidential: &models.ConfidentialRequest{Profile: "sealed"}}
	if got := capacityRequestFromSpec(spec); !got.NeedsConfidential || got.ConfidentialProfile != "sealed" {
		t.Fatalf("request = %+v", got)
	}
	if got := capacityRequestFromSpec(&models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro}); got.NeedsConfidential || got.ConfidentialProfile != "" {
		t.Fatalf("a plain spec needs a confidential node: %+v", got)
	}
}

// A failover recreate of a sandbox whose create asked for a confidential
// one goes only to a confidential node with its profile, on both the
// recipient-constrained scan and the fast path.
func TestSelectRecreationTargetRespectsConfidential(t *testing.T) {
	index := newGossipMemberIndex()
	index.upsert(confidentialWorker("worker-direct", "", false))
	index.upsert(confidentialWorker("worker-sealed", "sealed", true))
	c := &Cluster{nodeID: "leader", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: index},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	spec := func(profile string) *models.CreateSandboxRequest {
		return &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro,
			Confidential: &models.ConfidentialRequest{Profile: profile}}
	}
	sealedPlacement := func(profile string) Placement {
		return Placement{SandboxID: "sb-1", Spec: spec(profile), SecretRef: "present", SecretVersion: secrets.RefVersion,
			SecretSealGeneration: 1, SecretRecipients: []string{"dead", "worker-direct", "worker-sealed"}}
	}
	for range 20 {
		target, err := c.selectRecreationTargetFor(sealedPlacement("sealed"))
		if err != nil || target.NodeID != "worker-sealed" {
			t.Fatalf("sealed recipients: target=%+v err=%v, want worker-sealed", target, err)
		}
	}
	if _, err := c.selectRecreationTargetFor(sealedPlacement("open")); err == nil {
		t.Fatal("no recipient runs the open profile, yet a target was chosen")
	}
	secretless := Placement{Spec: spec("")}
	for range 20 {
		if target, ok := c.selectRecreationTarget(secretless); !ok || target.NodeID != "worker-sealed" {
			t.Fatalf("secretless fast path: target=%+v ok=%v, want worker-sealed", target, ok)
		}
	}
}

func TestSelectPlacementErrorResponseCarriesConfidentialUnavailable(t *testing.T) {
	resp := SelectPlacementErrorResponse(models.ConfidentialUnavailableError("open", true))
	if !resp.ConfidentialUnavailable || !resp.ConfidentialChecked || !strings.Contains(resp.Error, `"open" profile`) {
		t.Fatalf("resp = %+v", resp)
	}
}

func TestSelectPlacementAnswerSaysWhatItChecked(t *testing.T) {
	got := SelectPlacementAnswer(capacity.Request{Labels: zoneLabels("zone-a"), NeedsConfidential: true}, SelectPlacementResponse{Target: PlacementTarget{NodeID: "w"}})
	if !got.LabelsChecked || !got.ConfidentialChecked || got.Target.NodeID != "w" {
		t.Fatalf("answer = %+v", got)
	}
	if got := SelectPlacementAnswer(capacity.Request{}, SelectPlacementResponse{}); got.LabelsChecked || got.ConfidentialChecked {
		t.Fatalf("a plain request's answer claims checks: %+v", got)
	}
}

// Mixed versions on the agent path: a control plane too old to filter on
// the field answers without saying it checked, and the agent fails closed
// instead of trusting that target.
func TestAgentSelectPlacementConfidential(t *testing.T) {
	cases := []struct {
		name    string
		resp    SelectPlacementResponse
		needs   bool
		wantErr error
	}{
		{name: "unavailable keeps its sentinel", needs: true,
			resp: SelectPlacementErrorResponse(models.ConfidentialUnavailableError("sealed", true)), wantErr: ErrConfidentialUnavailable},
		{name: "old control plane fails closed", needs: true,
			resp: SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}}, wantErr: ErrConfidentialPlacementUnsupported},
		{name: "current control plane", needs: true,
			resp: SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}, ConfidentialChecked: true}},
		{name: "a plain create never needs the flag",
			resp: SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capture := &agentControlPlaneCapture{}
			agent := newAgentControlPlaneHarness(t, capture.handler(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPost || r.URL.Path != PublicInternalSelectPlacementPath {
					return false
				}
				var req SelectPlacementRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Fatalf("decode: %v", err)
				}
				capture.appendSelectRequest(req)
				_ = json.NewEncoder(w).Encode(tc.resp)
				return true
			}), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
			req := capacity.Request{CPU: 1}
			if tc.needs {
				req = confidentialRequest("sealed")
			}
			target, err := agent.SelectPlacement(req)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || target.NodeID != "worker-x" {
				t.Fatalf("target=%+v err=%v", target, err)
			}
			if reqs := capture.selectRequestsSnapshot(); len(reqs) != 1 || reqs[0].Request.NeedsConfidential != tc.needs {
				t.Fatalf("the field must reach the control plane: %+v", reqs)
			}
		})
	}
	if !errors.Is(ErrConfidentialPlacementUnsupported, ErrNoPlacementTarget) {
		t.Fatal("an old control plane must read as a retryable no-target")
	}
	if errors.Is(ErrConfidentialUnavailable, ErrNoPlacementTarget) {
		t.Fatal("confidential_unavailable must not read as a retryable no-target")
	}
}
