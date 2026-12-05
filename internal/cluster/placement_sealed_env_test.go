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

// Regression tests for a create with a sealed env (M3 PR 4): placement
// sends it only to a node that opens one (capacity.Snapshot.SealedEnv),
// with the sealed profile, with no unknown-allow rule, and says which is
// missing when none can.

func sealedEnvWorker(nodeID, profile string, sealedEnv bool) Member {
	m := confidentialWorker(nodeID, profile, true)
	m.Capacity.SealedEnv = sealedEnv
	return m
}

func sealedEnvRequest() capacity.Request {
	req := confidentialRequest("sealed")
	req.NeedsSealedEnv = true
	return req
}

func TestSelectPlacementFiltersSealedEnv(t *testing.T) {
	c := slotCluster(
		sealedEnvWorker("worker-env", "sealed", true),
		// Sealed guests without the env key, or a build before sealed env.
		sealedEnvWorker("worker-sealed", "sealed", false),
		// A flag with another profile: the profile rule still holds.
		sealedEnvWorker("worker-open", "open", true),
	)
	for i := range 40 {
		target, cands, err := c.SelectPlacementWithCandidates(sealedEnvRequest())
		if err != nil || target.NodeID != "worker-env" {
			t.Fatalf("iter %d: %+v %v, want worker-env", i, target, err)
		}
		if want := map[string]bool{"worker-env": true}; !reflect.DeepEqual(candidateIDs(cands), want) {
			t.Fatalf("candidates %v, want exactly %v", candidateIDs(cands), want)
		}
	}
	// Without a sealed env both sealed nodes take the create, as before.
	_, cands, err := c.SelectPlacementWithCandidates(confidentialRequest("sealed"))
	if err != nil || len(cands) != 2 {
		t.Fatalf("no sealed env: candidates=%d err=%v, want both sealed nodes", len(cands), err)
	}
}

// No node opens a sealed env: 409 that names the sealed env when a node
// runs the profile, the profile when none does. Never the retryable 503,
// and never a node that would drop the env.
func TestSelectPlacementSealedEnvUnavailable(t *testing.T) {
	_, err := slotCluster(sealedEnvWorker("worker-sealed", "sealed", false)).SelectPlacement(sealedEnvRequest())
	if !errors.Is(err, ErrConfidentialUnavailable) || errors.Is(err, ErrNoPlacementTarget) || !strings.Contains(err.Error(), "no node opens a sealed env") {
		t.Fatalf("a sealed node without the env key = %v", err)
	}
	_, err = slotCluster(sealedEnvWorker("worker-open", "open", true)).SelectPlacement(sealedEnvRequest())
	if !errors.Is(err, ErrConfidentialUnavailable) || !strings.Contains(err.Error(), `"sealed" profile`) {
		t.Fatalf("no sealed node = %v", err)
	}
	if resp := SelectPlacementErrorResponse(models.SealedEnvUnavailableError()); !resp.ConfidentialUnavailable || !strings.Contains(resp.Error, "sealed env") {
		t.Fatalf("resp = %+v", resp)
	}
}

func TestCapacityRequestFromSpecCarriesSealedEnv(t *testing.T) {
	spec := &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro,
		Confidential: &models.ConfidentialRequest{Profile: "sealed", SealedEnv: []byte("box")}}
	if got := capacityRequestFromSpec(spec); !got.NeedsSealedEnv || !got.NeedsConfidential {
		t.Fatalf("request = %+v", got)
	}
	spec.Confidential.SealedEnv = nil
	if got := capacityRequestFromSpec(spec); got.NeedsSealedEnv {
		t.Fatalf("no sealed env, yet %+v", got)
	}
	got := SelectPlacementAnswer(sealedEnvRequest(), SelectPlacementResponse{Target: PlacementTarget{NodeID: "w"}})
	if !got.SealedEnvChecked || !got.ConfidentialChecked {
		t.Fatalf("answer = %+v", got)
	}
	if got := SelectPlacementAnswer(confidentialRequest("sealed"), SelectPlacementResponse{}); got.SealedEnvChecked {
		t.Fatalf("a create with no sealed env claims the check: %+v", got)
	}
	raw, err := json.Marshal(sealedEnvRequest())
	if err != nil || !strings.Contains(string(raw), `"NeedsSealedEnv":true`) {
		t.Fatalf("the field crosses the agent's RPC: %s (%v)", raw, err)
	}
}

// Mixed versions on the agent path: a control plane that filters on the
// confidential field but not on the sealed env answers without
// SealedEnvChecked, and the agent fails closed rather than placing the
// create on a node that would drop the env.
func TestAgentSelectPlacementSealedEnv(t *testing.T) {
	for _, tc := range []struct {
		name    string
		resp    SelectPlacementResponse
		wantErr error
	}{
		{"a control plane before sealed env", SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}, ConfidentialChecked: true},
			ErrConfidentialPlacementUnsupported},
		{"a current control plane", SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}, ConfidentialChecked: true, SealedEnvChecked: true}, nil},
	} {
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
			target, err := agent.SelectPlacement(sealedEnvRequest())
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || target.NodeID != "worker-x" {
				t.Fatalf("target=%+v err=%v", target, err)
			}
			if reqs := capture.selectRequestsSnapshot(); len(reqs) != 1 || !reqs[0].Request.NeedsSealedEnv {
				t.Fatalf("the field must reach the control plane: %+v", reqs)
			}
		})
	}
}

// A failover recreate or a disk move of a sandbox with a sealed env goes
// only to a node that opens one, on each path: the scan of a sealed
// secret's recipients, the fast path of one with none, and a move's scan
// over the members it accepts. Elsewhere the program would boot without
// its env.
func TestRecreationTargetNeedsSealedEnv(t *testing.T) {
	index := newGossipMemberIndex()
	index.upsert(sealedEnvWorker("worker-no-env", "sealed", false))
	index.upsert(sealedEnvWorker("worker-env", "sealed", true))
	c := &Cluster{nodeID: "leader", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: index},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro,
		Confidential: &models.ConfidentialRequest{Profile: "sealed", SealedEnv: envBox}}
	all := func(Member) bool { return true }
	for _, tc := range []struct {
		name string
		pick func() (PlacementTarget, error)
	}{
		{"the recipients' scan", func() (PlacementTarget, error) {
			return c.selectRecreationTargetFor(Placement{SandboxID: "sb-1", Spec: spec, SecretRef: "present", SecretVersion: secrets.RefVersion,
				SecretSealGeneration: 1, SecretRecipients: []string{"dead", "worker-no-env", "worker-env"}})
		}},
		{"the fast path", func() (PlacementTarget, error) {
			return c.selectRecreationTargetFor(Placement{SandboxID: "sb-2", Spec: spec})
		}},
		{"a move's scan", func() (PlacementTarget, error) {
			return c.selectRecreationTargetWhere(Placement{SandboxID: "sb-3", Spec: spec}, "", all, "src")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Power-of-two choices picks at random: enough tries that a
			// path ignoring the flag picks the other node.
			for range 20 {
				if target, err := tc.pick(); err != nil || target.NodeID != "worker-env" {
					t.Fatalf("target %+v, %v; want worker-env", target, err)
				}
			}
		})
	}
}

// A sealed-env KMS sandbox's disk move keeps the sealed-env rule in the
// pick that only says why it does not move (otherKMSKeyTakes, #1608):
// that pick runs the same scan, so a worker of another KMS key counts only
// if it opens a sealed env. With one that does not, nothing could take the
// sandbox, key or no key, and the move fails as any other with no target;
// with one that does, the pass says only workers with another key could.
// A worker with the source's key that opens a sealed env is the move's
// target. Another env key is not in the fingerprint: such a target is
// picked, and refuses the disk when the manifest arrives (the driver's
// moveManifestRefusal, TODOS.md).
func TestSealedEnvMoveTargetsOpenASealedEnv(t *testing.T) {
	source := sealedEnvWorker("src", "sealed", true)
	source.Capacity.ConfidentialKMS = testKMSA
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro,
		Confidential: &models.ConfidentialRequest{Profile: "sealed", SealedEnv: envBox},
		Identity:     &models.IdentityRequest{AWSRoleARN: "arn:aws:iam::111122223333:role/r"}}
	p := Placement{SandboxID: "sb-env", OwnerNodeID: "src", Confidential: true, Spec: spec}
	if !placementMovesDisk(p) {
		t.Fatal("the sandbox does not move by its disk")
	}
	for _, tc := range []struct {
		name      string
		kms       string
		sealedEnv bool
		target    string // "" for none
		otherKeys bool
	}{
		{"another key, no sealed env", testKMSB, false, "", false},
		{"another key, a sealed env", testKMSB, true, "", true},
		{"the source's key, no sealed env", testKMSA, false, "", false},
		{"the source's key, a sealed env", testKMSA, true, "worker", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			worker := sealedEnvWorker("worker", "sealed", tc.sealedEnv)
			worker.Capacity.ConfidentialKMS = tc.kms
			index := newGossipMemberIndex()
			index.upsert(source)
			index.upsert(worker)
			c := &Cluster{nodeID: "leader", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: index},
				logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
			restores := func(m Member) bool { return snapshotTargetFits(p, source, m) == "" }
			target, err := c.selectRecreationTargetWhere(p, "", restores, source.NodeID)
			if tc.target == "" {
				if !errors.Is(err, ErrNoReassignTarget) {
					t.Fatalf("target %+v, %v; want none", target, err)
				}
			} else if err != nil || target.NodeID != tc.target {
				t.Fatalf("target %+v, %v; want %s", target, err, tc.target)
			}
			if tc.target == "" {
				if got := c.otherKMSKeyTakes(p, source, "", nil); got != tc.otherKeys {
					t.Fatalf("only workers with another key could take it: %v, want %v", got, tc.otherKeys)
				}
			}
		})
	}
}
