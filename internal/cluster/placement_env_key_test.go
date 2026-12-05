package cluster

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"expvar"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Regression tests for the env key in placement: a sandbox with a sealed
// env is created on, or moved to, only a worker that reports the
// fingerprint of the env key its box was sealed to
// (capacity.Snapshot.ConfidentialEnvKey). Before, any worker that opens
// sealed env could be picked; one with another env key refused the box
// with 409, and a decommission picked the same one on every pass.

const (
	envKeyA = "arn:aws:kms:eu-west-1:111122223333:key/env-a"
	envKeyB = "arn:aws:kms:eu-west-1:111122223333:key/env-b"
)

var (
	envKeyFPA = capacity.ConfidentialEnvKeyFingerprint(envKeyA)
	envKeyFPB = capacity.ConfidentialEnvKeyFingerprint(envKeyB)
)

// envKeyBox seals {K: v} to keyARN for envImage, as an SDK would.
func envKeyBox(t *testing.T, keyARN string) []byte {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	box, err := envbox.Seal(rand.Reader, spki, envbox.Header{KeyARN: keyARN, Image: envImage[strings.Index(envImage, "@")+1:],
		Profile: "sealed", Owner: "team:a", Command: envbox.CommandImage}, map[string]string{"K": "v"})
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// envKeySpec is a sealed-env create with a box sealed to keyARN, with the
// role a KMS sandbox has, so its move moves its disk.
func envKeySpec(t *testing.T, keyARN string) *models.CreateSandboxRequest {
	return &models.CreateSandboxRequest{Image: envImage, CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro,
		Confidential: &models.ConfidentialRequest{Profile: "sealed", SealedEnv: envKeyBox(t, keyARN)},
		Identity:     &models.IdentityRequest{AWSRoleARN: "arn:aws:iam::111122223333:role/r"}}
}

// envKeyWorker opens sealed env with the env key of fingerprint fp ("" for
// a build before the fingerprint), under KMS key testKMSA, on cores CPUs:
// more cores is more room, so the scan likes it better.
func envKeyWorker(nodeID, fp string, cores int) Member {
	m := slotWorker(nodeID, cores, []string{models.RuntimeFirecrackerNitro, models.RuntimeDocker})
	m.Capacity.ConfidentialGuests, m.Capacity.ConfidentialProfile, m.Capacity.SealedEnv = true, "sealed", true
	m.Capacity.ConfidentialKMS, m.Capacity.ConfidentialEnvKey = testKMSA, fp
	return m
}

// A create sealed to key A goes only to the worker with key A, though one
// with key B and one on a build before the fingerprint have more room. A
// fleet with no worker of key A refuses it (409) and says the key is what
// is missing. A request that names no key (a requester on an older build)
// is checked on the flag only, as before, and the answer does not claim
// the key check.
func TestSelectPlacementFiltersEnvKey(t *testing.T) {
	right := envKeyWorker("worker-a", envKeyFPA, 4)
	wrong := envKeyWorker("worker-b", envKeyFPB, 16)
	older := envKeyWorker("worker-old", "", 32)
	req := capacityRequestFromSpec(envKeySpec(t, envKeyA))
	if !req.NeedsSealedEnv || req.SealedEnvKey != envKeyFPA {
		t.Fatalf("request = %+v", req)
	}
	c := slotCluster(right, wrong, older)
	for i := range 200 {
		target, cands, err := c.SelectPlacementWithCandidates(req)
		if err != nil || target.NodeID != "worker-a" {
			t.Fatalf("iter %d: %+v %v, want worker-a", i, target, err)
		}
		if want := map[string]bool{"worker-a": true}; !reflect.DeepEqual(candidateIDs(cands), want) {
			t.Fatalf("candidates %v, want exactly %v", candidateIDs(cands), want)
		}
	}
	if got := SelectPlacementAnswer(req, SelectPlacementResponse{}); !got.SealedEnvKeyChecked || !got.SealedEnvChecked {
		t.Fatalf("answer = %+v", got)
	}

	_, err := slotCluster(wrong, older).SelectPlacement(req)
	if !errors.Is(err, ErrConfidentialUnavailable) || errors.Is(err, ErrNoPlacementTarget) || !strings.Contains(err.Error(), "no node opens env sealed to the env key") {
		t.Fatalf("no worker with key A = %v", err)
	}
	if resp := SelectPlacementErrorResponse(err); !resp.ConfidentialUnavailable {
		t.Fatalf("resp = %+v", resp)
	}

	legacy := req
	legacy.SealedEnvKey = ""
	_, cands, err := c.SelectPlacementWithCandidates(legacy)
	if want := map[string]bool{"worker-a": true, "worker-b": true, "worker-old": true}; err != nil || !reflect.DeepEqual(candidateIDs(cands), want) {
		t.Fatalf("a request with no key: candidates %v, %v; want %v", candidateIDs(cands), err, want)
	}
	if got := SelectPlacementAnswer(legacy, SelectPlacementResponse{}); got.SealedEnvKeyChecked || !got.SealedEnvChecked {
		t.Fatalf("a request with no key claims the key check: %+v", got)
	}
}

// Mixed versions on the agent path: a control plane that filters on the
// sealed env flag but not on its key answers without SealedEnvKeyChecked,
// and the agent fails closed rather than creating the sandbox where its
// box may not open. The key reaches the control plane.
func TestAgentSelectPlacementEnvKey(t *testing.T) {
	req := capacityRequestFromSpec(envKeySpec(t, envKeyA))
	for _, tc := range []struct {
		name    string
		resp    SelectPlacementResponse
		wantErr error
	}{
		{"a control plane before the env key", SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}, ConfidentialChecked: true, SealedEnvChecked: true},
			ErrConfidentialPlacementUnsupported},
		{"a current control plane", SelectPlacementAnswer(req, SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}}), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := &agentControlPlaneCapture{}
			agent := newAgentControlPlaneHarness(t, capture.handler(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPost || r.URL.Path != PublicInternalSelectPlacementPath {
					return false
				}
				var body SelectPlacementRequest
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatalf("decode: %v", err)
				}
				capture.appendSelectRequest(body)
				_ = json.NewEncoder(w).Encode(tc.resp)
				return true
			}), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
			target, err := agent.SelectPlacement(req)
			if reqs := capture.selectRequestsSnapshot(); len(reqs) != 1 || reqs[0].Request.SealedEnvKey != envKeyFPA {
				t.Fatalf("the key must reach the control plane: %+v", reqs)
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || target.NodeID != "worker-x" {
				t.Fatalf("target=%+v err=%v", target, err)
			}
		})
	}
}

// envKeyMoveCluster is a leader with no raft whose gossip view is members,
// enough for a move's pick (pickSnapshotTarget).
func envKeyMoveCluster(members ...Member) *Cluster {
	index := newGossipMemberIndex()
	for _, m := range members {
		index.upsert(m)
	}
	return &Cluster{nodeID: "leader", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: index},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// The reviewer's probe: a disk move of a sandbox sealed to key A, where
// the emptiest worker with the source's KMS key has env key B. On #1600
// the pick took that worker 200 times of 200; it refused the box each
// time. Now it takes the worker with key A every time, and never the one
// on a build before the fingerprint, the emptiest of all.
func TestSnapshotMovePicksTheWorkerWithTheEnvKey(t *testing.T) {
	source := envKeyWorker("src", envKeyFPA, 8)
	spec := envKeySpec(t, envKeyA)
	p := Placement{SandboxID: "sb-env", OwnerNodeID: "src", Confidential: true, Spec: spec}
	if !placementMovesDisk(p) {
		t.Fatal("the sandbox does not move by its disk")
	}
	c := envKeyMoveCluster(source, envKeyWorker("wkr-right", envKeyFPA, 4), envKeyWorker("wkr-wrong", envKeyFPB, 16),
		envKeyWorker("wkr-old", "", 32))
	picks := map[string]int{}
	for range 200 {
		target, tm, err := c.pickSnapshotTarget(p, source, nil)
		if err != nil {
			t.Fatalf("pick: %v", err)
		}
		if tm.NodeID != target.NodeID {
			t.Fatalf("member %s for target %s", tm.NodeID, target.NodeID)
		}
		picks[target.NodeID]++
	}
	if picks["wkr-right"] != 200 {
		t.Fatalf("picks %v, want wkr-right 200 of 200", picks)
	}
}

// When the pick finds no target, the pass says why. No worker reports the
// box's env key (another key, or a build before the fingerprint): "no
// worker opens its sealed env key", which the pass counts as not moved.
// A worker with the key that is full, or one whose key is not known now
// (no fresh heartbeat), is not that case: the pick fails as any other with
// no target.
func TestSnapshotMoveSaysNoWorkerOpensTheEnvKey(t *testing.T) {
	source := envKeyWorker("src", envKeyFPA, 8)
	p := Placement{SandboxID: "sb-env", OwnerNodeID: "src", Confidential: true, Spec: envKeySpec(t, envKeyA)}
	full := envKeyWorker("wkr-full", envKeyFPA, 4)
	full.Capacity.ReservedCPU = 4
	// No heartbeat yet (a new leader's first seconds): no capacity at all.
	stale := Member{NodeID: "wkr-stale", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-stale"}
	dead := envKeyWorker("wkr-dead", envKeyFPA, 4)
	dead.Alive = false
	// A drained or denied worker with the key takes no move, so on the
	// fleet read now it does not count either, as in the pass's view
	// (TestSnapshotMoveEnvKeyWhyReadsTheView).
	drain := func(t *testing.T, c *Cluster) {
		applyOp(t, c.fsm, command{Op: opSetNodeDrainState, NodeID: "wkr-set-apart", Drained: true})
	}
	deny := func(_ *testing.T, c *Cluster) {
		denied := map[string]bool{"wkr-set-apart": true}
		c.fsm.deniedSet.Store(&denied)
	}
	// A server has the key but takes no sandboxes, so it does not count.
	server := envKeyWorker("srv-a", envKeyFPA, 16)
	server.Role = config.NodeRoleServer
	// A worker whose heartbeat went stale is judged as unknown now, not
	// by its last snapshot, which said key B: the key may have changed.
	staleB := envKeyWorker("wkr-stale-b", envKeyFPB, 16)
	staleB.CapacityStale = true
	for _, tc := range []struct {
		name    string
		workers []Member
		noKey   bool
		setUp   func(t *testing.T, c *Cluster)
	}{
		{"another key only", []Member{envKeyWorker("wkr-b", envKeyFPB, 16)}, true, nil},
		{"an older build only", []Member{envKeyWorker("wkr-old", "", 16)}, true, nil},
		{"a dead worker with the key", []Member{dead, envKeyWorker("wkr-b", envKeyFPB, 16)}, true, nil},
		{"a drained worker with the key", []Member{envKeyWorker("wkr-set-apart", envKeyFPA, 16)}, true, drain},
		{"a denied worker with the key", []Member{envKeyWorker("wkr-set-apart", envKeyFPA, 16)}, true, deny},
		{"a server with the key", []Member{server, envKeyWorker("wkr-b", envKeyFPB, 16)}, true, nil},
		{"a full worker with the key", []Member{full, envKeyWorker("wkr-b", envKeyFPB, 16)}, false, nil},
		{"a worker not heard from", []Member{stale, envKeyWorker("wkr-b", envKeyFPB, 16)}, false, nil},
		{"a worker whose heartbeat went stale", []Member{staleB}, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := envKeyMoveCluster(append([]Member{source}, tc.workers...)...)
			if tc.setUp != nil {
				// The worker takes the move until it is set apart.
				if _, _, err := c.pickSnapshotTarget(p, source, nil); err != nil {
					t.Fatalf("pick before it is set apart = %v", err)
				}
				tc.setUp(t, c)
			}
			_, _, err := c.pickSnapshotTarget(p, source, nil)
			var noKey *moveNoEnvKeyError
			if got := errors.As(err, &noKey); got != tc.noKey {
				t.Fatalf("pick = %v; no worker opens its key: %v, want %v", err, got, tc.noKey)
			}
			if !tc.noKey && !errors.Is(err, ErrNoReassignTarget) {
				t.Fatalf("pick = %v, want no target", err)
			}
		})
	}
	if got := (&moveNoEnvKeyError{}).Error(); got != "no worker opens its sealed env key" || strings.Contains(got, "arn:") {
		t.Fatalf("text %q", got)
	}
	// A sandbox without a sealed env never says it.
	plain := p
	plain.Spec = envKeySpec(t, envKeyA)
	plain.Spec.Confidential.SealedEnv = nil
	var noKey *moveNoEnvKeyError
	if _, _, err := envKeyMoveCluster(source).pickSnapshotTarget(plain, source, nil); !errors.Is(err, ErrNoReassignTarget) || errors.As(err, &noKey) {
		t.Fatalf("a sandbox without a sealed env: %v", err)
	}
}

// The check of the target as read fresh: a sandbox with a sealed env goes
// only to a node that reports its box's env key; one that reports none (a
// build before the fingerprint) never matches, as for the KMS
// fingerprint. A sandbox without one, or with a box whose header does not
// parse (the scan named no key either), is not judged on it.
func TestSealedEnvKeyRefusal(t *testing.T) {
	p := Placement{SandboxID: "sb-env", Confidential: true, Spec: envKeySpec(t, envKeyA)}
	for _, tc := range []struct {
		name string
		fp   string
		want string
	}{
		{"the box's key", envKeyFPA, ""},
		{"another key", envKeyFPB, "target w opens env sealed to another env key"},
		{"an older build", "", "target w reports no env key fingerprint: an older build, or no env key"},
	} {
		if got := sealedEnvKeyRefusal(p, envKeyWorker("w", tc.fp, 4)); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	for name, spec := range map[string]*models.CreateSandboxRequest{
		"no spec":       nil,
		"no sealed env": {Image: envImage, Runtime: models.RuntimeFirecrackerNitro},
		"a bad header":  {Image: envImage, Confidential: &models.ConfidentialRequest{SealedEnv: envBox}},
	} {
		if got := sealedEnvKeyRefusal(Placement{SandboxID: "sb", Spec: spec}, envKeyWorker("w", envKeyFPB, 4)); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
	c := envKeyMoveCluster(envKeyWorker("src", envKeyFPA, 8))
	if !c.envKeyWorkerFor(Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Confidential: &models.ConfidentialRequest{SealedEnv: envBox}}}, Member{NodeID: "src"}, nil) {
		t.Fatal("a box with no key to read: the pass claims no worker opens it")
	}
}

// A decommission pass picks over its view (evacuateView), read once, and
// then checks the target it picked as read fresh. Here the view is read
// while wkr-x reports key A, and then wkr-x's heartbeat changes: to key B,
// or to no fingerprint (a build before it, as after a rollback). The pick
// over the view takes wkr-x, and the fresh check refuses it, so no move
// starts toward a worker that would refuse the box. The fleet read now (no
// view) sees the change in the scan itself: no worker opens the key.
func TestSnapshotMoveChecksTheEnvKeyFresh(t *testing.T) {
	source := envKeyWorker("src", envKeyFPA, 8)
	p := Placement{SandboxID: "sb-env", OwnerNodeID: "src", Confidential: true, Spec: envKeySpec(t, envKeyA)}
	for _, tc := range []struct{ name, fresh, want string }{
		{"another key", envKeyFPB, "snapshot move: target wkr-x opens env sealed to another env key"},
		{"an older build", "", "snapshot move: target wkr-x reports no env key fingerprint: an older build, or no env key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := envKeyMoveCluster(source, envKeyWorker("wkr-x", envKeyFPA, 4))
			v := c.newEvacuateView()
			c.gossip.memberIndex.upsert(envKeyWorker("wkr-x", tc.fresh, 4))
			if _, _, err := c.pickSnapshotTarget(p, source, v); err == nil || err.Error() != tc.want {
				t.Fatalf("pick over the view = %v, want %q", err, tc.want)
			}
			var noKey *moveNoEnvKeyError
			if _, _, err := c.pickSnapshotTarget(p, source, nil); !errors.As(err, &noKey) {
				t.Fatalf("pick over the fleet now = %v, want no worker opens its key", err)
			}
		})
	}
}

// Why a pick found no target comes from the same view as the pick, as the
// KMS second scan's does (otherKMSKeyTakes). The view has wkr-x with key A
// but full; then wkr-x's heartbeat shows key B. Over the view, a worker
// with the key exists, so the pass says no target, not that no worker
// opens the key: it does not say one thing from its view and another from
// a later read. Over the fleet read now, no worker opens it.
func TestSnapshotMoveEnvKeyWhyReadsTheView(t *testing.T) {
	source := envKeyWorker("src", envKeyFPA, 8)
	p := Placement{SandboxID: "sb-env", OwnerNodeID: "src", Confidential: true, Spec: envKeySpec(t, envKeyA)}
	full := envKeyWorker("wkr-x", envKeyFPA, 4)
	full.Capacity.ReservedCPU = 4
	c := envKeyMoveCluster(source, full)
	v := c.newEvacuateView()
	c.gossip.memberIndex.upsert(envKeyWorker("wkr-x", envKeyFPB, 4))
	var noKey *moveNoEnvKeyError
	if _, _, err := c.pickSnapshotTarget(p, source, v); !errors.Is(err, ErrNoReassignTarget) || errors.As(err, &noKey) {
		t.Fatalf("pick over the view = %v, want no target, and not that no worker opens its key", err)
	}
	if _, _, err := c.pickSnapshotTarget(p, source, nil); !errors.As(err, &noKey) {
		t.Fatalf("pick over the fleet now = %v, want no worker opens its key", err)
	}
	if !c.envKeyWorkerFor(p, source, v) || c.envKeyWorkerFor(p, source, nil) {
		t.Fatal("envKeyWorkerFor does not read the view it is given")
	}
	// A drained or denied worker in the view does not count, as on the
	// fleet read now.
	for name, set := range map[string]func(v *evacuateView){
		"drained": func(v *evacuateView) { v.drained = map[string]bool{"wkr-x": true} },
		"denied":  func(v *evacuateView) { v.denied = map[string]bool{"wkr-x": true} },
	} {
		v := envKeyMoveCluster(source, full).newEvacuateView()
		set(v)
		if c.envKeyWorkerFor(p, source, v) {
			t.Errorf("%s: a worker the view lists as %s counts as one that opens the key", name, name)
		}
	}
}

// envKeyMoveFleet is a leader, also the source, draining, that owns
// sb-env, a sealed-env KMS sandbox sealed to key A, and sb-plain, an
// ordinary Firecracker sandbox. setWorker puts wkr-b beside it, with env
// key fingerprint fp.
func envKeyMoveFleet(t *testing.T, name string) (c *Cluster, source *fakeSnapshotMoves, worker *fakeSnapshotMoves, setWorker func(fp string), cleanup func()) {
	t.Helper()
	c, cleanup = newTestClusterWithCfg(t, name, true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	waitForLeader(t, c, 10*time.Second)
	source, worker = &fakeSnapshotMoves{}, &fakeSnapshotMoves{}
	c.AttachMoveHandler(source)
	c.moves.mu.Lock()
	c.moves.peers = map[string]MoveHandler{"wkr-b": worker}
	c.moves.mu.Unlock()
	room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
		SupportedRuntimes: []string{models.RuntimeFirecracker, models.RuntimeFirecrackerNitro}, ConfidentialGuests: true,
		ConfidentialProfile: "sealed", SealedEnv: true, ConfidentialKMS: testKMSA}
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	self.Capacity = room
	self.Capacity.ConfidentialEnvKey = envKeyFPA
	setWorker = func(fp string) {
		// As in production, wkr-b's gossip member carries no capacity
		// (gossip.go): its heartbeat, the capacity lease, is the only
		// place its env key shows. A check that read the member before
		// the heartbeat overlay would see no key at all.
		w := Member{NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Arch: self.Arch, Version: self.Version}
		seedGossipView(t, c, []Member{self, w})
		beat := room
		beat.ConfidentialEnvKey = fp
		c.capacityLeases.set("wkr-b", beat, time.Now())
	}

	c.fsm.activeFV.Store(confidentialEnvFSMOpsVersion)
	spec := envKeySpec(t, envKeyA)
	for _, cmd := range []command{
		{Op: opReserve, SandboxID: "sb-env", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, IncarnationID: "inc-sb-env", Spec: spec,
			ExpiresUnix: time.Now().Add(time.Hour).Unix(), Confidential: true, ConfidentialImage: envImage, ConfidentialCommand: "image",
			ConfidentialEnv: envbox.Digest(spec.Confidential.SealedEnv)},
		{Op: opPlace, SandboxID: "sb-env", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, ExpectedIncarnationID: "inc-sb-env"},
		{Op: opPlace, SandboxID: "sb-plain", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, IncarnationID: "inc-sb-plain",
			Spec: &models.CreateSandboxRequest{Image: envImage, CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecracker}},
	} {
		raw, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.raft.raft.Apply(raw, 2*time.Second).Error(); err != nil {
			t.Fatal(err)
		}
	}
	applyDrain(t, c, c.nodeID)
	return c, source, worker, setWorker, cleanup
}

// A decommission never sends a sealed-env sandbox toward a worker whose
// env key cannot open its box. With only a worker of another env key, or
// one on a build before the fingerprint, the pass releases nothing for it
// and says "not moved: no worker opens its sealed env key", counted as
// not_moved, never failed, on every pass; its owner is told only at the
// deadline, where it stops with the rest. The ordinary sandbox moves to
// that worker meanwhile.
func TestEvacuateNodeWaitsForAWorkerWithTheEnvKey(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, worker, setWorker, cleanup := envKeyMoveFleet(t, "ldr-env-key")
	defer cleanup()
	const noKey = "not moved: no worker opens its sealed env key"
	counter := func(key string) int64 {
		if v, ok := decommissionMoves.Get(key).(*expvar.Int); ok {
			return v.Value()
		}
		return 0
	}
	for _, tc := range []struct {
		name     string
		fp       string
		deadline bool
		want     string
		moved    string
		// What the pass adds to the metric for sb-env.
		failed, notMoved, givenUp int64
		noticed                   int
	}{
		{"another env key", envKeyFPB, false, noKey, "sb-plain", 0, 1, 0, 0},
		{"another env key, the next pass", envKeyFPB, false, noKey, "", 0, 1, 0, 0},
		{"an older build", "", false, noKey, "", 0, 1, 0, 0},
		{"another env key, at the deadline", envKeyFPB, true, "not moved: its move past the deadline failed: no worker opens its sealed env key", "", 1, 0, 1, 1},
	} {
		setWorker(tc.fp)
		before := map[string]int64{"failed": counter("failed"), "not_moved": counter("not_moved"), "given_up": counter("given_up")}
		res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{StopRemaining: tc.deadline})
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Failed["sb-env"]; got != tc.want {
			t.Fatalf("%s: why = %q, want %q", tc.name, got, tc.want)
		}
		for key, want := range map[string]int64{"failed": tc.failed, "not_moved": tc.notMoved, "given_up": tc.givenUp} {
			if got := counter(key) - before[key]; got != want {
				t.Fatalf("%s: %s counted %d, want %d", tc.name, key, got, want)
			}
		}
		if res.Noticed != tc.noticed {
			t.Fatalf("%s: noticed %d, want %d", tc.name, res.Noticed, tc.noticed)
		}
		if moved := strings.Join(res.Moved, ","); moved != tc.moved {
			t.Fatalf("%s: moved %q", tc.name, moved)
		}
		for name, calls := range map[string][]string{"source": source.calls, "wkr-b": worker.calls} {
			if got := strings.Join(calls, "; "); strings.Contains(got, "sb-env") {
				t.Fatalf("%s: %s was asked about sb-env: %q", tc.name, name, got)
			}
		}
		if !tc.deadline && (res.RemainingMovable != 1 || res.Remaining != 0 || res.Stopped != 0) {
			t.Fatalf("%s: pass = %+v", tc.name, res)
		}
	}
}

// The move itself, fed as production feeds it: wkr-b's gossip member has
// no capacity, and its env key shows only in its heartbeat. The pass
// picks wkr-b, the fresh check reads wkr-b's heartbeat (not the bare
// member, which reports no key), and sb-env moves there. Checking the
// bare member would refuse every sealed-env move in a real cluster.
func TestEvacuateNodeMovesASealedEnvSandboxToTheWorkerWithItsKey(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, worker, setWorker, cleanup := envKeyMoveFleet(t, "ldr-env-key-moves")
	defer cleanup()
	setWorker(envKeyFPA)
	if m, ok := c.gossip.lookupMember("wkr-b"); !ok || hasCapacitySnapshot(m.Capacity) {
		t.Fatalf("wkr-b's gossip member: found %v, capacity %+v; want one with no capacity", ok, m.Capacity)
	}
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if why, ok := res.Failed["sb-env"]; ok {
		t.Fatalf("sb-env not moved: %q (pass %+v)", why, res)
	}
	if moved := strings.Join(res.Moved, ","); !strings.Contains(moved, "sb-env") {
		t.Fatalf("moved %q, want sb-env among them", moved)
	}
	if got := strings.Join(source.calls, "; "); !strings.Contains(got, "release sb-env for wkr-b") {
		t.Fatalf("source calls %q, want sb-env released for wkr-b", got)
	}
	if got := strings.Join(worker.calls, "; "); !strings.Contains(got, "sb-env") {
		t.Fatalf("wkr-b was not asked to take sb-env: %q", got)
	}
}
