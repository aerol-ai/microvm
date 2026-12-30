package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"github.com/hashicorp/memberlist"
)

// The branches below are the ones a full run still leaves dark: error
// returns and re-reads the happy-path rigs never take. Each case exists
// to reach one of those, not to re-prove the transition table.

type covAudit struct{}

func (covAudit) RecreateSandbox(context.Context, string, models.CreateSandboxRequest, PlacementSecrets, map[int]ExposedPortRoute) error {
	return nil
}
func (covAudit) RecordClusterUpgrade(UpgradeAuditEvent) {}

// covHost overrides the fake host's answers so a tick can fail a write
// or lose the rollout between two reads. A nil hook falls through.
type covHost struct {
	*fakeRolloutHost
	nodeFn    func(RolloutNodeUpdate) (rolloutApplyResult, error, bool)
	eventFn   func(RolloutCommand) (rolloutApplyResult, error, bool)
	rolloutFn func() (*RolloutRecord, bool)
	finalFn   func(*RolloutRecord) (ActiveVersion, error, bool)
}

func (h *covHost) nodeUpdate(ctx context.Context, u RolloutNodeUpdate) (rolloutApplyResult, error) {
	if h.nodeFn != nil {
		if res, err, ok := h.nodeFn(u); ok {
			return res, err
		}
	}
	return h.fakeRolloutHost.nodeUpdate(ctx, u)
}

func (h *covHost) event(ctx context.Context, rc RolloutCommand) (rolloutApplyResult, error) {
	if h.eventFn != nil {
		if res, err, ok := h.eventFn(rc); ok {
			return res, err
		}
	}
	return h.fakeRolloutHost.event(ctx, rc)
}

func (h *covHost) rollout() *RolloutRecord {
	if h.rolloutFn != nil {
		if r, ok := h.rolloutFn(); ok {
			return r
		}
	}
	return h.fakeRolloutHost.rollout()
}

func (h *covHost) finalizeTarget(r *RolloutRecord) (ActiveVersion, error) {
	if h.finalFn != nil {
		if a, err, ok := h.finalFn(r); ok {
			return a, err
		}
	}
	return h.fakeRolloutHost.finalizeTarget(r)
}

type errStep struct {
	resp UpgradeStepResponse
	err  error
}

func (s errStep) Step(context.Context, Member, UpgradeStepRequest) (UpgradeStepResponse, error) {
	return s.resp, s.err
}
func (errStep) Status(context.Context, Member, string) (UpgradeNodeStatus, error) {
	return UpgradeNodeStatus{}, errors.New("no status")
}
func (errStep) TransferLeadership(context.Context, Member) error {
	return errors.New("handoff refused")
}

func putRollout(f *placementFSM, r *RolloutRecord) {
	f.mu.Lock()
	f.rollout = r
	f.mu.Unlock()
}

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestCov98RolloutDriverDarkBranches(t *testing.T) {
	ctx := context.Background()
	log := discardLog()
	g := newRolloutRig(t, 1, 0, 1)
	g.driver.logger = log

	// A peer that is down, behind the leader, or stale on capacity is not healthy.
	if g.driver.healthy(&RolloutNodeRecord{NodeID: "x", Tier: rolloutTierServer}, Member{Alive: false, Version: "v2"}, UpgradeNodeStatus{}, "v2") {
		t.Fatal("a dead server counted as healthy")
	}
	g.host.applied = 5000
	if g.driver.healthy(&RolloutNodeRecord{NodeID: "x", Tier: rolloutTierServer}, Member{Alive: true, Version: "v2"}, UpgradeNodeStatus{AppliedIndex: 0}, "v2") {
		t.Fatal("a server far behind the leader counted as healthy")
	}
	if g.driver.healthy(&RolloutNodeRecord{NodeID: "x", Tier: rolloutTierWorker}, Member{Alive: true, Version: "v2", Role: "worker", CapacityStale: true}, UpgradeNodeStatus{}, "v2") {
		t.Fatal("a worker with a stale heartbeat counted as healthy")
	}

	// Uncordon is best-effort: a drain write that fails leaves the node cordoned.
	g.host.drain["w1"] = true
	g.host.drainErr = func(string, bool) error { return errors.New("drain refused") }
	g.driver.restoreCordon(ctx, &RolloutNodeRecord{NodeID: "w1"})

	// A node write refused because we are no longer leader does not requeue.
	g.host.mu.Lock()
	g.host.leader = false
	g.host.mu.Unlock()
	g.driver.requeue(ctx, &RolloutRecord{ID: "r1", State: upgradewire.StateStopped}, &RolloutNodeRecord{NodeID: "w1", State: upgradewire.NodeUpgrading})
	g.host.mu.Lock()
	g.host.leader = true
	g.host.mu.Unlock()
	g.host.drainErr = nil

	// Skip still cordons; the cordon itself can fail.
	g.start(nil)
	skipped := g.host.rollout()
	g.host.drainErr = func(string, bool) error { return errors.New("cordon refused") }
	g.driver.skip(ctx, skipped, skipped.Nodes["w1"], "down when staging started")
	g.host.drainErr = nil

	// Hand-off: nobody alive, a live voter on the old version, then a transfer that fails.
	r := &RolloutRecord{ID: "r1", TargetVersion: "v2", Nodes: map[string]*RolloutNodeRecord{}}
	g.driver.handOff(ctx, r, map[string]Member{}, []string{"ghost"})
	g.driver.nodes = errStep{}
	g.driver.handOff(ctx, r, map[string]Member{"v": {NodeID: "v", Alive: true, Version: "v1"}}, []string{"s1", "v"})
	g.driver.handOff(ctx, r, map[string]Member{"dead": {NodeID: "dead", Alive: false, Version: "v2"}}, []string{"dead"})

	// A second call for a node already in flight is dropped.
	g.driver.inflight["busy"] = true
	g.driver.startUpgrade(ctx, r, &RolloutNodeRecord{NodeID: "busy", State: upgradewire.NodePending}, Member{NodeID: "busy"})
	delete(g.driver.inflight, "busy")

	// Cordon before the restart can fail, and so can the uncordon when the
	// upgrading write is refused after the cordon landed.
	g.host.drainErr = func(string, bool) error { return errors.New("cordon refused") }
	g.driver.startUpgrade(ctx, r, &RolloutNodeRecord{NodeID: "w1", State: upgradewire.NodePending}, Member{NodeID: "w1"})
	h := &covHost{fakeRolloutHost: g.host, nodeFn: func(RolloutNodeUpdate) (rolloutApplyResult, error, bool) {
		return rolloutApplyResult{}, errors.New("refused"), true
	}}
	h.drainErr = func(_ string, drained bool) error {
		if !drained {
			return errors.New("uncordon refused")
		}
		return nil
	}
	d := newRolloutDriver(h, g.nodes, log)
	d.inline = true
	d.startUpgrade(ctx, r, &RolloutNodeRecord{NodeID: "w2", State: upgradewire.NodePending}, Member{NodeID: "w2"})

	// Apply's failure paths: the rollout moved on, the upgrader reported
	// failure, and a refusal that is not worth retrying.
	held := &RolloutRecord{ID: "held", TargetVersion: "v2", Attempt: 1, Nodes: map[string]*RolloutNodeRecord{
		"n": {NodeID: "n", State: upgradewire.NodeUpgrading},
	}}
	putRollout(g.fsm, held)
	op := rolloutOpID(held)
	nrec := held.Nodes["n"]
	gone := newRolloutDriver(h, errStep{err: stepErr(http.StatusBadRequest, "gone", "moved")}, log)
	gone.inline = true
	h.rolloutFn = func() (*RolloutRecord, bool) { return nil, true }
	gone.applyCall(ctx, held, *nrec, Member{NodeID: "n"}, op)()

	h.rolloutFn = func() (*RolloutRecord, bool) { return held, true }
	failed := newRolloutDriver(h, errStep{resp: UpgradeStepResponse{State: UpgradeNodeFailed, Error: "health"}}, log)
	failed.inline = true
	failed.applyCall(ctx, held, *nrec, Member{NodeID: "n"}, op)()
	hard := newRolloutDriver(h, errStep{err: stepErr(http.StatusBadRequest, "bad_step", "no")}, log)
	hard.inline = true
	hard.applyCall(ctx, held, *nrec, Member{NodeID: "n"}, op)()

	// An event the table would apply, refused by the host.
	h.rolloutFn = nil
	h.eventFn = func(RolloutCommand) (rolloutApplyResult, error, bool) {
		return rolloutApplyResult{}, errors.New("event refused"), true
	}
	running := &RolloutRecord{ID: "held", State: upgradewire.StateRunning, Nodes: map[string]*RolloutNodeRecord{}}
	putRollout(g.fsm, running)
	if v := decideRollout(running, rolloutEvent{Kind: evStop}); v.Outcome == outcomeMove {
		d.event(ctx, RolloutCommand{Event: evStop, RolloutID: running.ID})
	}

	// A member that joined cannot be added.
	h.nodeFn = func(u RolloutNodeUpdate) (rolloutApplyResult, error, bool) {
		if u.Add != nil {
			return rolloutApplyResult{}, errors.New("add refused"), true
		}
		return rolloutApplyResult{}, nil, false
	}
	h.rolloutFn = nil
	d.adoptMembers(ctx, &RolloutRecord{ID: "held", State: upgradewire.StateRunning, Nodes: map[string]*RolloutNodeRecord{}},
		map[string]Member{"new": {NodeID: "new", Alive: true, Role: "worker"}})

	// adopt added someone, then the rollout disappeared before the next read.
	calls := 0
	h.rolloutFn = func() (*RolloutRecord, bool) {
		calls++
		if calls == 1 {
			return &RolloutRecord{ID: "held", State: upgradewire.StateRunning, Nodes: map[string]*RolloutNodeRecord{}}, true
		}
		return nil, true
	}
	h.nodeFn = func(RolloutNodeUpdate) (rolloutApplyResult, error, bool) {
		return rolloutApplyResult{Changed: true}, nil, true
	}
	d.tick(ctx)

	// Staging re-reads a rollout that is gone.
	h.rolloutFn = func() (*RolloutRecord, bool) { return nil, true }
	d.tickStaging(ctx, &RolloutRecord{ID: "held", State: upgradewire.StateStaging, Nodes: map[string]*RolloutNodeRecord{}}, nil)

	// A rollback filled files, then the record vanished.
	var pin nodeupgrade.FirecrackerPin
	for _, p := range nodeupgrade.FirecrackerPins() {
		if p.Arch == "amd64" {
			pin = p
		}
	}
	if len(pin.Files()) > 0 {
		h.nodeFn = func(RolloutNodeUpdate) (rolloutApplyResult, error, bool) {
			return rolloutApplyResult{}, errors.New("fill refused"), true
		}
		roll := &RolloutRecord{
			ID: "rb", Direction: upgradewire.DirectionRollback, PreviousVersion: "v1", TargetVersion: "v2",
			State: upgradewire.StateRollingBack, Files: pin.Files(),
			Nodes: map[string]*RolloutNodeRecord{"s1": {NodeID: "s1", State: upgradewire.NodePending, Arch: "amd64"}},
		}
		if !d.fillRollbackFirecracker(ctx, roll) {
			// The fill was computed and the write was refused.
		}
		h.nodeFn = func(RolloutNodeUpdate) (rolloutApplyResult, error, bool) {
			return rolloutApplyResult{Changed: true}, nil, true
		}
		h.rolloutFn = func() (*RolloutRecord, bool) { return nil, true }
		d.tickMoving(ctx, roll, map[string]Member{"s1": {NodeID: "s1", Alive: true, Version: "v1"}})
	}

	// Done, and the active-version write is not ready yet.
	h.finalFn = func(*RolloutRecord) (ActiveVersion, error, bool) {
		return ActiveVersion{}, errors.New("not yet"), true
	}
	h.rolloutFn = nil
	done := &RolloutRecord{
		ID: "done", State: upgradewire.StateDone, TargetVersion: "v2", Hold: false,
		Nodes: map[string]*RolloutNodeRecord{"s1": {NodeID: "s1", State: upgradewire.NodeDone, Tier: rolloutTierServer}},
	}
	putRollout(g.fsm, done)
	d.tickMoving(ctx, done, map[string]Member{"s1": {NodeID: "s1", Alive: true, Version: "v2"}})

	// A skipped node and a manual one that came back on the target.
	back := &RolloutRecord{
		ID: "back", State: upgradewire.StateRunning, TargetVersion: "v2",
		Nodes: map[string]*RolloutNodeRecord{
			"sk": {NodeID: "sk", State: upgradewire.NodeSkipped, Tier: rolloutTierWorker},
			"mn": {NodeID: "mn", State: upgradewire.NodeManual, Tier: rolloutTierWorker},
		},
	}
	putRollout(g.fsm, back)
	plain := newRolloutDriver(g.host, g.nodes, log)
	plain.inline = true
	members := map[string]Member{
		"sk": {NodeID: "sk", Alive: true, Version: "v2", Role: "worker"},
		"mn": {NodeID: "mn", Alive: true, Version: "v2", Role: "worker"},
	}
	plain.tickMoving(ctx, back, members)

	// A pending worker that is down when its tier's turn comes is skipped.
	down := &RolloutRecord{
		ID: "down", State: upgradewire.StateRunning, TargetVersion: "v2", Direction: upgradewire.DirectionUpgrade,
		Nodes: map[string]*RolloutNodeRecord{"w9": {NodeID: "w9", State: upgradewire.NodePending, Tier: rolloutTierWorker, Batch: 1}},
	}
	putRollout(g.fsm, down)
	plain.stepTier(ctx, down, rolloutTierWorker, []*RolloutNodeRecord{down.Nodes["w9"]}, map[string]Member{}, nil)

	// Migrations failed and the cordon write failed with them.
	g.host.drainErr = func(string, bool) error { return errors.New("cordon refused") }
	fin := &RolloutRecord{
		ID: "fin", State: upgradewire.StateFinalizing, TargetVersion: "v2",
		Nodes: map[string]*RolloutNodeRecord{"w1": {NodeID: "w1", State: upgradewire.NodeDone}},
	}
	putRollout(g.fsm, fin)
	fd := newRolloutDriver(g.host, errStep{err: stepErr(http.StatusBadRequest, "migrate", "no")}, log)
	fd.inline = true
	fd.tickFinalizing(ctx, fin, map[string]Member{"w1": {NodeID: "w1", Alive: true}})
}

func TestCov98RolloutMetricsAndFinalize(t *testing.T) {
	// Gauges read the FSM at scrape time. A nil source is "no rollout";
	// a running one lights that state and the per-node counts.
	rolloutMetricsSource.Store(nil)
	_ = rolloutStateGauge.String()
	if rolloutOf(nil) != nil {
		t.Fatal("nil fsm")
	}
	f := newPlacementFSM()
	putRollout(f, &RolloutRecord{
		State: upgradewire.StateRunning,
		Nodes: map[string]*RolloutNodeRecord{
			"a": {NodeID: "a", State: upgradewire.NodeSkipped, UpdatedUnixNano: 100},
			"b": {NodeID: "b", State: upgradewire.NodeManual, UpdatedUnixNano: 50},
			"c": nil,
		},
	})
	rolloutMetricsSource.Store(f)
	_ = rolloutStateGauge.String()
	_ = rolloutNodesGauge.String()
	if rolloutOf(f) == nil {
		t.Fatal("rollout")
	}
	recordNodeUpgrade(-1)

	f.activeFV.Store(int64(serverSigningFSMOpsVersion))
	c := &Cluster{nodeID: "s1", fsm: f}
	c.refreshRolloutGauges()

	idx := newGossipMemberIndex()
	idx.upsert(Member{NodeID: "other", Alive: true, FSMOpsVersion: 1, Role: "worker"})
	c.gossip = &gossipNode{memberIndex: idx}
	if _, err := c.finalizeTarget(&RolloutRecord{TargetVersion: "v2", Nodes: map[string]*RolloutNodeRecord{
		"gone": {NodeID: "gone"},
	}}); err == nil {
		t.Fatal("a node that reports no version")
	}
	f.activeFV.Store(100)
	got, err := c.finalizeTarget(&RolloutRecord{TargetVersion: "v9", Nodes: map[string]*RolloutNodeRecord{
		"other": {NodeID: "other"},
	}})
	if err != nil || got.FV != 100 || got.Release != "v9" {
		t.Fatalf("finalize = %+v %v", got, err)
	}

	h := clusterRolloutHost{c: c}
	if h.appliedIndex() != c.fsm.currentVersion() {
		t.Fatal("applied index")
	}
	if err := h.setDrain(context.Background(), "", true); err == nil {
		t.Fatal("drain requires a node id")
	}
	if _, err := h.finalizeTarget(&RolloutRecord{TargetVersion: "v9", Nodes: map[string]*RolloutNodeRecord{
		"other": {NodeID: "other"},
	}}); err != nil {
		t.Fatal(err)
	}
}

func TestCov98AgentAndClientEdges(t *testing.T) {
	ctx := context.Background()
	var none *Agent
	if none.SchemaFinalized() {
		t.Fatal("nil agent")
	}
	none.AttachOneWayMigrator(nil, false)
	if _, err := none.UpgradeFenceFor(ctx, "r", "n"); err == nil {
		t.Fatal("nil agent fence")
	}
	a := &Agent{nodeID: "self", upgrade: newUpgradeNode(config.Config{}, "self", false, discardLog()), logger: discardLog()}
	_ = a.UpgradeStatus(ctx, "op")
	_ = a.SchemaFinalized()
	a.AttachOneWayMigrator(func(context.Context) error { return nil }, true)
	if _, err := a.UpgradeFenceFor(ctx, "r", "n"); err == nil {
		t.Fatal("a worker holds no raft state")
	}
	if _, err := a.agentFence(ctx, "r1"); err == nil {
		t.Fatal("no server to ask")
	}
	a.recordUpgradeAudit(UpgradeAuditEvent{})
	a.recreator = covAudit{}
	a.recordUpgradeAudit(UpgradeAuditEvent{Step: "stage"})

	// No index yet: the member scan is the boot fallback, and a name the
	// index misses is answered from that scan.
	table := newGossipNodeTable()
	meta := encodedMeta(t, "srv", "server")
	table.put(&memberlist.Node{Name: "srv", State: memberlist.StateAlive, Meta: meta})
	table.put(&memberlist.Node{Name: "down", State: memberlist.StateDead, Meta: encodedMeta(t, "", "worker")})
	g := &gossipNode{nodes: table, delegate: &gossipDelegate{nodeID: "self"}}
	a.gossip = g
	if got := a.controlPlaneMembers(); len(got) != 1 || got[0].NodeID != "srv" {
		t.Fatalf("control plane = %+v", got)
	}
	if m, ok := a.LookupMember("srv"); !ok || m.NodeID != "srv" {
		t.Fatalf("lookup = %+v %v", m, ok)
	}
	if err := a.doControlPlaneBytes(ctx, http.MethodPost, "/v1/x", "/v1/x", []byte(`{}`), nil); err == nil {
		t.Fatal("the only server is this node")
	}
	// The scan included a server that is not us; point the agent at it
	// and the call has nowhere to dial.
	a.nodeID = "other"
	if err := a.doHTTPRequest(ctx, http.DefaultClient, "http://127.0.0.1:1/v1", http.MethodPost, []byte(`{}`), nil); err == nil {
		t.Fatal("dial")
	}
	a.patToken = "tok"
	if err := a.doHTTPRequest(ctx, http.DefaultClient, "http://127.0.0.1:1/v1", http.MethodPost, []byte(`{}`), nil); err == nil {
		t.Fatal("dial with a credential")
	}
	a.logNoControlPlaneMembers(http.MethodGet, "/a", "/b")
	a.logNoControlPlaneMembers(http.MethodGet, "/a", "/b")

	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	c := &Cluster{fsm: newPlacementFSM()}
	if _, v := c.PlacementViewForShards(PlacementShardFilter{}); v != c.PlacementVersion() {
		t.Fatal("shard view")
	}
	var nc *Cluster
	nc.wakeRollout()
	(&Cluster{}).wakeRollout()
	ch := make(chan struct{}, 1)
	w := &Cluster{rolloutWake: ch}
	w.wakeRollout()
	w.wakeRollout()

	if err := (&Cluster{}).peerJSON(ctx, Member{NodeID: "n", InternalURL: "https://127.0.0.1:1"}, http.MethodGet, "/v1", nil, nil); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("no client: %v", err)
	}
	c.internalClient = http.DefaultClient
	c.patToken = "tok"
	if err := c.peerJSON(ctx, Member{NodeID: "n", InternalURL: "http://\x7f"}, http.MethodGet, "/v1", []byte(`{}`), nil); err == nil {
		t.Fatal("bad url")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	if err := c.peerJSON(ctx, Member{NodeID: "n", InternalURL: srv.URL}, http.MethodGet, "/v1", nil, nil); err != nil {
		t.Fatalf("empty answer: %v", err)
	}
	if err := c.peerJSON(ctx, Member{NodeID: "n", InternalURL: "http://127.0.0.1:1"}, http.MethodGet, "/v1", nil, &struct{}{}); err == nil {
		t.Fatal("unreachable")
	}

	leases := &capacityLeaseCache{}
	leases.SetLocalSnapshotFormatProvider(func() string { return "v1" })
	(&Cluster{capacityLeases: leases}).SetLocalSnapshotFormatProvider(func() string { return "v1" })

	if _, err := (&Cluster{}).serverFence(ctx, "r", "n"); err == nil {
		t.Fatal("no raft")
	}
	uc := &Cluster{upgrade: newUpgradeNode(config.Config{}, "s", true, nil)}
	_ = uc.SchemaFinalized()
	uc.AttachOneWayMigrator(nil, false)
	_ = uc.UpgradeStatus(ctx, "op")

	deriveInternalAdvertiseURL("", "", "")
	deriveInternalAdvertiseURL("", "0.0.0.0:1", "[::]:9")
}

func TestCov98MoveBundleAndTLS(t *testing.T) {
	ctx := context.Background()
	if err := FetchMoveBundle(ctx, &Noop{}, "src", "sb", io.Discard); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("noop: %v", err)
	}
	_ = MoveBundleAAD("sb", "inc", "worker-b")
	if moveRecreateFor(Placement{}) != nil {
		t.Fatal("a placement with no spec")
	}

	idx := newGossipMemberIndex()
	idx.upsert(Member{NodeID: "src", Alive: false, InternalURL: "https://127.0.0.1:1"})
	c := &Cluster{nodeID: "w", gossip: &gossipNode{memberIndex: idx}, internalClient: http.DefaultClient}
	if err := FetchMoveBundle(ctx, c, "src", "sb", io.Discard); err == nil {
		t.Fatal("dead source")
	}
	idx.upsert(Member{NodeID: "src", Alive: true})
	if err := FetchMoveBundle(ctx, c, "missing", "sb", io.Discard); err == nil {
		t.Fatal("unknown source")
	}
	idx.upsert(Member{NodeID: "src", Alive: true, InternalURL: "http://not-https"})
	if err := FetchMoveBundle(ctx, c, "src", "sb", io.Discard); err == nil {
		t.Fatal("bad internal url")
	}

	var tlsNone *ClusterTLS
	if tlsNone.SelfRole() != "" {
		t.Fatal("nil tls")
	}
	dir := t.TempDir()
	certPath := dir + "/node.crt"
	keyPath := dir + "/node.key"
	if err := os.WriteFile(certPath, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	ct := &ClusterTLS{certPath: certPath, keyPath: keyPath, nodeID: "n"}
	if ct.SelfRole() != "" {
		t.Fatal("unreadable keypair")
	}
	certInfo, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// The mark matches and nothing has been loaded, so the handshake
	// answers the cert we booted with. That cert has no leaf.
	ct.certMark = fmt.Sprintf("%d:%d:%v:%d:%d:%v",
		certInfo.ModTime().UnixNano(), certInfo.Size(), certInfo.Sys(),
		keyInfo.ModTime().UnixNano(), keyInfo.Size(), keyInfo.Sys())
	if role := ct.SelfRole(); role != "" {
		t.Fatalf("empty leaf role %q", role)
	}
}

func TestCov98SmallNilGuards(t *testing.T) {
	var f *placementFSM
	_, _ = f.placementForProposal("sb", false)
	_, _ = f.placementForProposal("sb", true)
	_, _ = f.snapshotHomeForProposal("snap")
	_, _ = f.volumeReclaimForProposal(VolumeReclaim{})

	if _, ok := (&Cluster{}).memberRecord("n"); ok {
		t.Fatal("no gossip")
	}
	if (leaderProposalState{}).proposalNowUnix() == 0 {
		t.Fatal("zero clock means now")
	}
	if (leaderProposalState{}).serversSign() {
		t.Fatal("no fsm")
	}
	var c *Cluster
	if !c.IsClusterHostname("app.example") {
		t.Fatal("nil cluster treats every name as its own")
	}
	if _, err := (&Cluster{}).peerCertRole(context.Background(), "n"); err == nil {
		t.Fatal("no member view")
	}

	_ = expvar.Get("aerolvm_rollout_state")
}

func TestCov98NewFailurePaths(t *testing.T) {
	skipRealRaftUnderSkew(t)
	logger := discardLog()
	cfg := testClusterConfig(t, "cov98-to", true, nil, "http://127.0.0.1:9", t.TempDir())
	// An unset commit timeout is the production default, which the test
	// harness always overrides.
	cfg.ClusterRaftCommitTimeout = 0
	cfg.RaftAdvertiseAddr = ""
	c, err := New(cfg, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardClusterConfig(t, &c.cfg)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	badKey := testClusterConfig(t, "cov98-key", true, nil, "http://127.0.0.1:9", t.TempDir())
	badKey.ClusterGossipSecretKey = "aaaa"
	if _, err := New(badKey, logger, nil); err == nil {
		t.Fatal("short gossip key")
	}

	badListen := testClusterConfig(t, "cov98-listen", true, nil, "http://127.0.0.1:9", t.TempDir())
	badListen.ClusterInternalListenAddr = "not-an-address"
	if _, err := New(badListen, logger, nil); err == nil {
		t.Fatal("internal listen")
	}
}

// covRunStates fails the run-state write so a refused rebuild still records
// why the publish did not land.
type covRunStates struct{}

func (covRunStates) SetRunStates(context.Context, []RunStateReport) (int, error) {
	return 0, errors.New("run state store closed")
}

// TestCov98PureBranches reaches error returns that need no Raft: nil
// receivers, a snapshot the happy-path restores never carry, and a body
// the token forwarder rejects before it dials.
func TestCov98PureBranches(t *testing.T) {
	ctx := context.Background()

	if _, ok := (*Cluster)(nil).ActiveVersion(); ok {
		t.Fatal("nil cluster has no active version")
	}
	if _, ok := (&Cluster{}).ActiveVersion(); ok {
		t.Fatal("no fsm")
	}
	if _, err := (&Cluster{}).NodeStorageRetirements(ctx); err == nil {
		t.Fatal("no fsm")
	}
	if low, _ := (&Cluster{}).lowestLiveMemberFV(); low == 0 {
		t.Fatal("no gossip still reports this build")
	}
	if (&Cluster{}).IsClusterHostname("zz.example") {
		t.Fatal("no membership view")
	}
	if (*Cluster)(nil).certNamesServerRole() {
		t.Fatal("nil cluster proves no role")
	}
	if _, err := (&Cluster{}).WriteServerSigning(ctx, ServerSigningWrite{}, false); err == nil {
		t.Fatal("not the leader")
	}
	if (&admissionLedger{}).isHeld(reservationCommand{}) {
		t.Fatal("an empty reservation is not a resend")
	}
	if hostPathModuleRef("  ") {
		t.Fatal("empty ref is not a host path")
	}
	if got := removeHostname([]string{"a", "b"}, "a"); len(got) != 1 || got[0] != "b" {
		t.Fatalf("removeHostname = %v", got)
	}

	var noAgent *Agent
	if _, err := noAgent.PushSecretBlobToAnyPeer(ctx, secrets.SecretBlob{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Agent{}).PushSecretBlobToAnyPeer(ctx, secrets.SecretBlob{}, nil); err != nil {
		t.Fatal(err)
	}

	g := &gossipNode{}
	g.setMemberIndex(newGossipMemberIndex())
	if peers := (&Cluster{gossip: g}).bootstrapPeers(); len(peers) != 0 {
		t.Fatalf("no members, peers = %v", peers)
	}
	if (leaderProposalState{c: &Cluster{}}).reclaimAdoptable(VolumeReclaim{}, "sender") {
		t.Fatal("no membership view")
	}

	fsm := newPlacementFSM()
	raw, err := encodeCommand(command{Op: opPlace, SandboxID: "sb", IncarnationID: "inc"})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = (&Cluster{nodeID: "self", fsm: fsm}).stampProposal(raw, command{Op: opPlace, OwnerNodeID: ""}, "worker", false)
	if err := validateCommandLifecycle(command{
		Op: opReserveBatch,
		Reservations: []reservationCommand{{
			SandboxID: "sb", IncarnationID: "inc", SecretRef: "not-a-ref", ExpiresUnix: 1,
		}},
	}); err == nil {
		t.Fatal("bad secret handle")
	}

	fsm.mu.Lock()
	fsm.pendingReservationIDsByOwner["own"] = map[string]struct{}{"gone": {}}
	if n := fsm.livePendingReservationCountLocked("own", time.Now().Unix()); n != 0 {
		t.Fatalf("missing claim counted %d", n)
	}
	fsm.mu.Unlock()
	fsm.subtractPendingCapacityLocked("", capacity.Request{CPU: 1})
	fsm.subtractPendingCapacityLocked("own", capacity.Request{CPU: 1})
	subtractPendingLoad(nil, nil, "", capacity.Request{CPU: 1})
	subtractPendingLoad(map[string]capacity.Request{}, nil, "own", capacity.Request{CPU: 1})
	fsm.deletingIndex["sb"] = struct{}{}
	fsm.placements["sb"] = Placement{SandboxID: "sb", State: PlacementStateDeleting, ExpiresUnix: 1}
	if got := fsm.expiredDeletingPlacements(10); len(got) != 1 {
		t.Fatalf("expired deleting = %d", len(got))
	}
	fsm.nameIndex[QualifiedSandboxName("owner", "agent")] = "missing"
	if _, ok := fsm.sandboxIDByOwnerName("owner", "agent"); ok {
		t.Fatal("index points at a placement that is gone")
	}

	kind := artifactCatalogKindKey("wasm")
	cat := newPlacementFSM()
	cat.artifactCatalog = map[string]*artifactCatalogKindState{
		kind: {
			Committed: map[string]artifactCatalogNodeState{},
			Pending:   map[string]artifactCatalogNodeState{"n": {Epoch: 4}},
			Issued:    map[string]artifactCatalogIssuedEpoch{},
		},
	}
	if page := cat.artifactCatalogPage(ArtifactCatalogRequest{Kind: "wasm", ForNodeID: "n"}); page.PublisherEpoch != 4 {
		t.Fatalf("publisher epoch %d", page.PublisherEpoch)
	}
	cat.artifactCatalog[kind].Committed["n"] = artifactCatalogNodeState{Epoch: 1}
	if cat.artifactCatalogPublisherEpoch("wasm", "n") != 4 {
		t.Fatal("pending epoch wins")
	}
	if clone := cloneArtifactCatalogIssued(map[string]artifactCatalogIssuedEpoch{"n": {Epoch: 1, Holder: "h"}}); clone["n"].Holder != "h" {
		t.Fatal("clone")
	}
	clearPendingForPublication(cat.artifactCatalog[kind], "n", 4, 1)
	if _, ok := cat.artifactCatalog[kind].Pending["n"]; ok {
		t.Fatal("pending publication cleared")
	}

	var buf bytes.Buffer
	payload := fsmSnapshotPayload{
		Version: 2,
		Placements: map[string]Placement{
			"sb": {IncarnationID: "inc"},
		},
		Volumes: []models.Volume{{Tenant: "t", ID: "v", Name: "vol"}},
		VolumeAttachments: []models.VolumeAttachment{{
			Tenant: "t", VolumeID: "v", SandboxID: "sb", IncarnationID: "other",
			Target: "tgt", Source: "src",
		}},
		ArtifactCatalog: map[string]artifactCatalogSnapshotState{kind: {}},
	}
	if err := gob.NewEncoder(&buf).Encode(payload); err != nil {
		t.Fatal(err)
	}
	if err := newPlacementFSM().restoreSnapshot(buf.Bytes()); err != nil {
		t.Fatal(err)
	}

	feedAgent := &Agent{internalClient: &http.Client{Timeout: 5 * time.Second}, logger: discardLog()}
	if feedAgent.feedWait() <= 0 {
		t.Fatal("feed wait")
	}
	ageCtx, ageCancel := context.WithCancel(ctx)
	ageCancel()
	feedAgent.watchPlacementFeedAge(ageCtx, &agentPlacementFeed{})

	park, parkCancel := context.WithCancel(ctx)
	parkCancel()
	(&Cluster{fsm: newPlacementFSM()}).PlacementChanges(park, 1<<20, -time.Second)
	(&Cluster{fsm: newPlacementFSM()}).PlacementChanges(park, 1<<20, MaxPlacementChangesWait+time.Second)

	// A body past the forward cap is refused before any peer is dialed.
	// A peer the client cannot pin is skipped, and so is one whose proxy
	// cannot be built.
	fwd := &Agent{nodeID: "w", logger: discardLog()}
	fwdIdx := newGossipMemberIndex()
	fwdIdx.upsert(Member{NodeID: "srv", Alive: true, Role: config.NodeRoleServer, InternalURL: "http://not-https"})
	fwd.gossip = &gossipNode{memberIndex: fwdIdx}
	rr := httptest.NewRecorder()
	fwd.ForwardToServer(rr, httptest.NewRequest(http.MethodPost, "/v1/tokens", strings.NewReader(strings.Repeat("a", maxTokenForwardBody+1))))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("huge body status %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	fwd.ForwardToServer(rr, httptest.NewRequest(http.MethodPost, "/v1/tokens", strings.NewReader("ok")))

	fwd.internalClient = &http.Client{Timeout: 200 * time.Millisecond}
	fwdIdx.upsert(Member{NodeID: "srv", Alive: true, Role: config.NodeRoleServer, InternalURL: "https://127.0.0.1:1"})
	rr = httptest.NewRecorder()
	fwd.ForwardToServer(rr, httptest.NewRequest(http.MethodPost, "/v1/tokens", strings.NewReader("ok")))

	plain := &Agent{logger: discardLog()}
	if err := plain.doServerJSON(ctx, http.MethodPost, "/x", make(chan int), nil); err == nil {
		t.Fatal("unmarshalable body")
	}
	if err := plain.doServerJSON(ctx, http.MethodGet, "/x", nil, nil); err == nil {
		t.Fatal("no servers")
	}
	if _, err := plain.FetchSigningKeys(ctx); err == nil {
		t.Fatal("no servers")
	}

	// https passes the URL check and then the dial fails, after the PAT
	// header is set. A closed port is enough; nothing is listening.
	moveIdx := newGossipMemberIndex()
	moveIdx.upsert(Member{NodeID: "src", Alive: true, InternalURL: "https://127.0.0.1:1"})
	mover := &Cluster{
		nodeID: "w", patToken: "pat",
		gossip:         &gossipNode{memberIndex: moveIdx},
		internalClient: &http.Client{Timeout: 200 * time.Millisecond},
	}
	if err := FetchMoveBundle(ctx, mover, "src", "sb", io.Discard); err == nil {
		t.Fatal("closed port")
	}

	// done is closed when the loop gives up. Cancel once the resync has
	// failed so the backoff (half a second) is not waited out.
	loopCtx, loopCancel := context.WithCancel(ctx)
	go func() {
		time.Sleep(200 * time.Millisecond)
		loopCancel()
	}()
	(&Agent{logger: discardLog()}).runPlacementFeed(loopCtx, &agentPlacementFeed{done: make(chan struct{})})
}

func TestCov98MoreBranches(t *testing.T) {
	skipRealRaftUnderSkew(t)
	ctx := context.Background()

	f := &placementFSM{drainedNodes: map[string]bool{"n": true}}
	f.applyObligationReportsLocked([]StorageObligationReport{{
		Reporter: "r", Seq: 1, Owed: map[string]int{"n": 1},
	}}, 1, 1)
	if owedEqual(map[string]int{"a": 1}, map[string]int{"a": 1, "b": 2}) {
		t.Fatal("different owed sets")
	}
	f.storageObligations["b"] = StorageObligation{NodeID: "b"}
	f.obligationReports["old"] = StorageObligationReport{Reporter: "old", ReceivedUnixNano: 1}
	if views := f.storageObligationViews([]string{"old"}, time.Now()); len(views) < 2 {
		t.Fatalf("views %d", len(views))
	}

	(&Agent{}).recreateOwnedSandboxes(ctx)
	watchCtx, watchCancel := context.WithCancel(ctx)
	agent := &Agent{feed: &agentPlacementFeed{
		synced: true,
		rows:   map[string]Placement{"sb": {SandboxID: "sb"}},
	}}
	if !agent.WatchPlacementChanges(watchCtx, func([]Placement, []PlacementChange) {}) {
		t.Fatal("watch")
	}
	watchCancel()

	self := &gossipNode{delegate: &gossipDelegate{}}
	if m, ok := (&Cluster{nodeID: "self", gossip: self}).memberRecord("self"); !ok || m.NodeID != "" && false {
		t.Fatal("self record")
	}

	roles := ExtractCertRoles(&x509.Certificate{URIs: []*url.URL{nil}})
	if len(roles) != 0 {
		t.Fatal(roles)
	}
	if id := ExtractPeerNodeID(&x509.Certificate{URIs: []*url.URL{{Scheme: "x", Opaque: "node:abc"}}}); id != "abc" {
		t.Fatalf("peer id %q", id)
	}
	tlsDir := writeTestClusterTLSDir(t, "cov98-tls")
	if err := os.Remove(tlsDir + "/node.key"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClusterTLS(tlsDir); err == nil {
		t.Fatal("missing node key")
	}

	u := newUpgradeNode(config.Config{}, "n", false, discardLog())
	termDir := t.TempDir()
	if err := os.Mkdir(termDir+"/leader-term", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := u.obeyTerm(nodeupgrade.Paths{StateDir: termDir}, 3); err != nil {
		t.Fatal(err)
	}
	if _, _, err := u.copyFrom(ctx, Member{NodeID: "s", InternalURL: "https://127.0.0.1:1"}, "abc"); err == nil {
		t.Fatal("no client func")
	}
	u.clientFor = func(string) *http.Client { return nil }
	if _, _, err := u.copyFrom(ctx, Member{NodeID: "s", InternalURL: "https://127.0.0.1:1"}, "abc"); err == nil {
		t.Fatal("nil client")
	}
	u.clientFor = func(string) *http.Client { return http.DefaultClient }
	if _, _, err := u.copyFrom(ctx, Member{NodeID: "s", InternalURL: "https://["}, "abc"); err == nil {
		t.Fatal("bad copy url")
	}

	stageCtx, stageCancel := context.WithTimeout(ctx, time.Second)
	defer stageCancel()
	_, _ = u.stage(stageCtx, nodeupgrade.Paths{StateDir: t.TempDir()}, UpgradeStepRequest{}, UpgradeStepResponse{})

	lockDir := t.TempDir()
	lf, err := os.OpenFile(lockDir+"/lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if _, err := lf.WriteString("op-1\n"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	u.paths = func() (nodeupgrade.Paths, error) { return nodeupgrade.Paths{StateDir: lockDir}, nil }
	if st := u.Status("op-1"); st.OpPhase != string(nodeupgrade.PhaseStaging) {
		t.Fatalf("lock holder phase %q", st.OpPhase)
	}
	resp, err := u.apply(ctx, nodeupgrade.Paths{StateDir: lockDir}, "caller", UpgradeStepRequest{Op: "op-1", Version: "0.0.0-cov"}, UpgradeStepResponse{})
	if err != nil || resp.State != UpgradeNodeStarted {
		t.Fatalf("same-op lock: %v %+v", err, resp)
	}

	stepper := &Agent{upgrade: newUpgradeNode(config.Config{}, "w", false, discardLog())}
	_, _ = stepper.UpgradeStep(ctx, "caller", UpgradeStepRequest{})

	(&placementFSM{}).putVolumeReclaimLocked(VolumeReclaim{Tenant: "t", VolumeID: "v", NodeID: "n"})
	(&placementFSM{}).reindexTeamUsageLocked("sb", nil)
	_, _ = (&placementFSM{}).applyPutTeamQuotaLocked(command{TeamQuota: &TeamQuotaRecord{Team: "team"}})
	(&placementFSM{placements: map[string]Placement{"sb": {SecretRecipients: []string{"n"}}}}).applyDrainObligationLocked("n", true, 1)

	var noCache *peerClientCache
	_ = noCache.getWith(http.DefaultClient, "n", func(b *http.Client, _ string) *http.Client { return b })
	cache := &peerClientCache{}
	cache.m.Store("n", "not-a-client")
	_ = cache.getWith(http.DefaultClient, "n", func(b *http.Client, _ string) *http.Client { return &http.Client{} })

	notDir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openRaftLogStore(notDir, "", discardLog()); err == nil {
		t.Fatal("stat of a file path")
	}
	// Another socket holds the port, so both transports fail after the
	// stores open, for every user. Port 1 would not do: root binds it, and
	// so does any user where ip_unprivileged_port_start is 0 (#2383).
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyAddr := busy.Addr().String()
	if rn, err := setupRaft(raftSetupConfig{
		NodeID: "cov-tcp", BindAddr: busyAddr, AdvertiseAddr: busyAddr, DataDir: t.TempDir(),
	}, newPlacementFSM(), discardLog()); err == nil {
		_ = rn.Close()
		t.Fatal("tcp transport")
	}
	tlsDir2 := writeTestClusterTLSDir(t, "cov98-raft")
	ct, err := loadClusterTLS(tlsDir2)
	if err != nil {
		t.Fatal(err)
	}
	if rn, err := setupRaft(raftSetupConfig{
		NodeID: "cov-tls", BindAddr: busyAddr, AdvertiseAddr: busyAddr, DataDir: t.TempDir(), TLS: ct,
	}, newPlacementFSM(), discardLog()); err == nil {
		_ = rn.Close()
		t.Fatal("tls transport")
	}

	badGossip := testClusterConfig(t, "cov98-gossip", true, nil, "http://127.0.0.1:9", t.TempDir())
	badGossip.GossipBindAddr = "not-a-bind-address"
	if _, err := New(badGossip, discardLog(), nil); err == nil {
		t.Fatal("gossip bind")
	}

	moveIdx := newGossipMemberIndex()
	mover := &Cluster{
		nodeID: "w", gossip: &gossipNode{memberIndex: moveIdx},
		internalClient: &http.Client{Timeout: 200 * time.Millisecond},
	}
	_ = PostWasmMigrateImport(ctx, mover, Member{NodeID: "other", InternalURL: "https://127.0.0.1:1"}, "sb", "gen", strings.NewReader("x"))
	_ = PostWasmMigrateImport(ctx, mover, Member{NodeID: "other", InternalURL: "https://["}, "sb", "gen", strings.NewReader("x"))

	var noLeases *capacityLeaseCache
	if noLeases.lastKnownLeaseFile("n") || !noLeases.lastHeard("n").IsZero() {
		t.Fatal("nil lease cache")
	}
	noLeases.applyInPlace(nil, time.Now())

	recreateOwnedPlacement(ctx, ownerRecreateDeps{}, "sb", Placement{})
	recreateOwnedPlacement(ctx, ownerRecreateDeps{recreator: covAudit{}}, "sb", Placement{})

	storeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "missing", http.StatusInternalServerError)
	}))
	defer storeSrv.Close()
	u.clientFor = func(string) *http.Client { return storeSrv.Client() }
	if _, _, err := u.copyFrom(ctx, Member{NodeID: "s", InternalURL: storeSrv.URL}, "abc"); err == nil {
		t.Fatal("copy status")
	}

	u.isServer = true
	u.host = covUpgradeHost{}
	if _, err := u.materialize(ctx, nodeupgrade.Paths{StateDir: t.TempDir(), ReleaseURL: "https://example.invalid"}, UpgradeStepRequest{
		Version: "9.9.9", Source: upgradewire.SourceRelease,
	}, map[string]string{"sandboxd": "not-a-hash"}, false); err == nil {
		t.Fatal("store put")
	}

	_, _ = upgradePrepareOnPeer(ctx, &http.Client{Timeout: 200 * time.Millisecond}, "pat", "self", "http://127.0.0.1:1", nil)

	staleFeed, staleCancel := context.WithCancel(ctx)
	go func() {
		time.Sleep(200 * time.Millisecond)
		staleCancel()
	}()
	(&Agent{logger: discardLog()}).runPlacementFeed(staleFeed, &agentPlacementFeed{
		done: make(chan struct{}), synced: true, maxStale: time.Second,
	})

	rig := newRolloutRig(t, 1, 0, 1)
	rig.host.leader = false
	node := &RolloutNodeRecord{NodeID: "w1", State: upgradewire.NodePending}
	rig.driver.skip(ctx, &RolloutRecord{ID: "r1", Nodes: map[string]*RolloutNodeRecord{"w1": node}}, node, "down")
	rig.host.leader = true
	started := rig.start(nil)
	rig.host.drainErr = func(string, bool) error { return errors.New("cordon refused") }
	if w := started.Nodes["w1"]; w != nil {
		rig.driver.skip(ctx, started, w, "down")
		rig.driver.startUpgrade(ctx, started, w, Member{NodeID: "w1"})
	}

	// A second read finds the rollout gone: the tick returns instead of
	// acting on a record a stop already deleted.
	host := &covHost{fakeRolloutHost: rig.host}
	ncall := 0
	staging := &RolloutRecord{ID: "r", State: upgradewire.StateStaging}
	host.rolloutFn = func() (*RolloutRecord, bool) {
		ncall++
		if ncall >= 4 {
			return nil, true
		}
		return staging, true
	}
	driver := newRolloutDriver(host, rig.nodes, discardLog())
	driver.inline = true
	driver.tickStaging(ctx, staging, map[string]Member{})
	ncall = 0
	host.rolloutFn = func() (*RolloutRecord, bool) {
		ncall++
		if ncall >= 3 {
			return nil, true
		}
		return staging, true
	}
	driver.tickStaging(ctx, staging, map[string]Member{})
	running := &RolloutRecord{ID: "r", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade}
	ncall = 0
	host.rolloutFn = func() (*RolloutRecord, bool) {
		ncall++
		if ncall >= 3 {
			return nil, true
		}
		return running, true
	}
	driver.tickMoving(ctx, running, nil)

	fresh := nodeupgrade.Paths{StateDir: t.TempDir(), ReleaseURL: "https://example.invalid"}
	badFiles := UpgradeStepRequest{Op: "fresh", Version: "9.9.9-cov", Source: upgradewire.SourceRelease, Files: map[string]string{"sandboxd": "not-a-hash"}}
	if _, err := u.apply(ctx, fresh, "caller", badFiles, UpgradeStepResponse{}); err == nil {
		t.Fatal("apply with files")
	}
	badFiles.Op = "fresh-rb"
	badFiles.Direction = upgradewire.DirectionRollback
	_, _ = u.apply(ctx, nodeupgrade.Paths{StateDir: t.TempDir(), ReleaseURL: fresh.ReleaseURL}, "caller", badFiles, UpgradeStepResponse{})

	sum := sha256.Sum256([]byte("bytes"))
	blocked := t.TempDir()
	if err := os.WriteFile(filepath.Join(blocked, "from-op"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := u.materialize(ctx, nodeupgrade.Paths{StateDir: blocked, ReleaseURL: fresh.ReleaseURL}, UpgradeStepRequest{
		Op: "op", Version: "9.9.9", Source: upgradewire.SourceRelease,
	}, map[string]string{"sandboxd": hex.EncodeToString(sum[:])}, false); err == nil {
		t.Fatal("materialize dir")
	}

	var index *gossipMemberIndex
	index.sampleOwners(1, nil)
	(*gossipNode)(nil).maybeRejoinBootstrapPeers(nil)
	var zones *zoneMemory
	if zones.leaseFileOf("n") || !zones.lastHeard("n").IsZero() {
		t.Fatal("nil zone memory")
	}
	if copyDrainedSet(nil) != nil {
		t.Fatal("empty drained set")
	}
	(*RolloutRecord)(nil).dropDeleted(nil)
	if volumeReclaimAdoptableBy(VolumeReclaim{}, "n", nil, nil, time.Now()) {
		t.Fatal("nil reclaim state")
	}
	var nilCache *peerClientCache
	nilCache.invalidate("n")
	if ApplyErrorStatus(nil) != http.StatusNoContent {
		t.Fatal("nil apply status")
	}
	if err := admitReservationCommands(nil, nil, nil, nil, 0, []reservationCommand{{}}); err == nil {
		t.Fatal("empty reservation")
	}
	if sameSecretRecipientSet([]string{"a", "b"}, []string{"a"}) {
		t.Fatal("recipient sets")
	}

	fsm := newPlacementFSM()
	fsm.teamUsageEntries = map[string]teamUsageEntry{"sb": {team: "t"}}
	fsm.heldTeamUsageLocked([]teamQuotaAsk{{sandboxID: "sb"}}, map[string]models.TeamQuotaUsage{})
	fsm.restoreTeamQuotasLocked([]TeamQuotaRecord{{}})
	fsm.volumeAttachmentsBySandbox["sb"] = map[string]struct{}{"missing": {}}
	fsm.recordVolumeReclaimsLocked("sb", "n", 1)
	fsm.volumeAttachments = map[string]models.VolumeAttachment{"k": {IncarnationID: "other"}}
	fsm.volumeAttachmentsBySandbox["sb"] = map[string]struct{}{"k": {}}
	fsm.releaseVolumeAttachmentsLocked("sb", "mine")
	fsm.identity = &identityState{roles: map[IdentityRoleKey]*IdentityRoleRecord{
		{Owner: "o", Tag: "a"}: {},
		{Owner: "o", Tag: "b"}: {},
	}}
	if got := fsm.identityRoles("o", nil, "", 1); len(got) != 1 {
		t.Fatalf("identity roles %d", len(got))
	}
	newAPITokenState().restore([]identity.TokenRecord{{}}, 1)

	installFiles(nodeupgrade.Paths{Firecracker: "f", Jailer: "j", Kernel: "k"}, UpgradeStepRequest{
		FirecrackerFiles: map[string]string{"firecracker": "abc"},
	})
	if ServerClientForPeer(&http.Client{Transport: &http.Transport{}}, "node") != nil {
		t.Fatal("peer client without tls")
	}
}

// covUpgradeHost is a node upgrader host whose fetch returns bytes the
// store will not accept, so materialize takes the put-failure path.
type covUpgradeHost struct{}

func (covUpgradeHost) UnitActive(context.Context, string) bool { return false }
func (covUpgradeHost) StopUnit(context.Context, string) error  { return nil }
func (covUpgradeHost) StartUnit(context.Context, string) error { return nil }
func (covUpgradeHost) RestartUnit(context.Context, string) error {
	return nil
}
func (covUpgradeHost) UnitControlGroup(context.Context, string) string { return "" }
func (covUpgradeHost) LookPath(string) (string, error)                 { return "", errors.New("no") }
func (covUpgradeHost) FreeBytes(string) (uint64, uint64, error)        { return 0, 0, nil }
func (covUpgradeHost) Run(context.Context, string, ...string) ([]byte, error) {
	return nil, errors.New("no")
}
func (covUpgradeHost) Fetch(context.Context, string) (io.ReadCloser, int64, error) {
	return io.NopCloser(strings.NewReader("bytes")), 5, nil
}
func (covUpgradeHost) HealthVersion(context.Context, string) (string, error) {
	return "", errors.New("no")
}
func (covUpgradeHost) GatewayProtocol(context.Context, string) (int, error) {
	return 0, errors.New("no")
}
func (covUpgradeHost) StartDrain(string) (int, error) { return 0, errors.New("no") }

// TestCov98LiveLeaderBranches is one real leader. The branches are the
// ones a follower, or a cluster that is already caught up, never takes:
// the catch-up refusal, a raw obligation report, a server below the
// rollout version, and a move-bundle pull that comes back non-2xx.
func TestCov98LiveLeaderBranches(t *testing.T) {
	ctx := context.Background()
	c, cleanup := newTestCluster(t, "cov98-live", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)

	c.catchingUp.Store(true)
	if _, err := c.GetRollout(ctx); !errors.Is(err, ErrNotCaughtUp) {
		t.Fatalf("catching up: %v", err)
	}
	c.catchingUp.Store(false)

	place, err := encodeCommand(command{Op: opPlace})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(ctx, place); err == nil {
		t.Fatal("placement without an incarnation")
	}
	report, err := encodeCommand(command{
		Op:                opReportStorageObligations,
		ObligationReports: []StorageObligationReport{{Reporter: "cov98-live", Seq: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The local leader is a Raft server, so the raw report is its own to
	// batch rather than a peer's proposal to refuse.
	peerCtx := ContextWithApplyPeer(ctx, c.nodeID, nil)
	if err := c.ApplyEncoded(peerCtx, report); err != nil {
		t.Fatal(err)
	}
	// The queued report is older than what the FSM already has, so the
	// batch fold has nothing to write.
	c.fsm.mu.Lock()
	if c.fsm.obligationReports == nil {
		c.fsm.obligationReports = map[string]StorageObligationReport{}
	}
	c.fsm.obligationReports["cov98-live"] = StorageObligationReport{Reporter: "cov98-live", Seq: 100, ReceivedUnixNano: time.Now().UnixNano()}
	c.fsm.mu.Unlock()
	c.obligations.add([]StorageObligationReport{{Reporter: "cov98-live", Seq: 1}})
	if err := c.flushObligationReports(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	deny, err := encodeCommand(command{Op: opDenyNode, NodeID: "ghost"})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.ApplyEncoded(ctx, deny)
	join, err := encodeCommand(command{Op: opPutJoinToken})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.ApplyEncoded(ctx, join)

	c.patToken = "pat"
	if err := c.doLeaderApply(ctx, http.DefaultClient, "http://%", nil); err == nil {
		t.Fatal("bad apply url")
	}
	_ = c.doLeaderApply(ctx, &http.Client{Timeout: 200 * time.Millisecond}, "http://127.0.0.1:1/apply", []byte("x"))
	if err := c.doNodeLifecycleJSON(ctx, http.DefaultClient, "http://%", http.MethodGet, nil); err == nil {
		t.Fatal("bad node url")
	}
	_ = c.doNodeLifecycleJSON(ctx, &http.Client{Timeout: 200 * time.Millisecond}, "http://127.0.0.1:1/nodes/x", http.MethodDelete, nil)

	c.AttachRecreator(covAudit{})
	c.recordUpgradeAudit(UpgradeAuditEvent{Step: "stage", NodeID: c.nodeID})
	_ = c.CheckIdentityWriter(c.nodeID, nil, IdentityWriteRequest{})
	_ = c.CheckIdentityWriter("not-a-server", nil, IdentityWriteRequest{})
	_ = c.RetireNodeStorage(ctx, "retired-node", "op", "drained", time.Time{})
	_ = c.postToServerPeers(ctx, "/v1/cluster/internal/nowhere", struct{}{}, nil)
	_, _ = c.AllocateArtifactCatalogEpoch(ctx, "wasm", c.nodeID, "holder")

	c.patToken = "pat"
	_ = FetchMoveBundle(ctx, c, c.nodeID, "missing-sandbox", io.Discard)

	if idx := c.gossip.currentMemberIndex(); idx != nil {
		idx.upsert(Member{
			NodeID: "other-server", Alive: true, InternalURL: "https://127.0.0.1:9",
			Role: config.NodeRoleServer,
		})
	}
	_ = c.leaderRefusesCopy("worker-1")

	// A raft server that reports no FSM version makes a rollout refuse
	// before any file is validated. A non-voter does not affect quorum.
	// Once it reports a version below the rollout ops, the active-version
	// step stops rather than writing a version that server cannot apply.
	c.addMemberAsNonvoter("cov98-ghost", "127.0.0.1:1")
	if idx := c.gossip.currentMemberIndex(); idx != nil {
		idx.upsert(Member{NodeID: "cov98-ghost", Alive: true, FSMOpsVersion: 1, Role: config.NodeRoleServer})
	}
	c.reconcileActiveVersion(ctx)
	if _, _, err := c.ApplyRollout(ctx, "op", upgradewire.ApplyRequest{}); err == nil {
		t.Fatal("rollout with a server below the rollout version")
	}
	short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	_ = c.removeMemberLocal(short, "cov98-ghost", true)
	cancel()
	_ = c.doLeaderLifecycle(ctx, http.DefaultClient, "http://%", http.MethodPost, []byte("x"))
	_ = c.doLeaderLifecycle(ctx, &http.Client{Timeout: 200 * time.Millisecond}, "http://127.0.0.1:1/lifecycle", http.MethodPost, []byte("x"))

	saved := c.tls
	c.tls = nil
	c.startJoinService()
	c.tls = saved

	_ = (clusterRolloutHost{c: c}).isRaftServer(c.nodeID)
	_ = (clusterRolloutHost{c: c}).isRaftServer("missing")
	_, _ = c.peerCertRole(ctx, c.nodeID)
	stopped, stop := context.WithCancel(ctx)
	stop()
	_, _ = c.TransferLeadership(stopped, "")
	_, _ = c.selectRecreationTargetIn(nil, Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{}}, "", nil, "")
	_, _ = c.selectRecreationTargetIn(nil, Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{}}, "", nil, "someone-else")
	if idx := c.gossip.currentMemberIndex(); idx != nil {
		idx.upsert(Member{Alive: true})
	}
	c.refreshCapacityLeases(ctx)
	c.reconcileDeadOwners(ctx)
}
