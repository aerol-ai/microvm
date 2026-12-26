package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/clustercreate"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// apiRecordingRuntime is a minimal runtime stub for v1 handler tests that
// need CreateSandbox/CreateSandboxWithID or DestroySandbox to succeed.
type apiRecordingRuntime struct {
	noopRuntime
	createErr    error
	createDelay  time.Duration // optional; lets promote win the overlap race
	destroyIDs   []string
	destroyErr   error
	createCalls  int
	lastCreateID string
	// timingSource, when set, makes Create populate the docker.CreateTiming
	// recorder carried on ctx — mimicking what the real docker runtime does so
	// handler tests can assert the create→readiness Server-Timing attribution
	// is threaded through service.CreateSandbox.
	timingSource string
	// gate, when set, parks every Create until it opens and counts the
	// creates itself: a create still running while retries of it arrive.
	gate *createGate
}

// createGate holds creates for the concurrent-retry tests. It is a pointer
// field so runtimes that embed apiRecordingRuntime by value stay copyable.
type createGate struct {
	hold    chan struct{}
	entered chan struct{}
	once    sync.Once
	mu      sync.Mutex
	calls   int
}

func newCreateGate() *createGate {
	return &createGate{hold: make(chan struct{}), entered: make(chan struct{})}
}

func (g *createGate) creates() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func (r *apiRecordingRuntime) Create(ctx context.Context, _ models.CreateSandboxRequest, sandboxID, _ string, _ []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	if g := r.gate; g != nil {
		g.mu.Lock()
		g.calls++
		g.mu.Unlock()
		g.once.Do(func() { close(g.entered) })
		<-g.hold
		return &models.SandboxRuntimeState{SandboxID: sandboxID, ContainerID: "ctr-" + sandboxID, ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted}, nil
	}
	if r.createDelay > 0 {
		select {
		case <-time.After(r.createDelay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r.createCalls++
	r.lastCreateID = sandboxID
	if r.timingSource != "" {
		if tm := docker.CreateTimingFrom(ctx); tm != nil {
			tm.RuntimeWaitMS = 12.5
			tm.ToolboxWaitMS = 34.0
			tm.Source = r.timingSource
		}
	}
	if r.createErr != nil {
		return nil, r.createErr
	}
	return &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: "ctr-" + sandboxID,
		ContainerIP: "10.0.0.2",
		Status:      models.SandboxStatusStarted,
	}, nil
}

func (r *apiRecordingRuntime) Destroy(_ context.Context, sandbox *models.Sandbox) error {
	if sandbox != nil {
		r.destroyIDs = append(r.destroyIDs, sandbox.ID)
	}
	return r.destroyErr
}

func (r *apiRecordingRuntime) ListManaged(context.Context) (map[string]*models.SandboxRuntimeState, error) {
	return map[string]*models.SandboxRuntimeState{}, nil
}

func (r *apiRecordingRuntime) PushAllowedPorts(context.Context, string, string, []int) error {
	return nil
}

func (r *apiRecordingRuntime) Start(_ context.Context, sandboxID string) (*models.SandboxRuntimeState, error) {
	return &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: "ctr-" + sandboxID,
		ContainerIP: "10.0.0.5",
		Status:      models.SandboxStatusStarted,
	}, nil
}

func (r *apiRecordingRuntime) Stop(_ context.Context, _ string) error { return nil }

func (r *apiRecordingRuntime) ApplyEgressPolicy(string, []string, []string) error { return nil }
func (r *apiRecordingRuntime) ClearEgressPolicy(string, []string, []string) error { return nil }
func (r *apiRecordingRuntime) ApplyNetworkBlockAll(string) error                  { return nil }
func (r *apiRecordingRuntime) ClearNetworkBlockEgress(string) error               { return nil }
func (r *apiRecordingRuntime) ClearNetworkBlockIngress(string) error              { return nil }

type promoteStubCluster struct {
	*cluster.Noop
	recordCalls   []string
	recordSpecs   []*models.CreateSandboxRequest
	recordMarks   []bool // each promote carried WithTeamQuotaAdmission's mark
	recordErr     error
	recordDelay   time.Duration
	cancelCalls   []string
	cancelErr     error
	deleteCalls   []string
	deleteErr     error
	selfNodePanic bool
	placementInc  string
	// onRecord runs inside RecordPlacement with the promoted id.
	onRecord func(string)
	// pausedHint is what CreatesPausedHint answers (cluster.CreatesPausedHinter).
	pausedHint bool
}

func (c *promoteStubCluster) CreatesPausedHint() bool { return c.pausedHint }

func (c *promoteStubCluster) PlacementOf(id string) (cluster.Placement, bool) {
	if strings.TrimSpace(c.placementInc) == "" {
		return cluster.Placement{}, false
	}
	return cluster.Placement{SandboxID: id, OwnerNodeID: c.SelfNodeID(), IncarnationID: c.placementInc}, true
}

func (c *promoteStubCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	out := make(map[string]cluster.Placement, len(ids))
	for _, id := range ids {
		incarnationID := strings.TrimSpace(c.placementInc)
		if incarnationID == "" {
			incarnationID = "inc-" + id
		}
		out[id] = cluster.Placement{
			SandboxID: id, OwnerNodeID: c.Noop.SelfNodeID(), IncarnationID: incarnationID,
			SecretRecipients: []string{c.Noop.SelfNodeID()}, State: cluster.PlacementStateReserved,
			ExpiresUnix: time.Now().Add(time.Minute).Unix(),
		}
	}
	return out, nil
}

func (c *promoteStubCluster) SelfNodeID() string {
	if c.selfNodePanic {
		panic("seal leg panic")
	}
	return c.Noop.SelfNodeID()
}

func (c *promoteStubCluster) RecordPlacement(ctx context.Context, id string, spec *models.CreateSandboxRequest, placementSecrets cluster.PlacementSecrets) error {
	if c.recordDelay > 0 {
		time.Sleep(c.recordDelay)
	}
	// Append before returning err so "errored but committed" (§7.2) is the
	// default stub behavior — a client-side Raft error after FSM apply.
	c.recordCalls = append(c.recordCalls, id)
	c.recordSpecs = append(c.recordSpecs, spec)
	c.recordMarks = append(c.recordMarks, cluster.TeamQuotaAdmissionMarked(ctx))
	if c.onRecord != nil {
		c.onRecord(id)
	}
	if incarnationID := strings.TrimSpace(placementSecrets.IncarnationID); incarnationID != "" {
		c.placementInc = incarnationID
	}
	return c.recordErr
}

func (c *promoteStubCluster) CancelReservation(_ context.Context, id string) error {
	c.cancelCalls = append(c.cancelCalls, id)
	return c.cancelErr
}

func (c *promoteStubCluster) DeletePlacement(_ context.Context, id string) error {
	c.deleteCalls = append(c.deleteCalls, id)
	return c.deleteErr
}

func (c *promoteStubCluster) DeletePlacementExact(ctx context.Context, id, _, _ string) error {
	return c.DeletePlacement(ctx, id)
}

func newClusterCreateHarness(t *testing.T, rt *apiRecordingRuntime, stub cluster.Client) (*handlers, *storepkg.Store) {
	t.Helper()
	return newClusterCreateHarnessWithConfig(t, rt, stub, nil)
}

func newClusterCreateHarnessWithConfig(t *testing.T, rt *apiRecordingRuntime, stub cluster.Client, mutate func(*config.Config)) (*handlers, *storepkg.Store) {
	t.Helper()
	st, err := storepkg.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mgr, err := mounts.New(slog.New(slog.NewTextHandler(io.Discard, nil)), mounts.Config{
		RootDir: filepath.Join(t.TempDir(), "mounts"),
		CredDir: filepath.Join(t.TempDir(), "cred"),
	})
	if err != nil {
		t.Fatalf("mounts.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, singleNode := stub.(*cluster.Noop)
	cfg := config.Config{
		Runtime:           models.RuntimeDocker,
		ToolboxPort:       4321,
		EnableCaddy:       false,
		EnableCluster:     !singleNode,
		HTTPClientTimeout: time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	caddyClient := caddy.New(cfg)
	// A config with Firecracker on offers it too, as a host whose probe
	// found it would.
	host := capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384}
	if cfg.EnableFirecracker {
		host.SupportedRuntimes = []string{models.RuntimeDocker, models.RuntimeFirecracker}
	}
	admitter := capacity.New(
		host,
		capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1},
		nil,
	)
	ciph, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "secrets.key"))
	if err != nil {
		t.Fatalf("secrets.NewCipher: %v", err)
	}
	svc := service.New(cfg, logger, st, rt, nil, caddyClient, ciph, mgr, admitter)
	svc.AttachCluster(stub)
	return &handlers{deps: Deps{Service: svc, Logger: logger}}, st
}

func TestCreateSandboxOnSelectedNode_PromoteSuccess(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-reserved")

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
	stHdr := rr.Header().Get("Server-Timing")
	if !strings.Contains(stHdr, "create;dur=") {
		t.Fatalf("Server-Timing = %q, want create duration", stHdr)
	}
	if !strings.Contains(stHdr, "cluster_seal;dur=") || !strings.Contains(stHdr, "cluster_promote;dur=") {
		t.Fatalf("Server-Timing = %q, want cluster_seal and cluster_promote stages", stHdr)
	}
	if rt.lastCreateID != "sb-reserved" {
		t.Fatalf("create id = %q, want sb-reserved", rt.lastCreateID)
	}
	if len(stub.recordCalls) != 1 || stub.recordCalls[0] != "sb-reserved" {
		t.Fatalf("RecordPlacement calls = %+v, want [sb-reserved]", stub.recordCalls)
	}
}

// Seal overlaps the local create; promote stays sequential and is instant in
// this stub. Wall clock should grow by about createDelay, not by another copy
// of the handler. A same-test baseline subtracts sqlite, keygen, and scheduler
// delay — a saturated `go test -race ./...` run has measured ~180ms here with
// the overlap intact, which blows a fixed "50ms + 80ms" budget.
func TestCreateSandboxOnSelectedNode_OverlapWallClockNearMax(t *testing.T) {
	const createDelay = 200 * time.Millisecond
	baseline := measureSelectedNodeCreate(t, 0, "sb-overlap-base")
	elapsed := measureSelectedNodeCreate(t, createDelay, "sb-overlap-wall")
	extra := elapsed - baseline
	// Slack covers the two runs seeing different CPU contention. It stays
	// below createDelay so paying the stub sleep twice still fails.
	const slack = 150 * time.Millisecond
	if extra > createDelay+slack {
		t.Fatalf("extra = %v (elapsed=%v baseline=%v), want ≤ %v; create delay should be paid once while seal overlaps",
			extra, elapsed, baseline, createDelay+slack)
	}
	if elapsed < createDelay {
		t.Fatalf("elapsed = %v, want ≥ createDelay=%v", elapsed, createDelay)
	}
}

func measureSelectedNodeCreate(t *testing.T, createDelay time.Duration, id string) time.Duration {
	t.Helper()
	rt := &apiRecordingRuntime{createDelay: createDelay}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	start := time.Now()
	h.createSandboxOnSelectedNode(rr, httpReq, models.CreateSandboxRequest{Image: "alpine:3.20"}, id)
	elapsed := time.Since(start)
	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Header().Get("Server-Timing"), "cluster_seal;dur=") {
		t.Fatalf("Server-Timing = %q, want cluster_seal stage", rr.Header().Get("Server-Timing"))
	}
	return elapsed
}

func TestCreateSandboxOnSelectedNode_CreateFailureCancelsReservation(t *testing.T) {
	rt := &apiRecordingRuntime{createErr: errors.New("runtime create failed")}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-fail")

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
	}
	// Promote only fires after the create leg succeeds, so the row is still
	// Reserved: retract cancels the reservation, never touches placements.
	if len(stub.cancelCalls) != 1 || stub.cancelCalls[0] != "sb-fail" {
		t.Fatalf("CancelReservation calls = %+v, want [sb-fail]", stub.cancelCalls)
	}
	if len(stub.deleteCalls) != 0 {
		t.Fatalf("DeletePlacement calls = %+v, want none on a reserved-row retract", stub.deleteCalls)
	}
}

// Create-FAIL must never promote: the row stays Reserved (charged to
// pending-create backpressure, invisible to the owner watcher) for the whole
// local create, even a slow one.
func TestCreateSandboxOnSelectedNode_CreateFailNeverPromotes(t *testing.T) {
	rt := &apiRecordingRuntime{
		createErr:   errors.New("runtime create failed"),
		createDelay: 40 * time.Millisecond,
	}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-promote-ok-create-fail")

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
	}
	if len(stub.recordCalls) != 0 {
		t.Fatalf("RecordPlacement calls = %+v, want none when create failed", stub.recordCalls)
	}
	if len(stub.cancelCalls) != 1 || stub.cancelCalls[0] != "sb-promote-ok-create-fail" {
		t.Fatalf("CancelReservation calls = %+v, want reserved-row retract", stub.cancelCalls)
	}
}

func TestCreateSandboxOnSelectedNode_RecordPlacementFailureRollsBack(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: errors.New("raft commit failed"),
	}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-promote-fail")

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rr.Code, rr.Body.String())
	}
	if len(rt.destroyIDs) != 1 || rt.destroyIDs[0] != "sb-promote-fail" {
		t.Fatalf("destroy ids = %+v, want rollback destroy", rt.destroyIDs)
	}
	// Errored-but-committed: stub recorded the place then returned err —
	// DeletePlacement is mandatory (§7.2); opDelete also releases a
	// still-Reserved row, so no separate CancelReservation.
	if len(stub.recordCalls) != 1 {
		t.Fatalf("RecordPlacement calls = %+v, want errored-but-committed apply", stub.recordCalls)
	}
	if len(stub.deleteCalls) != 1 || stub.deleteCalls[0] != "sb-promote-fail" {
		t.Fatalf("DeletePlacement calls = %+v, want [sb-promote-fail]", stub.deleteCalls)
	}
	if len(stub.cancelCalls) != 0 {
		t.Fatalf("CancelReservation calls = %+v, want none (opDelete covers Reserved)", stub.cancelCalls)
	}
}

func TestCreateSandboxOnSelectedNode_NormalizeRuntimeError(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{
		Image: "alpine:3.20", Runtime: models.RuntimeDocker, TemplateID: "tpl-x",
	}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "")

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
	}
	if rt.createCalls != 0 {
		t.Fatalf("Create calls = %d, want 0 on validation failure", rt.createCalls)
	}
}

func TestCreateSandboxOnSelectedNode_NilClusterUsesCreateSandbox(t *testing.T) {
	h := newHandlerWithStore(t)
	h.deps.Service.ClearClusterForTest()
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, models.CreateSandboxRequest{}, "")

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
	}
}

func TestCreateSandboxOnSelectedNode_SelfLocalWithoutReservation(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "")

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
	if len(stub.recordCalls) != 1 {
		t.Fatalf("RecordPlacement calls = %+v, want one promote", stub.recordCalls)
	}
}

func TestCreateSandboxOnSelectedNode_PromoteWithRegistrySecrets(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", ""), placementInc: "inc-test"}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{
		Image: "private.example.com/app:latest",
		Registry: &models.RegistryAuth{
			Server: "private.example.com", Username: "u", Password: "secret",
		},
	}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-secrets")

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
	if len(stub.recordCalls) != 1 || stub.recordCalls[0] != "sb-secrets" {
		t.Fatalf("RecordPlacement calls = %+v, want [sb-secrets]", stub.recordCalls)
	}
}

func TestCreateSandboxOnSelectedNode_RecordPlacementGenericError(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: errors.New("raft unavailable"),
	}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-raft-fail")

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rr.Code, rr.Body.String())
	}
	if len(rt.destroyIDs) != 1 || len(stub.deleteCalls) != 1 || len(stub.cancelCalls) != 0 {
		t.Fatalf("destroy=%v delete=%v cancel=%v, want rollback destroy + DeletePlacement (no cancel)",
			rt.destroyIDs, stub.deleteCalls, stub.cancelCalls)
	}
}

func TestCreateSandboxOnSelectedNode_RecordPlacementNameConflict(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: cluster.ErrNameConflict,
	}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "")

	if rr.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body=%s", rr.Code, rr.Body.String())
	}
	if len(rt.destroyIDs) != 1 {
		t.Fatalf("destroy ids = %+v, want rollback destroy", rt.destroyIDs)
	}
	if len(stub.deleteCalls) != 1 {
		t.Fatalf("DeletePlacement calls = %+v, want self-wins promote-fail retract", stub.deleteCalls)
	}
}

// A local-only create on a paused cell: its promote, the only Raft write
// it makes, is refused with the pause. The local sandbox is rolled back and
// the caller gets the pause's 503 with its Retry-After, not a 500.
func TestCreateSandboxOnSelectedNode_LocalCreateWhilePaused(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: fmt.Errorf("cluster: fsm apply: %w", cluster.ErrCreatesPaused),
	}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionLocalOnly}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "")

	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != strconv.Itoa(cluster.CreatesPausedRetryAfterSeconds) {
		t.Fatalf("status = %d, Retry-After %q; want 503 and %d; body=%s", rr.Code, rr.Header().Get("Retry-After"),
			cluster.CreatesPausedRetryAfterSeconds, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), cluster.ErrCreatesPaused.Error()) || strings.Contains(rr.Body.String(), "fsm apply") {
		t.Fatalf("body = %s, want the pause's fixed words only", rr.Body.String())
	}
	if len(stub.recordCalls) != 1 || len(rt.destroyIDs) != 1 {
		t.Fatalf("promotes %+v, destroys %+v; want one promote and the local create rolled back", stub.recordCalls, rt.destroyIDs)
	}
	// The mark is what makes the leader check the pause (and the team
	// quota) on a promote with no reservation; the stub refuses whatever.
	if !stub.recordMarks[0] {
		t.Fatal("the local-only create's promote carries no WithTeamQuotaAdmission mark")
	}
	if h.deps.Service.CreateInFlightForTest(stub.recordCalls[0]) {
		t.Fatal("the refused create stayed marked as running")
	}
}

// A local-only create on a node that can tell creates are paused gets the
// pause's 503 before it boots: no runtime create, no promote.
func TestCreateSandboxOnSelectedNode_PausedEarlyBootsNothing(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", ""), pausedHint: true}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionLocalOnly}
	rr := httptest.NewRecorder()
	h.createSandboxOnSelectedNode(rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), req, "")

	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != strconv.Itoa(cluster.CreatesPausedRetryAfterSeconds) {
		t.Fatalf("status = %d, Retry-After %q; want 503 and %d; body=%s", rr.Code, rr.Header().Get("Retry-After"),
			cluster.CreatesPausedRetryAfterSeconds, rr.Body.String())
	}
	if rt.createCalls != 0 || len(stub.recordCalls) != 0 {
		t.Fatalf("runtime creates %d, promotes %v; want none", rt.createCalls, stub.recordCalls)
	}
}

// While paused, a retry with the Idempotency-Key of a create that landed
// before the pause still gets that sandbox: the v1 call site hands the
// key's id to the early check, which sees its row. A new key is refused
// early.
func TestCreateSandboxOnSelectedNode_PausedEarlyReplaysALandedKey(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)
	req := models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionLocalOnly}
	keyed := func(key string) (*httptest.ResponseRecorder, models.CreateSandboxResponse) {
		t.Helper()
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		r.Header.Set(clustercreate.HeaderIdempotencyKey, key)
		h.createSandboxOnSelectedNode(rr, withIdempotencyKey(r), req, "")
		var resp models.CreateSandboxResponse
		if rr.Code == http.StatusCreated {
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode: %v; body=%s", err, rr.Body.String())
			}
		}
		return rr, resp
	}
	rr, landed := keyed("key-landed")
	if rr.Code != http.StatusCreated || landed.ID == "" {
		t.Fatalf("the create before the pause = %d; body=%s", rr.Code, rr.Body.String())
	}

	stub.pausedHint = true
	creates, promotes := rt.createCalls, len(stub.recordCalls)
	rr, again := keyed("key-landed")
	if rr.Code != http.StatusCreated || again.ID != landed.ID {
		t.Fatalf("the keyed retry while paused = %d (id %q, want %q); body=%s", rr.Code, again.ID, landed.ID, rr.Body.String())
	}
	if rr, _ := keyed("key-new"); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a new key while paused = %d, want 503; body=%s", rr.Code, rr.Body.String())
	}
	if rt.createCalls != creates || len(stub.recordCalls) != promotes {
		t.Fatalf("while paused: %d runtime creates, %d promotes; want none (a replay and a refusal)",
			rt.createCalls-creates, len(stub.recordCalls)-promotes)
	}
}

// The create stays marked as running through its seal and promote, so the
// reconcile pass cannot place it, unmarked, in between.
func TestCreateSandboxOnSelectedNode_LocalCreateHeldThroughPromote(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	// With a delete-record grace, a young row with no placement is placed
	// by the reconcile pass (unplacedRowPlaceable).
	h, _ := newClusterCreateHarnessWithConfig(t, rt, stub, func(cfg *config.Config) { cfg.AuditDeletedGrace = time.Hour })
	var heldAtPromote []bool
	var replayed []int
	stub.onRecord = func(id string) {
		heldAtPromote = append(heldAtPromote, h.deps.Service.CreateInFlightForTest(id))
		// A reconcile pass after the seal, before the promote lands.
		n, err := h.deps.Service.ReplayClusterOwnership(context.Background())
		if err != nil {
			t.Errorf("a reconcile pass during the promote: %v", err)
		}
		replayed = append(replayed, n)
	}

	req := models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionLocalOnly}
	rr := httptest.NewRecorder()
	h.createSandboxOnSelectedNode(rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), req, "")

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d; body=%s", rr.Code, rr.Body.String())
	}
	if len(heldAtPromote) != 1 || !heldAtPromote[0] {
		t.Fatalf("marked as running at the promote: %v, want [true]", heldAtPromote)
	}
	if len(replayed) != 1 || replayed[0] != 0 {
		t.Fatalf("a reconcile pass during the promote placed %v sandboxes, want [0]", replayed)
	}
	if h.deps.Service.CreateInFlightForTest(stub.recordCalls[0]) {
		t.Fatal("the mark outlived the create path")
	}
}

func TestClusterCreateWrap_NilClusterUsesCreateSandbox(t *testing.T) {
	rt := &apiRecordingRuntime{}
	h, _ := newClusterCreateHarness(t, rt, cluster.NewNoop("node-a", "http://node-a", ""))
	h.deps.Service.ClearClusterForTest()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"image":"alpine:3.20"}`))
	h.clusterCreateWrap(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
}

func TestClusterCreateWrap_ForwardedSelfTargetPromotes(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"image":"alpine:3.20"}`))
	req.Header.Set(clusterCreateTargetHeader, "node-a")
	req.Header.Set(cluster.HeaderForwarded, "1")
	req.Header.Set(clusterCreateIDHeader, "sb-fwd-self")
	rr := httptest.NewRecorder()
	h.clusterCreateWrap(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
	var resp models.CreateSandboxResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Sandbox.ID != "sb-fwd-self" {
		t.Fatalf("sandbox id = %q, want sb-fwd-self", resp.Sandbox.ID)
	}
}

func TestClusterCreateWrap_SelfWinsAfterReserve(t *testing.T) {
	rt := &apiRecordingRuntime{}
	fake := &createForwardCluster{
		Noop:   cluster.NewNoop("node-a", "http://node-a", ""),
		target: cluster.PlacementTarget{NodeID: "node-a", APIURL: "http://node-a", IsSelf: true},
	}
	h, _ := newClusterCreateHarness(t, rt, fake)

	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"image":"alpine:3.20"}`))
	rr := httptest.NewRecorder()
	h.clusterCreateWrap(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
	if len(fake.reserveCalls) != 1 {
		t.Fatalf("reserveCalls = %d, want 1", len(fake.reserveCalls))
	}
	if rt.createCalls != 1 {
		t.Fatalf("createCalls = %d, want 1", rt.createCalls)
	}
}

func TestCreateSandboxOnSelectedNode_InvalidImageDistribution(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	req.ApplyImageDistribution(models.ImageDistributionMetadata{Mode: "not-a-real-mode"})
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-bad-mode")

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
	}
	if rt.createCalls != 0 {
		t.Fatalf("createCalls = %d, want 0 on normalize failure", rt.createCalls)
	}
}

func TestCreateSandboxOnSelectedNode_InvalidFailover(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{
		Image:    "e2b/sb-local:default",
		Failover: &models.Failover{Policy: models.FailoverPolicyRecreate},
	}
	req.ApplyImageDistribution(models.ImageDistributionMetadata{Mode: models.ImageDistributionLocalOnly})
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "")

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
	}
}

func TestCreateSandboxOnSelectedNode_CreateFailureCancelReservationError(t *testing.T) {
	rt := &apiRecordingRuntime{createErr: errors.New("runtime create failed")}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		cancelErr: errors.New("cancel failed"),
	}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-cancel-fail")

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
	}
	if len(stub.cancelCalls) != 1 {
		t.Fatalf("CancelReservation calls = %+v, want one attempt", stub.cancelCalls)
	}
}

func TestCreateSandboxOnSelectedNode_RecordPlacementDestroyAndDeleteErrors(t *testing.T) {
	rt := &apiRecordingRuntime{destroyErr: errors.New("destroy failed")}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: errors.New("raft commit failed"),
		deleteErr: errors.New("delete failed"),
	}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-promote-rollback-fail")

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rr.Code, rr.Body.String())
	}
	if len(stub.deleteCalls) != 0 {
		t.Fatalf("DeletePlacement calls = %+v, want none while runtime destruction failed", stub.deleteCalls)
	}
}

func TestCreateSandboxOnSelectedNode_NameConflictOnPromote(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: cluster.ErrNameConflict,
	}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{Image: "alpine:3.20"}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-name-conflict")

	if rr.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body=%s", rr.Code, rr.Body.String())
	}
	if len(rt.destroyIDs) != 1 {
		t.Fatalf("destroy ids = %+v, want rollback destroy", rt.destroyIDs)
	}
}

func TestNormalizeCreateRuntimeForPlacement_NilRequest(t *testing.T) {
	if err := normalizeCreateRuntimeForPlacement(nil); err != nil {
		t.Fatalf("nil req: %v", err)
	}
}

func TestNormalizeCreateRuntimeForPlacement_TemplateImpliesFirecracker(t *testing.T) {
	req := models.CreateSandboxRequest{Image: "alpine", TemplateID: " tpl-fc "}
	if err := normalizeCreateRuntimeForPlacement(&req); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if req.Runtime != models.RuntimeFirecracker || req.TemplateID != "tpl-fc" {
		t.Fatalf("req = %+v, want firecracker runtime and trimmed template", req)
	}
}

func TestClusterDestroyWrap_RetainsRowWhenPlacementDeleteFails(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		deleteErr: errors.New("fsm delete failed"),
	}
	h, st := newClusterCreateHarness(t, rt, stub)
	now := time.Now().UTC()
	if err := st.Create(context.Background(), &models.Sandbox{
		ID: "sb-destroy", Image: "alpine:3.20", Status: models.SandboxStatusStarted,
		AuditIncarnationID: "inc-sb-destroy",
		ContainerID:        "ctr-sb-destroy", ContainerIP: "10.0.0.9",
		CPU: 1, MemoryMB: 256, DiskGB: 1, OSUser: "root", ToolboxEnabled: true,
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/v1/sandboxes/sb-destroy", nil)
	req.SetPathValue("id", "sb-destroy")
	rr := httptest.NewRecorder()
	h.clusterDestroyWrap(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rr.Code, rr.Body.String())
	}
	if len(rt.destroyIDs) != 1 || rt.destroyIDs[0] != "sb-destroy" {
		t.Fatalf("destroy ids = %+v, want [sb-destroy]", rt.destroyIDs)
	}
	if len(stub.deleteCalls) != 1 || stub.deleteCalls[0] != "sb-destroy" {
		t.Fatalf("DeletePlacement calls = %+v, want [sb-destroy]", stub.deleteCalls)
	}
	if _, err := st.Get(context.Background(), "sb-destroy"); err != nil {
		t.Fatalf("placement failure removed local reconciliation anchor: %v", err)
	}
}

func TestCreateSandboxOnSelectedNode_OverlapErrorMapping(t *testing.T) {
	t.Run("reserved_seal_failure_returns_500", func(t *testing.T) {
		rt := &apiRecordingRuntime{}
		stub := &promoteStubCluster{
			Noop:          cluster.NewNoop("node-a", "http://node-a", ""),
			selfNodePanic: true,
		}
		h, _ := newClusterCreateHarness(t, rt, stub)
		rr := httptest.NewRecorder()
		h.createSandboxOnSelectedNode(rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-seal-fail")
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500; body=%s", rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "cluster: store secret ref:") {
			t.Fatalf("body = %q, want seal error shape", rr.Body.String())
		}
		if len(stub.recordCalls) != 0 {
			t.Fatalf("RecordPlacement calls = %+v, want none", stub.recordCalls)
		}
		if len(stub.cancelCalls) != 1 {
			t.Fatalf("CancelReservation calls = %+v, want reserved-row retract", stub.cancelCalls)
		}
	})

	t.Run("reserved_promote_name_conflict_returns_409", func(t *testing.T) {
		rt := &apiRecordingRuntime{}
		stub := &promoteStubCluster{
			Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
			recordErr: cluster.ErrNameConflict,
		}
		h, _ := newClusterCreateHarness(t, rt, stub)
		rr := httptest.NewRecorder()
		h.createSandboxOnSelectedNode(rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-name")
		if rr.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409; body=%s", rr.Code, rr.Body.String())
		}
	})

	t.Run("reserved_promote_generic_error_returns_503", func(t *testing.T) {
		rt := &apiRecordingRuntime{}
		stub := &promoteStubCluster{
			Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
			recordErr: errors.New("raft unavailable"),
		}
		h, _ := newClusterCreateHarness(t, rt, stub)
		rr := httptest.NewRecorder()
		h.createSandboxOnSelectedNode(rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-promote")
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body=%s", rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "cluster: placement commit failed:") {
			t.Fatalf("body = %q, want promote error shape", rr.Body.String())
		}
	})
}

func TestCreateSandboxOnSelectedNode_SelfWinsPromoteRollbackErrors(t *testing.T) {
	rt := &apiRecordingRuntime{destroyErr: errors.New("destroy failed")}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: errors.New("raft commit failed"),
		deleteErr: errors.New("delete failed"),
	}
	h, _ := newClusterCreateHarness(t, rt, stub)
	rr := httptest.NewRecorder()
	h.createSandboxOnSelectedNode(rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), models.CreateSandboxRequest{Image: "alpine:3.20"}, "")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rr.Code, rr.Body.String())
	}
	if len(stub.deleteCalls) != 0 {
		t.Fatalf("DeletePlacement calls = %+v, want none while runtime destruction failed", stub.deleteCalls)
	}
}

// The reserved path resolves platform volumes before promote (B3); when
// resolution fails (here: volumes disabled) it cancels the reservation and
// surfaces the error instead of promoting a spec with bare volume names.
func TestCreateSandboxOnSelectedNode_PlatformVolumeResolveFails(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarness(t, rt, stub)

	req := models.CreateSandboxRequest{
		Image:           "alpine:3.20",
		PlatformVolumes: []models.PlatformVolumeMount{{Name: "data", Path: "/data"}},
	}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-vol-fail")

	if rr.Code != http.StatusPreconditionFailed {
		t.Fatalf("status = %d, want 412 (platform volumes disabled); body=%s", rr.Code, rr.Body.String())
	}
	if rt.createCalls != 0 {
		t.Fatal("sandbox was created although volume resolution failed before promote")
	}
}

// UC-81 regression at the native surface: a cluster-mode POST /v1/sandboxes
// naming a platform volume for the first time answered 404 "sandbox not found"
// in ~10ms, because the reserved path looked the volume up before the local
// create that makes it. It must create the sandbox and promote a spec whose
// mount is concrete.
func TestCreateSandboxOnSelectedNode_FirstUsePlatformVolume(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"mount", "umount"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatalf("write fake %s: %v", name, err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	h, _ := newClusterCreateHarnessWithConfig(t, rt, stub, func(cfg *config.Config) {
		cfg.PATToken = "operator-pat"
		cfg.PlatformVolumes = config.PlatformVolumesConfig{
			Enabled:   true,
			Backend:   config.PlatformVolumesBackendNFS,
			NFSServer: "nfs.internal",
			NFSExport: "/exports/volumes",
		}
	})

	req := models.CreateSandboxRequest{
		Image:           "alpine:3.20",
		PlatformVolumes: []models.PlatformVolumeMount{{Name: "it-first-use", Path: "/vol"}},
	}
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	h.createSandboxOnSelectedNode(rr, httpReq, req, "sb-vol-first")

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
	vol, err := h.deps.Service.GetPlatformVolumeByName(context.Background(), "it-first-use")
	if err != nil {
		t.Fatalf("volume row after first-use create: %v", err)
	}
	if len(stub.recordSpecs) != 1 || stub.recordSpecs[0] == nil {
		t.Fatalf("promoted specs = %+v, want one", stub.recordSpecs)
	}
	spec := stub.recordSpecs[0]
	if len(spec.PlatformVolumes) != 0 || len(spec.Mounts) != 1 || spec.Mounts[0].Source != vol.Source {
		t.Fatalf("promoted spec volumes=%+v mounts=%+v, want one concrete mount of %q", spec.PlatformVolumes, spec.Mounts, vol.Source)
	}
}

// The plain promote of a local-only create (no reservation): a leader
// change during RecordPlacement answers the API table's 503 with
// Retry-After and fixed words, not the leader's internal address, and the
// create is still rolled back.
func TestCreateSandboxOnSelectedNode_RecordPlacementNotLeaderHidesTheAddress(t *testing.T) {
	rt := &apiRecordingRuntime{}
	stub := &promoteStubCluster{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: fmt.Errorf("%w: leader-forward apply: Post \"https://10.0.3.17:7443/internal/apply\": dial tcp 10.0.3.17:7443: connect: connection refused", cluster.ErrNotLeader),
	}
	h, _ := newClusterCreateHarness(t, rt, stub)

	rr := httptest.NewRecorder()
	h.createSandboxOnSelectedNode(rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), models.CreateSandboxRequest{Image: "alpine:3.20"}, "")

	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds) {
		t.Fatalf("answer = %d (Retry-After %q) %s, want 503 with Retry-After", rr.Code, rr.Header().Get("Retry-After"), rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "10.0.3.17") || strings.Contains(rr.Body.String(), "7443") {
		t.Fatalf("answer %s names the leader's address", rr.Body.String())
	}
	if len(rt.destroyIDs) != 1 {
		t.Fatalf("destroy ids = %+v, want the create rolled back", rt.destroyIDs)
	}
}
