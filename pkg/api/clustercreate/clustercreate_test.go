package clustercreate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

type clusterStub struct {
	*cluster.Noop
	owner    cluster.OwnerInfo
	ownerErr error
	// ownerMisses is how many OwnerOf reads answer ErrUnknownSandbox before
	// owner: a voter's FSM copy trailing the leader by an apply.
	ownerMisses int
	ownerReads  int
	forwards    int
	lastTarget  cluster.Endpoint
	deletes     int
	deleteErr   error
	cancels     int
	cancelErr   error

	selectTarget cluster.PlacementTarget
	selectErr    error
	selectReqs   []capacity.Request
	drained      bool
	members      []cluster.Member

	reserveErr   error
	reserveCalls []reserveCall

	recordErr   error
	recordCalls []recordCall
	onRecord    func()
	// onRecordID runs inside RecordPlacement with the promoted id.
	onRecordID func(string)
	// pausedHint is what CreatesPausedHint answers (cluster.CreatesPausedHinter).
	pausedHint bool

	selfNodePanic bool
	placements    map[string]cluster.Placement
}

func (s *clusterStub) SelfNodeID() string {
	if s.selfNodePanic {
		panic("self node id panic")
	}
	return s.Noop.SelfNodeID()
}

func (s *clusterStub) CreatesPausedHint() bool { return s.pausedHint }

type reserveCall struct {
	sandboxID string
	target    cluster.PlacementTarget
	redacted  *models.CreateSandboxRequest
	secrets   cluster.PlacementSecrets
	ttl       time.Duration
}

type recordCall struct {
	sandboxID string
	spec      *models.CreateSandboxRequest
	secrets   cluster.PlacementSecrets
	// quotaAdmit: the promote carried WithTeamQuotaAdmission's mark.
	quotaAdmit bool
}

func (s *clusterStub) OwnerOf(_ string) (cluster.OwnerInfo, error) {
	s.ownerReads++
	if s.ownerMisses > 0 {
		s.ownerMisses--
		return cluster.OwnerInfo{}, cluster.ErrUnknownSandbox
	}
	if s.ownerErr != nil {
		return cluster.OwnerInfo{}, s.ownerErr
	}
	return s.owner, nil
}

func (s *clusterStub) ForwardHTTP(target cluster.Endpoint, w http.ResponseWriter, _ *http.Request) {
	s.forwards++
	s.lastTarget = target
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte("forwarded"))
}

func (s *clusterStub) DeletePlacement(_ context.Context, sandboxID string) error {
	s.deletes++
	if s.deleteErr == nil {
		delete(s.placements, sandboxID)
	}
	return s.deleteErr
}

func (s *clusterStub) DeletePlacementExact(ctx context.Context, sandboxID, _, _ string) error {
	return s.DeletePlacement(ctx, sandboxID)
}

func (s *clusterStub) CancelReservation(_ context.Context, sandboxID string) error {
	s.cancels++
	if s.cancelErr == nil {
		delete(s.placements, sandboxID)
	}
	return s.cancelErr
}

func (s *clusterStub) SelectPlacement(req capacity.Request) (cluster.PlacementTarget, error) {
	target, _, err := s.SelectPlacementWithCandidates(req)
	return target, err
}

func (s *clusterStub) SelectPlacementWithCandidates(req capacity.Request) (cluster.PlacementTarget, []cluster.Member, error) {
	s.selectReqs = append(s.selectReqs, req)
	if s.selectErr != nil {
		return cluster.PlacementTarget{}, nil, s.selectErr
	}
	cands := s.members
	if len(cands) == 0 {
		cands = []cluster.Member{{NodeID: s.selectTarget.NodeID, APIURL: s.selectTarget.APIURL, Alive: true}}
	}
	return s.selectTarget, cands, nil
}

// SelectPlacementForCreate is the create path's entry point now: the stub has
// to answer it too, or Prepare falls through to the embedded Noop and every
// placement-error assertion silently passes.
func (s *clusterStub) SelectPlacementForCreate(req capacity.Request, sandboxID string, recipientBackups int) (cluster.PlacementTarget, []string, error) {
	target, candidates, err := s.SelectPlacementWithCandidates(req)
	if err != nil {
		return cluster.PlacementTarget{}, nil, err
	}
	if recipientBackups <= 0 {
		return target, nil, nil
	}
	return target, cluster.SelectSecretRecipients(sandboxID, candidates, target.NodeID, recipientBackups), nil
}

func (s *clusterStub) IsNodeDrained(_ string) bool {
	return s.drained
}

func (s *clusterStub) Members() []cluster.Member {
	if s.members != nil {
		return s.members
	}
	return s.Noop.Members()
}

func (s *clusterStub) ReserveOnTarget(_ context.Context, sandboxID string, target cluster.PlacementTarget, redacted *models.CreateSandboxRequest, secrets cluster.PlacementSecrets, ttl time.Duration) error {
	s.reserveCalls = append(s.reserveCalls, reserveCall{
		sandboxID: sandboxID,
		target:    target,
		redacted:  redacted,
		secrets:   secrets,
		ttl:       ttl,
	})
	incarnationID := strings.TrimSpace(secrets.IncarnationID)
	if incarnationID == "" {
		incarnationID = "inc-" + sandboxID
	}
	if s.placements == nil {
		s.placements = make(map[string]cluster.Placement)
	}
	s.placements[sandboxID] = cluster.Placement{
		SandboxID:        sandboxID,
		OwnerNodeID:      target.NodeID,
		IncarnationID:    incarnationID,
		SecretRecipients: append([]string(nil), secrets.Recipients...),
		ExpiresUnix:      time.Now().Add(ttl).Unix(),
		State:            cluster.PlacementStateReserved,
	}
	return s.reserveErr
}

func (s *clusterStub) PlacementOf(sandboxID string) (cluster.Placement, bool) {
	p, ok := s.placements[sandboxID]
	return p, ok
}

func (s *clusterStub) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	out := make(map[string]cluster.Placement)
	for _, id := range ids {
		if p, ok := s.placements[id]; ok {
			out[id] = p
			continue
		}
		// CreateOnSelectedNode's non-HTTP unit tests enter after Prepare has
		// already reserved the requested ID. Model that precondition instead
		// of weakening the production reserved-placement fence.
		out[id] = cluster.Placement{
			SandboxID: id, OwnerNodeID: s.Noop.SelfNodeID(), IncarnationID: "inc-" + id,
			State: cluster.PlacementStateReserved, ExpiresUnix: time.Now().Add(time.Minute).Unix(),
		}
	}
	return out, nil
}

func seedReservedPlacement(s *clusterStub, sandboxID string) {
	if s.placements == nil {
		s.placements = make(map[string]cluster.Placement)
	}
	s.placements[sandboxID] = cluster.Placement{
		SandboxID: sandboxID, OwnerNodeID: s.Noop.SelfNodeID(), IncarnationID: "inc-" + sandboxID,
		State: cluster.PlacementStateReserved, ExpiresUnix: time.Now().Add(time.Minute).Unix(),
	}
}

func (s *clusterStub) RecordPlacement(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, placementSecrets cluster.PlacementSecrets) error {
	// Honor the context like the real Raft-backed promote: an expired promote
	// budget must surface, so the B13 fresh-timeout fix is observable.
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.onRecordID != nil {
		s.onRecordID(sandboxID)
	}
	if s.onRecord != nil {
		s.onRecord()
	}
	s.recordCalls = append(s.recordCalls, recordCall{sandboxID: sandboxID, spec: spec, secrets: placementSecrets,
		quotaAdmit: cluster.TeamQuotaAdmissionMarked(ctx)})
	if s.placements == nil {
		s.placements = make(map[string]cluster.Placement)
	}
	incarnationID := strings.TrimSpace(placementSecrets.IncarnationID)
	if incarnationID == "" {
		incarnationID = "inc-" + sandboxID
	}
	s.placements[sandboxID] = cluster.Placement{
		SandboxID: sandboxID, OwnerNodeID: s.Noop.SelfNodeID(), IncarnationID: incarnationID,
		State: cluster.PlacementStatePlaced,
	}
	return s.recordErr
}

type fakeRuntime struct {
	mu          sync.Mutex
	states      map[string]*models.SandboxRuntimeState
	createDelay time.Duration
	createErr   error
	createPanic bool
	destroyErr  error
	// createFinished flips once a Create call returned successfully — the
	// promote-waits-for-create regression test reads it from the
	// RecordPlacement hook.
	createFinished atomic.Bool
	// hold, when set, parks every Create until it is closed, and entered is
	// closed when the first one parks: a create still running while a retry
	// of it arrives. failOnce fails the first Create that sees it. creates
	// counts Create calls.
	hold      chan struct{}
	entered   chan struct{}
	enterOnce sync.Once
	failOnce  error
	creates   atomic.Int32
	// createHonorsCtx makes createDelay end early when the create's context
	// ends, as a real image pull does.
	createHonorsCtx bool
}

func newFakeRuntime() *fakeRuntime {
	return &fakeRuntime{states: map[string]*models.SandboxRuntimeState{}}
}

func (f *fakeRuntime) Create(ctx context.Context, _ models.CreateSandboxRequest, sandboxID, _ string, _ []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	f.creates.Add(1)
	if f.createHonorsCtx {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(f.createDelay):
		}
	}
	if f.hold != nil {
		f.enterOnce.Do(func() { close(f.entered) })
		<-f.hold
	}
	f.mu.Lock()
	failErr := f.failOnce
	f.failOnce = nil
	f.mu.Unlock()
	if failErr != nil {
		return nil, failErr
	}
	if f.createDelay > 0 && !f.createHonorsCtx {
		time.Sleep(f.createDelay)
	}
	if f.createPanic {
		panic("create runtime panic")
	}
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	state := &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: "ctr-" + sandboxID,
		ContainerIP: "10.0.0.2",
		Status:      models.SandboxStatusStarted,
	}
	f.states[sandboxID] = cloneRuntimeState(state)
	f.createFinished.Store(true)
	return cloneRuntimeState(state), nil
}

func (f *fakeRuntime) CreateSnapshot(context.Context, string, string) (string, error) {
	return "", nil
}

func (f *fakeRuntime) Start(_ context.Context, containerRef string) (*models.SandboxRuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	state, ok := f.lookup(containerRef)
	if !ok {
		return nil, fmt.Errorf("sandbox %q not found", containerRef)
	}
	state.Status = models.SandboxStatusStarted
	return cloneRuntimeState(state), nil
}

func (f *fakeRuntime) Stop(_ context.Context, containerRef string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	state, ok := f.lookup(containerRef)
	if !ok {
		return fmt.Errorf("sandbox %q not found", containerRef)
	}
	state.Status = models.SandboxStatusStopped
	return nil
}

func (f *fakeRuntime) Destroy(_ context.Context, sandbox *models.Sandbox) error {
	if sandbox == nil {
		return nil
	}
	if f.destroyErr != nil {
		return f.destroyErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.states, sandbox.ID)
	return nil
}

func (f *fakeRuntime) Resize(context.Context, string, models.ResizeSandboxRequest) error {
	return nil
}

func (f *fakeRuntime) Inspect(_ context.Context, containerRef string) (*models.SandboxRuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	state, ok := f.lookup(containerRef)
	if !ok {
		return nil, fmt.Errorf("sandbox %q not found", containerRef)
	}
	return cloneRuntimeState(state), nil
}

func (f *fakeRuntime) ListManaged(context.Context) (map[string]*models.SandboxRuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]*models.SandboxRuntimeState, len(f.states))
	for id, state := range f.states {
		out[id] = cloneRuntimeState(state)
	}
	return out, nil
}

func (f *fakeRuntime) Ping(context.Context) error { return nil }
func (f *fakeRuntime) RemoveImage(context.Context, string) error {
	return nil
}
func (f *fakeRuntime) PushAllowedPorts(context.Context, string, string, []int) error {
	return nil
}
func (f *fakeRuntime) ClearNetworkRules(string) error                     { return nil }
func (f *fakeRuntime) ApplyEgressPolicy(string, []string, []string) error { return nil }
func (f *fakeRuntime) ClearEgressPolicy(string, []string, []string) error { return nil }
func (f *fakeRuntime) ApplyNetworkBlockAll(string) error                  { return nil }
func (f *fakeRuntime) ApplyNetworkBlockIngress(string) error              { return nil }
func (f *fakeRuntime) ClearNetworkBlockIngress(string) error              { return nil }
func (f *fakeRuntime) ClearNetworkBlockEgress(string) error               { return nil }

func (f *fakeRuntime) lookup(containerRef string) (*models.SandboxRuntimeState, bool) {
	if state, ok := f.states[containerRef]; ok {
		return state, true
	}
	for _, state := range f.states {
		if state.ContainerID == containerRef {
			return state, true
		}
	}
	return nil, false
}

func cloneRuntimeState(state *models.SandboxRuntimeState) *models.SandboxRuntimeState {
	if state == nil {
		return nil
	}
	cloned := *state
	return &cloned
}

func testServiceWithCluster(c cluster.Client) *service.Service {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(c)
	return svc
}

func newCreateService(t *testing.T, c cluster.Client, withCipher bool) (*service.Service, *store.Store) {
	t.Helper()
	return newCreateServiceWithRuntime(t, c, newFakeRuntime(), withCipher)
}

func newCreateServiceWithRuntime(t *testing.T, c cluster.Client, rt *fakeRuntime, withCipher bool) (*service.Service, *store.Store) {
	t.Helper()
	return newCreateServiceWithConfig(t, c, rt, withCipher, nil)
}

func newCreateServiceWithConfig(t *testing.T, c cluster.Client, rt *fakeRuntime, withCipher bool, mutate func(*config.Config)) (*service.Service, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mgr, err := mounts.New(slog.New(slog.NewTextHandler(io.Discard, nil)), mounts.Config{
		RootDir:     filepath.Join(dir, "mounts"),
		CredDir:     filepath.Join(dir, "creds"),
		WaitTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("mounts.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	var cipher *secrets.Cipher
	if withCipher {
		cipher, err = secrets.NewCipher("", filepath.Join(dir, "cipher.key"))
		if err != nil {
			t.Fatalf("secrets.NewCipher: %v", err)
		}
	}

	cfg := config.Config{EnableCaddy: false, EnableCluster: c != nil, ToolboxPort: 2280}
	if mutate != nil {
		mutate(&cfg)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(cfg, logger, st, rt, nil, caddy.New(cfg), cipher, mgr, nil)
	if c != nil {
		svc.AttachCluster(c)
	}
	return svc, st
}

func TestCapacityRequestFromCreate_DefaultsAndGPU(t *testing.T) {
	got := CapacityRequestFromCreate(models.CreateSandboxRequest{
		Runtime: models.RuntimeFirecracker,
		GPUs: &models.GPURequest{
			Vendor: models.GPUVendorNVIDIA,
			Count:  0,
		},
	})
	if got.CPU != models.DefaultCPU || got.MemoryMB != models.DefaultMemoryMB || got.DiskGB != models.DefaultDiskGB {
		t.Fatalf("defaults not applied: %+v", got)
	}
	if got.GPUs != 1 || got.GPUVendor != string(models.GPUVendorNVIDIA) {
		t.Fatalf("gpu fields mismatch: %+v", got)
	}
	if got.Runtime != models.RuntimeFirecracker {
		t.Fatalf("runtime mismatch: %q", got.Runtime)
	}
}

func TestRouteExistingPlacement(t *testing.T) {
	tests := []struct {
		name        string
		stub        *clusterStub
		wantHandled bool
		wantLocal   bool
		wantCode    int
		wantForward bool
	}{
		{
			name:        "owner_lookup_error_is_unhandled",
			stub:        &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), ownerErr: errors.New("boom")},
			wantHandled: false,
			wantLocal:   false,
		},
		{
			name:        "self_owner_returns_local",
			stub:        &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), owner: cluster.OwnerInfo{NodeID: "node-a", IsSelf: true}},
			wantHandled: false,
			wantLocal:   true,
		},
		{
			name:        "remote_owner_without_urls_is_handled_error",
			stub:        &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), owner: cluster.OwnerInfo{NodeID: "node-b"}},
			wantHandled: true,
			wantLocal:   false,
			wantCode:    http.StatusServiceUnavailable,
		},
		{
			name:        "remote_owner_forwards",
			stub:        &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), owner: cluster.OwnerInfo{NodeID: "node-b", APIURL: "https://node-b.example", InternalURL: "https://node-b.internal"}},
			wantHandled: true,
			wantLocal:   false,
			wantForward: true,
			wantCode:    http.StatusAccepted,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
			w := httptest.NewRecorder()
			var status int
			var message string

			handled, local := routeExistingPlacement(w, r, tc.stub, "sb-1", func(_ http.ResponseWriter, code int, _, msg string) {
				status = code
				message = msg
				w.WriteHeader(code)
			}, slog.New(slog.NewTextHandler(io.Discard, nil)))

			if handled != tc.wantHandled || local != tc.wantLocal {
				t.Fatalf("(handled,local) = (%v,%v), want (%v,%v)", handled, local, tc.wantHandled, tc.wantLocal)
			}
			if tc.stub.ownerErr == nil {
				if got := r.Header.Get(HeaderID); got != "sb-1" {
					t.Fatalf("%s = %q, want sb-1", HeaderID, got)
				}
				if got := r.Header.Get(HeaderTarget); tc.stub.owner.NodeID != "" && got != tc.stub.owner.NodeID {
					t.Fatalf("%s = %q, want %q", HeaderTarget, got, tc.stub.owner.NodeID)
				}
			}
			if tc.wantForward {
				if tc.stub.forwards != 1 {
					t.Fatalf("ForwardHTTP calls = %d, want 1", tc.stub.forwards)
				}
				if tc.stub.lastTarget.APIURL != tc.stub.owner.APIURL || tc.stub.lastTarget.InternalURL != tc.stub.owner.InternalURL {
					t.Fatalf("forward target mismatch: %+v", tc.stub.lastTarget)
				}
			}
			if tc.wantCode != 0 {
				if w.Code != tc.wantCode {
					t.Fatalf("status = %d, want %d", w.Code, tc.wantCode)
				}
				// The owner with no address yet is named in the log only:
				// tenants never see node names.
				if tc.wantCode == http.StatusServiceUnavailable && (message != clusterroute.OwnerAddressUnknownMessage || strings.Contains(message, "node-b")) {
					t.Fatalf("message = %q, want %q", message, clusterroute.OwnerAddressUnknownMessage)
				}
			}
			if tc.wantCode == 0 && status != 0 {
				t.Fatalf("unexpected error status: %d", status)
			}
		})
	}
}

func TestPrepare_ForwardedHeaderValidation(t *testing.T) {
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "https://node-a.example", "")}
	svc := testServiceWithCluster(stub)
	baseReq := models.CreateSandboxRequest{Image: "alpine:3.20"}

	t.Run("wrong_target_rejected", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		r.Header.Set(HeaderTarget, "node-b")
		r.Header.Set(cluster.HeaderForwarded, "1")
		w := httptest.NewRecorder()
		var status int
		_, ok := Prepare(w, r, svc, baseReq, func(_ http.ResponseWriter, code int, _, _ string) {
			status = code
		}, PrepareOptions{})
		if ok {
			t.Fatal("Prepare returned ok=true, want false")
		}
		if status != http.StatusMisdirectedRequest {
			t.Fatalf("status = %d, want %d", status, http.StatusMisdirectedRequest)
		}
	})

	t.Run("forwarded_missing_id_rejected", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		r.Header.Set(HeaderTarget, "node-a")
		r.Header.Set(cluster.HeaderForwarded, "1")
		w := httptest.NewRecorder()
		var status int
		_, ok := Prepare(w, r, svc, baseReq, func(_ http.ResponseWriter, code int, _, _ string) {
			status = code
		}, PrepareOptions{})
		if ok {
			t.Fatal("Prepare returned ok=true, want false")
		}
		if status != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", status, http.StatusBadRequest)
		}
	})

	t.Run("forwarded_self_with_id_accepted", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		r.Header.Set(HeaderTarget, "node-a")
		r.Header.Set(cluster.HeaderForwarded, "1")
		r.Header.Set(HeaderID, "sb-fixed")
		w := httptest.NewRecorder()
		decision, ok := Prepare(w, r, svc, baseReq, nil, PrepareOptions{})
		if !ok {
			t.Fatal("Prepare returned ok=false, want true")
		}
		if decision.ReservationID != "sb-fixed" {
			t.Fatalf("ReservationID = %q, want sb-fixed", decision.ReservationID)
		}
	})
}

func TestPrepare_GuardsAndPlacementBranches(t *testing.T) {
	baseReq := models.CreateSandboxRequest{Image: "alpine:3.20"}
	r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
	w := httptest.NewRecorder()

	if _, ok := Prepare(w, r, nil, baseReq, nil, PrepareOptions{}); !ok {
		t.Fatal("nil service should fall through locally")
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svcNoCluster := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	if _, ok := Prepare(w, r, svcNoCluster, baseReq, nil, PrepareOptions{}); !ok {
		t.Fatal("service without cluster should fall through locally")
	}

	t.Run("local_only_image_rejected_when_drained", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), drained: true}
		svc := testServiceWithCluster(stub)
		var status int
		_, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{
			Image:                 "e2b/sb-local:default",
			ImageDistributionMode: models.ImageDistributionLocalOnly,
		}, func(_ http.ResponseWriter, code int, _, _ string) {
			status = code
		}, PrepareOptions{})
		if ok {
			t.Fatal("Prepare returned ok=true, want false")
		}
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want %d", status, http.StatusServiceUnavailable)
		}
		if len(stub.selectReqs) != 0 {
			t.Fatalf("SelectPlacement calls = %d, want 0", len(stub.selectReqs))
		}
	})

	t.Run("local_only_image_stays_local", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", "")}
		svc := testServiceWithCluster(stub)
		decision, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{
			Image:                 "e2b/sb-local:default",
			ImageDistributionMode: models.ImageDistributionLocalOnly,
		}, nil, PrepareOptions{})
		if !ok {
			t.Fatal("Prepare returned ok=false, want true")
		}
		if decision.ReservationID != "" {
			t.Fatalf("ReservationID = %q, want empty", decision.ReservationID)
		}
	})

	t.Run("local_only_image_routes_from_non_worker", func(t *testing.T) {
		stub := &clusterStub{
			Noop:         cluster.NewNoop("server-a", "http://server-a", ""),
			selectTarget: cluster.PlacementTarget{NodeID: "worker-b", APIURL: "http://worker-b", IsSelf: false},
			members: []cluster.Member{
				{NodeID: "server-a", APIURL: "http://server-a", Alive: true, Role: config.NodeRoleServer},
				{NodeID: "worker-b", APIURL: "http://worker-b", Alive: true, Role: config.NodeRoleWorker},
			},
		}
		svc := testServiceWithCluster(stub)
		decision, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{
			Image: docker.BuiltImageNamespace + "/abc:latest",
		}, nil, PrepareOptions{})
		if ok {
			t.Fatal("Prepare returned ok=true, want false after forwarding")
		}
		if decision.ReservationID != "" {
			t.Fatalf("ReservationID = %q, want empty", decision.ReservationID)
		}
		if stub.forwards != 1 {
			t.Fatalf("ForwardHTTP calls = %d, want 1", stub.forwards)
		}
		if len(stub.reserveCalls) != 0 {
			t.Fatalf("ReserveOnTarget calls = %d, want 0 for local-only image", len(stub.reserveCalls))
		}
		if len(stub.selectReqs) != 1 || stub.selectReqs[0].Runtime != "" {
			t.Fatalf("placement request = %+v, want no runtime (the build worker's default)", stub.selectReqs)
		}
	})

	t.Run("select_placement_error_shapes", func(t *testing.T) {
		tests := []struct {
			name           string
			err            error
			wantStatus     int
			wantRetryAfter string
			wantCode       string
		}{
			{name: "no_target", err: cluster.ErrNoPlacementTarget, wantStatus: http.StatusServiceUnavailable, wantRetryAfter: "30"},
			{name: "invalid_topology", err: cluster.ErrInvalidTopology, wantStatus: http.StatusServiceUnavailable, wantRetryAfter: "300"},
			{name: "generic", err: errors.New("boom"), wantStatus: http.StatusInternalServerError},
			// A node-bound artifact whose worker is gone is written directly
			// with a machine-readable code and no Retry-After (re-create, do
			// not wait); it bypasses the caller's writeError.
			{name: "artifact_node_unavailable", err: cluster.ErrArtifactNodeUnavailable, wantStatus: http.StatusServiceUnavailable, wantCode: models.ErrorCodeArtifactNodeUnavailable},
			// Phase 3 item 4: a remote-mode node whose cell is cut off
			// answers 503 orchestrator_unreachable with Retry-After, not
			// the generic 500. Nothing was reserved: a retry is safe.
			{name: "orchestrator_unreachable", err: fmt.Errorf("%w: no cell node in view", cluster.ErrOrchestratorUnreachable),
				wantStatus: http.StatusServiceUnavailable, wantRetryAfter: strconv.Itoa(cluster.OrchestratorUnreachableRetryAfterSeconds), wantCode: models.ErrorCodeOrchestratorUnreachable},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), selectErr: tc.err}
				svc := testServiceWithCluster(stub)
				w := httptest.NewRecorder()
				status := 0
				writer := func(rw http.ResponseWriter, code int, errCode, msg string) {
					status = code
					apihttp.WriteErrorCode(rw, code, errCode, msg)
				}
				_, ok := Prepare(w, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, baseReq, writer, PrepareOptions{})
				if ok {
					t.Fatal("Prepare returned ok=true, want false")
				}
				if tc.wantCode != "" {
					var body models.ErrorResponse
					_ = json.Unmarshal(w.Body.Bytes(), &body)
					if w.Code != tc.wantStatus || body.Code != tc.wantCode {
						t.Fatalf("direct write = %d %+v, want %d code %q", w.Code, body, tc.wantStatus, tc.wantCode)
					}
				} else if status != tc.wantStatus {
					t.Fatalf("status = %d, want %d", status, tc.wantStatus)
				}
				if got := w.Header().Get("Retry-After"); got != tc.wantRetryAfter {
					t.Fatalf("Retry-After = %q, want %q", got, tc.wantRetryAfter)
				}
			})
		}
	})
}

func TestCapacityRequestFromCreateIncludesModuleAndBuiltImageRuntime(t *testing.T) {
	def := CapacityRequestFromCreate(models.CreateSandboxRequest{})
	if def.Runtime != "" || def.DefaultRuntimeFloor != "" {
		t.Fatalf("no runtime named: runtime=%q floor=%q, want none (placementRequest adds the floor)", def.Runtime, def.DefaultRuntimeFloor)
	}

	wasm := CapacityRequestFromCreate(models.CreateSandboxRequest{
		Runtime:   models.RuntimeWasm,
		ModuleRef: "python",
		MemoryMB:  128,
	})
	if wasm.ModuleRef != "python" || wasm.MemoryMB != 136 {
		t.Fatalf("wasm capacity request = %+v, want module ref and overhead", wasm)
	}

	built := CapacityRequestFromCreate(models.CreateSandboxRequest{Image: docker.BuiltImageNamespace + "/abc:latest"})
	if built.Runtime != "" {
		t.Fatalf("built image runtime = %q, want none (the build worker's default)", built.Runtime)
	}
}

func TestDiskGBForCapacityClustercreate(t *testing.T) {
	if got := diskGBForCapacity(10, models.RuntimeDocker, 5); got != 10 {
		t.Fatalf("docker disk = %d, want 10", got)
	}
	if got := diskGBForCapacity(10, models.RuntimeFirecracker, 5); got != 15 {
		t.Fatalf("firecracker overlay disk = %d, want 15", got)
	}
}

func TestClusterCreateSelfCanOwnSandboxClustercreate(t *testing.T) {
	if !clusterCreateSelfCanOwnSandbox(nil) {
		t.Fatal("nil cluster should default true")
	}
	stub := &clusterStub{
		Noop: cluster.NewNoop("server-a", "", ""),
		members: []cluster.Member{
			{NodeID: "server-a", Role: config.NodeRoleServer},
		},
	}
	if clusterCreateSelfCanOwnSandbox(stub) {
		t.Fatal("server should not own sandboxes")
	}
}

func TestPrepareLocalImageCoverageBranches(t *testing.T) {
	t.Run("forwarded_local_image_without_reservation", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("worker-b", "http://worker-b", "")}
		svc := testServiceWithCluster(stub)
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		r.Header.Set(HeaderTarget, "worker-b")
		r.Header.Set(cluster.HeaderForwarded, "1")
		decision, ok := Prepare(httptest.NewRecorder(), r, svc, models.CreateSandboxRequest{
			Image: docker.BuiltImageNamespace + "/abc:latest",
		}, nil, PrepareOptions{})
		if !ok || decision.ReservationID != "" {
			t.Fatalf("ok=%v reservation=%q, want local forward accept", ok, decision.ReservationID)
		}
	})

	t.Run("non_worker_placement_self_drained", func(t *testing.T) {
		stub := &clusterStub{
			Noop:         cluster.NewNoop("server-a", "http://server-a", ""),
			selectTarget: cluster.PlacementTarget{NodeID: "server-a", IsSelf: true},
			members: []cluster.Member{
				{NodeID: "server-a", Role: config.NodeRoleServer},
			},
			drained: true,
		}
		svc := testServiceWithCluster(stub)
		var status int
		_, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{
			Image: docker.BuiltImageNamespace + "/abc:latest",
		}, func(_ http.ResponseWriter, code int, _, _ string) { status = code }, PrepareOptions{})
		if ok || status != http.StatusServiceUnavailable {
			t.Fatalf("ok=%v status=%d, want 503", ok, status)
		}
	})

	t.Run("non_worker_placement_empty_urls", func(t *testing.T) {
		stub := &clusterStub{
			Noop:         cluster.NewNoop("server-a", "http://server-a", ""),
			selectTarget: cluster.PlacementTarget{NodeID: "worker-b", IsSelf: false},
			members: []cluster.Member{
				{NodeID: "server-a", Role: config.NodeRoleServer},
				{NodeID: "worker-b", Role: config.NodeRoleWorker},
			},
		}
		svc := testServiceWithCluster(stub)
		var status int
		_, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{
			Image: docker.BuiltImageNamespace + "/abc:latest",
		}, func(_ http.ResponseWriter, code int, _, _ string) { status = code }, PrepareOptions{})
		if ok || status != http.StatusServiceUnavailable {
			t.Fatalf("ok=%v status=%d, want 503", ok, status)
		}
	})

	t.Run("non_worker_placement_generic_error", func(t *testing.T) {
		stub := &clusterStub{
			Noop:      cluster.NewNoop("server-a", "http://server-a", ""),
			selectErr: errors.New("boom"),
			members: []cluster.Member{
				{NodeID: "server-a", Role: config.NodeRoleServer},
			},
		}
		svc := testServiceWithCluster(stub)
		var status int
		_, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{
			Image: docker.BuiltImageNamespace + "/abc:latest",
		}, func(_ http.ResponseWriter, code int, _, _ string) { status = code }, PrepareOptions{})
		if ok || status != http.StatusInternalServerError {
			t.Fatalf("ok=%v status=%d, want 500", ok, status)
		}
	})

	t.Run("non_worker_server_role_in_members", func(t *testing.T) {
		stub := &clusterStub{
			Noop: cluster.NewNoop("server-a", "http://server-a", ""),
			members: []cluster.Member{
				{NodeID: "server-a", Role: config.NodeRoleServer},
			},
		}
		svc := testServiceWithCluster(stub)
		if clusterCreateSelfCanOwnSandbox(stub) {
			t.Fatal("expected server role to block self ownership")
		}
		_ = svc
	})
}

func TestPrepare_ReservePaths(t *testing.T) {
	baseReq := models.CreateSandboxRequest{
		Image: "private.example.com/app:latest",
		Registry: &models.RegistryAuth{
			Server:   "private.example.com",
			Username: "u",
			Password: "super-secret",
		},
	}

	t.Run("reserve_self_sets_headers_and_returns_decision", func(t *testing.T) {
		stub := &clusterStub{
			Noop:         cluster.NewNoop("node-a", "http://node-a", ""),
			selectTarget: cluster.PlacementTarget{NodeID: "node-a", APIURL: "http://node-a", IsSelf: true},
		}
		svc := testServiceWithCluster(stub)
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		w := httptest.NewRecorder()
		decision, ok := Prepare(w, r, svc, baseReq, nil, PrepareOptions{PreferredSandboxID: "sb-preferred"})
		if !ok {
			t.Fatal("Prepare returned ok=false, want true")
		}
		if decision.ReservationID != "sb-preferred" {
			t.Fatalf("ReservationID = %q, want sb-preferred", decision.ReservationID)
		}
		if got := r.Header.Get(HeaderTarget); got != "node-a" {
			t.Fatalf("%s = %q, want node-a", HeaderTarget, got)
		}
		if got := r.Header.Get(HeaderID); got != "sb-preferred" {
			t.Fatalf("%s = %q, want sb-preferred", HeaderID, got)
		}
		if len(stub.reserveCalls) != 1 {
			t.Fatalf("ReserveOnTarget calls = %d, want 1", len(stub.reserveCalls))
		}
		rc := stub.reserveCalls[0]
		if rc.ttl != ReservationTTL {
			t.Fatalf("ttl = %v, want %v", rc.ttl, ReservationTTL)
		}
		if rc.redacted == nil || rc.redacted.Registry == nil || rc.redacted.Registry.Password != "" {
			t.Fatalf("redacted registry = %+v, want password stripped", rc.redacted.Registry)
		}
		if rc.secrets.Ref != "" || rc.secrets.Version != 0 {
			t.Fatalf("reservation secrets = %+v, want empty", rc.secrets)
		}
	})

	t.Run("reserve_remote_forwards", func(t *testing.T) {
		stub := &clusterStub{
			Noop:         cluster.NewNoop("node-a", "http://node-a", ""),
			selectTarget: cluster.PlacementTarget{NodeID: "node-b", APIURL: "http://node-b", InternalURL: "http://node-b.internal"},
		}
		svc := testServiceWithCluster(stub)
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		w := httptest.NewRecorder()
		decision, ok := Prepare(w, r, svc, models.CreateSandboxRequest{Image: "alpine:3.20"}, nil, PrepareOptions{PreferredSandboxID: "sb-remote"})
		if ok {
			t.Fatal("Prepare returned ok=true, want false after forwarding")
		}
		if decision.ReservationID != "" {
			t.Fatalf("ReservationID = %q, want empty", decision.ReservationID)
		}
		if stub.forwards != 1 {
			t.Fatalf("ForwardHTTP calls = %d, want 1", stub.forwards)
		}
		if stub.lastTarget.InternalURL != "http://node-b.internal" {
			t.Fatalf("forward target = %+v", stub.lastTarget)
		}
		if w.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want %d", w.Code, http.StatusAccepted)
		}
	})

	t.Run("reserve_error_shapes", func(t *testing.T) {
		prevWait := ownerCatchUpWait
		ownerCatchUpWait = 100 * time.Millisecond
		t.Cleanup(func() { ownerCatchUpWait = prevWait })
		peer := realPeerFailures(t)
		tests := []struct {
			name           string
			err            error
			opts           PrepareOptions
			owner          cluster.OwnerInfo
			ownerErr       error
			ownerMisses    int
			wantStatus     int
			wantRetryAfter string
			wantOK         bool
			wantDecisionID string
			wantForwards   int
			// wantNot are words the answer must not carry (an internal address,
			// a certificate host).
			wantNot []string
			// wantMessage, when set, is the whole answer.
			wantMessage string
			// wantCode, when set, is the answer's error code.
			wantCode string
		}{
			{
				name:           "preferred_id_conflict_local_owner_reuses_reservation",
				err:            cluster.ErrReservationConflict,
				opts:           PrepareOptions{PreferredSandboxID: "sb-fixed"},
				owner:          cluster.OwnerInfo{NodeID: "node-a", IsSelf: true},
				wantOK:         true,
				wantDecisionID: "sb-fixed",
			},
			{
				name:         "preferred_id_conflict_remote_owner_forwards",
				err:          cluster.ErrReservationConflict,
				opts:         PrepareOptions{PreferredSandboxID: "sb-fixed"},
				owner:        cluster.OwnerInfo{NodeID: "node-b", APIURL: "http://node-b"},
				wantStatus:   http.StatusAccepted,
				wantForwards: 1,
			},
			// UC-367 on cluster-3-mixed: the leader reported the conflict
			// before this voter's FSM copy applied the reservation, so the
			// first owner reads miss. The retry waits for the copy and is
			// routed, instead of answering 409.
			{
				name:         "preferred_id_conflict_owner_appears_after_apply_lag_forwards",
				err:          cluster.ErrReservationConflict,
				opts:         PrepareOptions{PreferredSandboxID: "sb-fixed"},
				owner:        cluster.OwnerInfo{NodeID: "node-b", APIURL: "http://node-b"},
				ownerMisses:  3,
				wantStatus:   http.StatusAccepted,
				wantForwards: 1,
			},
			{
				name:           "preferred_id_conflict_no_owner_is_retryable_not_409",
				err:            cluster.ErrReservationConflict,
				opts:           PrepareOptions{PreferredSandboxID: "sb-fixed"},
				ownerErr:       cluster.ErrUnknownSandbox,
				wantStatus:     http.StatusServiceUnavailable,
				wantRetryAfter: "1",
			},
			{
				name:       "preferred_id_conflict_owner_without_url_returns_503",
				err:        cluster.ErrReservationConflict,
				opts:       PrepareOptions{PreferredSandboxID: "sb-fixed"},
				owner:      cluster.OwnerInfo{NodeID: "node-b"},
				wantStatus: http.StatusServiceUnavailable,
			},
			// A keyed retry whose reservation is pending on the same target:
			// the FSM answers ErrIncarnationConflict (each reserve mints a new
			// incarnation). It goes to the reservation's owner like a
			// conflict, instead of a bare 503.
			{
				name:           "preferred_id_incarnation_conflict_local_owner_reuses_reservation",
				err:            fmt.Errorf("%w: reservation retry changed its incarnation", cluster.ErrIncarnationConflict),
				opts:           PrepareOptions{PreferredSandboxID: "sb-fixed"},
				owner:          cluster.OwnerInfo{NodeID: "node-a", IsSelf: true},
				wantOK:         true,
				wantDecisionID: "sb-fixed",
			},
			{
				name:         "preferred_id_incarnation_conflict_remote_owner_forwards",
				err:          fmt.Errorf("%w: reservation retry changed its incarnation", cluster.ErrIncarnationConflict),
				opts:         PrepareOptions{PreferredSandboxID: "sb-fixed"},
				owner:        cluster.OwnerInfo{NodeID: "node-b", APIURL: "http://node-b"},
				wantStatus:   http.StatusAccepted,
				wantForwards: 1,
			},
			{
				name:           "preferred_id_incarnation_conflict_reservation_gone_retries",
				err:            fmt.Errorf("%w: reservation retry changed its incarnation", cluster.ErrIncarnationConflict),
				opts:           PrepareOptions{PreferredSandboxID: "sb-fixed"},
				ownerErr:       cluster.ErrUnknownSandbox,
				wantStatus:     http.StatusServiceUnavailable,
				wantRetryAfter: "1",
			},
			{name: "fresh_id_incarnation_conflict_stays_generic", err: cluster.ErrIncarnationConflict, wantStatus: http.StatusServiceUnavailable},
			{name: "name_conflict", err: cluster.ErrNameConflict, wantStatus: http.StatusConflict},
			{name: "reservation_conflict", err: cluster.ErrReservationConflict, wantStatus: http.StatusConflict},
			{name: "backpressure", err: cluster.ErrCreateBackpressure, wantStatus: http.StatusTooManyRequests, wantRetryAfter: "5"},
			// The cell's caps (cell_limits.go): the leader's final answers,
			// with their codes and no Retry-After.
			{name: "cell_sandbox_limit", err: models.CellSandboxLimitError(5, 1, 5), wantStatus: http.StatusTooManyRequests,
				wantCode: models.ErrorCodeCellSandboxLimit, wantMessage: models.CellSandboxLimitError(5, 1, 5).Error()},
			{name: "trial_recreate", err: models.TrialRecreateError(), wantStatus: http.StatusBadRequest,
				wantCode: models.ErrorCodeFailoverRecreateUnavailable, wantMessage: models.TrialRecreateError().Error()},
			{name: "capacity_exceeded", err: cluster.ErrCapacityExceeded, wantStatus: http.StatusServiceUnavailable, wantRetryAfter: "30"},
			{name: "no_target_after_reserve", err: cluster.ErrNoPlacementTarget, wantStatus: http.StatusServiceUnavailable, wantRetryAfter: "30"},
			{name: "generic", err: errors.New("raft commit timed out"), wantStatus: http.StatusServiceUnavailable, wantMessage: reserveFailedMessage},
			// A leader change and a cluster TLS failure get the API table's
			// answers, as on every other route: before, the generic 503 with no
			// Retry-After carried the leader's internal address or the
			// certificate's host names.
			{name: "leader_change_hides_the_address", err: fmt.Errorf("%w: leader-forward apply: Post \"https://10.0.3.17:7443/internal/apply\": dial tcp 10.0.3.17:7443: connect: connection refused", cluster.ErrNotLeader),
				wantStatus: http.StatusServiceUnavailable, wantRetryAfter: strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds), wantNot: []string{"10.0.3.17", "7443"}},
			{name: "cluster_tls_is_a_fixed_500", err: fmt.Errorf("%w: leader-forward apply: tls: failed to verify certificate: x509: certificate is valid for node-7.internal, not 10.0.3.17", cluster.ErrClusterTLS),
				wantStatus: http.StatusInternalServerError, wantNot: []string{"x509", "node-7", "10.0.3.17"}},
			// A reserve whose call between nodes failed, with the errors
			// cluster.DoPeer really returns: a 503 with a short Retry-After
			// in fixed words, whether the call never reached the other node
			// or its answer was lost (no create has run yet; a reservation
			// it may have written expires), and on a server node whose
			// leader forward ran past the reserve's deadline.
			{name: "agent_dial_refused", err: peer.refused,
				wantStatus: http.StatusServiceUnavailable, wantRetryAfter: strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds), wantNot: []string{"127.0.0.1", "refused"}, wantMessage: "cluster: reserve placement failed: a call between cluster nodes failed; retry shortly"},
			{name: "agent_reply_lost_after_send", err: peer.reset,
				wantStatus: http.StatusServiceUnavailable, wantRetryAfter: strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds), wantNot: []string{"127.0.0.1", "EOF", "may have run"}, wantMessage: "cluster: reserve placement failed: a call between cluster nodes failed; retry shortly"},
			{name: "slow_leader_reserve_deadline", err: fmt.Errorf("cluster: leader-forward apply: %w", peer.deadline),
				wantStatus: http.StatusServiceUnavailable, wantRetryAfter: strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds), wantNot: []string{"127.0.0.1", "deadline", "timed out"}, wantMessage: "cluster: reserve placement failed: a call between cluster nodes failed; retry shortly"},
			{name: "reserve_deadline_on_this_node", err: fmt.Errorf("raft apply: %w", context.DeadlineExceeded),
				wantStatus: http.StatusServiceUnavailable, wantRetryAfter: strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds), wantNot: []string{"deadline"}, wantMessage: "cluster: reserve placement failed: a call between cluster nodes failed; retry shortly"},
			// A remote-mode node whose cell is cut off: the agent wraps the
			// refused dial, and the answer is the cut's, not the peer-call
			// one (Phase 3 item 4).
			{name: "orchestrator_unreachable", err: fmt.Errorf("%w: %w", cluster.ErrOrchestratorUnreachable, peer.refused),
				wantStatus: http.StatusServiceUnavailable, wantRetryAfter: strconv.Itoa(cluster.OrchestratorUnreachableRetryAfterSeconds), wantNot: []string{"127.0.0.1", "refused"}, wantMessage: apihttp.OrchestratorUnreachableMessage},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				stub := &clusterStub{
					Noop:         cluster.NewNoop("node-a", "http://node-a", ""),
					selectTarget: cluster.PlacementTarget{NodeID: "node-a", APIURL: "http://node-a", IsSelf: true},
					reserveErr:   tc.err,
					owner:        tc.owner,
					ownerErr:     tc.ownerErr,
					ownerMisses:  tc.ownerMisses,
				}
				svc := testServiceWithCluster(stub)
				w := httptest.NewRecorder()
				var status int
				var code, message string
				decision, ok := Prepare(w, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{Image: "alpine:3.20"}, func(_ http.ResponseWriter, st int, c, msg string) {
					status, code, message = st, c, msg
				}, tc.opts)
				if tc.wantCode != "" && code != tc.wantCode {
					t.Fatalf("code = %q, want %q", code, tc.wantCode)
				}
				for _, word := range tc.wantNot {
					if strings.Contains(message, word) {
						t.Fatalf("answer %q carries %q", message, word)
					}
				}
				if tc.wantMessage != "" && message != tc.wantMessage {
					t.Fatalf("answer = %q, want %q", message, tc.wantMessage)
				}
				if ok != tc.wantOK {
					t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
				}
				if decision.ReservationID != tc.wantDecisionID {
					t.Fatalf("ReservationID = %q, want %q", decision.ReservationID, tc.wantDecisionID)
				}
				if tc.wantStatus != 0 {
					gotStatus := status
					if w.Code != 200 {
						gotStatus = w.Code
					}
					if gotStatus != tc.wantStatus {
						t.Fatalf("status = %d, want %d", gotStatus, tc.wantStatus)
					}
				}
				if got := w.Header().Get("Retry-After"); got != tc.wantRetryAfter {
					t.Fatalf("Retry-After = %q, want %q", got, tc.wantRetryAfter)
				}
				if stub.forwards != tc.wantForwards {
					t.Fatalf("ForwardHTTP calls = %d, want %d", stub.forwards, tc.wantForwards)
				}
			})
		}
	})
}

func TestCreateOnSelectedNode(t *testing.T) {
	t.Run("create_with_reservation_promotes_without_spec", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		svc, st := newCreateService(t, stub, true)
		resp, err := CreateOnSelectedNode(context.Background(), svc, nil, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-fixed", CreateOptions{})
		if err != nil {
			t.Fatalf("CreateOnSelectedNode: %v", err)
		}
		if resp.Sandbox.ID != "sb-fixed" {
			t.Fatalf("sandbox id = %q, want sb-fixed", resp.Sandbox.ID)
		}
		if resp.Sandbox.AuditIncarnationID != "inc-sb-fixed" {
			t.Fatalf("sandbox incarnation = %q, want leader-confirmed reservation incarnation", resp.Sandbox.AuditIncarnationID)
		}
		if len(stub.recordCalls) != 1 {
			t.Fatalf("RecordPlacement calls = %d, want 1", len(stub.recordCalls))
		}
		if stub.recordCalls[0].spec != nil {
			t.Fatalf("recorded spec = %+v, want nil when PromoteWithSpec is false", stub.recordCalls[0].spec)
		}
		if stub.recordCalls[0].secrets.IncarnationID != resp.Sandbox.AuditIncarnationID {
			t.Fatalf("promoted secret lifecycle %q differs from sandbox lifecycle %q", stub.recordCalls[0].secrets.IncarnationID, resp.Sandbox.AuditIncarnationID)
		}
		if _, err := st.Get(context.Background(), "sb-fixed"); err != nil {
			t.Fatalf("store.Get(sb-fixed): %v", err)
		}
	})

	t.Run("create_with_reservation_promotes_with_redacted_spec", func(t *testing.T) {
		stub := &clusterStub{
			Noop: cluster.NewNoop("node-a", "http://node-a", ""),
			placements: map[string]cluster.Placement{
				"sb-secret": {SandboxID: "sb-secret", OwnerNodeID: "node-a", IncarnationID: "inc-sb-secret", State: cluster.PlacementStateReserved},
			},
		}
		svc, _ := newCreateService(t, stub, true)
		req := models.CreateSandboxRequest{
			Image: "private.example.com/app:latest",
			Registry: &models.RegistryAuth{
				Server:   "private.example.com",
				Username: "u",
				Password: "secret",
			},
		}
		resp, err := CreateOnSelectedNode(context.Background(), svc, nil, req, "sb-secret", CreateOptions{PromoteWithSpec: true})
		if err != nil {
			t.Fatalf("CreateOnSelectedNode: %v", err)
		}
		if resp.Sandbox.ID != "sb-secret" {
			t.Fatalf("sandbox id = %q, want sb-secret", resp.Sandbox.ID)
		}
		if len(stub.recordCalls) != 1 {
			t.Fatalf("RecordPlacement calls = %d, want 1", len(stub.recordCalls))
		}
		rc := stub.recordCalls[0]
		if rc.spec == nil || rc.spec.Registry == nil || rc.spec.Registry.Password != "" {
			t.Fatalf("recorded redacted registry = %+v", rc.spec)
		}
		if rc.secrets.Ref == "" || rc.secrets.Version == 0 {
			t.Fatalf("recorded secrets = %+v, want provider ref", rc.secrets)
		}
	})

	t.Run("create_without_reservation_uses_create_sandbox", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		svc, _ := newCreateService(t, stub, true)
		resp, err := CreateOnSelectedNode(context.Background(), svc, nil, models.CreateSandboxRequest{Image: "alpine:3.20"}, "", CreateOptions{})
		if err != nil {
			t.Fatalf("CreateOnSelectedNode: %v", err)
		}
		if resp.Sandbox.ID == "" {
			t.Fatal("sandbox id empty")
		}
		if len(stub.recordCalls) != 1 {
			t.Fatalf("RecordPlacement calls = %d, want 1", len(stub.recordCalls))
		}
	})

	t.Run("create_failure_cancels_reservation", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		svc, _ := newCreateService(t, stub, true)
		_, err := CreateOnSelectedNode(context.Background(), svc, nil, models.CreateSandboxRequest{}, "sb-bad", CreateOptions{})
		if err == nil {
			t.Fatal("CreateOnSelectedNode unexpectedly succeeded")
		}
		// Promote never ran, so the row is still Reserved: cancel, don't delete.
		if stub.cancels != 1 {
			t.Fatalf("CancelReservation calls = %d, want 1", stub.cancels)
		}
		if stub.deletes != 0 {
			t.Fatalf("DeletePlacement calls = %d, want 0 on a reserved-row retract", stub.deletes)
		}
	})

	t.Run("create_fail_never_promotes", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		rt := &fakeRuntime{
			states:      map[string]*models.SandboxRuntimeState{},
			createDelay: 40 * time.Millisecond,
			createErr:   errors.New("boom"),
		}
		svc, st := newCreateServiceWithRuntime(t, stub, rt, true)
		_, err := CreateOnSelectedNode(context.Background(), svc, nil, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-overlap-fail", CreateOptions{})
		if err == nil {
			t.Fatal("CreateOnSelectedNode unexpectedly succeeded")
		}
		if len(stub.recordCalls) != 0 {
			t.Fatalf("RecordPlacement calls = %d, want 0 (promote must wait for create)", len(stub.recordCalls))
		}
		if stub.cancels != 1 {
			t.Fatalf("CancelReservation calls = %d, want 1", stub.cancels)
		}
		if _, getErr := st.Get(context.Background(), "sb-overlap-fail"); !errors.Is(getErr, store.ErrNotFound) {
			t.Fatalf("store row after retract = %v, want ErrNotFound", getErr)
		}
	})

	t.Run("cancel_error_still_surfaces_create_error", func(t *testing.T) {
		stub := &clusterStub{
			Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
			cancelErr: errors.New("raft cancel failed"),
		}
		rt := &fakeRuntime{
			states:      map[string]*models.SandboxRuntimeState{},
			createDelay: 40 * time.Millisecond,
			createErr:   errors.New("create boom"),
		}
		svc, _ := newCreateServiceWithRuntime(t, stub, rt, true)
		_, err := CreateOnSelectedNode(context.Background(), svc, nil, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-retract-fail", CreateOptions{})
		if err == nil || !strings.Contains(err.Error(), "create boom") {
			t.Fatalf("error = %v, want original create error", err)
		}
		if stub.cancels != 1 {
			t.Fatalf("CancelReservation calls = %d, want 1 (attempted)", stub.cancels)
		}
	})

	t.Run("record_placement_failure_rolls_back", func(t *testing.T) {
		stub := &clusterStub{
			Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
			recordErr: errors.New("raft write failed"),
		}
		svc, st := newCreateService(t, stub, true)
		_, err := CreateOnSelectedNode(context.Background(), svc, nil, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-rollback", CreateOptions{})
		if err == nil || !strings.Contains(err.Error(), "raft write failed") {
			t.Fatalf("error = %v, want record placement failure", err)
		}
		// A failed promote may still have committed — DeletePlacement is the
		// mandatory release (it covers Reserved rows too, so no cancel).
		if stub.deletes != 1 {
			t.Fatalf("DeletePlacement calls = %d, want 1", stub.deletes)
		}
		if stub.cancels != 0 {
			t.Fatalf("CancelReservation calls = %d, want 0 (opDelete covers Reserved)", stub.cancels)
		}
		if _, err := st.Get(context.Background(), "sb-rollback"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("store.Get(sb-rollback) err = %v, want ErrNotFound after rollback", err)
		}
	})
}

func TestRollbackAndReservationHelpers(t *testing.T) {
	t.Run("rollback_destroy", func(t *testing.T) {
		svc, st := newCreateService(t, nil, true)
		resp, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		RollbackLocalCreate(context.Background(), svc, nil, resp.Sandbox.ID)
		if _, err := st.Get(context.Background(), resp.Sandbox.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("store.Get(%s) err = %v, want ErrNotFound", resp.Sandbox.ID, err)
		}
	})

	t.Run("cancel_reservation_best_effort", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", "")}
		svc := testServiceWithCluster(stub)

		CancelReservationBestEffort(context.Background(), svc, nil, "sb-1")
		if stub.cancels != 1 {
			t.Fatalf("CancelReservation calls = %d, want 1", stub.cancels)
		}

		CancelReservationBestEffort(context.Background(), nil, nil, "sb-1")
		CancelReservationBestEffort(context.Background(), svc, nil, "")

		if stub.cancels != 1 {
			t.Fatalf("guard calls changed count: cancels=%d", stub.cancels)
		}
	})

	t.Run("cancel_helper_ignores_nil_cluster_and_logs_errors", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		svcNoCluster := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
		CancelReservationBestEffort(context.Background(), svcNoCluster, logger, "sb-nocluster")

		stub := &clusterStub{
			Noop:      cluster.NewNoop("node-a", "", ""),
			cancelErr: errors.New("cancel failed"),
		}
		cancelReservation(context.Background(), stub, logger, "sb-log")
		if stub.cancels != 1 {
			t.Fatalf("CancelReservation calls = %d, want 1", stub.cancels)
		}
	})

	t.Run("rollback_handles_destroy_failure_without_cluster", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		svc, _ := newCreateService(t, nil, true)
		RollbackLocalCreate(context.Background(), svc, logger, "missing-sandbox")
	})

	t.Run("rollback_retains_placement_when_destroy_fails", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", "")}
		rt := newFakeRuntime()
		rt.destroyErr = errors.New("runtime destroy failed")
		svc, st := newCreateServiceWithRuntime(t, stub, rt, true)
		resp, err := svc.CreateSandboxWithID(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-live-rollback")
		if err != nil {
			t.Fatal(err)
		}
		// Model the placement this rollback owns. A fabricated different
		// incarnation represents an ID-reused stale local row and correctly takes
		// the local-only cleanup path, which is not the failure mode under test.
		stub.placements = map[string]cluster.Placement{
			resp.Sandbox.ID: {
				SandboxID: resp.Sandbox.ID, OwnerNodeID: stub.SelfNodeID(),
				IncarnationID: resp.Sandbox.AuditIncarnationID,
			},
		}
		RollbackLocalCreate(context.Background(), svc, nil, "sb-live-rollback")
		if stub.deletes != 0 {
			t.Fatalf("failed destroy released placement %d times, want 0", stub.deletes)
		}
		if _, err := st.Get(context.Background(), "sb-live-rollback"); err != nil {
			t.Fatalf("failed destroy lost reconciliation anchor: %v", err)
		}
	})
}

func TestOverlapCreateAndPromote_Guards(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("empty_reservation_id", func(t *testing.T) {
		svc, _ := newCreateService(t, nil, true)
		if _, err := OverlapCreateAndPromote(context.Background(), svc, logger, models.CreateSandboxRequest{Image: "alpine:3.20"}, "  ", OverlapOptions{}); err == nil || !strings.Contains(err.Error(), "requires reservationID") {
			t.Fatalf("error = %v, want reservationID guard", err)
		}
	})

	t.Run("nil_service", func(t *testing.T) {
		if _, err := OverlapCreateAndPromote(context.Background(), nil, logger, models.CreateSandboxRequest{}, "sb-x", OverlapOptions{}); err == nil || !strings.Contains(err.Error(), "service is nil") {
			t.Fatalf("error = %v, want nil-service guard", err)
		}
	})

	t.Run("no_cluster_falls_back_sequential", func(t *testing.T) {
		svc, st := newCreateService(t, nil, true)
		resp, err := OverlapCreateAndPromote(context.Background(), svc, logger, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-seq", OverlapOptions{})
		if err != nil {
			t.Fatalf("OverlapCreateAndPromote: %v", err)
		}
		if resp.Sandbox.ID != "sb-seq" {
			t.Fatalf("sandbox id = %q, want sb-seq", resp.Sandbox.ID)
		}
		if _, err := st.Get(context.Background(), "sb-seq"); err != nil {
			t.Fatalf("store.Get(sb-seq): %v", err)
		}
	})
}

// A panic in either overlapped leg must degrade to a leg failure (join +
// retract), not crash the daemon — bare goroutines are outside net/http's
// per-request recover, so an unrecovered panic here would take down every
// sandbox on the node. (Promote runs on the request goroutine and needs no
// extra recover, same as the sequential self-wins path.)
func TestOverlapCreateAndPromote_PanicRecovery(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("create_leg_panic_retracts", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		seedReservedPlacement(stub, "sb-panic-create")
		rt := newFakeRuntime()
		rt.createPanic = true
		svc, _ := newCreateServiceWithRuntime(t, stub, rt, true)
		_, err := OverlapCreateAndPromote(context.Background(), svc, logger, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-panic-create", OverlapOptions{})
		of, ok := AsOverlapFailure(err)
		if !ok || of.Phase != OverlapPhaseCreate || !strings.Contains(of.Error(), "panicked") {
			t.Fatalf("error = %v, want create-phase panic failure", err)
		}
		if stub.cancels != 1 || stub.deletes != 0 {
			t.Fatalf("retract calls cancel=%d delete=%d, want 1/0 (row still Reserved)", stub.cancels, stub.deletes)
		}
		if len(stub.recordCalls) != 0 {
			t.Fatalf("RecordPlacement calls = %d, want 0", len(stub.recordCalls))
		}
	})
}

// The pending-reservation accounting (backpressure + double-booking guard +
// owner-watcher invisibility) is only correct while the FSM row stays
// Reserved for the full local create. RecordPlacement before the create leg
// finished is the regression this guards against.
func TestOverlapCreateAndPromote_PromoteWaitsForCreate(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	seedReservedPlacement(stub, "sb-ordered")
	rt := newFakeRuntime()
	rt.createDelay = 100 * time.Millisecond
	var promotedEarly atomic.Bool
	stub.onRecord = func() {
		if !rt.createFinished.Load() {
			promotedEarly.Store(true)
		}
	}
	svc, _ := newCreateServiceWithRuntime(t, stub, rt, true)
	resp, err := OverlapCreateAndPromote(context.Background(), svc, logger, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-ordered", OverlapOptions{})
	if err != nil {
		t.Fatalf("OverlapCreateAndPromote: %v", err)
	}
	if resp.Sandbox.ID != "sb-ordered" {
		t.Fatalf("sandbox id = %q, want sb-ordered", resp.Sandbox.ID)
	}
	if len(stub.recordCalls) != 1 {
		t.Fatalf("RecordPlacement calls = %d, want 1", len(stub.recordCalls))
	}
	if promotedEarly.Load() {
		t.Fatal("RecordPlacement ran before the create leg finished — pending-reservation backpressure is bypassed")
	}
}

func TestOverlapCreateAndPromote_SealFailRetracts(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("binding_panic_maps_to_seal_phase", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		seedReservedPlacement(stub, "sb-seal-panic")
		stub.selfNodePanic = true // recovered by the pre-leg authoritative binding
		svc, st := newCreateService(t, stub, true)
		_, err := OverlapCreateAndPromote(context.Background(), svc, logger, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-seal-panic", OverlapOptions{PromoteWithSpec: true})
		of, ok := AsOverlapFailure(err)
		if !ok || of.Phase != OverlapPhaseSeal || !strings.Contains(of.Error(), "self node id panic") {
			t.Fatalf("error = %v, want seal-phase binding panic failure", err)
		}
		if len(stub.recordCalls) != 0 {
			t.Fatalf("RecordPlacement calls = %d, want 0 after seal failure", len(stub.recordCalls))
		}
		if stub.cancels != 1 || stub.deletes != 0 {
			t.Fatalf("retract calls cancel=%d delete=%d, want 1/0 (row still Reserved)", stub.cancels, stub.deletes)
		}
		if _, getErr := st.Get(context.Background(), "sb-seal-panic"); !errors.Is(getErr, store.ErrNotFound) {
			t.Fatalf("store row after retract = %v, want ErrNotFound", getErr)
		}
	})

	t.Run("create_error_takes_precedence_when_both_legs_fail", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		seedReservedPlacement(stub, "sb-both-fail")
		// No cipher + registry password: BOTH legs fail on "cipher not
		// initialized" — the surfaced phase must be create (check order).
		svc, _ := newCreateService(t, stub, false)
		req := models.CreateSandboxRequest{
			Image:    "private.example.com/app:latest",
			Registry: &models.RegistryAuth{Server: "private.example.com", Username: "u", Password: "secret"},
		}
		_, err := OverlapCreateAndPromote(context.Background(), svc, logger, req, "sb-both-fail", OverlapOptions{PromoteWithSpec: true})
		of, ok := AsOverlapFailure(err)
		if !ok || of.Phase != OverlapPhaseCreate {
			t.Fatalf("error = %v, want create-phase precedence", err)
		}
		if stub.cancels != 1 || stub.deletes != 0 {
			t.Fatalf("retract calls cancel=%d delete=%d, want 1/0", stub.cancels, stub.deletes)
		}
	})
}

func TestOverlapCreateAndPromote_PromoteFailureRetracts(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: errors.New("raft commit failed"),
	}
	seedReservedPlacement(stub, "sb-promote-fail")
	svc, st := newCreateService(t, stub, true)
	_, err := OverlapCreateAndPromote(context.Background(), svc, logger, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-promote-fail", OverlapOptions{PromoteWithSpec: true})
	of, ok := AsOverlapFailure(err)
	if !ok || of.Phase != OverlapPhasePromote || !strings.Contains(of.Error(), "raft commit failed") {
		t.Fatalf("error = %v, want promote-phase failure", err)
	}
	if stub.deletes != 1 || stub.cancels != 0 {
		t.Fatalf("retract calls delete=%d cancel=%d, want 1/0", stub.deletes, stub.cancels)
	}
	if _, getErr := st.Get(context.Background(), "sb-promote-fail"); !errors.Is(getErr, store.ErrNotFound) {
		t.Fatalf("store row after retract = %v, want ErrNotFound", getErr)
	}
}

func TestOverlapCreateAndPromote_RecordsTimingStages(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	seedReservedPlacement(stub, "sb-timing")
	svc, _ := newCreateService(t, stub, true)
	timing := &createtiming.CreateTiming{}
	_, err := OverlapCreateAndPromote(context.Background(), svc, logger, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-timing", OverlapOptions{Timing: timing})
	if err != nil {
		t.Fatalf("OverlapCreateAndPromote: %v", err)
	}
	names := make([]string, 0, len(timing.Stages()))
	for _, s := range timing.Stages() {
		names = append(names, s.Name)
	}
	for _, want := range []string{"create_with_id", "cluster_seal", "cluster_promote"} {
		found := false
		for _, n := range names {
			if n == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("timing stages = %v, want %q", names, want)
		}
	}
}

func TestCreateOnSelectedNode_SelfWinsPromoteFailure(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: cluster.ErrNameConflict,
	}
	svc, _ := newCreateService(t, stub, true)
	_, err := CreateOnSelectedNode(context.Background(), svc, logger, models.CreateSandboxRequest{Image: "alpine:3.20"}, "", CreateOptions{})
	if !errors.Is(err, cluster.ErrNameConflict) {
		t.Fatalf("error = %v, want name conflict", err)
	}
	if stub.deletes != 1 {
		t.Fatalf("DeletePlacement calls = %d, want 1", stub.deletes)
	}
}

// A local-only create on a paused cell (the facades' path): the promote is
// its only Raft write and is refused with the pause. The local sandbox is
// gone, and the API table answers the pause's 503 with its Retry-After.
func TestCreateOnSelectedNode_LocalCreateWhilePaused(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{
		Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: fmt.Errorf("cluster: fsm apply: %w", cluster.ErrCreatesPaused),
	}
	svc, st := newCreateService(t, stub, true)
	req := models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionLocalOnly}
	_, err := CreateOnSelectedNode(context.Background(), svc, logger, req, "", CreateOptions{})
	if !errors.Is(err, cluster.ErrCreatesPaused) {
		t.Fatalf("error = %v, want ErrCreatesPaused", err)
	}
	if len(stub.recordCalls) != 1 {
		t.Fatalf("promotes = %d, want 1", len(stub.recordCalls))
	}
	// The mark is what makes the leader check the pause (and the team
	// quota) on a promote with no reservation; the stub refuses whatever.
	if !stub.recordCalls[0].quotaAdmit {
		t.Fatal("the local-only create's promote carries no WithTeamQuotaAdmission mark")
	}
	if _, gerr := st.Get(context.Background(), stub.recordCalls[0].sandboxID); !errors.Is(gerr, store.ErrNotFound) {
		t.Fatalf("the local sandbox after a refused promote: %v, want it rolled back", gerr)
	}
	rr := httptest.NewRecorder()
	if !WriteClassifiedError(rr, err, func(w http.ResponseWriter, status int, _ string, msg string) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(msg))
	}, logger) {
		t.Fatal("the pause is not in the API table")
	}
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != strconv.Itoa(cluster.CreatesPausedRetryAfterSeconds) {
		t.Fatalf("answer = %d, Retry-After %q; want 503 and %d", rr.Code, rr.Header().Get("Retry-After"), cluster.CreatesPausedRetryAfterSeconds)
	}
	if svc.CreateInFlightForTest(stub.recordCalls[0].sandboxID) {
		t.Fatal("the refused create stayed marked as running")
	}
}

// A local-only create on a node that can tell creates are paused is refused
// before it boots: no runtime create, no seal, no promote. A keyed retry of
// a create that landed still replays.
func TestCreateOnSelectedNode_PausedEarlyBootsNothing(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := newFakeRuntime()
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	svc, _ := newCreateServiceWithRuntime(t, stub, rt, true)
	req := models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionLocalOnly}
	landed, err := CreateOnSelectedNode(context.Background(), svc, logger, req, "", CreateOptions{SandboxID: "sb-landed"})
	if err != nil {
		t.Fatalf("the create before the pause: %v", err)
	}

	stub.pausedHint = true
	creates, promotes := rt.creates.Load(), len(stub.recordCalls)
	for _, id := range []string{"", "sb-new"} {
		if _, err := CreateOnSelectedNode(context.Background(), svc, logger, req, "", CreateOptions{SandboxID: id}); !errors.Is(err, cluster.ErrCreatesPaused) {
			t.Fatalf("create %q while paused = %v, want ErrCreatesPaused", id, err)
		}
	}
	if rt.creates.Load() != creates || len(stub.recordCalls) != promotes {
		t.Fatalf("a refused create booted (%d runtime creates) or promoted (%d)", rt.creates.Load()-creates, len(stub.recordCalls)-promotes)
	}
	replay, err := CreateOnSelectedNode(context.Background(), svc, logger, req, "", CreateOptions{SandboxID: "sb-landed"})
	if err != nil || !replay.Replayed || replay.Sandbox.ID != landed.Sandbox.ID {
		t.Fatalf("a keyed retry of a create that landed, while paused = %+v %v, want its replay", replay, err)
	}
}

// The create stays marked as running through its seal and promote, so the
// reconcile pass cannot place it, unmarked, in between; the mark ends once
// the create path is done.
func TestCreateOnSelectedNode_LocalCreateHeldThroughPromote(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	// With a delete-record grace, a young row with no placement is placed
	// by the reconcile pass (unplacedRowPlaceable).
	svc, _ := newCreateServiceWithConfig(t, stub, newFakeRuntime(), true, func(cfg *config.Config) { cfg.AuditDeletedGrace = time.Hour })
	var heldAtPromote []bool
	var replayed []int
	stub.onRecordID = func(id string) {
		heldAtPromote = append(heldAtPromote, svc.CreateInFlightForTest(id))
		// A reconcile pass after the seal, before the promote lands: the
		// young row has no placement yet, and must not be placed unmarked.
		n, err := svc.ReplayClusterOwnership(context.Background())
		if err != nil {
			t.Errorf("a reconcile pass during the promote: %v", err)
		}
		replayed = append(replayed, n)
	}
	req := models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: models.ImageDistributionLocalOnly}
	resp, err := CreateOnSelectedNode(context.Background(), svc, logger, req, "", CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(heldAtPromote) != 1 || !heldAtPromote[0] {
		t.Fatalf("marked as running at the promote: %v, want [true]", heldAtPromote)
	}
	if len(replayed) != 1 || replayed[0] != 0 {
		t.Fatalf("a reconcile pass during the promote placed %v sandboxes, want [0]", replayed)
	}
	if svc.CreateInFlightForTest(resp.Sandbox.ID) {
		t.Fatal("the mark outlived the create path")
	}
}

// promoteRetractCount reads one key of aerolvm_cluster_promote_retract_total
// through the public expvar registry — the map itself is unexported in
// internal/service, which is the point: retract shapes in this package must
// report through service.RecordPromoteRetract, not a parallel counter.
func promoteRetractCount(key string) int64 {
	m, _ := expvar.Get("aerolvm_cluster_promote_retract_total").(*expvar.Map)
	if m == nil {
		return 0
	}
	v, _ := m.Get(key).(*expvar.Int)
	if v == nil {
		return 0
	}
	return v.Value()
}

func TestRetractErrorBranches(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("reserved_all_steps_fail", func(t *testing.T) {
		stub := &clusterStub{
			Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
			cancelErr: errors.New("raft cancel failed"),
		}
		svc, _ := newCreateService(t, stub, true)
		retractReservedCreate(context.Background(), svc, stub, logger, "sb-retract-err", errors.New("create boom"))
		if stub.cancels != 1 || stub.deletes != 0 {
			t.Fatalf("retract calls cancel=%d delete=%d, want 1/0", stub.cancels, stub.deletes)
		}
	})

	t.Run("reserved_destroy_notfound_after_create_failure_stays_ok", func(t *testing.T) {
		stub := &clusterStub{
			Noop: cluster.NewNoop("node-a", "http://node-a", ""),
			placements: map[string]cluster.Placement{
				"sb-retract-quiet": {
					SandboxID: "sb-retract-quiet", OwnerNodeID: "node-a",
					IncarnationID: "inc-retract-quiet", State: cluster.PlacementStateReserved,
				},
			},
		}
		svc, _ := newCreateService(t, stub, true)
		okBefore := promoteRetractCount("ok")
		failBefore := promoteRetractCount("destroy_failed")
		// The sandbox was never persisted (create leg failed and rolled its own
		// state back), so Destroy sees store.ErrNotFound — the one expected,
		// quiet outcome that must keep the metric at ok.
		retractReservedCreate(context.Background(), svc, stub, logger, "sb-retract-quiet",
			errors.New("create boom"))
		if stub.cancels != 1 {
			t.Fatalf("CancelReservation calls = %d, want 1", stub.cancels)
		}
		if got := promoteRetractCount("ok") - okBefore; got != 1 {
			t.Fatalf("retract ok delta = %d, want 1", got)
		}
		if got := promoteRetractCount("destroy_failed") - failBefore; got != 0 {
			t.Fatalf("retract destroy_failed delta = %d, want 0", got)
		}
	})

	t.Run("reserved_real_destroy_failure_after_create_failure_counts", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		rt := newFakeRuntime()
		rt.destroyErr = errors.New("destroy boom")
		svc, _ := newCreateServiceWithRuntime(t, stub, rt, true)
		if _, err := svc.CreateSandboxWithID(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-retract-real-fail"); err != nil {
			t.Fatalf("CreateSandboxWithID: %v", err)
		}
		failBefore := promoteRetractCount("destroy_failed")
		// Create-leg failure normally means Destroy hits not-found — but here
		// runtime state survived, so the destroy error is real and must be
		// counted, not swallowed as ok behind a Warn log.
		retractReservedCreate(context.Background(), svc, stub, logger, "sb-retract-real-fail",
			errors.New("create boom"))
		if got := promoteRetractCount("destroy_failed") - failBefore; got != 1 {
			t.Fatalf("retract destroy_failed delta = %d, want 1", got)
		}
	})

	t.Run("reserved_nil_cluster_skips_placement_ops", func(t *testing.T) {
		svc, _ := newCreateService(t, nil, true)
		retractReservedCreate(context.Background(), svc, nil, logger, "sb-no-cluster",
			errors.New("create boom"))
	})

	t.Run("promote_all_steps_fail", func(t *testing.T) {
		stub := &clusterStub{
			Noop:      cluster.NewNoop("node-a", "http://node-a", ""),
			deleteErr: errors.New("raft delete failed"),
		}
		svc, _ := newCreateService(t, stub, true)
		seedReservedPlacement(stub, "sb-promote-err")
		if _, err := svc.CreateSandboxWithID(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-promote-err"); err != nil {
			t.Fatal(err)
		}
		retractFailedPromote(context.Background(), svc, logger, "sb-promote-err")
		if stub.deletes != 1 || stub.cancels != 0 {
			t.Fatalf("retract calls delete=%d cancel=%d, want 1/0", stub.deletes, stub.cancels)
		}
	})

	t.Run("promote_nil_cluster_skips_placement_ops", func(t *testing.T) {
		svc, _ := newCreateService(t, nil, true)
		retractFailedPromote(context.Background(), svc, logger, "sb-promote-nocluster")
	})

	t.Run("promote_destroy_failure_records_destroy_failed", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		rt := newFakeRuntime()
		rt.destroyErr = errors.New("destroy boom")
		svc, _ := newCreateServiceWithRuntime(t, stub, rt, true)
		if _, err := svc.CreateSandboxWithID(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-destroy-fail"); err != nil {
			t.Fatalf("CreateSandboxWithID: %v", err)
		}
		failBefore := promoteRetractCount("destroy_failed")
		retractFailedPromote(context.Background(), svc, logger, "sb-destroy-fail")
		if got := promoteRetractCount("destroy_failed") - failBefore; got != 1 {
			t.Fatalf("retract destroy_failed delta = %d, want 1", got)
		}
		if stub.deletes != 0 {
			t.Fatalf("destroy failure released placement %d times, want 0", stub.deletes)
		}
	})

	t.Run("reserved_destroy_failure_after_seal_fail", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		rt := newFakeRuntime()
		rt.destroyErr = errors.New("destroy boom")
		svc, _ := newCreateServiceWithRuntime(t, stub, rt, true)
		if _, err := svc.CreateSandboxWithID(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-seal-destroy-fail"); err != nil {
			t.Fatalf("CreateSandboxWithID: %v", err)
		}
		retractReservedCreate(context.Background(), svc, stub, logger, "sb-seal-destroy-fail", nil)
		if stub.cancels != 0 {
			t.Fatalf("destroy failure released reservation %d times, want 0", stub.cancels)
		}
	})

	t.Run("promote_delete_secrets_failure", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		svc, st := newCreateService(t, stub, true)
		_ = st.Close()
		retractFailedPromote(context.Background(), svc, logger, "sb-secrets-fail")
	})
}

func TestCreateOnSelectedNode_ReservedResolvePlatformVolumesFailure(t *testing.T) {
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Config{
		// A reservation only exists in cluster mode; production never
		// attaches a cluster client with EnableCluster off.
		EnableCluster: true,
		EnableCaddy:   false,
		ToolboxPort:   2280,
		PATToken:      "operator-pat",
		PlatformVolumes: config.PlatformVolumesConfig{
			Enabled:  true,
			Backend:  config.PlatformVolumesBackendS3,
			S3Bucket: "aerol-volumes",
			S3Prefix: "volumes",
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(cfg, logger, st, newFakeRuntime(), nil, caddy.New(cfg), nil, nil, nil)
	svc.AttachCluster(stub)

	req := models.CreateSandboxRequest{
		Image:           "alpine:3.20",
		PlatformVolumes: []models.PlatformVolumeMount{{Name: "../escape", Path: "/x"}},
	}
	_, err = CreateOnSelectedNode(context.Background(), svc, logger, req, "sb-bad-vol", CreateOptions{})
	if err == nil {
		t.Fatal("expected platform volume resolution failure")
	}
	if stub.cancels != 1 {
		t.Fatalf("CancelReservation calls = %d, want 1", stub.cancels)
	}
}

func TestOverlapFailureHelpers(t *testing.T) {
	base := errors.New("boom")
	f := &OverlapFailure{Phase: OverlapPhasePromote, Err: base}
	if f.Error() != "boom" || !errors.Is(f, base) {
		t.Fatalf("Error/Unwrap: %q, Is=%v", f.Error(), errors.Is(f, base))
	}
	var nilF *OverlapFailure
	if nilF.Error() != "clustercreate: overlap failure" || nilF.Unwrap() != nil {
		t.Fatalf("nil receiver: Error=%q Unwrap=%v", nilF.Error(), nilF.Unwrap())
	}
	if (&OverlapFailure{Phase: OverlapPhaseSeal}).Error() != "clustercreate: overlap failure" {
		t.Fatal("nil Err should use the fallback message")
	}
	if got, ok := AsOverlapFailure(fmt.Errorf("wrapped: %w", f)); !ok || got.Phase != OverlapPhasePromote {
		t.Fatalf("AsOverlapFailure(wrapped) = %+v, %v", got, ok)
	}
	if _, ok := AsOverlapFailure(errors.New("plain")); ok {
		t.Fatal("AsOverlapFailure(plain) should be false")
	}
	if got := FormatSealError(base); got != "cluster: store secret ref: boom" {
		t.Fatalf("FormatSealError = %q", got)
	}
	if got := FormatPromoteError(base); got != "cluster: placement commit failed: boom" {
		t.Fatalf("FormatPromoteError = %q", got)
	}
	if errString(nil) != "" || errString(base) != "boom" {
		t.Fatalf("errString: %q / %q", errString(nil), errString(base))
	}
}

// TestCapacityRequestFromCreateEgressGateway: the public create path marks
// hostname-filtered container creates so placement only picks nodes with a
// ready gateway (plans/egress-domain-filtering.md CEO D20).
func TestCapacityRequestFromCreateEgressGateway(t *testing.T) {
	if !CapacityRequestFromCreate(models.CreateSandboxRequest{NetworkAllowOut: []string{"pypi.org"}}).NeedsEgressGateway {
		t.Fatal("hostname allow list must need the gateway")
	}
	for _, req := range []models.CreateSandboxRequest{
		{NetworkAllowOut: []string{"10.0.0.0/8"}},
		{Runtime: models.RuntimeWasm, NetworkAllowOut: []string{"pypi.org"}},
		{NetworkBlockAll: true, NetworkAllowOut: []string{"pypi.org"}},
	} {
		if CapacityRequestFromCreate(req).NeedsEgressGateway {
			t.Fatalf("%+v must not need the gateway", req)
		}
	}
	// A KMS create needs it only on a node that runs confidential guests
	// (review P3): placement holds that node to it, not every node.
	role := &models.IdentityRequest{AWSRoleARN: "arn:aws:iam::111122223333:role/r"}
	kms := models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Identity: role, NetworkBlockAll: true}
	if got := CapacityRequestFromCreate(kms); !got.NeedsEgressGatewayIfConfidential || got.NeedsEgressGateway {
		t.Fatalf("a KMS create: %+v", got)
	}
	for _, req := range []models.CreateSandboxRequest{
		{Runtime: models.RuntimeFirecrackerNitro, Identity: role},
		{Runtime: models.RuntimeFirecrackerNitro, NetworkBlockAll: true},
		{Runtime: models.RuntimeDocker, Identity: role, NetworkBlockAll: true},
	} {
		if CapacityRequestFromCreate(req).NeedsEgressGatewayIfConfidential {
			t.Fatalf("%+v must not need the gateway on a confidential node", req)
		}
	}
}

func TestWriteNoEgressGateway(t *testing.T) {
	rr := httptest.NewRecorder()
	if writeNoEgressGateway(rr, cluster.ErrNoPlacementTarget, apihttp.WriteErrorCode) {
		t.Fatal("a plain placement failure is not a gateway failure")
	}
	if !writeNoEgressGateway(rr, cluster.ErrNoEgressGatewayTarget, apihttp.WriteErrorCode) {
		t.Fatal("gateway sentinel must be written")
	}
	var body models.ErrorResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	if rr.Code != http.StatusServiceUnavailable || body.Code != models.ErrorCodeEgressGatewayUnavailable || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("status=%d code=%q", rr.Code, body.Code)
	}
}

// TestOverlapCreateAndPromote_PromoteGetsFreshTimeoutAfterSlowCreate pins B13:
// the promote runs after the create+seal join on its own fresh budget, so a
// create slower than the commit budget no longer expires the promote and fails
// it even though the sandbox is up.
// A retry that reaches OverlapCreateAndPromote with an id whose sandbox already
// exists (the reservation-conflict idempotency replay) must return the existing
// sandbox without re-binding or re-promoting — the reservation is already
// consumed on the real cluster, so a second ReservedSecretBinding/RecordPlacement
// fails with "reserved placement is no longer authoritative" (found live on the
// single-node 1-node-cluster path). The stub does not model reservation
// consumption, so this asserts the replay guard fires before any promote.
func TestOverlapCreateAndPromote_IdempotentReplayReturnsExisting(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	seedReservedPlacement(stub, "sb-replay")
	svc, _ := newCreateServiceWithRuntime(t, stub, newFakeRuntime(), true)
	req := models.CreateSandboxRequest{Image: "alpine:3.20"}

	first, err := OverlapCreateAndPromote(context.Background(), svc, logger, req, "sb-replay", OverlapOptions{PromoteWithSpec: true})
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	promotes := len(stub.recordCalls)

	second, err := OverlapCreateAndPromote(context.Background(), svc, logger, req, "sb-replay", OverlapOptions{PromoteWithSpec: true})
	if err != nil {
		t.Fatalf("idempotent replay: %v", err)
	}
	if second.Sandbox.ID != "sb-replay" || second.Sandbox.ID != first.Sandbox.ID {
		t.Fatalf("replay returned %q, want the existing %q", second.Sandbox.ID, first.Sandbox.ID)
	}
	if len(stub.recordCalls) != promotes {
		t.Fatalf("replay promoted again (%d → %d); it must return the existing sandbox without re-promoting", promotes, len(stub.recordCalls))
	}
}

func TestOverlapCreateAndPromote_PromoteGetsFreshTimeoutAfterSlowCreate(t *testing.T) {
	prev := overlapCommitTimeout
	overlapCommitTimeout = 50 * time.Millisecond
	defer func() { overlapCommitTimeout = prev }()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	seedReservedPlacement(stub, "sb-slow-create")
	rt := newFakeRuntime()
	rt.createDelay = 200 * time.Millisecond // > overlapCommitTimeout
	svc, _ := newCreateServiceWithRuntime(t, stub, rt, true)

	resp, err := OverlapCreateAndPromote(context.Background(), svc, logger,
		models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-slow-create", OverlapOptions{PromoteWithSpec: true})
	if err != nil {
		t.Fatalf("OverlapCreateAndPromote with a create slower than the commit budget: %v", err)
	}
	if resp.Sandbox.ID != "sb-slow-create" {
		t.Fatalf("sandbox id = %q", resp.Sandbox.ID)
	}
	if len(stub.recordCalls) != 1 {
		t.Fatalf("RecordPlacement calls = %d, want 1 (promote must succeed on its fresh budget)", len(stub.recordCalls))
	}
}

// awaitOwner returns as soon as the owner shows, gives up at its budget, and
// never outlives the request.
func TestAwaitOwner(t *testing.T) {
	t.Run("returns_once_the_copy_catches_up", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", ""), ownerMisses: 2}
		awaitOwner(context.Background(), stub, "sb-x", time.Second)
		if stub.ownerReads != 3 {
			t.Fatalf("OwnerOf reads = %d, want 3 (two misses, then the owner)", stub.ownerReads)
		}
	})
	t.Run("gives_up_at_its_budget", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", ""), ownerErr: cluster.ErrUnknownSandbox}
		start := time.Now()
		awaitOwner(context.Background(), stub, "sb-x", 60*time.Millisecond)
		if took := time.Since(start); took > time.Second {
			t.Fatalf("awaitOwner took %v past a 60ms budget", took)
		}
		if stub.ownerReads < 2 {
			t.Fatalf("OwnerOf reads = %d, want it to look again before giving up", stub.ownerReads)
		}
	})
	t.Run("stops_with_the_request", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", ""), ownerErr: cluster.ErrUnknownSandbox}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		start := time.Now()
		awaitOwner(ctx, stub, "sb-x", time.Minute)
		if took := time.Since(start); took > time.Second {
			t.Fatalf("awaitOwner ignored a cancelled request for %v", took)
		}
	})
}

// WritePeerCallFailure with no logger still answers the fixed 503 with
// Retry-After, and leaves an error that is not a failed call between
// nodes to its caller.
func TestWritePeerCallFailureWithoutLogger(t *testing.T) {
	var status int
	var message string
	write := func(w http.ResponseWriter, s int, _ string, m string) { status, message = s, m }

	rr := httptest.NewRecorder()
	err := realPeerFailures(t).reset
	if !WritePeerCallFailure(rr, err, "placement commit", write, nil) {
		t.Fatal("a failed call between nodes was not answered")
	}
	if status != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds) || strings.Contains(message, "127.0.0.1") {
		t.Fatalf("answer = %d %q (Retry-After %q), want the fixed 503", status, message, rr.Header().Get("Retry-After"))
	}

	rr = httptest.NewRecorder()
	if WritePeerCallFailure(rr, errors.New("raft commit timed out"), "placement commit", write, nil) || rr.Header().Get("Retry-After") != "" {
		t.Fatal("an error that is not a call between nodes was answered")
	}

	// With a logger, the whole error goes to the log, never to the answer.
	var logs bytes.Buffer
	if !WritePeerCallFailure(httptest.NewRecorder(), err, "reserve placement", write, slog.New(slog.NewTextHandler(&logs, nil))) {
		t.Fatal("a failed call between nodes was not answered")
	}
	if !strings.Contains(logs.String(), cluster.ErrPeerReplyLost.Error()) || !strings.Contains(logs.String(), "step=\"reserve placement\"") {
		t.Fatalf("log %q lacks the whole error or the step", logs.String())
	}
}

// peerFailures are the errors cluster.DoPeer returns for a real call to a
// loopback peer: a refused dial (never reached), a peer that took the call
// and dropped the connection (its answer lost), and the caller's deadline
// ending while the peer was still working (its answer lost, timed out).
type peerFailures struct{ refused, reset, deadline error }

func realPeerFailures(t *testing.T) peerFailures {
	t.Helper()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusedURL := "http://" + closed.Addr().String() + "/internal/apply"
	_ = closed.Close()
	dropped := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer dropped.Close()
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer slow.Close()
	defer close(release)
	call := func(ctx context.Context, url string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = cluster.DoPeer(&http.Client{}, req)
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	out := peerFailures{
		refused:  call(context.Background(), refusedURL),
		reset:    call(context.Background(), dropped.URL+"/internal/apply"),
		deadline: call(ctx, slow.URL+"/internal/apply"),
	}
	if !errors.Is(out.refused, cluster.ErrPeerUnavailable) || !errors.Is(out.reset, cluster.ErrPeerReplyLost) || !cluster.PeerCallTimedOut(out.deadline) {
		t.Fatalf("peer failures = %v / %v / %v", out.refused, out.reset, out.deadline)
	}
	return out
}
