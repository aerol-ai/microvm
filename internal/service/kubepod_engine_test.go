package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// podRuntime is the pod-mode driver as the service sees it
// (internal/runtime/kubepod): a runtime whose toolbox is reached only over
// a channel of its own (runtime.ToolboxChannel).
type podRuntime struct {
	*recordingRuntime
	channelErr error
	transport  *recordingTransport
	channelFor []string
}

func (p *podRuntime) ToolboxChannel(_ context.Context, ref string) (string, http.RoundTripper, error) {
	p.channelFor = append(p.channelFor, ref)
	if p.channelErr != nil {
		return "", nil, p.channelErr
	}
	return "https://pod.link:2281", p.transport, nil
}

var _ runtime.ToolboxChannel = (*podRuntime)(nil)

// recordingTransport is a pod's pinned link: it records each call and
// answers it, and refuses anything but https, as the real one does.
type recordingTransport struct {
	mu    sync.Mutex
	calls []string // "METHOD URL AUTH"
	body  string
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, errors.New("plain http on a pod's link")
	}
	r.mu.Lock()
	r.calls = append(r.calls, req.Method+" "+req.URL.String()+" "+req.Header.Get("Authorization"))
	body := r.body
	r.mu.Unlock()
	if body == "" {
		body = `{"ok":true}`
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func (r *recordingTransport) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

// newPodModeService is a service on the pod-mode engine: docker holds a
// runtime that must never be used, the kubepod slot the pod driver.
func newPodModeService(t *testing.T) (*Service, *podRuntime, *recordingRuntime) {
	t.Helper()
	docker := &recordingRuntime{}
	svc, _, _ := newServiceRuntimeHarness(t, docker)
	svc.admitter = nil
	svc.cfg.ContainerEngine = models.ContainerEngineKubepod
	pod := &podRuntime{recordingRuntime: &recordingRuntime{leftover: map[string]bool{}}, transport: &recordingTransport{}}
	svc.SetKubepodRuntime(pod)
	return svc, pod, docker
}

// Pod mode is its own engine: creates, starts, stops and destroys reach the
// kubepod driver, the row says so, and Docker is never touched.
func TestPodModeLifecycleUsesTheKubepodDriver(t *testing.T) {
	ctx := context.Background()
	svc, pod, docker := newPodModeService(t)
	resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if resp.Engine != models.ContainerEngineKubepod || pod.createCalls != 1 {
		t.Fatalf("engine %q, pod creates %d", resp.Engine, pod.createCalls)
	}
	if _, err := svc.StopSandbox(ctx, resp.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartSandbox(ctx, resp.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.DestroySandbox(ctx, resp.ID); err != nil {
		t.Fatal(err)
	}
	if len(pod.stopRefs) == 0 || len(pod.startRefs) == 0 || !slices.Contains(pod.destroyIDs, resp.ID) {
		t.Fatalf("pod driver: stops %v starts %v destroys %v", pod.stopRefs, pod.startRefs, pod.destroyIDs)
	}
	if docker.createCalls+len(docker.startRefs)+len(docker.stopRefs)+len(docker.destroyIDs) != 0 {
		t.Fatal("a pod-mode sandbox reached the Docker runtime")
	}
}

// Review of #1522, note 2: a create a worker restart cut short leaves a
// pod (and its kept spec) with no row; the keyed retry meets it as a name
// collision. It is removed under the ID's create lease and made again, so
// the retry gets its sandbox; duplicate retries at once get one sandbox.
func TestPodModeRetriedCreateReplacesALeftoverPod(t *testing.T) {
	const id = "sb-podleftover001"
	svc, pod, _ := newPodModeService(t)
	pod.leftover[id] = true
	req := models.CreateSandboxRequest{Image: "alpine:3.20"}

	var wg sync.WaitGroup
	results := make([]*models.CreateSandboxResponse, 3)
	errs := make([]error, 3)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = svc.CreateSandboxWithID(context.Background(), req, id)
		}(i)
	}
	wg.Wait()
	for i := range results {
		if errs[i] != nil || results[i] == nil || results[i].ID != id {
			t.Fatalf("retry %d = %+v, %v; want sandbox %s", i, results[i], errs[i], id)
		}
	}
	if !slices.Contains(pod.destroyIDs, id) || pod.createCalls != 2 {
		t.Fatalf("leftover destroys %v, creates %d: want the leftover removed once and one new pod", pod.destroyIDs, pod.createCalls)
	}
}

// Review of #1522, note 1: every call the service makes to a pod-mode
// sandbox's toolbox goes on the pod's pinned link (https, with the token),
// never to ContainerIP:ToolboxPort: the proxy, the request path, the
// identity push and the health read.
func TestPodModeToolboxCallsGoOnThePinnedLink(t *testing.T) {
	ctx := context.Background()
	svc, pod, _ := newPodModeService(t)
	resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20"})
	if err != nil {
		t.Fatal(err)
	}
	sb, err := svc.store.Get(ctx, resp.ID)
	if err != nil {
		t.Fatal(err)
	}
	token := sb.ToolboxToken

	ep, err := svc.ToolboxTarget(ctx, resp.ID)
	if err != nil || ep.URL != "https://pod.link:2281" || ep.Transport == nil || ep.RoundTripper(nil) != http.RoundTripper(pod.transport) {
		t.Fatalf("ToolboxTarget = %+v, %v", ep, err)
	}

	// The reverse proxy (v1 /toolbox, the E2B and Daytona proxies).
	rec := httptest.NewRecorder()
	in, _ := http.NewRequest(http.MethodGet, "/v1/sandboxes/"+resp.ID+"/toolbox/files", nil)
	in.Header.Set("Authorization", "Bearer caller-pat")
	if err := svc.ServeToolboxReverseProxy(ctx, resp.ID, rec, in, "/files"); err != nil {
		t.Fatalf("ServeToolboxReverseProxy: %v", err)
	}
	// The request path (Daytona, Runloop, the code interpreter).
	r, err := svc.RoundTripToolbox(ctx, resp.ID, http.MethodGet, "/version", nil, nil, nil)
	if err != nil {
		t.Fatalf("RoundTripToolbox: %v", err)
	}
	r.Body.Close()
	// The identity push.
	if err := svc.deliverIdentityToken(ctx, sb, "id-token"); err != nil {
		t.Fatalf("deliverIdentityToken: %v", err)
	}
	// The main program's health read.
	pod.transport.body = `{"status":"ok","main_program":{"state":"running"}}`
	if _, err := svc.readMainProgram(ctx, sb); err != nil {
		t.Fatalf("readMainProgram: %v", err)
	}

	seen := pod.transport.seen()
	want := []string{
		"GET https://pod.link:2281/files Bearer " + token,
		"GET https://pod.link:2281/version Bearer " + token,
		"PUT https://pod.link:2281" + identityTokenPath + " Bearer " + token,
		"GET https://pod.link:2281/health ",
	}
	if !slices.Equal(seen, want) {
		t.Fatalf("calls on the pinned link =\n%s\nwant\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}

	pod.channelErr = errors.New("kubepod: sandbox pod is not running here")
	if _, err := svc.ToolboxTarget(ctx, resp.ID); err == nil || !strings.Contains(err.Error(), "not running here") {
		t.Fatalf("a channel that fails = %v; want its error, not a fallback to the pod's address", err)
	}
	if _, err := svc.readMainProgram(ctx, sb); err == nil {
		t.Fatal("the health read fell back to the pod's address")
	}
}

// Every other runtime keeps its address and the shared transport.
func TestToolboxEndpointWithoutAChannel(t *testing.T) {
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	sb := &models.Sandbox{ID: "sb-docker", Status: models.SandboxStatusStarted, ContainerIP: "10.0.0.2", ToolboxToken: "tok", Runtime: models.RuntimeDocker}
	ep, err := svc.toolboxEndpointForSandbox(context.Background(), sb)
	if err != nil || !strings.HasPrefix(ep.URL, "http://10.0.0.2:") || ep.Transport != nil {
		t.Fatalf("endpoint = %+v, %v", ep, err)
	}
	fallback := http.DefaultTransport
	if ep.RoundTripper(fallback) != fallback {
		t.Fatal("no channel: the shared transport is used")
	}
}

// A pod-mode sandbox's public root route answers 503: Caddy cannot use the
// pinned link, and the pod's plain port answers /health only.
func TestPodModePublicRootRouteNeverDialsThePod(t *testing.T) {
	svc, _, _ := newPodModeService(t)
	rec := &fenceRouteRecorder{recordingRouteWriter: &recordingRouteWriter{}}
	svc.routeWriter = rec
	on := true
	sb := &models.Sandbox{ID: "sb-podpublic", Engine: models.ContainerEngineKubepod, ContainerIP: "10.244.0.9", AllowPublicTraffic: &on}
	if err := svc.writeSandboxPublicRoute(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
	seen := rec.seen()
	if !seen["UpsertFencedSandboxRoute"] || seen["UpsertSandboxRoute"] {
		t.Fatalf("route calls = %v: want the 503 shape, never a route to the pod", rec.calls)
	}
	docker := &models.Sandbox{ID: "sb-dockerpublic", ContainerIP: "10.0.0.2", AllowPublicTraffic: &on}
	rec2 := &recordingRouteWriter{}
	svc.routeWriter = rec2
	if err := svc.writeSandboxPublicRoute(context.Background(), docker); err != nil {
		t.Fatal(err)
	}
	if !rec2.seen()["UpsertSandboxRoute"] {
		t.Fatalf("a Docker sandbox lost its root route: %v", rec2.calls)
	}
}

// Reconcile lists the pod driver's sandboxes: a pod with no row (a create
// cut short) is swept, and a pod-mode row on a node with no pod driver is
// left alone, not deleted.
func TestPodModeReconcile(t *testing.T) {
	ctx := context.Background()
	t.Run("an orphan pod is destroyed", func(t *testing.T) {
		svc, pod, _ := newPodModeService(t)
		pod.managed = map[string]*models.SandboxRuntimeState{
			"sb-podorphan0001": {SandboxID: "sb-podorphan0001", ContainerID: "sb-podorphan0001", Status: models.SandboxStatusStarted},
		}
		if err := svc.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(pod.destroyIDs, "sb-podorphan0001") {
			t.Fatalf("orphan pod not swept: destroys %v", pod.destroyIDs)
		}
	})
	t.Run("a pod-mode row with no pod driver is kept", func(t *testing.T) {
		svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
		row := &models.Sandbox{ID: "sb-podrow000001", Image: "alpine:3.20", Status: models.SandboxStatusStarted, Engine: models.ContainerEngineKubepod,
			ContainerID: "sb-podrow000001", CPU: 1, MemoryMB: 256, OSUser: "root"}
		if err := st.Create(ctx, row); err != nil {
			t.Fatal(err)
		}
		if err := svc.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if got, err := st.Get(ctx, row.ID); err != nil || got.Status != models.SandboxStatusStarted {
			t.Fatalf("row after reconcile = %+v, %v; want it left alone", got, err)
		}
	})
}

func TestPodModeEngineSelection(t *testing.T) {
	svc, pod, _ := newPodModeService(t)
	row := &models.Sandbox{ID: "sb-x", Engine: models.ContainerEngineKubepod}
	if rt, err := svc.runtimeForSandbox(row); err != nil || rt != runtime.Runtime(pod) {
		t.Fatalf("runtimeForSandbox = %v, %v", rt, err)
	}
	if rt, err := svc.imageRemoverForEngine(models.ContainerEngineKubepod); err != nil || rt != runtime.Runtime(pod) {
		t.Fatalf("imageRemoverForEngine = %v, %v", rt, err)
	}
	if got := svc.nodeGuardRuntimeName(models.RuntimeGvisor); got != "" {
		t.Fatalf("node guard for a pod = %q, want none (the cluster's NetworkPolicy guards pods)", got)
	}
	if l := (runtimeListings{kubepod: map[string]*models.SandboxRuntimeState{"sb-x": {}}}); len(l.forSandboxMust(row)) != 1 {
		t.Fatal("a pod-mode row is not checked against the pod driver's listing")
	}

	svc.SetKubepodRuntime(nil)
	for name, call := range map[string]func() error{
		"sandbox":    func() error { _, err := svc.runtimeForSandbox(row); return err },
		"image":      func() error { _, err := svc.imageRemoverForEngine(models.ContainerEngineKubepod); return err },
		"new create": func() error { _, err := svc.ociEngineForNewCreate(); return err },
	} {
		if err := call(); !errors.Is(err, models.ErrContainerEngineNotRegistered) {
			t.Errorf("%s with no pod driver = %v", name, err)
		}
	}
}

func (l runtimeListings) forSandboxMust(sb *models.Sandbox) map[string]*models.SandboxRuntimeState {
	m, inDocker := l.forSandbox(sb)
	if inDocker {
		return nil
	}
	return m
}

// fenceRouteRecorder also records the 503 shape of a sandbox's root route.
type fenceRouteRecorder struct{ *recordingRouteWriter }

func (r *fenceRouteRecorder) UpsertFencedSandboxRoute(context.Context, string, []string) error {
	r.rec("UpsertFencedSandboxRoute")
	return nil
}
