package v1

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

type fakeImageBuilder struct {
	exists     map[string]bool
	existsErr  error
	builds     []docker.BuildImageRequest
	buildErr   error
	pushes     []docker.PushImageRequest
	pushErr    error
	refreshes  []string
	refreshErr error
	removes    []string
	removeErr  error
}

func (f *fakeImageBuilder) RefreshTag(_ context.Context, ref string) error {
	f.refreshes = append(f.refreshes, ref)
	return f.refreshErr
}

func (f *fakeImageBuilder) RemoveImage(_ context.Context, ref string) error {
	f.removes = append(f.removes, ref)
	if f.removeErr != nil {
		return f.removeErr
	}
	if f.exists != nil {
		delete(f.exists, ref)
	}
	return nil
}

func (f *fakeImageBuilder) ImageExists(_ context.Context, ref string) (bool, error) {
	if f.existsErr != nil {
		return false, f.existsErr
	}
	return f.exists[ref], nil
}

func (f *fakeImageBuilder) BuildImage(_ context.Context, req docker.BuildImageRequest) error {
	f.builds = append(f.builds, req)
	if f.buildErr != nil {
		return f.buildErr
	}
	if f.exists == nil {
		f.exists = map[string]bool{}
	}
	f.exists[req.Tag] = true
	return nil
}

func (f *fakeImageBuilder) PushImage(_ context.Context, req docker.PushImageRequest) (string, error) {
	f.pushes = append(f.pushes, req)
	if f.pushErr != nil {
		return "", f.pushErr
	}
	return req.DestRef, nil
}

func newTestMux(builder service.ImageBuilder, build buildConfig) http.Handler {
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{
		Service: buildService(builder, build),
		Auth:    func(h http.Handler) http.Handler { return h },
	})
	return mux
}

func TestBuildImageReturnsContentAddressedTag(t *testing.T) {
	dockerfile := "FROM alpine\nRUN echo hi"
	builder := &fakeImageBuilder{}
	mux := newTestMux(builder, buildConfig{})

	body, _ := json.Marshal(buildImageRequest{DockerfileContent: dockerfile})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rr.Code, rr.Body.String())
	}
	var resp buildImageResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	wantTag := docker.BuildTagFor(dockerfile, nil)
	if resp.Image != wantTag {
		t.Fatalf("Image = %q, want %q", resp.Image, wantTag)
	}
	if len(builder.builds) != 1 || builder.builds[0].Tag != wantTag {
		t.Fatalf("unexpected build calls: %+v", builder.builds)
	}
}

func TestClusterBuildImageWrapRoutesToOneDockerWorker(t *testing.T) {
	dockerfile := "FROM alpine\nRUN echo hi"
	var remoteSeen bool
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteSeen = true
		if got := r.Header.Get(clusterImageBuildRoutedHeader); got != "1" {
			t.Fatalf("%s = %q, want 1", clusterImageBuildRoutedHeader, got)
		}
		var req buildImageRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode remote request: %v", err)
		}
		apiResp := buildImageResponse{Image: docker.BuildTagForNode(req.DockerfileContent, nil, "worker-docker")}
		_ = json.NewEncoder(w).Encode(apiResp)
	}))
	defer remote.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(&membersStubCluster{
		Noop:           cluster.NewNoop("ingress-a", "http://ingress-a", ""),
		internalClient: remote.Client(),
		placement: cluster.PlacementTarget{
			NodeID: "worker-docker", APIURL: remote.URL, InternalURL: remote.URL,
		},
		members: []cluster.Member{
			{NodeID: "ingress-a", APIURL: "http://ingress-a", Alive: true, Role: config.NodeRoleServer},
			{
				NodeID: "worker-docker", APIURL: remote.URL, InternalURL: remote.URL, Alive: true, Role: config.NodeRoleWorker,
				Capacity: capacity.Snapshot{SupportedRuntimes: []string{models.RuntimeDocker}},
			},
			{
				NodeID: "worker-fc", APIURL: "http://fc.invalid", Alive: true, Role: config.NodeRoleWorker,
				Capacity: capacity.Snapshot{SupportedRuntimes: []string{models.RuntimeFirecracker}},
			},
		},
	})
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{
		Service: svc,
		Logger:  logger,
		Auth:    func(h http.Handler) http.Handler { return h },
	})

	body, _ := json.Marshal(buildImageRequest{DockerfileContent: dockerfile})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rr.Code, rr.Body.String())
	}
	if !remoteSeen {
		t.Fatal("remote docker worker did not receive routed build")
	}
	var resp buildImageResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if want := docker.BuildTagForNode(dockerfile, nil, "worker-docker"); resp.Image != want {
		t.Fatalf("Image = %q, want %q", resp.Image, want)
	}
}

func TestClusterBuildImageWrapBuildsLocallyWhenPlacementSelectsSelf(t *testing.T) {
	dockerfile := "FROM alpine\nRUN echo local"
	var remoteSeen bool
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteSeen = true
		w.WriteHeader(http.StatusOK)
	}))
	defer remote.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleMixed}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(&membersStubCluster{
		Noop:           cluster.NewNoop("mixed-a", "http://mixed-a", ""),
		internalClient: remote.Client(),
		placement: cluster.PlacementTarget{
			NodeID: "mixed-a", APIURL: "http://mixed-a", IsSelf: true,
		},
		members: []cluster.Member{
			{NodeID: "mixed-a", APIURL: "http://mixed-a", Alive: true, Role: config.NodeRoleMixed},
			{
				NodeID: "worker-docker", APIURL: remote.URL, InternalURL: remote.URL, Alive: true, Role: config.NodeRoleWorker,
				Capacity: capacity.Snapshot{SupportedRuntimes: []string{models.RuntimeDocker}},
			},
		},
	})
	builder := &fakeImageBuilder{}
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{
		Service: withBuilder(svc, builder),
		Logger:  logger,
		Auth:    func(h http.Handler) http.Handler { return h },
	})

	body, _ := json.Marshal(buildImageRequest{DockerfileContent: dockerfile})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rr.Code, rr.Body.String())
	}
	if remoteSeen {
		t.Fatal("remote worker received build even though placement selected self")
	}
	if len(builder.builds) != 1 {
		t.Fatalf("local build calls = %d, want 1", len(builder.builds))
	}
}

func TestClusterBuildImageWrapReturnsBadGatewayWhenPeerBuildFails(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "remote build failed", http.StatusInternalServerError)
	}))
	defer remote.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(&membersStubCluster{
		Noop:           cluster.NewNoop("ingress-a", "http://ingress-a", ""),
		internalClient: remote.Client(),
		placement: cluster.PlacementTarget{
			NodeID: "worker-docker", APIURL: remote.URL, InternalURL: remote.URL,
		},
		members: []cluster.Member{
			{NodeID: "ingress-a", APIURL: "http://ingress-a", Alive: true, Role: config.NodeRoleServer},
			{
				NodeID: "worker-docker", APIURL: remote.URL, InternalURL: remote.URL, Alive: true, Role: config.NodeRoleWorker,
				Capacity: capacity.Snapshot{SupportedRuntimes: []string{models.RuntimeDocker}},
			},
		},
	})
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{
		Service: svc,
		Logger:  logger,
		Auth:    func(h http.Handler) http.Handler { return h },
	})

	body, _ := json.Marshal(buildImageRequest{DockerfileContent: "FROM alpine"})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d; body=%s", rr.Code, http.StatusBadGateway, rr.Body.String())
	}
	// The build's own error is passed on; the worker is not named (tenants
	// never see node names).
	if strings.Contains(rr.Body.String(), "worker-docker") || !strings.Contains(rr.Body.String(), "remote build failed") {
		t.Fatalf("body = %q, want the peer's error and no worker id", rr.Body.String())
	}
}

func TestBuildImageCacheHitSkipsBuild(t *testing.T) {
	dockerfile := "FROM alpine\nRUN echo hi"
	wantTag := docker.BuildTagFor(dockerfile, nil)
	builder := &fakeImageBuilder{exists: map[string]bool{wantTag: true}}
	mux := newTestMux(builder, buildConfig{})

	body, _ := json.Marshal(buildImageRequest{DockerfileContent: dockerfile})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	if len(builder.builds) != 0 {
		t.Fatalf("expected zero builds on cache hit, got %d", len(builder.builds))
	}
}

func TestBuildImageRejectsEmptyDockerfile(t *testing.T) {
	mux := newTestMux(&fakeImageBuilder{}, buildConfig{})
	body, _ := json.Marshal(buildImageRequest{DockerfileContent: "   "})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestBuildImageRejectsContextHashesWithoutFlag(t *testing.T) {
	mux := newTestMux(&fakeImageBuilder{}, buildConfig{})
	body, _ := json.Marshal(buildImageRequest{
		DockerfileContent: "FROM alpine\nCOPY x x",
		ContextHashes:     []string{"deadbeef"},
	})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "SB_IMAGE_BUILD_CONTEXT_ENABLED") {
		t.Fatalf("body should point at flag: %s", rr.Body.String())
	}
}

func TestBuildImageRejectsMissingBuilder(t *testing.T) {
	mux := newTestMux(nil, buildConfig{})
	body, _ := json.Marshal(buildImageRequest{DockerfileContent: "FROM alpine"})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rr.Code)
	}
}

func TestBuildImageContainerdRoutesThroughBuilder(t *testing.T) {
	// Phase 3: on containerd the daemon wires a buildkit-backed builder, so a
	// build request must flow THROUGH to that builder (no engine gate). The
	// earlier "BuildKit unavailable" 503 gate is gone; buildkitd absence now
	// surfaces as a builder error, not a blanket engine rejection.
	builder := &fakeImageBuilder{}
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{
		Service:         buildService(builder, buildConfig{}),
		Auth:            func(h http.Handler) http.Handler { return h },
		ContainerEngine: models.ContainerEngineContainerd,
	})
	body, _ := json.Marshal(buildImageRequest{DockerfileContent: "FROM alpine"})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	if len(builder.builds) != 1 {
		t.Fatalf("containerd build must invoke the wired builder once, got %d", len(builder.builds))
	}
}

func TestBuildImageContainerdNoBuilder(t *testing.T) {
	// Containerd host started without a builder (buildkit wiring skipped): the
	// generic "builder not configured" 503 fires — the same guard the dockerd
	// path uses — rather than a hang or panic.
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{
		Service:         buildService(nil, buildConfig{}),
		Auth:            func(h http.Handler) http.Handler { return h },
		ContainerEngine: models.ContainerEngineContainerd,
	})
	body, _ := json.Marshal(buildImageRequest{DockerfileContent: "FROM alpine"})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rr.Code, rr.Body.String())
	}
}

func TestBuildImagePushesAfterBuild(t *testing.T) {
	dockerfile := "FROM alpine\nRUN echo hi"
	builder := &fakeImageBuilder{}
	mux := newTestMux(builder, buildConfig{})

	body, _ := json.Marshal(buildImageRequest{
		DockerfileContent: dockerfile,
		Push: &buildImagePushSpec{
			Registry: "ghcr.io/my-org/my-image",
			Tag:      "v1.2.3",
			Server:   "ghcr.io",
			Username: "ci-bot",
			Password: "secret",
		},
	})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rr.Code, rr.Body.String())
	}
	var resp buildImageResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	wantTag := docker.BuildTagFor(dockerfile, nil)
	if resp.Image != wantTag {
		t.Fatalf("Image = %q, want %q", resp.Image, wantTag)
	}
	if resp.Pushed != "ghcr.io/my-org/my-image:v1.2.3" {
		t.Fatalf("Pushed = %q, want ghcr.io/my-org/my-image:v1.2.3", resp.Pushed)
	}
	if len(builder.builds) != 1 {
		t.Fatalf("expected 1 build call, got %d", len(builder.builds))
	}
	if len(builder.pushes) != 1 {
		t.Fatalf("expected 1 push call, got %d", len(builder.pushes))
	}
	got := builder.pushes[0]
	if got.SourceTag != wantTag {
		t.Fatalf("push SourceTag = %q, want %q", got.SourceTag, wantTag)
	}
	if got.DestRef != "ghcr.io/my-org/my-image:v1.2.3" {
		t.Fatalf("push DestRef = %q, want ghcr.io/my-org/my-image:v1.2.3", got.DestRef)
	}
	if got.Auth.Username != "ci-bot" || got.Auth.Password != "secret" || got.Auth.Server != "ghcr.io" {
		t.Fatalf("unexpected auth: %+v", got.Auth)
	}
}

func TestBuildImagePushesOnCacheHit(t *testing.T) {
	dockerfile := "FROM alpine\nRUN echo hi"
	wantTag := docker.BuildTagFor(dockerfile, nil)
	builder := &fakeImageBuilder{exists: map[string]bool{wantTag: true}}
	mux := newTestMux(builder, buildConfig{})

	body, _ := json.Marshal(buildImageRequest{
		DockerfileContent: dockerfile,
		Push: &buildImagePushSpec{
			Registry: "ghcr.io/my-org/my-image",
			Username: "u",
			Password: "p",
		},
	})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rr.Code, rr.Body.String())
	}
	if len(builder.builds) != 0 {
		t.Fatalf("cache hit should skip build, got %d", len(builder.builds))
	}
	if len(builder.pushes) != 1 {
		t.Fatalf("expected push on cache hit, got %d", len(builder.pushes))
	}
}

func TestBuildImagePushRejectsMissingCredentials(t *testing.T) {
	cases := []struct {
		name string
		push *buildImagePushSpec
	}{
		{"empty registry", &buildImagePushSpec{Username: "u", Password: "p"}},
		{"missing username", &buildImagePushSpec{Registry: "ghcr.io/x/y", Password: "p"}},
		{"missing password", &buildImagePushSpec{Registry: "ghcr.io/x/y", Username: "u"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := newTestMux(&fakeImageBuilder{}, buildConfig{})
			body, _ := json.Marshal(buildImageRequest{
				DockerfileContent: "FROM alpine",
				Push:              tc.push,
			})
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestBuildImagePushFailureSurfaces(t *testing.T) {
	dockerfile := "FROM alpine"
	builder := &fakeImageBuilder{pushErr: errPushBoom}
	mux := newTestMux(builder, buildConfig{})

	body, _ := json.Marshal(buildImageRequest{
		DockerfileContent: dockerfile,
		Push: &buildImagePushSpec{
			Registry: "ghcr.io/x/y",
			Username: "u",
			Password: "p",
		},
	})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body=%s", rr.Code, rr.Body.String())
	}
}

func TestBuildImageInvalidJSON(t *testing.T) {
	h := &handlers{deps: Deps{}}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader("{bad"))
	h.buildImage(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestBuildImageContextHashesEnabledReturns501(t *testing.T) {
	mux := newTestMux(&fakeImageBuilder{}, buildConfig{ContextEnabled: true})
	body, _ := json.Marshal(buildImageRequest{
		DockerfileContent: "FROM alpine\nCOPY . /app",
		ContextHashes:     []string{"deadbeef"},
	})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501; body=%s", rr.Code, rr.Body.String())
	}
}

func TestBuildImageCacheRefreshFailureStillOK(t *testing.T) {
	dockerfile := "FROM alpine\nRUN echo hi"
	wantTag := docker.BuildTagFor(dockerfile, nil)
	builder := &fakeImageBuilder{
		exists:     map[string]bool{wantTag: true},
		refreshErr: errors.New("refresh failed"),
	}
	mux := newTestMux(builder, buildConfig{})

	body, _ := json.Marshal(buildImageRequest{DockerfileContent: dockerfile})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
}

func TestBuildImageBuildFailure(t *testing.T) {
	builder := &fakeImageBuilder{buildErr: errors.New("build failed")}
	mux := newTestMux(builder, buildConfig{})
	body, _ := json.Marshal(buildImageRequest{DockerfileContent: "FROM alpine\nRUN false"})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	// An engine failure is the daemon's, the same 502 on every surface
	// that builds (service.ErrBuildFailed).
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body=%s", rr.Code, rr.Body.String())
	}
}

func TestBuildImageBuildTimeout(t *testing.T) {
	builder := &fakeImageBuilder{buildErr: context.DeadlineExceeded}
	mux := newTestMux(builder, buildConfig{Timeout: time.Second})
	body, _ := json.Marshal(buildImageRequest{DockerfileContent: "FROM alpine\nRUN sleep 999"})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504; body=%s", rr.Code, rr.Body.String())
	}
}

func TestBuildImagePushTimeout(t *testing.T) {
	builder := &fakeImageBuilder{pushErr: context.DeadlineExceeded}
	mux := newTestMux(builder, buildConfig{Timeout: time.Second})
	body, _ := json.Marshal(buildImageRequest{
		DockerfileContent: "FROM alpine",
		Push: &buildImagePushSpec{
			Registry: "ghcr.io/x/y", Username: "u", Password: "p",
		},
	})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if rr.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504; body=%s", rr.Code, rr.Body.String())
	}
}

func TestBuildImageExistsCheckError(t *testing.T) {
	builder := &fakeImageBuilder{existsErr: errors.New("daemon down")}
	mux := newTestMux(builder, buildConfig{})
	body := `{"dockerfile_content":"FROM alpine\nRUN echo hi"}`
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(body)))
	// An engine failure is the daemon's, the same 502 on every surface
	// that builds (service.ErrBuildFailed).
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body=%s", rr.Code, rr.Body.String())
	}
}

var errPushBoom = pushBoomErr{}

type pushBoomErr struct{}

func (pushBoomErr) Error() string { return "boom" }

// A build forwarded to another node waits for that node's answer even when
// it comes after the shared peer client's limit: a build answers only when
// it is done. The peer here answers after 300 ms against a 100 ms client
// limit; before the fix the forward failed with the client's own timeout
// instead of the peer's answer (UC-464/465 live, 2026-11-06).
func TestClusterBuildImageWrapOutlivesPeerClientTimeout(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		http.Error(w, "remote build answered", http.StatusInternalServerError)
	}))
	defer remote.Close()
	short := remote.Client()
	short.Timeout = 100 * time.Millisecond

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ImageBuildTimeout: time.Minute}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(&membersStubCluster{
		Noop:           cluster.NewNoop("ingress-a", "http://ingress-a", ""),
		internalClient: short,
		placement:      cluster.PlacementTarget{NodeID: "worker-docker", APIURL: remote.URL, InternalURL: remote.URL},
		members: []cluster.Member{
			{NodeID: "ingress-a", APIURL: "http://ingress-a", Alive: true, Role: config.NodeRoleServer},
			{
				NodeID: "worker-docker", APIURL: remote.URL, InternalURL: remote.URL, Alive: true, Role: config.NodeRoleWorker,
				Capacity: capacity.Snapshot{SupportedRuntimes: []string{models.RuntimeDocker}},
			},
		},
	})
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(h http.Handler) http.Handler { return h }})

	body, _ := json.Marshal(buildImageRequest{DockerfileContent: "FROM alpine"})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/images/build", strings.NewReader(string(body))))
	if !strings.Contains(rr.Body.String(), "remote build answered") {
		t.Fatalf("status %d body %q, want the peer's own answer, not a client timeout", rr.Code, rr.Body.String())
	}
	if short.Timeout != 100*time.Millisecond {
		t.Fatal("the shared peer client must keep its own limit")
	}
}

func TestPeerBuildClientLimit(t *testing.T) {
	base := &http.Client{Timeout: 30 * time.Second}
	for _, tc := range []struct {
		build, want time.Duration
	}{
		{0, 0},
		{10 * time.Minute, 21 * time.Minute},
		{time.Minute, 3 * time.Minute},
	} {
		if got := peerBuildClient(base, tc.build).Timeout; got != tc.want {
			t.Fatalf("peerBuildClient(build %v).Timeout = %v, want %v", tc.build, got, tc.want)
		}
	}
	if base.Timeout != 30*time.Second {
		t.Fatal("peerBuildClient must not change the client it copies")
	}
}
