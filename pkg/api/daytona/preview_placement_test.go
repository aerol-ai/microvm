package daytona

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// placementWrites counts the cluster placement's port writes.
type placementWrites struct {
	*cluster.Noop
	mu        sync.Mutex
	adds      []int
	removes   []int
	removeErr error
}

func (c *placementWrites) AddExposedPort(_ context.Context, _ string, port int, _ cluster.ExposedPortRoute) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.adds = append(c.adds, port)
	return nil
}

func (c *placementWrites) RemoveExposedPort(_ context.Context, _ string, port int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removes = append(c.removes, port)
	return c.removeErr
}

// The Daytona preview link exposes through the service, which records the
// port in the cluster placement under the port's lock: one write, with no
// handler-level write before or after it (the v1 handler's own late write
// is gone too). The port's unexpose (v1 only: Daytona has no unexpose)
// removes it with one write, and a removal the leader refuses answers 503
// with Retry-After through the same classifier every surface uses.
func TestDaytonaPreviewOnePlacementWritePerCall(t *testing.T) {
	env := newDaytonaContractEnv(t)
	seed := env.seedSandbox(contractSandboxSeed{ID: "sb-preview-cl", Name: "preview-cl"})
	c := &placementWrites{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	env.service.AttachCluster(c)
	h := &handlers{deps: Deps{Service: env.service, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}

	req := httptest.NewRequest(http.MethodGet, "/daytona/sandbox/"+seed.ID+"/ports/3000/preview-url", nil)
	req.SetPathValue("idOrName", seed.ID)
	req.SetPathValue("port", "3000")
	rr := httptest.NewRecorder()
	h.previewURL(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("preview status = %d; body=%s", rr.Code, rr.Body.String())
	}
	c.mu.Lock()
	adds := append([]int{}, c.adds...)
	c.mu.Unlock()
	if len(adds) != 1 || adds[0] != 3000 {
		t.Fatalf("placement adds = %v, want one of 3000", adds)
	}

	c.mu.Lock()
	c.removeErr = errors.New("no leader")
	c.mu.Unlock()
	err := env.service.UnexposePort(env.ctx, seed.ID, 3000)
	if !errors.Is(err, service.ErrPortRecordUnavailable) {
		t.Fatalf("unexpose with no leader = %v", err)
	}
	rr = httptest.NewRecorder()
	apihttp.WriteStoreAwareError(h.deps.Logger, rr, err)
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("the facade answers %d (Retry-After %q), want 503 with Retry-After", rr.Code, rr.Header().Get("Retry-After"))
	}
	c.mu.Lock()
	c.removeErr = nil
	c.removes = nil
	c.mu.Unlock()
	if err := env.service.UnexposePort(env.ctx, seed.ID, 3000); err != nil {
		t.Fatalf("unexpose: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.removes) != 1 || c.removes[0] != 3000 || len(c.adds) != 1 {
		t.Fatalf("placement removes = %v, adds = %v; want one each", c.removes, c.adds)
	}
}
