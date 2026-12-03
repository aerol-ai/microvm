package service

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A pod-mode sandbox gets no link: expose_port answered 200 with a URL
// that served nothing, and flipped the private sandbox public on the way.
// Now every protocol and visibility is a 501 before any change, and a
// retry or a concurrent duplicate gets the same answer.
func TestExposePortRefusedInPodMode(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine"})
	if err != nil {
		t.Fatal(err)
	}
	calls := []func() error{
		func() error { _, err := svc.ExposePort(ctx, sb.ID, 8080, ""); return err },
		func() error { _, err := svc.ExposePort(ctx, sb.ID, 8080, models.ExposedPortProtocolHTTP); return err },
		func() error { _, err := svc.ExposePort(ctx, sb.ID, 5432, models.ExposedPortProtocolTCP); return err },
		func() error {
			_, err := svc.ExposePortWithVisibility(ctx, sb.ID, 8080, models.ExposedPortProtocolHTTP, models.ExposedPortVisibilityToken)
			return err
		},
		// The same call again: a retry.
		func() error { _, err := svc.ExposePort(ctx, sb.ID, 8080, ""); return err },
	}
	for i, call := range calls {
		if err := call(); !errors.Is(err, ErrPodLinksUnsupported) || !errors.Is(err, models.ErrRuntimeNotImplemented) {
			t.Fatalf("call %d = %v, want the pod-mode 501", i, err)
		}
	}
	// Concurrent duplicates, as a client that retries in parallel sends.
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = svc.ExposePort(ctx, sb.ID, 8080, "")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if !errors.Is(err, ErrPodLinksUnsupported) {
			t.Fatalf("concurrent call %d = %v", i, err)
		}
	}
	got, err := svc.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sandboxAllowsPublicTraffic(got) || got.PublicURL != sb.PublicURL || len(got.ExposedPorts) != 0 {
		t.Fatalf("a refused expose changed the sandbox: public %v, url %q, ports %+v", sandboxAllowsPublicTraffic(got), got.PublicURL, got.ExposedPorts)
	}
	if ports, err := svc.store.ListPorts(ctx, sb.ID); err != nil || len(ports) != 0 {
		t.Fatalf("stored ports = %+v, %v", ports, err)
	}
	// A port that is not a port is still the caller's 400, checked first.
	if _, err := svc.ExposePort(ctx, sb.ID, 0, ""); err == nil || errors.Is(err, ErrPodLinksUnsupported) {
		t.Fatalf("port 0 = %v, want the invalid-port error", err)
	}
}

// A failover recreate replays the ports the spec holds. For a pod-mode
// sandbox, a port stored before the refusal can never be served: replay
// skips it rather than failing the recreate the owner watcher retries.
func TestReplayExposedPortsSkipsPodLinks(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine"})
	if err != nil {
		t.Fatal(err)
	}
	routes := map[int]cluster.ExposedPortRoute{8080: {Protocol: models.ExposedPortProtocolHTTP}}
	if err := svc.replayClusterExposedPorts(ctx, sb.ID, routes); err != nil {
		t.Fatalf("replay = %v, want the pod-mode port skipped", err)
	}
	if ports, err := svc.store.ListPorts(ctx, sb.ID); err != nil || len(ports) != 0 {
		t.Fatalf("replay stored ports = %+v, %v", ports, err)
	}
}
