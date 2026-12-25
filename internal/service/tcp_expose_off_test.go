package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// newTCPExposeService is a domain-mode node with an L4 host-port pool, as
// TestExposeAndUnexposePortProtocols sets one up.
func newTCPExposeService(t *testing.T) *Service {
	t.Helper()
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg = config.Config{
		Runtime:           models.RuntimeDocker,
		ToolboxPort:       4321,
		PublicHost:        "203.0.113.10",
		Domain:            "sandbox.example.com",
		L4TLSListen:       ":443",
		L4PortRangeStart:  32000,
		L4PortRangeEnd:    32010,
		HTTPClientTimeout: time.Second,
	}
	svc.caddy = caddy.New(svc.cfg)
	return svc
}

func storedPorts(t *testing.T, svc *Service, id string) map[int]models.ExposedPort {
	t.Helper()
	ports, err := svc.store.ListPorts(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	out := map[int]models.ExposedPort{}
	for _, p := range ports {
		out[p.Port] = p
	}
	return out
}

// SB_EXPOSE_TCP=false (the Helm chart): no ingress publishes the host-port
// range, so a protocol=tcp expose used to answer 200 with a URL that reached
// nothing. Now it is a 501 before any change: no host port, no row, no
// public flip, and a retry or a concurrent duplicate gets the same answer.
// http and tls still work (they go through 443), and a tcp port stored
// before the flag stays listed without a live URL until it is unexposed.
func TestExposePortTCPRefusedWhenOff(t *testing.T) {
	ctx := context.Background()
	svc := newTCPExposeService(t)
	public := true
	sb, err := svc.CreateSandboxWithID(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", AllowPublicTraffic: &public}, "sb-tcp-off")
	if err != nil {
		t.Fatal(err)
	}
	// Stored while tcp exposes were on (an install from before the flag).
	old, err := svc.ExposePort(ctx, sb.ID, 5432, models.ExposedPortProtocolTCP)
	if err != nil || old.HostPort == 0 || !strings.HasPrefix(old.PublicURL, "tcp://") {
		t.Fatalf("tcp expose with the flag on = %+v, %v", old, err)
	}

	svc.cfg.TCPExposeOff = true
	refused := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, ErrTCPExposeUnavailable) || !errors.Is(err, models.ErrRuntimeNotImplemented) {
			t.Fatalf("%s = %v, want the tcp expose 501", name, err)
		}
	}
	for i := 0; i < 2; i++ { // the call, then its retry
		_, err := svc.ExposePort(ctx, sb.ID, 6379, models.ExposedPortProtocolTCP)
		refused("new tcp port", err)
		_, err = svc.ExposePortWithVisibility(ctx, sb.ID, 6379, models.ExposedPortProtocolTCP, models.ExposedPortVisibilityToken)
		refused("new tcp port, token visibility", err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = svc.ExposePort(ctx, sb.ID, 6379, models.ExposedPortProtocolTCP)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		refused("concurrent duplicate", err)
	}
	// The stored port is refused too: its URL is just as dead.
	_, err = svc.ExposePort(ctx, sb.ID, 5432, models.ExposedPortProtocolTCP)
	refused("re-expose of the stored tcp port", err)

	ports := storedPorts(t, svc, sb.ID)
	if _, ok := ports[6379]; ok || len(ports) != 1 || ports[5432].HostPort != old.HostPort {
		t.Fatalf("a refused expose changed the stored ports: %+v", ports)
	}

	// http and tls go through 443 and still work.
	if r, err := svc.ExposePort(ctx, sb.ID, 8080, models.ExposedPortProtocolHTTP); err != nil || r.PublicURL != "https://sb-tcp-off-8080.sandbox.example.com" {
		t.Fatalf("http expose = %+v, %v", r, err)
	}
	if r, err := svc.ExposePort(ctx, sb.ID, 8443, models.ExposedPortProtocolTLS); err != nil || r.PublicURL != "tls://sb-tcp-off-8443.sandbox.example.com:443" {
		t.Fatalf("tls expose = %+v, %v", r, err)
	}

	// GET and list: the stored tcp port is still listed, without a live
	// URL; the http and tls URLs are untouched.
	check := func(name string, got *models.Sandbox) {
		t.Helper()
		byPort := map[int]models.ExposedPort{}
		for _, p := range got.ExposedPorts {
			byPort[p.Port] = p
		}
		tcp, ok := byPort[5432]
		if !ok || tcp.Protocol != models.ExposedPortProtocolTCP || tcp.HostPort != old.HostPort || tcp.PublicURL != "" {
			t.Fatalf("%s: stored tcp port = %+v (listed %v), want it listed with no URL", name, tcp, ok)
		}
		if byPort[8080].PublicURL == "" || byPort[8443].PublicURL == "" {
			t.Fatalf("%s: http/tls URLs were hidden: %+v", name, got.ExposedPorts)
		}
	}
	got, err := svc.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	check("GET", got)
	list, err := svc.ListSandboxes(ctx, nil)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %d, %v", len(list), err)
	}
	check("list", list[0])
	if list, err := svc.ListSandboxes(ctx, map[string]string{"absent": "tag"}); err != nil || len(list) != 0 {
		t.Fatalf("filtered list = %d, %v", len(list), err)
	}
	// The store keeps the URL; only what the API shows changes.
	if ports := storedPorts(t, svc, sb.ID); ports[5432].PublicURL != old.PublicURL {
		t.Fatalf("stored tcp URL = %q, want %q kept", ports[5432].PublicURL, old.PublicURL)
	}

	// An unexpose still removes the stored tcp port.
	if err := svc.UnexposePort(ctx, sb.ID, 5432); err != nil {
		t.Fatal(err)
	}
	if _, ok := storedPorts(t, svc, sb.ID)[5432]; ok {
		t.Fatal("unexpose left the stored tcp port")
	}

	// With the flag on, the same sandbox shows tcp URLs again.
	svc.cfg.TCPExposeOff = false
	sb2, err := svc.ExposePort(ctx, sb.ID, 5432, models.ExposedPortProtocolTCP)
	if err != nil || sb2.PublicURL == "" {
		t.Fatalf("tcp expose with the flag back on = %+v, %v", sb2, err)
	}
	got, err = svc.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range got.ExposedPorts {
		if p.Port == 5432 && p.PublicURL != sb2.PublicURL {
			t.Fatalf("flag on: tcp URL = %q, want %q", p.PublicURL, sb2.PublicURL)
		}
	}
}

// A private sandbox: the refused tcp expose must not flip it public (the
// flip runs only after every refusal).
func TestExposePortTCPRefusedWhenOffKeepsPrivate(t *testing.T) {
	ctx := context.Background()
	svc := newTCPExposeService(t)
	svc.cfg.TCPExposeOff = true
	sb, err := svc.CreateSandboxWithID(ctx, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-tcp-private")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ExposePort(ctx, sb.ID, 5432, models.ExposedPortProtocolTCP); !errors.Is(err, ErrTCPExposeUnavailable) {
		t.Fatalf("expose = %v", err)
	}
	got, err := svc.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sandboxAllowsPublicTraffic(got) || len(got.ExposedPorts) != 0 {
		t.Fatalf("a refused tcp expose changed the sandbox: public %v, ports %+v", sandboxAllowsPublicTraffic(got), got.ExposedPorts)
	}
	svc.hideUnservedTCPLinks(nil) // a nil sandbox is a no-op
}

// A failover recreate replays the ports the spec holds. A tcp port stored
// before SB_EXPOSE_TCP=false can never be served: replay skips it rather
// than failing the recreate the owner watcher retries, and the other ports
// are still replayed.
func TestReplayExposedPortsSkipsTCPWhenOff(t *testing.T) {
	ctx := context.Background()
	svc := newTCPExposeService(t)
	svc.cfg.TCPExposeOff = true
	public := true
	sb, err := svc.CreateSandboxWithID(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", AllowPublicTraffic: &public}, "sb-tcp-replay")
	if err != nil {
		t.Fatal(err)
	}
	routes := map[int]cluster.ExposedPortRoute{
		5432: {Protocol: models.ExposedPortProtocolTCP, HostPort: 32003},
		8080: {Protocol: models.ExposedPortProtocolHTTP},
	}
	if err := svc.replayClusterExposedPorts(ctx, sb.ID, routes); err != nil {
		t.Fatalf("replay = %v, want the tcp port skipped", err)
	}
	ports := storedPorts(t, svc, sb.ID)
	if _, ok := ports[5432]; ok {
		t.Fatalf("replay stored the tcp port: %+v", ports)
	}
	if _, ok := ports[8080]; !ok {
		t.Fatalf("replay skipped the http port too: %+v", ports)
	}
}
