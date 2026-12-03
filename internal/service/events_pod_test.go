package service

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The start event that follows a pod's start (the watch sees its new pod
// run) attaches it again with its stored policy: it neither stops the
// sandbox nor changes what the gateway holds. Before, every pod with egress
// rules was stopped as a runtime with no host rules.
func TestPodStartEventKeepsAPodWithRules(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newWarmPodService(t)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	ip := pod.ip(sb.ID)
	if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: sb.ID, ContainerID: sb.ID, Action: "start"}); err != nil {
		t.Fatalf("start event: %v", err)
	}
	if got := mustGet(t, svc, sb.ID); got.Status != models.SandboxStatusStarted || got.ContainerIP != ip {
		t.Fatalf("after its start event: %s at %s (%s)", got.Status, got.ContainerIP, got.LastError)
	}
	src, ok := rg.gw.Source(netip.MustParseAddr(ip))
	if !ok || src.Spec.ID != sb.ID || src.Blocked != 0 {
		t.Fatalf("gateway after the start event: %+v (%v)", src, ok)
	}
	// A block-all pod is attached again shut.
	shut, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkBlockAll: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: shut.ID, ContainerID: shut.ID, Action: "start"}); err != nil {
		t.Fatalf("start event: %v", err)
	}
	if src, ok := rg.gw.Source(netip.MustParseAddr(pod.ip(shut.ID))); !ok || src.Spec.ID != shut.ID || src.Blocked&egress.BlockAll == 0 {
		t.Fatalf("a block-all pod after its start event: %+v (%v)", src, ok)
	}
}

// It still fails closed: a start event whose attach fails stops the pod and
// records the error, as for a container whose rules cannot be restored.
func TestPodStartEventAttachFailureStopsThePod(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newWarmPodService(t)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	rg.fakeGateway.attachErr = errors.New("gateway down")
	if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: sb.ID, ContainerID: sb.ID, Action: "start"}); err == nil {
		t.Fatal("a start event whose attach failed succeeded")
	}
	if got := mustGet(t, svc, sb.ID); got.Status != models.SandboxStatusError || got.LastError == "" {
		t.Fatalf("after a failed start event: %s (%q)", got.Status, got.LastError)
	}
	if pod.ip(sb.ID) != "" {
		t.Fatal("the pod still runs after its start event failed closed")
	}
}
