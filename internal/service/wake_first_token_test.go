package service

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A wake waits for the sandbox's port as long as the sandbox's agent may
// hold the program that opens it: on a confidential node, a Firecracker
// sandbox with a cloud identity starts its program only once its first
// token is in (cmd/toolboxd first_token.go), so its HTTP endpoint carries
// identityPushWindow + firstTokenMargin as ReadyGrace, which the ingress
// adds only after a real wake. Every other sandbox gets nothing more. The
// sandboxes here are already running, so a TCP connection to one dials
// with the usual budget, whatever the sandbox (l4WakeHold).
func TestWakeWaitsOutTheFirstTokenHold(t *testing.T) {
	ctx := context.Background()
	hold := identityPushWindow + firstTokenMargin
	for _, tc := range []struct {
		name         string
		confidential bool
		runtime      string
		identity     bool
		want         time.Duration
	}{
		{"confidential node, Firecracker, identity", true, models.RuntimeFirecracker, true, hold},
		{"confidential node, Firecracker, no identity", true, models.RuntimeFirecracker, false, 0},
		{"confidential node, container, identity", true, "", true, 0},
		{"plain node, Firecracker, identity", false, models.RuntimeFirecracker, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, rt := newPolicyHarness(t)
			svc.cfg.EnableFirecracker = true
			if tc.confidential {
				svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
			} else {
				svc.SetFirecrackerRuntime(firewalledFC{rt})
			}
			now := time.Now().UTC()
			id := "sb-hold"
			if err := svc.store.Create(ctx, &models.Sandbox{
				ID: id, Image: "a", Runtime: tc.runtime, Status: models.SandboxStatusStarted,
				ContainerIP: "10.0.0.9", CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			for _, p := range []models.ExposedPort{
				{SandboxID: id, Port: 3000, Protocol: models.ExposedPortProtocolHTTP, CreatedAt: now},
				{SandboxID: id, Port: 5432, Protocol: models.ExposedPortProtocolTCP, HostPort: 20001, CreatedAt: now},
			} {
				if err := svc.store.UpsertPort(ctx, p); err != nil {
					t.Fatal(err)
				}
			}
			if tc.identity {
				if err := svc.store.PutSandboxIdentity(ctx, store.SandboxIdentity{
					SandboxID: id, RoleTag: "app", Audience: "sts.amazonaws.com", AWSRoleARN: "arn:aws:iam::example:role/app",
				}); err != nil {
					t.Fatal(err)
				}
			}
			ep, err := svc.WakeAwarePortTarget(ctx, id, 3000)
			if err != nil || ep.ReadyGrace != tc.want {
				t.Fatalf("HTTP wake: ReadyGrace = %s, %v; want %s", ep.ReadyGrace, err, tc.want)
			}
			target, grace, err := svc.wakeL4Target(ctx, id, 5432)
			if err != nil || grace != 0 || target != "10.0.0.9:5432" {
				t.Fatalf("TCP to a running sandbox: %q, grace %s, %v; want no grace", target, grace, err)
			}
			// The TCP wake proxy dials with the usual budget.
			var budget time.Duration
			setDialL4UpstreamForTest(t, func(_ context.Context, _ string, b time.Duration) (net.Conn, error) {
				budget = b
				return nil, errors.New("dial failed")
			})
			server, client := net.Pipe()
			defer client.Close()
			svc.proxyL4WakeConn(ctx, id, 5432, server, nil)
			if want := l4WakeUpstreamReadyTimeout; budget != want {
				t.Fatalf("TCP wake dial budget = %s, want %s", budget, want)
			}
		})
	}
	if got := (&Service{}).programHoldAfterStart(nil); got != 0 {
		t.Fatalf("no sandbox: hold %s", got)
	}
}

// A TCP wake adds the hold only when the connection found the sandbox not
// running (it woke it, or waited on another call's wake): a confidential
// sandbox with a role that was already running gets the usual budget, so
// a closed port on it does not hold the client and an active slot for
// 95 s instead of 30 s. Every other sandbox never gets the hold.
func TestL4WakeHoldOnlyAfterAWake(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
	withRole := &models.Sandbox{ID: "sb-role", Runtime: models.RuntimeFirecracker, Identity: &models.SandboxIdentity{RoleTag: "app"}}
	noRole := &models.Sandbox{ID: "sb-none", Runtime: models.RuntimeFirecracker}
	container := &models.Sandbox{ID: "sb-ctr", Identity: &models.SandboxIdentity{RoleTag: "app"}}
	for _, tc := range []struct {
		name       string
		sb         *models.Sandbox
		wasRunning bool
		want       time.Duration
	}{
		{"confidential with a role, woken", withRole, false, identityPushWindow + firstTokenMargin},
		{"confidential with a role, already running", withRole, true, 0},
		{"confidential with no role, woken", noRole, false, 0},
		{"container with a role, woken", container, false, 0},
	} {
		if got := svc.l4WakeHold(tc.sb, tc.wasRunning); got != tc.want {
			t.Errorf("%s: hold %s, want %s", tc.name, got, tc.want)
		}
	}
}
