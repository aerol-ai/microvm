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
// adds only after a real wake, and a TCP connection that wakes it dials
// that much longer. A TCP connection to a sandbox that was already running
// dials with the usual budget (l4WakeHold). Every other sandbox gets
// nothing more either way. No issuer is set here, so no token push runs:
// only the wake itself can add the hold.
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
			svc.cfg.EnableServerless = true
			svc.admitter = nil // the harness's host has no Firecracker
			if tc.confidential {
				svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
			} else {
				svc.SetFirecrackerRuntime(firewalledFC{rt})
			}
			seed := func(id string, status models.SandboxStatus, hostPort int) {
				now := time.Now().UTC()
				if err := svc.store.Create(ctx, &models.Sandbox{
					ID: id, Image: "a", Runtime: tc.runtime, Status: status,
					ContainerIP: "10.0.0.9", CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
					Lifecycle: models.Lifecycle{Serverless: true, StopIfIdleFor: time.Minute},
				}); err != nil {
					t.Fatal(err)
				}
				if status == models.SandboxStatusStopped {
					if err := svc.store.SetWakeArmed(ctx, id, true); err != nil {
						t.Fatal(err)
					}
				}
				for _, p := range []models.ExposedPort{
					{SandboxID: id, Port: 3000, Protocol: models.ExposedPortProtocolHTTP, CreatedAt: now},
					{SandboxID: id, Port: 5432, Protocol: models.ExposedPortProtocolTCP, HostPort: hostPort, CreatedAt: now},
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
			}
			seed("sb-hold", models.SandboxStatusStarted, 20001)
			seed("sb-asleep", models.SandboxStatusStopped, 20002)
			ep, err := svc.WakeAwarePortTarget(ctx, "sb-hold", 3000)
			if err != nil || ep.ReadyGrace != tc.want {
				t.Fatalf("HTTP wake: ReadyGrace = %s, %v; want %s", ep.ReadyGrace, err, tc.want)
			}
			target, grace, err := svc.wakeL4Target(ctx, "sb-hold", 5432)
			if err != nil || grace != 0 || target != "10.0.0.9:5432" {
				t.Fatalf("TCP to a running sandbox: %q, grace %s, %v; want no grace", target, grace, err)
			}
			// The TCP wake proxy dials a running sandbox with the usual
			// budget, and one this connection woke with the hold on top.
			for _, c := range []struct {
				id   string
				want time.Duration
			}{
				{"sb-hold", l4WakeUpstreamReadyTimeout},
				{"sb-asleep", l4WakeUpstreamReadyTimeout + tc.want},
			} {
				var budget time.Duration
				setDialL4UpstreamForTest(t, func(_ context.Context, _ string, b time.Duration) (net.Conn, error) {
					budget = b
					return nil, errors.New("dial failed")
				})
				server, client := net.Pipe()
				svc.proxyL4WakeConn(ctx, c.id, 5432, server, nil)
				_ = client.Close()
				if budget != c.want {
					t.Fatalf("%s: TCP wake dial budget = %s, want %s", c.id, budget, c.want)
				}
			}
			if sb, err := svc.store.Get(ctx, "sb-asleep"); err != nil || sb.Status != models.SandboxStatusStarted {
				t.Fatalf("the TCP connection did not wake sb-asleep: %v", err)
			}
		})
	}
	if got := (&Service{}).programHoldAfterStart(nil); got != 0 {
		t.Fatalf("no sandbox: hold %s", got)
	}
}

// The whole way on a KMS node: a confidential sandbox with a role, made
// serverless, stopped by the idle sweep (which arms the wake), then woken
// by a raw TCP connection to port 5432. That connection dials for the usual
// budget plus the first-token hold, and the start's token reaches the
// guest sealed.
func TestConfidentialTCPWakeWaitsOutTheFirstTokenHold(t *testing.T) {
	svc, fc, rt := newKMSHarness(t)
	svc.cfg.EnableServerless = true
	ctx := context.Background()
	req := kmsCreateRequest(fc.f)
	req.Lifecycle = &models.Lifecycle{Serverless: true, StopIfIdleFor: time.Minute}
	public := true // only a public sandbox arms the wake (shouldArmWake)
	req.AllowPublicTraffic = &public
	resp, err := svc.CreateSandbox(paymentsCtx(), req)
	if err != nil {
		t.Fatal(err)
	}
	waitAttested(t, svc, fc.agent, resp.ID, 1)
	if err := svc.store.UpsertPort(ctx, models.ExposedPort{
		SandboxID: resp.ID, Port: 5432, Protocol: models.ExposedPortProtocolTCP, HostPort: 20001, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.stopSandboxInternal(ctx, resp.ID, stopModeLifecycle); err != nil {
		t.Fatal(err)
	}
	if sb, err := svc.store.Get(ctx, resp.ID); err != nil || sb.Status != models.SandboxStatusStopped || !sb.WakeArmed {
		t.Fatalf("after the idle stop: status %q, armed %v, %v; want stopped and armed", statusOrNone(sb), sb != nil && sb.WakeArmed, err)
	}
	var budget time.Duration
	setDialL4UpstreamForTest(t, func(_ context.Context, _ string, b time.Duration) (net.Conn, error) {
		budget = b
		return nil, errors.New("dial failed")
	})
	server, client := net.Pipe()
	defer client.Close()
	svc.proxyL4WakeConn(ctx, resp.ID, 5432, server, nil)
	if len(rt.startRefs) != 1 {
		t.Fatalf("%d driver starts; want 1 (the wake)", len(rt.startRefs))
	}
	if want := l4WakeUpstreamReadyTimeout + identityPushWindow + firstTokenMargin; budget != want {
		t.Fatalf("TCP wake dial budget = %s, want %s", budget, want)
	}
	waitAttested(t, svc, fc.agent, resp.ID, 2)
}

// A TCP wake adds the hold when the connection found the sandbox not
// running (it woke it, or waited on another call's wake), or when a token
// push is still in flight for it (it came just after another connection's
// wake, an API start or a restart). A confidential sandbox with a role
// that has its token gets the usual budget, so a closed port on it does
// not hold the client and an active slot for 95 s instead of 30 s. Every
// other sandbox never gets the hold.
func TestL4WakeHoldOnlyAfterAWake(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.SetFirecrackerRuntime(confidentialFC{firewalledFC{rt}})
	withRole := &models.Sandbox{ID: "sb-role", Runtime: models.RuntimeFirecracker, Identity: &models.SandboxIdentity{RoleTag: "app"}}
	noRole := &models.Sandbox{ID: "sb-none", Runtime: models.RuntimeFirecracker}
	container := &models.Sandbox{ID: "sb-ctr", Identity: &models.SandboxIdentity{RoleTag: "app"}}
	hold := identityPushWindow + firstTokenMargin
	for _, tc := range []struct {
		name       string
		sb         *models.Sandbox
		wasRunning bool
		pushing    bool
		want       time.Duration
	}{
		{"confidential with a role, woken", withRole, false, false, hold},
		{"confidential with a role, woken, push in flight", withRole, false, true, hold},
		{"confidential with a role, already running", withRole, true, false, 0},
		{"confidential with a role, already running, push in flight", withRole, true, true, hold},
		{"confidential with no role, woken", noRole, false, false, 0},
		{"confidential with no role, already running, push in flight", noRole, true, true, 0},
		{"container with a role, woken", container, false, false, 0},
		{"container with a role, already running, push in flight", container, true, true, 0},
	} {
		if tc.pushing {
			svc.identity.inflight.Store(tc.sb.ID, struct{}{})
		}
		if got := svc.l4WakeHold(tc.sb, tc.wasRunning); got != tc.want {
			t.Errorf("%s: hold %s, want %s", tc.name, got, tc.want)
		}
		svc.identity.inflight.Delete(tc.sb.ID)
	}
}
