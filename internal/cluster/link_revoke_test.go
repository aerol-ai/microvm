package cluster

import (
	"context"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// revokeRig is one orchestrator node and gateway gw-1 linked to it, with
// a switch that makes Authorize refuse gw-1 (the operator deletes it).
type revokeRig struct {
	srv     *LinkServer
	denied  *atomic.Bool
	reports *atomic.Int32
}

func newRevokeRig(t *testing.T) *revokeRig {
	t.Helper()
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	rig := &revokeRig{denied: &atomic.Bool{}, reports: &atomic.Int32{}}
	var addr string
	rig.srv, addr = startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
		Authorize: func(id string, _ *x509.Certificate) error {
			if rig.denied.Load() && id == "gw-1" {
				return ErrPeerDeleted
			}
			return nil
		},
		Handlers: map[string]LinkStreamHandler{
			LinkStreamSync: linkSyncHandler(func(string, LinkReport) { rig.reports.Add(1) }, func() LinkInfo {
				return LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}}
			}),
		},
	})
	startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints: []string{addr},
		Handlers:  map[string]LinkStreamHandler{LinkStreamRelay: echoHandler},
	})
	linkWait(t, "linked and reporting", func() bool { return rig.srv.IsLinked("gw-1") && rig.reports.Load() > 0 })
	return rig
}

// TestLinkDeniedGatewayLosesItsLink is the regression test for BYOC M1
// review P2-1. Authorize ran only when a session opened, so a gateway
// deleted after it linked kept its sessions, kept reporting, and kept
// carrying relays. Now the orchestrator refuses its next relay at once,
// ends its sessions at its next sync, and refuses its redial.
func TestLinkDeniedGatewayLosesItsLink(t *testing.T) {
	rig := newRevokeRig(t)
	refusedBefore := revokedRefusals()
	rig.denied.Store(true) // the operator deletes gw-1

	if c, err := rig.srv.Open(context.Background(), "gw-1", LinkStreamRelay, "w-1"); err == nil {
		_ = c.Close()
		t.Fatal("a relay opened through the deleted gw-1")
	} else if !errors.Is(err, ErrLinkNotLinked) {
		t.Fatalf("relay through the deleted gw-1 = %v; want ErrLinkNotLinked", err)
	}
	linkWait(t, "gw-1 unlinked", func() bool { return !rig.srv.IsLinked("gw-1") })

	// It redials and is refused; no report of its lands.
	before := rig.reports.Load()
	time.Sleep(linkSyncEvery + 500*time.Millisecond)
	if rig.srv.IsLinked("gw-1") {
		t.Fatal("the deleted gw-1 linked again")
	}
	if got := rig.reports.Load() - before; got != 0 {
		t.Fatalf("%d reports from the deleted gw-1 were taken", got)
	}
	if got := revokedRefusals(); got <= refusedBefore {
		t.Fatalf("revoked refusals did not move: %d, before %d", got, refusedBefore)
	}
}

// revokedRefusals reads the "revoked" count by value. The map is the test
// process's: a saved *expvar.Int is the live counter, so comparing it with
// itself after the key exists (an earlier test, or a second -count run)
// always failed.
func revokedRefusals() int64 {
	if v, ok := linkSessionRefusals.Get("revoked").(interface{ Value() int64 }); ok {
		return v.Value()
	}
	return 0
}

// TestLinkDeniedGatewayDroppedAtSync: with no relay to notice, the next
// sync ends the deleted gateway's sessions.
func TestLinkDeniedGatewayDroppedAtSync(t *testing.T) {
	rig := newRevokeRig(t)
	rig.denied.Store(true)
	deadline := time.Now().Add(2*linkSyncEvery + time.Second)
	for rig.srv.IsLinked("gw-1") {
		if time.Now().After(deadline) {
			t.Fatal("the deleted gw-1 is still linked after two syncs")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestLinkDropPeer: DropPeer ends a gateway's sessions; one Authorize still
// takes links again.
func TestLinkDropPeer(t *testing.T) {
	rig := newRevokeRig(t)
	rig.srv.DropPeer("gw-1")
	if rig.srv.IsLinked("gw-1") {
		linkWait(t, "gw-1 dropped", func() bool { return !rig.srv.IsLinked("gw-1") })
	}
	linkWait(t, "gw-1 back", func() bool { return rig.srv.IsLinked("gw-1") })
	rig.srv.DropPeer("gw-9") // no such gateway: nothing happens
	if rig.srv.reg.leaf("gw-9") != nil {
		t.Fatal("a leaf for a gateway that never linked")
	}
	if rig.srv.reg.leaf("gw-1") == nil {
		t.Fatal("no leaf for the linked gw-1")
	}
}

// TestClusterDropLinkPeer: the node that applies a delete ends the deleted
// gateway's link at once; with no link it does nothing.
func TestClusterDropLinkPeer(t *testing.T) {
	(&Cluster{}).dropLinkPeer("gw-1") // no link: a no-op, no panic
	rig := newRevokeRig(t)
	rig.denied.Store(true)
	c := &Cluster{link: &orchestratorLink{server: rig.srv}}
	c.dropLinkPeer("gw-1")
	linkWait(t, "gw-1 dropped", func() bool { return !rig.srv.IsLinked("gw-1") })
}
