package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A DELETE of a sandbox whose node an operator deleted
// (deleteAbandonedPlacement). No node holds its row, and the router sends
// the call to a server instead of forwarding it to the deleted node, so the
// server's no-row path must delete the placement itself, once, and only a
// placement that really is left on a deleted node.

// deletedNodeCluster is failoverWindowCluster plus a deny set, as a worker
// or gateway sees it: it knows which nodes were deleted, but may not delete
// another node's placement.
type deletedNodeCluster struct {
	*failoverWindowCluster
	denied map[string]bool
}

func (c *deletedNodeCluster) IsNodeDenied(id string) bool { return c.denied[id] }

// deletedNodeServer is a server: it also deletes abandoned placements, with
// the rule of cluster.(*Cluster).DeleteAbandonedPlacement (an exact delete,
// then a read, until the lifetime is gone or no longer abandoned).
type deletedNodeServer struct {
	*deletedNodeCluster
	deleteErrs []error
}

func (c *deletedNodeServer) DeleteAbandonedPlacement(ctx context.Context, p cluster.Placement) error {
	c.mu.Lock()
	if len(c.deleteErrs) > 0 {
		err := c.deleteErrs[0]
		c.deleteErrs = c.deleteErrs[1:]
		c.mu.Unlock()
		return err
	}
	c.mu.Unlock()
	for range 3 {
		if !cluster.PlacementAbandoned(c, p) {
			return cluster.ErrPlacementNotAbandoned
		}
		if err := c.DeletePlacementExact(ctx, p.SandboxID, p.OwnerNodeID, p.IncarnationID); err != nil {
			return err
		}
		cur, ok := c.get(p.SandboxID)
		if !ok || cur.IncarnationID != p.IncarnationID {
			return nil
		}
		p = cur
	}
	return cluster.ErrPlacementNotAbandoned
}

const (
	abandonedServer  = "node-s1"
	abandonedDeleted = "node-gone"
	abandonedDied    = "node-died"
	abandonedLive    = "node-w3"
)

func newAbandonedHarness(t *testing.T, server bool) (*Service, *deletedNodeCluster, cluster.Client) {
	t.Helper()
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg.EnableCluster = true
	dc := &deletedNodeCluster{failoverWindowCluster: newFailoverWindowCluster(abandonedServer), denied: map[string]bool{abandonedDeleted: true}}
	var c cluster.Client = dc
	if server {
		c = &deletedNodeServer{deletedNodeCluster: dc}
	}
	svc.AttachCluster(c)
	return svc, dc, c
}

func abandonedTestPlacement(id, owner string, edit func(*cluster.Placement)) cluster.Placement {
	p := cluster.Placement{
		SandboxID: id, OwnerNodeID: owner, OwnerAPIURL: "http://" + owner,
		IncarnationID: "inc-" + id, OwnerRef: "acct-a",
		Spec: &models.CreateSandboxRequest{Image: "alpine:3.20"},
	}
	if edit != nil {
		edit(&p)
	}
	return p
}

func orphanedFrom(node string) func(*cluster.Placement) {
	return func(p *cluster.Placement) {
		p.OwnerNodeID, p.OwnerAPIURL = "", ""
		p.OwnerState = cluster.PlacementOwnerStateOrphaned
		p.OrphanedOwnerNodeID = node
	}
}

func deleting(p *cluster.Placement) { p.State = cluster.PlacementStateDeleting }

func TestDestroySandboxOnADeletedNode(t *testing.T) {
	tenantA := controlplane.ContextWithAccess(context.Background(), controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acct-a"}})
	tenantB := controlplane.ContextWithAccess(context.Background(), controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acct-b"}})
	cases := []struct {
		name   string
		owner  string
		edit   func(*cluster.Placement)
		ctx    context.Context
		worker bool // the call reached a worker or gateway, not a server
		want   error
		gone   bool
	}{
		// The live case: the node went while its own delete was running.
		{name: "deleting on the deleted node", owner: abandonedDeleted, edit: deleting, gone: true},
		{name: "running, orphaned from the deleted node", owner: abandonedDeleted, edit: orphanedFrom(abandonedDeleted), gone: true},
		{name: "still named on the deleted node", owner: abandonedDeleted, gone: true},
		{name: "the tenant's own call", owner: abandonedDeleted, edit: orphanedFrom(abandonedDeleted), ctx: tenantA, gone: true},
		// What must keep its answer and its placement.
		{name: "orphan of a node that only died", owner: abandonedDied, edit: orphanedFrom(abandonedDied), want: store.ErrNotFound},
		{name: "another tenant's sandbox", owner: abandonedDeleted, edit: orphanedFrom(abandonedDeleted), ctx: tenantB, want: store.ErrNotFound},
		{name: "a reservation on the deleted node", owner: abandonedDeleted, edit: func(p *cluster.Placement) { p.State = cluster.PlacementStateReserved }, want: store.ErrNotFound},
		{name: "on a worker or gateway", owner: abandonedDeleted, edit: orphanedFrom(abandonedDeleted), worker: true, want: store.ErrNotFound},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, dc, _ := newAbandonedHarness(t, !tc.worker)
			id := fmt.Sprintf("sb-abandoned-%d", i)
			dc.put(abandonedTestPlacement(id, tc.owner, tc.edit))
			ctx := tc.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			if err := svc.DestroySandbox(ctx, id); !errors.Is(err, tc.want) {
				t.Fatalf("DestroySandbox = %v, want %v", err, tc.want)
			}
			_, found := dc.get(id)
			if tc.gone {
				if found {
					t.Fatal("placement still there after the DELETE")
				}
				// The retry (or a duplicate in flight) gets the normal answer.
				if err := svc.DestroySandbox(ctx, id); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("second DELETE = %v, want ErrNotFound", err)
				}
				return
			}
			if !found || dc.deleteCalls != 0 || dc.beginCalls != 0 {
				t.Fatalf("placement found=%v, deletes=%d, fences=%d: want it untouched", found, dc.deleteCalls, dc.beginCalls)
			}
		})
	}
}

// A failed write is a 503 the client retries, with the placement kept for
// that retry; a placement a recreate retry moved to a live node meanwhile is
// left there, and the client's retry is routed to it.
func TestDestroySandboxOnADeletedNodeRetries(t *testing.T) {
	ctx := context.Background()

	t.Run("leader lost the write", func(t *testing.T) {
		svc, dc, c := newAbandonedHarness(t, true)
		const id = "sb-abandoned-retry"
		dc.put(abandonedTestPlacement(id, abandonedDeleted, deleting))
		c.(*deletedNodeServer).deleteErrs = []error{errors.New("raft: leadership lost while committing log")}
		if err := svc.DestroySandbox(ctx, id); !errors.Is(err, ErrClusterFinalizationUnavailable) {
			t.Fatalf("first DELETE = %v, want ErrClusterFinalizationUnavailable (503, retry)", err)
		}
		if _, ok := dc.get(id); !ok {
			t.Fatal("a failed DELETE lost the placement")
		}
		if err := svc.DestroySandbox(ctx, id); err != nil {
			t.Fatalf("retried DELETE = %v", err)
		}
		if _, ok := dc.get(id); ok {
			t.Fatal("placement still there after the retry")
		}
	})

	t.Run("moved to a live node meanwhile", func(t *testing.T) {
		svc, dc, _ := newAbandonedHarness(t, true)
		const id = "sb-abandoned-moved"
		dc.put(abandonedTestPlacement(id, abandonedDeleted, orphanedFrom(abandonedDeleted)))
		dc.afterRead = func() {
			dc.put(abandonedTestPlacement(id, abandonedLive, nil))
		}
		if err := svc.DestroySandbox(ctx, id); !errors.Is(err, ErrClusterFinalizationUnavailable) {
			t.Fatalf("DELETE = %v, want ErrClusterFinalizationUnavailable (503, retry)", err)
		}
		if p, ok := dc.get(id); !ok || p.OwnerNodeID != abandonedLive {
			t.Fatalf("placement = %+v (found %v), want it left on %s", p, ok, abandonedLive)
		}
	})

	t.Run("concurrent duplicates", func(t *testing.T) {
		svc, dc, _ := newAbandonedHarness(t, true)
		const id = "sb-abandoned-dup"
		dc.put(abandonedTestPlacement(id, abandonedDeleted, deleting))
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- svc.DestroySandbox(ctx, id)
			}()
		}
		wg.Wait()
		close(errs)
		ok := 0
		for err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, store.ErrNotFound):
			default:
				t.Fatalf("duplicate DELETE = %v, want success or ErrNotFound", err)
			}
		}
		if ok == 0 {
			t.Fatal("no DELETE succeeded")
		}
		if _, found := dc.get(id); found {
			t.Fatal("placement still there")
		}
	})
}

// deletedNodeRemote is a gateway in remote mode (round 3 N2): not a server,
// but its deletes of a sandbox left on a deleted node go to the cell as its
// own (cluster.AbandonedDeleter), which here deletes with the server's
// rounds. remote false is a flat cluster's gateway that has the method;
// worker is a worker in remote mode, which has no deleter (round 4 R4-1);
// cellErr is a cell that refuses the delete.
type deletedNodeRemote struct {
	*deletedNodeCluster
	remote  bool
	worker  bool
	cellErr error
	viaCell int
}

func (c *deletedNodeRemote) OrchestratorRemote() bool { return c.remote }

func (c *deletedNodeRemote) DeletesAbandonedViaCell() bool { return c.remote && !c.worker }

func (c *deletedNodeRemote) DeleteAbandonedPlacementViaCell(ctx context.Context, p cluster.Placement) error {
	c.mu.Lock()
	c.viaCell++
	c.mu.Unlock()
	if c.cellErr != nil {
		return c.cellErr
	}
	return (&deletedNodeServer{deletedNodeCluster: c.deletedNodeCluster}).DeleteAbandonedPlacement(ctx, p)
}

// Route-wall review round 3 N2: in remote mode a DELETE of a sandbox left
// on a deleted node used to be sent to a server, the cell, and refused
// with a 501, so no user could delete it. The node it reached now checks
// the caller (the owner check, here; its token mirror at the edge) and
// sends the delete to the cell as its own, and the audit line names the
// caller. A tenant deletes only its own; a sandbox on a live node, or on
// one that only died, is left alone; a retry gets the normal 404; the
// Kubernetes caller and the facades take the same path. With remote mode
// off nothing changes: the gateway answers 404 here, and its router sends
// the call to a server.
func TestDestroySandboxOnADeletedNodeInRemoteMode(t *testing.T) {
	tokenCaller := controlplane.ContextWithAccess(context.Background(), controlplane.Access{
		Identity:  controlplane.Identity{OwnerRef: "acct-a"},
		Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok-alice"},
	})
	kubeCaller := controlplane.ContextWithAccess(context.Background(), controlplane.Access{
		Identity:  controlplane.Identity{OwnerRef: "acct-a", Role: controlplane.RoleRunner},
		Role:      controlplane.RoleRunner,
		Principal: controlplane.Principal{Kind: controlplane.PrincipalKubernetes, ID: "kubernetes:alice"},
	})
	cases := []struct {
		name   string
		owner  string
		edit   func(*cluster.Placement)
		ctx    context.Context
		flat   bool
		worker bool
		want   error
		caller string // in the audit line
	}{
		{name: "the owner, still named on the deleted node", owner: abandonedDeleted, ctx: tokenCaller, caller: "caller_kind=token caller_id=tok-alice"},
		{name: "the owner, orphaned from the deleted node", owner: abandonedDeleted, edit: orphanedFrom(abandonedDeleted), ctx: tokenCaller, caller: "caller_id=tok-alice"},
		{name: "the Kubernetes user that owns it", owner: abandonedDeleted, ctx: kubeCaller, caller: "caller_kind=kubernetes caller_id=kubernetes:alice"},
		{name: "another tenant", owner: abandonedDeleted, ctx: tenantCtx("acct-b"), want: store.ErrNotFound},
		{name: "on a live node", owner: abandonedLive, ctx: tokenCaller, want: store.ErrNotFound},
		{name: "orphan of a node that only died", owner: abandonedDied, edit: orphanedFrom(abandonedDied), ctx: tokenCaller, want: store.ErrNotFound},
		{name: "remote mode off", owner: abandonedDeleted, ctx: tokenCaller, flat: true, want: store.ErrNotFound},
		// Round 4 R4-1: the cell takes this delete from gateways only.
		{name: "a worker in remote mode", owner: abandonedDeleted, ctx: tokenCaller, worker: true, want: store.ErrNotFound},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, dc, _ := newAbandonedHarness(t, false)
			rc := &deletedNodeRemote{deletedNodeCluster: dc, remote: !tc.flat, worker: tc.worker}
			svc.AttachCluster(rc)
			var logs bytes.Buffer
			svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
			id := fmt.Sprintf("sb-remote-abandoned-%d", i)
			dc.put(abandonedTestPlacement(id, tc.owner, tc.edit))
			if err := svc.DestroySandbox(tc.ctx, id); !errors.Is(err, tc.want) {
				t.Fatalf("DestroySandbox = %v, want %v", err, tc.want)
			}
			_, found := dc.get(id)
			if tc.want != nil {
				if !found || rc.viaCell != 0 || dc.deleteCalls != 0 {
					t.Fatalf("placement found=%v, cell deletes=%d, deletes=%d: want it untouched", found, rc.viaCell, dc.deleteCalls)
				}
				return
			}
			if found || rc.viaCell != 1 {
				t.Fatalf("placement found=%v after %d cell deletes, want gone after 1", found, rc.viaCell)
			}
			// Round 4 R4-3: a line before the delete is sent, and one after.
			lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
			if len(lines) != 2 || !strings.Contains(lines[0], "requested") || !strings.Contains(lines[1], "audit sandbox destroyed after its node was deleted") {
				t.Fatalf("audit lines = %q, want the request, then the result", lines)
			}
			for _, line := range lines {
				if !strings.Contains(line, tc.caller) || !strings.Contains(line, "owner_ref=acct-a") {
					t.Fatalf("audit line = %q, want the caller %q", line, tc.caller)
				}
			}
			if err := svc.DestroySandbox(tc.ctx, id); !errors.Is(err, store.ErrNotFound) || rc.viaCell != 1 {
				t.Fatalf("second DELETE = %v after %d cell deletes, want ErrNotFound and no second write", err, rc.viaCell)
			}
		})
	}

	// Round 4 R4-3: a delete the cell refuses still leaves the caller on
	// record, with the result.
	t.Run("the cell refuses", func(t *testing.T) {
		svc, dc, _ := newAbandonedHarness(t, false)
		rc := &deletedNodeRemote{deletedNodeCluster: dc, remote: true, cellErr: fmt.Errorf("%w: no", cluster.ErrPeerProposalRefused)}
		svc.AttachCluster(rc)
		var logs bytes.Buffer
		svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
		dc.put(abandonedTestPlacement("sb-remote-refused", abandonedDeleted, nil))
		if err := svc.DestroySandbox(tokenCaller, "sb-remote-refused"); !errors.Is(err, ErrClusterFinalizationUnavailable) {
			t.Fatalf("DestroySandbox = %v, want ErrClusterFinalizationUnavailable", err)
		}
		lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
		if len(lines) != 2 || !strings.Contains(lines[0], "requested") || !strings.Contains(lines[1], "failed") ||
			!strings.Contains(lines[1], "caller_id=tok-alice") || !strings.Contains(lines[1], "level=WARN") {
			t.Fatalf("audit lines = %q, want the request, then the failure", lines)
		}
		if _, found := dc.get("sb-remote-refused"); !found {
			t.Fatal("a refused delete removed the placement")
		}
	})

	// The facades (Daytona, Runloop) take the same path.
	t.Run("a facade delete", func(t *testing.T) {
		svc, dc, _ := newAbandonedHarness(t, false)
		rc := &deletedNodeRemote{deletedNodeCluster: dc, remote: true}
		svc.AttachCluster(rc)
		dc.put(abandonedTestPlacement("sb-remote-facade", abandonedDeleted, orphanedFrom(abandonedDeleted)))
		sb, _, err := svc.DestroyAbandonedSandbox(tokenCaller, "sb-remote-facade", false, models.FacadeRunloop)
		if err != nil || sb == nil || sb.Status != models.SandboxStatusDestroyed || rc.viaCell != 1 {
			t.Fatalf("= %+v, %v after %d cell deletes", sb, err, rc.viaCell)
		}
		rc.remote = false
		dc.put(abandonedTestPlacement("sb-flat-facade", abandonedDeleted, nil))
		if _, _, err := svc.DestroyAbandonedSandbox(tokenCaller, "sb-flat-facade", false, models.FacadeRunloop); !errors.Is(err, store.ErrNotFound) || rc.viaCell != 1 {
			t.Fatalf("remote mode off = %v after %d cell deletes", err, rc.viaCell)
		}
	})
}
