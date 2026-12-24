package cluster

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// The servers' side of #2029 (a remote cell whose gateways all went at
// once got no new ones). The fix is in the operator: lost() in
// operator/internal/controller/node_controller.go no longer waits for a
// gateway to read "not alive". The servers keep judging the data plane as
// of the last report while no gateway reports (D8), and that must not
// change: if gateways read "not alive" during a link cut, the servers
// would also change placement (LargeClusterTopologyError), the ingress
// route owners, the active cluster version and the version gates. These
// tests pin both halves: a long cut changes nothing the servers act on,
// and a gateway lost while others live reads not alive from their
// reports alone.

// gatewayCell is a remote cell of two gateways (ingress only) and two
// workers, each worker owning one sandbox, whose members reach the
// server's member index from the witness, as on an orchestrator node with
// the link.
func gatewayCell(t *testing.T) *brakeCell {
	t.Helper()
	b := newBrakeCell(t, 2, true, nil)
	b.c.gossip.linkMembers = b.c.link.members
	return b
}

// cellReport is one gateway's report: the gateways and workers its gossip
// sees alive, each with its own role.
func cellReport(gws, workers []string) LinkReport {
	var r LinkReport
	for _, id := range gws {
		r.Members = append(r.Members, LinkMember{NodeID: id, Role: config.NodeRoleIngress, Version: "v1"})
	}
	for _, id := range workers {
		r.Members = append(r.Members, LinkMember{NodeID: id, Role: JoinRoleWorker, Version: "v1"})
	}
	return r
}

// cellSync moves the witness clock one sync on, takes a report from each
// gateway in gws naming gws and workers, and refreshes the member index.
func cellSync(b *brakeCell, gws, workers []string) {
	b.at.Add(int64(linkSyncEvery))
	for _, gw := range gws {
		b.w.record(gw, cellReport(gws, workers))
	}
	b.c.gossip.refreshMemberIndex()
}

// settled reports for one evidence window and linkConfirmAfter, so the
// witness may confirm a death and each gateway is settled.
func settled(b *brakeCell, gws, workers []string) {
	for range int((linkEvidenceWindow+linkConfirmAfter)/linkSyncEvery) + 1 {
		cellSync(b, gws, workers)
	}
}

// ownerGateways is the gateways among owners, sorted. The server itself may
// be an owner too, by its own role.
func ownerGateways(owners []IngressRouteOwner) []string {
	var out []string
	for _, o := range owners {
		if strings.HasPrefix(o.NodeID, "gw-") {
			out = append(out, o.NodeID)
		}
	}
	slices.Sort(out)
	return out
}

// aliveIDs is the member index's alive ids among ids, sorted.
func aliveIDs(c *Cluster, ids ...string) []string {
	var out []string
	for _, m := range c.Members() {
		if m.Alive && slices.Contains(ids, m.NodeID) {
			out = append(out, m.NodeID)
		}
	}
	slices.Sort(out)
	return out
}

// TestLinkCutLeavesTheServersStill: no gateway reports for 6 minutes,
// three times the 2 minutes a server-side "gateway lost" rule would have
// waited. Every node reads alive as of the last report, so the ingress
// route owners keep both gateways; no node is confirmed dead and nothing
// moves; the brake holds only the workers' moves, never for a gateway,
// which owns nothing. When the gateways report again, all is as before.
func TestLinkCutLeavesTheServersStill(t *testing.T) {
	b := gatewayCell(t)
	gws, workers := []string{"gw-1", "gw-2"}, []string{"w-1", "w-2"}
	all := append(slices.Clone(gws), workers...)
	settled(b, gws, workers)
	b.ticks()
	owners := ingressRouteOwners(b.c.Members())
	if got := aliveIDs(b.c, all...); !slices.Equal(got, all) {
		t.Fatalf("heard cell: alive %v, want %v", got, all)
	}
	if !slices.Equal(ownerGateways(owners), gws) || len(b.c.deadOwners.snapshot()) != 0 || b.c.fsm.brakeRecord().Held {
		t.Fatalf("heard cell: ingress owners %+v, marks %v, brake %+v", owners, b.c.deadOwners.snapshot(), b.c.fsm.brakeRecord())
	}

	for elapsed := time.Duration(0); elapsed < 6*time.Minute; elapsed += 30 * time.Second {
		b.at.Add(int64(30 * time.Second))
		b.c.gossip.refreshMemberIndex()
		b.ticks()
		at := fmt.Sprintf("cut for %s", elapsed+30*time.Second)
		if got := aliveIDs(b.c, all...); !slices.Equal(got, all) {
			t.Fatalf("%s: alive %v, want every node as of the last report", at, got)
		}
		if got := ingressRouteOwners(b.c.Members()); !slices.Equal(got, owners) {
			t.Fatalf("%s: ingress owners %+v, want %+v", at, got, owners)
		}
		j := b.c.newLivenessJudge(time.Unix(0, b.at.Load()), nil, false)
		for _, id := range all {
			if v := j.verdict(id); v != deathUnheard {
				t.Fatalf("%s: %s verdict %d, want unheard", at, id, v)
			}
		}
		for i, w := range workers {
			b.wantOwner(fmt.Sprintf("sb-%d", i+1), w)
		}
		st := b.c.BrakeStatus()
		for _, held := range heldNodes(st) {
			if held != "w-1 unheard" && held != "w-2 unheard" {
				t.Fatalf("%s: held %v, want only the workers' moves", at, heldNodes(st))
			}
		}
		for _, gw := range gws {
			if _, marked := b.c.deadOwners.snapshot()[gw]; marked {
				t.Fatalf("%s: gateway %s marked dead", at, gw)
			}
		}
	}

	cellSync(b, gws, workers)
	b.c.reconcileDeadOwners(t.Context())
	if got := aliveIDs(b.c, all...); !slices.Equal(got, all) {
		t.Fatalf("link back: alive %v, want %v", got, all)
	}
	if got := ingressRouteOwners(b.c.Members()); !slices.Equal(got, owners) {
		t.Fatalf("link back: ingress owners %+v, want %+v", got, owners)
	}
	if len(b.c.deadOwners.snapshot()) != 0 {
		t.Fatalf("link back: marks %v", b.c.deadOwners.snapshot())
	}
	for i, w := range workers {
		b.wantOwner(fmt.Sprintf("sb-%d", i+1), w)
	}
}

// TestOneGatewayLostWhileAnotherLives: gw-2's pod goes while gw-1 lives
// (the case #2029 left open). gw-1's reports stop naming gw-2, so gw-2
// reads not alive within linkReportAlive: a gateway's report of itself
// keeps nothing alive once it stops. The operator's lost() then removes it
// with no change on the servers. The workers and their sandboxes stay put,
// the brake does not hold, and gw-1 alone is the ingress route owner.
func TestOneGatewayLostWhileAnotherLives(t *testing.T) {
	b := gatewayCell(t)
	workers := []string{"w-1", "w-2"}
	settled(b, []string{"gw-1", "gw-2"}, workers)
	b.ticks()

	cellSync(b, []string{"gw-1"}, workers) // gw-2 is gone, and gw-1's gossip dropped it
	if got := aliveIDs(b.c, "gw-2"); len(got) != 1 {
		t.Fatalf("right after: gw-2 alive %v, want alive until linkReportAlive", got)
	}
	for range int(linkReportAlive/linkSyncEvery) + 1 {
		cellSync(b, []string{"gw-1"}, workers)
	}
	want := []string{"gw-1", "w-1", "w-2"}
	if got := aliveIDs(b.c, "gw-1", "gw-2", "w-1", "w-2"); !slices.Equal(got, want) {
		t.Fatalf("after linkReportAlive: alive %v, want %v", got, want)
	}
	owners := ingressRouteOwners(b.c.Members())
	if got := ownerGateways(owners); !slices.Equal(got, []string{"gw-1"}) {
		t.Fatalf("ingress owners %+v, want gw-1 alone of the gateways", owners)
	}
	b.ticks()
	for i, w := range workers {
		b.wantOwner(fmt.Sprintf("sb-%d", i+1), w)
	}
	if b.c.fsm.brakeRecord().Held || len(heldNodes(b.c.BrakeStatus())) != 0 {
		t.Fatalf("brake %+v, held %v", b.c.fsm.brakeRecord(), heldNodes(b.c.BrakeStatus()))
	}
}
