package cluster

import (
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// placementFeedPath reports whether path is one of the two calls a
// gateway's placement feed sends the cell (changes and the page walk). Every
// remote gateway runs the feed, so the lab cells' catch-all handlers leave
// these calls out of what they count.
func placementFeedPath(path string) bool {
	return path == PublicInternalPlacementChangesPath || path == PublicInternalPlacementsPagePath
}

// cutGateway is a remote gateway whose feed holds rows and whose gossip
// holds members.
func cutGateway(t *testing.T, loaded bool, rows map[string]Placement, members ...Member) *Agent {
	t.Helper()
	index := newGossipMemberIndex()
	index.upsertAll(members)
	return &Agent{
		nodeID: "gw-1",
		link:   &agentLink{client: &LinkClient{reg: newLinkRegistry(), infos: newLinkInfoBook()}},
		gossip: &gossipNode{memberIndex: index},
		feed:   &agentPlacementFeed{rows: rows, loadedOnce: loaded, synced: loaded},
	}
}

// Phase 3 item 4: a gateway in a cut routes by its feed row only for a
// sandbox the cell does not recreate, owned by a live worker of its own
// network, from a feed that has not lost its place in the change ring.
func TestCutOwnerOf(t *testing.T) {
	worker := Member{NodeID: "worker-a", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.0.0.7:7443"}
	dead := Member{NodeID: "worker-dead", Role: config.NodeRoleWorker, InternalURL: "https://10.0.0.8:7443"}
	gw2 := Member{NodeID: "gw-2", Role: config.NodeRoleIngress, Alive: true, InternalURL: "https://10.0.0.9:7443"}
	row := func(mut func(*Placement)) Placement {
		p := Placement{SandboxID: "sb-1", OwnerNodeID: "worker-a", OwnerAPIURL: "http://worker-a:21212", OwnerEpoch: 7, OwnerRef: "acct-a"}
		if mut != nil {
			mut(&p)
		}
		return p
	}
	rowsOf := func(p Placement) map[string]Placement { return map[string]Placement{p.SandboxID: p} }
	for _, tc := range []struct {
		name  string
		agent *Agent
		want  bool
	}{
		{name: "a sandbox the cell does not recreate", agent: cutGateway(t, true, rowsOf(row(nil)), worker, dead, gw2), want: true},
		{name: "recreate policy", agent: cutGateway(t, true, rowsOf(row(func(p *Placement) { p.FailoverRecreate = true })), worker)},
		{name: "reserved", agent: cutGateway(t, true, rowsOf(row(func(p *Placement) { p.State = PlacementStateReserved })), worker)},
		{name: "deleting", agent: cutGateway(t, true, rowsOf(row(func(p *Placement) { p.State = PlacementStateDeleting })), worker)},
		{name: "orphaned", agent: cutGateway(t, true, rowsOf(row(func(p *Placement) { p.OwnerState = PlacementOwnerStateOrphaned })), worker)},
		{name: "no owner", agent: cutGateway(t, true, rowsOf(row(func(p *Placement) { p.OwnerNodeID = "" })), worker)},
		{name: "owner not alive", agent: cutGateway(t, true, rowsOf(row(func(p *Placement) { p.OwnerNodeID = "worker-dead" })), dead)},
		{name: "owner is not a worker", agent: cutGateway(t, true, rowsOf(row(func(p *Placement) { p.OwnerNodeID = "gw-2" })), gw2)},
		{name: "owner not in this network's gossip", agent: cutGateway(t, true, rowsOf(row(nil)))},
		{name: "no row", agent: cutGateway(t, true, map[string]Placement{}, worker)},
		{name: "feed never loaded", agent: cutGateway(t, false, rowsOf(row(nil)), worker)},
		// P3-R3-1: after a Resnapshot answer the rows missed changes until
		// the walk reloads them (and the random wait before it).
		{name: "feed lost its place in the change ring", agent: func() *Agent {
			a := cutGateway(t, true, rowsOf(row(nil)), worker)
			a.feed.synced = false
			return a
		}()},
		{name: "no feed", agent: func() *Agent { a := cutGateway(t, true, nil, worker); a.feed = nil; return a }()},
		{name: "a worker (no link client)", agent: func() *Agent {
			a := cutGateway(t, true, rowsOf(row(nil)), worker)
			a.link = &agentLink{}
			return a
		}()},
		{name: "flat", agent: func() *Agent { a := cutGateway(t, true, rowsOf(row(nil)), worker); a.link = nil; return a }()},
		{name: "nil agent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, owner, ok := tc.agent.CutOwnerOf("sb-1")
			if ok != tc.want {
				t.Fatalf("CutOwnerOf ok = %v, want %v (owner %+v)", ok, tc.want, owner)
			}
			if !ok {
				return
			}
			want := OwnerInfo{NodeID: "worker-a", APIURL: "http://worker-a:21212", InternalURL: "https://10.0.0.7:7443", Epoch: 7}
			if owner != want || p.OwnerRef != "acct-a" {
				t.Fatalf("CutOwnerOf = %+v, %+v; want %+v and the row's tenant", p, owner, want)
			}
		})
	}
}
