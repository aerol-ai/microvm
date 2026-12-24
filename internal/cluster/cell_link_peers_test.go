package cluster

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/hashicorp/memberlist"
)

// The gossiped link state (plans/managed-sandbox-plane.md Phase 3 item 4,
// PR B): a remote gateway says "cl" while it holds its cell link, and a
// gateway whose own link has been down past the grace while a peer says
// "cl" is alone in the cut (CellLink.LostAlone), so it leaves the load
// balancer.

// fakeGatewayLink is a gateway's link with one session to "orch-1",
// which knows the leader. up and down add and take away the session.
type fakeGatewayLink struct {
	t    *testing.T
	l    *agentLink
	mu   sync.Mutex
	sess *linkSession
}

func newFakeGatewayLink(t *testing.T) *fakeGatewayLink {
	infos := newLinkInfoBook()
	infos.put(LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, time.Now())
	f := &fakeGatewayLink{t: t, l: &agentLink{client: &LinkClient{reg: newLinkRegistry(), infos: infos}}}
	f.up()
	return f
}

func (f *fakeGatewayLink) up() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sess == nil {
		f.sess = linkPipeSession(f.t, "orch-1", 0)
		f.l.client.reg.put(f.sess)
	}
}

func (f *fakeGatewayLink) down() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sess != nil {
		f.l.client.reg.drop(f.sess)
		f.sess = nil
	}
}

func TestCellLinkDownSince(t *testing.T) {
	var d cellLinkDown
	t0 := time.Unix(1000, 0)
	steps := []struct {
		up   bool
		at   time.Time
		want time.Time
	}{
		{up: true, at: t0},
		{up: false, at: t0.Add(time.Second), want: t0.Add(time.Second)},
		// Still down: the first time it was seen down stays.
		{up: false, at: t0.Add(5 * time.Second), want: t0.Add(time.Second)},
		{up: true, at: t0.Add(6 * time.Second)},
		{up: false, at: t0.Add(9 * time.Second), want: t0.Add(9 * time.Second)},
	}
	for i, s := range steps {
		if got := d.note(s.up, s.at); !got.Equal(s.want) {
			t.Fatalf("step %d: note(%v) = %v, want %v", i, s.up, got, s.want)
		}
	}
}

// P3-R3-4: the lone-gateway floor covers how long a peer can still say
// "cl" in a full cut: yamux's session death, one refresh, a gossip round
// (counted as one second). A change to any of those must move the floor.
func TestCellLinkLoneGraceMinCoversAFullCut(t *testing.T) {
	if need := linkKeepAliveInterval + linkWriteTimeout + cellLinkEvery + time.Second; CellLinkLoneGraceMin < need {
		t.Fatalf("CellLinkLoneGraceMin = %s, want at least %s", CellLinkLoneGraceMin, need)
	}
}

func TestCellLinkLostAlone(t *testing.T) {
	now := time.Unix(5000, 0)
	grace := 10 * time.Second
	for _, tc := range []struct {
		name string
		link CellLink
		want bool
	}{
		{name: "linked", link: CellLink{Up: true, LinkedPeers: 2, DownSince: now.Add(-time.Hour)}},
		{name: "no linked peer: every gateway lost it", link: CellLink{DownSince: now.Add(-time.Hour)}},
		{name: "no down time noted", link: CellLink{LinkedPeers: 1}},
		{name: "inside the grace", link: CellLink{LinkedPeers: 1, DownSince: now.Add(-9 * time.Second)}},
		{name: "at the grace", link: CellLink{LinkedPeers: 1, DownSince: now.Add(-grace)}},
		{name: "past the grace", link: CellLink{LinkedPeers: 1, DownSince: now.Add(-11 * time.Second)}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.link.LostAlone(grace, now); got != tc.want {
				t.Fatalf("LostAlone = %v, want %v", got, tc.want)
			}
		})
	}
}

// "cl" rides the gossip record like "rs": set and cleared on a change,
// decoded into Member.CellLinked, kept by the first cut-down copies, and
// absent from a record an older build sends.
func TestGossipMetaCarriesCellLinked(t *testing.T) {
	d := newGossipDelegate("gw-1", "", "http://gw-1", "", "", "https://gw-1:9443", config.NodeRoleIngress, "", nil)
	before := string(d.NodeMeta(512))
	if strings.Contains(before, `"cl"`) {
		t.Fatal("a new gateway's meta carries cl")
	}
	g := &gossipNode{delegate: d}
	for i := 0; i < 2; i++ { // the second call changes nothing
		if err := g.setCellLinked(true); err != nil {
			t.Fatal(err)
		}
	}
	var meta nodeMeta
	if err := json.Unmarshal(d.NodeMeta(512), &meta); err != nil || !meta.CellLinked {
		t.Fatalf("meta while linked = %+v %v", meta, err)
	}
	if m := memberFromMemberlistNode(&memberlist.Node{Name: "gw-1", Meta: d.NodeMeta(512), State: memberlist.StateAlive}); !m.CellLinked {
		t.Fatal("the decoded member lost CellLinked")
	}
	if !g.selfMember().CellLinked {
		t.Fatal("selfMember lost CellLinked")
	}

	// Near the 512-byte cap the first cut-down copy keeps cl.
	d.mu.Lock()
	d.publicHost = strings.Repeat("p", 300)
	d.mu.Unlock()
	d.refreshMeta()
	enc := d.NodeMeta(320)
	meta = nodeMeta{}
	if err := json.Unmarshal(enc, &meta); err != nil || !meta.CellLinked {
		t.Fatalf("first cut-down copy = %s %v", enc, err)
	}
	d.mu.Lock()
	d.publicHost = ""
	d.mu.Unlock()

	if err := g.setCellLinked(false); err != nil {
		t.Fatal(err)
	}
	if got := string(d.NodeMeta(512)); got != before {
		t.Fatalf("meta after the link went down = %s, want the record before: %s", got, before)
	}

	// An older build's record has no cl: never a linked peer.
	old := []byte(`{"node_id":"gw-old","api_url":"http://gw-old","role":"ingress","fv":23,"bv":"v0.7.12"}`)
	if m := memberFromMemberlistNode(&memberlist.Node{Name: "gw-old", Meta: old, State: memberlist.StateAlive}); m.CellLinked {
		t.Fatal("an older build's record decoded as linked")
	}

	var nilNode *gossipNode
	if err := nilNode.setCellLinked(true); err != nil {
		t.Fatal(err)
	}
	if n := nilNode.linkedPeers("gw-1"); n != 0 {
		t.Fatalf("nil gossip counted %d linked peers", n)
	}
}

// linkedPeers counts live peers that say cl, never self, a dead peer, an
// older build or a flat node; from the index, or from the node table when
// there is no index.
func TestLinkedPeersCountsLiveLinkedGateways(t *testing.T) {
	metaOf := func(id string, linked bool) []byte {
		b, err := json.Marshal(nodeMeta{NodeID: id, Role: config.NodeRoleIngress, CellLinked: linked})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	nodes := []*memberlist.Node{
		{Name: "gw-b", Meta: metaOf("gw-b", true), State: memberlist.StateAlive},
		{Name: "gw-c", Meta: metaOf("gw-c", true), State: memberlist.StateAlive},
		{Name: "gw-dead", Meta: metaOf("gw-dead", true), State: memberlist.StateDead},
		{Name: "gw-old", Meta: []byte(`{"node_id":"gw-old","role":"ingress"}`), State: memberlist.StateAlive},
		{Name: "gw-flat", Meta: metaOf("gw-flat", false), State: memberlist.StateAlive},
	}
	self := newGossipDelegate("gw-a", "", "", "", "", "", config.NodeRoleIngress, "", nil)
	self.cellLinked = true // self never counts, linked or not
	self.refreshMeta()

	index := newGossipMemberIndex()
	table := newGossipNodeTable()
	table.put(&memberlist.Node{Name: "gw-a", Meta: self.NodeMeta(512), State: memberlist.StateAlive})
	var ms []Member
	for _, n := range nodes {
		table.put(n)
		ms = append(ms, memberFromMemberlistNode(n))
	}
	ms = append(ms, memberFromMemberlistNode(&memberlist.Node{Name: "gw-a", Meta: self.NodeMeta(512), State: memberlist.StateAlive}))
	index.upsertAll(ms)

	withIndex := &gossipNode{delegate: self, nodes: table, memberIndex: index}
	scan := &gossipNode{delegate: self, nodes: table}
	for name, g := range map[string]*gossipNode{"index": withIndex, "node table": scan} {
		if n := g.linkedPeers("gw-a"); n != 2 {
			t.Fatalf("%s: linkedPeers = %d, want 2 (gw-b, gw-c)", name, n)
		}
	}
	if n := index.count(func(Member) bool { return true }); n != len(nodes)+1 {
		t.Fatalf("index count = %d, want %d", n, len(nodes)+1)
	}
	var nilIndex *gossipMemberIndex
	if n := nilIndex.count(func(Member) bool { return true }); n != 0 {
		t.Fatalf("nil index count = %d", n)
	}
}

// A remote worker reaches the cell through gateways and never says cl,
// even while its link is up: counted as a linked peer, it would take a
// gateway out when every gateway lost the link.
func TestWorkerNeverGossipsCellLinked(t *testing.T) {
	old := cellLinkEvery
	cellLinkEvery = 5 * time.Millisecond
	a := remoteCallAgent(nil, "orch-1")
	a.cfg.CellID = 91
	a.cfg.ReadyLeaderGrace = time.Hour
	a.contact.record(time.Now())
	d := newGossipDelegate("w-self", "", "", "", "", "", config.NodeRoleWorker, "", nil)
	a.gossip = &gossipNode{delegate: d, memberIndex: newGossipMemberIndex()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.watchCellLink(ctx, a.link)
	}()
	defer func() { cancel(); <-done; cellLinkEvery = old }()
	waitForFeed(t, "the worker's gauge to read up", func() bool {
		v := cellLinkUp.Get("91")
		return v != nil && v.String() == "1"
	})
	// A few more ticks, then the record must still have no cl.
	time.Sleep(4 * cellLinkEvery)
	if meta := string(d.NodeMeta(512)); strings.Contains(meta, `"cl"`) {
		t.Fatalf("a worker gossips cl: %s", meta)
	}
}

// Three gateways on real gossip: gw-a and gw-b run the link watcher;
// gw-old is linked too but on an older build, so it never says cl. The
// test runs the four cases the rule must get right: one gateway losing
// its link alone (it is alone after the grace), both losing it at once
// (neither is ever alone), an older build (never a linked peer) and a
// flat node (no cl, no link state).
func TestGatewayLinkStateOverGossip(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real memberlist sockets")
	}
	old := cellLinkEvery
	cellLinkEvery = 20 * time.Millisecond
	// The grace stands in for SB_READY_LEADER_GRACE (10 s): longer than
	// one watcher tick plus a gossip round (200 ms on LAN), as 10 s is
	// longer than the 2 s tick plus a round.
	const grace = 1500 * time.Millisecond

	gwA, cleanupA := newTestAgentWithRole(t, "gw-a", config.NodeRoleIngress, nil)
	defer cleanupA()
	seed := []string{gwA.gossip.ml.LocalNode().Address()}
	gwB, cleanupB := newTestAgentWithRole(t, "gw-b", config.NodeRoleIngress, seed)
	defer cleanupB()
	gwOld, cleanupOld := newTestAgentWithRole(t, "gw-old", config.NodeRoleIngress, seed)
	defer cleanupOld()

	linkA, linkB := newFakeGatewayLink(t), newFakeGatewayLink(t)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, w := range []struct {
		a *Agent
		l *agentLink
	}{{gwA, linkA.l}, {gwB, linkB.l}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.a.watchCellLink(ctx, w.l)
		}()
	}
	defer func() {
		cancel()
		wg.Wait()
		cellLinkEvery = old
	}()

	// Flat: gw-old runs no watcher, so nothing in its record changes and
	// its flat CellLink reports no link at all.
	if _, ok := gwOld.CellLink(); ok {
		t.Fatal("a flat agent reported a cell link")
	}
	waitFor(t, 10*time.Second, "gw-a and gw-b to see each other linked", func() bool {
		return gwA.gossip.linkedPeers("gw-a") == 1 && gwB.gossip.linkedPeers("gw-b") == 1
	})
	// A linked gateway does not count its peers: only a down one reads it.
	if st := gwA.cellLinkOf(linkA.l); !st.Up || st.LinkedPeers != 0 {
		t.Fatalf("gw-a, linked, with gw-b linked: %+v, want up and no count", st)
	}
	if m, ok := gwA.gossip.lookupMember("gw-old"); !ok || !m.Alive || m.CellLinked {
		t.Fatalf("gw-a sees gw-old as %+v (found %v), want alive and not linked", m, ok)
	}

	// One gateway loses its link alone: alone only once the grace ends.
	linkA.down()
	downAt := time.Now()
	st := gwA.cellLinkOf(linkA.l)
	if st.Up || st.LinkedPeers != 1 || st.LostAlone(grace, time.Now()) {
		t.Fatalf("gw-a right after its link went down: %+v, alone %v", st, st.LostAlone(grace, time.Now()))
	}
	waitFor(t, 3*grace, "gw-a to be alone", func() bool {
		return gwA.cellLinkOf(linkA.l).LostAlone(grace, time.Now())
	})
	if waited := time.Since(downAt); waited < grace {
		t.Fatalf("gw-a was alone after %s, inside the %s grace", waited, grace)
	}
	if st := gwB.cellLinkOf(linkB.l); !st.Up || st.LostAlone(grace, time.Now()) {
		t.Fatalf("gw-b, still linked: %+v", st)
	}

	// The link comes back: not alone at once, and linked again in gossip.
	linkA.up()
	if st := gwA.cellLinkOf(linkA.l); !st.Up || st.LostAlone(grace, time.Now()) {
		t.Fatalf("gw-a with its link back: %+v", st)
	}
	waitFor(t, 10*time.Second, "gw-b to see gw-a linked again", func() bool {
		return gwB.gossip.linkedPeers("gw-b") == 1
	})

	// Both lose the link at once. gw-old still holds its link but says
	// nothing, so it never counts: neither gateway is ever alone.
	linkA.down()
	linkB.down()
	end := time.Now().Add(2 * grace)
	for time.Now().Before(end) {
		for _, g := range []struct {
			a *Agent
			l *agentLink
		}{{gwA, linkA.l}, {gwB, linkB.l}} {
			if st := g.a.cellLinkOf(g.l); st.LostAlone(grace, time.Now()) {
				t.Fatalf("%s is alone while every gateway lost the link: %+v", g.a.nodeID, st)
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, g := range []struct {
		a *Agent
		l *agentLink
	}{{gwA, linkA.l}, {gwB, linkB.l}} {
		if st := g.a.cellLinkOf(g.l); st.Up || st.LinkedPeers != 0 {
			t.Fatalf("%s after both links went down: %+v, want down with no linked peer", g.a.nodeID, st)
		}
	}
	if strings.Contains(string(gwOld.gossip.delegate.NodeMeta(512)), `"cl"`) {
		t.Fatal("gw-old, which runs no watcher, gossips cl")
	}
}
