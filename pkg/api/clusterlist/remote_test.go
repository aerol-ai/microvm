package clusterlist

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
)

// remoteListCluster is a remote-mode agent as the list sweep sees it: the
// cell's placement page and members list (stubListCluster), the node's own
// gossip (workers), and its own peer dial, which refuses any node that is
// not one of those workers (cluster.Agent.PeerDialMember).
type remoteListCluster struct {
	*stubListCluster
	remote  bool
	workers map[string]cluster.Member
	dialed  []string
	refused []string
}

func (c *remoteListCluster) OrchestratorRemote() bool { return c.remote }
func (c *remoteListCluster) DataPlaneWorker(id string) (cluster.Member, bool) {
	m, ok := c.workers[id]
	return m, ok
}
func (c *remoteListCluster) DataPlaneWorkers() []cluster.Member {
	var out []cluster.Member
	for _, m := range c.workers {
		out = append(out, m)
	}
	return out
}
func (c *remoteListCluster) PeerDialMember(m cluster.Member) (*http.Client, string, error) {
	own, ok := c.workers[m.NodeID]
	if c.remote && !ok {
		c.refused = append(c.refused, m.NodeID)
		return nil, "", errors.New("not a worker in this network")
	}
	if c.remote {
		m = own
	}
	c.dialed = append(c.dialed, m.NodeID)
	return http.DefaultClient, m.InternalURL, nil
}

// Route-wall review round 2 P0-A: a remote-mode gateway's list sweep (GET
// /v1/sandboxes, snapshot pages, runloop devboxes, the facade lists)
// takes its owners from its own gossip. The cell's placement page says
// which node owns a row; the cell cannot make a node of its own, or a
// node it lists with role "", an owner, and its members list is never
// read.
func TestSelectPeersForPageInRemoteMode(t *testing.T) {
	worker := cluster.Member{NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.0.0.7:7002"}
	cellSays := map[string]cluster.Member{
		// What the cell's view says of each node: itself as an owner with
		// no role (CanOwnSandboxRole lets "" pass), and the worker at a
		// host of its choosing.
		"orch-1": {NodeID: "orch-1", Role: "", Alive: true, InternalURL: "https://orch-1.link.invalid"},
		"w-1":    {NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://203.0.113.66:7002"},
	}
	for _, remote := range []bool{true, false} {
		c := &remoteListCluster{
			stubListCluster: &stubListCluster{
				Noop:          cluster.NewNoop("gw-1", "http://gw-1", ""),
				authoritative: true,
				placements: []cluster.Placement{
					{SandboxID: "sb-cell", OwnerNodeID: "orch-1"},
					{SandboxID: "sb-w", OwnerNodeID: "w-1"},
				},
				byID: cellSays,
			},
			remote:  remote,
			workers: map[string]cluster.Member{"w-1": worker},
		}
		peers, _, _, ready, missing := SelectPeersForPage(c, "", "", 10)
		if !ready {
			t.Fatalf("remote %v: page not ready", remote)
		}
		if remote {
			if len(peers) != 1 || peers[0].InternalURL != worker.InternalURL || !slices.Equal(missing, []string{"orch-1"}) {
				t.Fatalf("remote: peers %+v, missing %v; want only w-1 as gossip has it", peers, missing)
			}
		} else if len(peers) != 2 {
			// Remote mode off: the members the cluster names, as before.
			t.Fatalf("flat: peers %+v, want both owners", peers)
		}

		// The placement index not ready: the fallback fans out to the
		// node's own workers in remote mode, never to the cell's list.
		c.authoritative = false
		c.placements = nil
		c.members = []cluster.Member{cellSays["orch-1"], cellSays["w-1"]}
		peers, _, _, _, _ = SelectPeersForPage(c, "", "", 10)
		if remote {
			if len(peers) != 1 || peers[0].InternalURL != worker.InternalURL {
				t.Fatalf("remote fallback: peers %+v, want only w-1 as gossip has it", peers)
			}
		} else if len(peers) != 2 {
			t.Fatalf("flat fallback: peers %+v", peers)
		}
	}
}

// Merge dials through the node's own peer dial (Transport.Dial), so a
// remote-mode agent's rule holds for any member a caller passes in: the
// probe handed Merge the cell's own node with role "" and a worker at a
// host the cell picked.
func TestMergeDialsThroughTheNodesOwnDial(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("[]"))
	}))
	t.Cleanup(srv.Close)
	c := &remoteListCluster{
		stubListCluster: &stubListCluster{Noop: cluster.NewNoop("gw-1", "http://gw-1", "")},
		remote:          true,
		workers:         map[string]cluster.Member{"w-1": {NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: srv.URL}},
	}
	tr := TransportFromCluster(c)
	if tr.Dial == nil {
		t.Fatal("TransportFromCluster did not take the node's own dial")
	}
	res := Merge(context.Background(), []cluster.Member{
		{NodeID: "orch-1", Role: "", Alive: true, InternalURL: "https://orch-1.link.invalid"},
		{NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://203.0.113.66:7002"},
	}, Options{AuthHeader: "Bearer avm_user", Path: "/v1/sandboxes", Transport: tr, SelfNodeID: "gw-1"})
	if !slices.Equal(c.refused, []string{"orch-1"}) || !slices.Equal(c.dialed, []string{"w-1"}) || hits.Load() != 1 {
		t.Fatalf("refused %v, dialed %v, %d calls; want orch-1 refused and w-1 asked at its own address", c.refused, c.dialed, hits.Load())
	}
	if !slices.Contains(res.Coverage.Missing, "orch-1") {
		t.Fatalf("coverage %+v does not report the refused owner missing", res.Coverage)
	}
	// A Transport built by hand, with no Dial, dials as before.
	if _, base, err := dialPeer(cluster.Member{NodeID: "n", InternalURL: "https://n.internal"}, Transport{InternalClient: http.DefaultClient}); err != nil || base != "https://n.internal" {
		t.Fatalf("dial without Dial = %q, %v", base, err)
	}
	// No InternalClient fails closed before any dial.
	if _, _, err := dialPeer(cluster.Member{NodeID: "w-1"}, Transport{Dial: c.PeerDialMember}); err == nil {
		t.Fatal("dial without an InternalClient: want an error")
	}
}
