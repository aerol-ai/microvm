package cluster

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/version"
)

// TestJoinWritesItsActionLogEvent: on a remote cell, a join that admits a
// node writes one in-apply event, under a call of its own that names the
// credential (Phase 4g A2b). A join that changes nothing writes none: a
// replay, a refused token, a refused role. The join port runs no API
// edge, so there is no intent and no outcome event either.
func TestJoinWritesItsActionLogEvent(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	src := netip.MustParseAddr("203.0.113.9")
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		externalCA bool
		// join admits nodeID (and answers the actor its event must name),
		// and again sends the same join once more.
		join             func(t *testing.T, c *Cluster, nodeID string) (actor string, again func() error)
		route, actorKind string
		// refused sends joins that must fail and write nothing.
		refused func(t *testing.T, c *Cluster) []error
	}{
		{
			name: "join token", route: "POST " + JoinPath, actorKind: ActionLogActorJoinToken,
			join: func(t *testing.T, c *Cluster, nodeID string) (string, func() error) {
				tok, err := c.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleWorker, Reusable: true})
				if err != nil {
					t.Fatal(err)
				}
				_, csr := newCSR(t, nodeID)
				req := JoinRequest{Token: tok.Token, NodeID: nodeID, CSR: csr, Version: version.Version, FSMOpsVersion: fsmOpsVersion, Remote: true}
				if out, err := c.Join(ctx, req, src); err != nil || out.Replay {
					t.Fatalf("join = %+v, %v", out, err)
				}
				return tok.ID, func() error { _, err := c.Join(ctx, req, src); return err }
			},
			refused: func(t *testing.T, c *Cluster) []error {
				tok, err := c.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleWorker})
				if err != nil {
					t.Fatal(err)
				}
				_, csr := newCSR(t, "w-refused")
				id, _, _ := strings.Cut(tok.Token, ".")
				_, badSecret := c.Join(ctx, JoinRequest{Token: id + ".wrongsecretwrongsecretwrongsecr", NodeID: "w-refused", CSR: csr,
					Version: version.Version, FSMOpsVersion: fsmOpsVersion, Remote: true}, src)
				_, badRole := c.Join(ctx, JoinRequest{Token: tok.Token, NodeID: "w-refused", Role: JoinRoleIngress, CSR: csr,
					Version: version.Version, FSMOpsVersion: fsmOpsVersion, Remote: true}, src)
				return []error{badSecret, badRole}
			},
		},
		{
			name: "certificate", externalCA: true, route: "POST " + JoinByCertPath, actorKind: ActionLogActorNodeCertificate,
			join: func(t *testing.T, c *Cluster, nodeID string) (string, func() error) {
				leaf, _ := externalCALeaf(t, nodeID, JoinRoleIngress)
				req := JoinByCertRequest{Version: version.Version, FSMOpsVersion: fsmOpsVersion, Remote: true}
				if out, err := c.JoinByCert(ctx, leaf, req, src); err != nil || out.Replay {
					t.Fatalf("join = %+v, %v", out, err)
				}
				return nodeID + " (certificate " + leaf.SerialNumber.Text(16) + ")", func() error { _, err := c.JoinByCert(ctx, leaf, req, src); return err }
			},
			refused: func(t *testing.T, c *Cluster) []error {
				// A server may not join a remote cell by its link.
				srv, _ := externalCALeaf(t, "srv-remote", JoinRoleServer)
				_, err := c.JoinByCert(ctx, srv, JoinByCertRequest{Version: version.Version, FSMOpsVersion: fsmOpsVersion, Remote: true}, src)
				return []error{err}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leader, cleanup := newJoinTestCluster(t, "orch-al", true, nil, joinClusterOpts{
				caDir: writeSharedCAStore(t),
				mutate: func(c *config.Config) {
					c.ClusterExternalCA = tc.externalCA
					c.ClusterLinkListenAddr = "127.0.0.1:0"
					c.ClusterGossipSecretKey = testGossipKey
				},
			})
			defer cleanup()
			waitForLeader(t, leader, 10*time.Second)
			writeTestKeyRing(t, leader)
			writeActiveVersionForTest(t, leader) // no event below the gate (#2182)
			if err := leader.actionLogOn(); err != nil {
				t.Fatalf("a remote cell's leader writes no action log: %v", err)
			}
			events := func(after uint64) []ActionLogEvent {
				var out []ActionLogEvent
				for _, e := range leader.ActionLogSince(after, 0).Events {
					if e.Action != ActionLogStarted {
						out = append(out, e)
					}
				}
				return out
			}
			before := leader.ActionLogSince(0, 0).Last
			var calls []string
			for _, node := range []string{"n-1", "n-2"} {
				last := leader.ActionLogSince(0, 0).Last
				actor, again := tc.join(t, leader, node)
				got := events(last)
				if len(got) != 1 {
					t.Fatalf("join of %s wrote %d events, want 1: %+v", node, len(got), got)
				}
				e := got[0]
				if e.Phase != ActionLogPhaseInApply || e.Route != tc.route || e.Action != tc.route || e.Actor != actor ||
					e.ActorKind != tc.actorKind || e.Target != node || !strings.HasPrefix(e.CallID, "call_") {
					t.Fatalf("join of %s wrote %+v", node, e)
				}
				calls = append(calls, e.CallID)

				// The same join again: a replay, the same answer, no event.
				last = leader.ActionLogSince(0, 0).Last
				if err := again(); err != nil {
					t.Fatalf("replay of %s: %v", node, err)
				}
				if got := events(last); len(got) != 0 {
					t.Fatalf("a replay of %s wrote %+v", node, got)
				}
			}
			if calls[0] == calls[1] {
				t.Fatalf("two joins share call %s", calls[0])
			}
			last := leader.ActionLogSince(0, 0).Last
			for i, err := range tc.refused(t, leader) {
				if err == nil {
					t.Fatalf("refused join %d was taken", i)
				}
			}
			if got := events(last); len(got) != 0 {
				t.Fatalf("refused joins wrote %+v", got)
			}
			if got := events(before); len(got) != 2 {
				t.Fatalf("the log holds %d join events, want 2", len(got))
			}
		})
	}
}
