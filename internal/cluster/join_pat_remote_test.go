package cluster

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestRemoteJoinAnswerNeverCarriesThePAT is the regression test for BYOC
// M1 review P2-W3. While the feature floor is below the cert-only gate
// (here: no Raft, so PATFreeJoin is false) a flat worker's answer still
// carries the operator PAT, as before; a remote node's never does, and it
// gets the hashes instead.
func TestRemoteJoinAnswerNeverCarriesThePAT(t *testing.T) {
	c := &Cluster{patToken: "operator-pat", cfg: config.Config{PATToken: "operator-pat"}}
	if c.PATFreeJoin() {
		t.Fatal("PATFreeJoin with no Raft")
	}
	var flat, remote JoinResponse
	c.addJoinPAT(&flat, false, false)
	c.addJoinPAT(&remote, false, true)
	if flat.PATToken != "operator-pat" {
		t.Fatalf("flat worker below the floor: PAT %q, want it (as before)", flat.PATToken)
	}
	if remote.PATToken != "" {
		t.Fatal("a remote answer carries the operator PAT")
	}
	if len(remote.PATSHA256) == 0 {
		t.Fatal("a remote answer lacks the PAT's hashes")
	}
	// The remote flag wins even for a server role (joinReach refuses a
	// remote server before this; the PAT stays out regardless).
	var server JoinResponse
	c.addJoinPAT(&server, true, true)
	if server.PATToken != "" {
		t.Fatal("a remote answer for a server role carries the PAT")
	}
}

// TestJoinWithTheLinkOnNeverCarriesThePAT is the regression test for BYOC
// M1 review N1: the joiner's remote flag is its own claim, so on a server
// with the link on a worker or gateway that joins without it gets no PAT
// either. A server join still gets the PAT, and with the link off nothing
// changes.
func TestJoinWithTheLinkOnNeverCarriesThePAT(t *testing.T) {
	linked := &Cluster{patToken: "operator-pat", cfg: config.Config{PATToken: "operator-pat"}, link: &orchestratorLink{}}
	for _, tc := range []struct {
		name           string
		c              *Cluster
		server, remote bool
		wantPAT        bool
	}{
		{"link on, flat worker", linked, false, false, false},
		{"link on, remote worker", linked, false, true, false},
		{"link on, server", linked, true, false, true},
		{"link off, flat worker below the floor", &Cluster{patToken: "operator-pat", cfg: config.Config{PATToken: "operator-pat"}}, false, false, true},
	} {
		var out JoinResponse
		tc.c.addJoinPAT(&out, tc.server, tc.remote)
		if got := out.PATToken != ""; got != tc.wantPAT {
			t.Errorf("%s: PAT in the answer = %v, want %v", tc.name, got, tc.wantPAT)
		}
	}
}

// TestControlOnlyCellRefusesAFlatJoin: an orchestrator-only cell (no
// sandbox routes) takes a worker or gateway only as a remote join, so no
// flat answer hands out this side's gossip key (BYOC M1 review N1).
func TestControlOnlyCellRefusesAFlatJoin(t *testing.T) {
	c := &Cluster{cfg: config.Config{ClusterNoSandboxRoutes: true}, link: &orchestratorLink{}}
	for _, role := range []string{JoinRoleWorker, JoinRoleIngress} {
		_, ok, err := c.joinReach(context.Background(), role, false, nil, netip.MustParseAddr("203.0.113.9"))
		if ok || !errors.Is(err, ErrJoinFlatOnControlOnly) {
			t.Fatalf("flat %s join = %v, %v", role, ok, err)
		}
		if _, ok, err := c.joinReach(context.Background(), role, true, nil, netip.MustParseAddr("203.0.113.9")); !ok || err != nil {
			t.Fatalf("remote %s join = %v, %v", role, ok, err)
		}
	}
	if _, _, err := c.joinReach(context.Background(), JoinRoleServer, false, nil, netip.MustParseAddr("203.0.113.9")); errors.Is(err, ErrJoinFlatOnControlOnly) {
		t.Fatal("a server join was refused as flat")
	}
	if JoinErrorStatus(ErrJoinFlatOnControlOnly) != http.StatusForbidden || JoinReason(ErrJoinFlatOnControlOnly) != "remote_only" {
		t.Fatalf("status %d, reason %q", JoinErrorStatus(ErrJoinFlatOnControlOnly), JoinReason(ErrJoinFlatOnControlOnly))
	}
	// An orchestrator node that still serves sandbox routes (the lab's
	// shared-ring opt-out) refuses a flat join too: the link listener alone
	// makes it one (Phase 4a review P1-1).
	c.cfg.ClusterNoSandboxRoutes = false
	if _, _, err := c.joinReach(context.Background(), JoinRoleWorker, false, nil, netip.MustParseAddr("203.0.113.9")); !errors.Is(err, ErrJoinFlatOnControlOnly) {
		t.Fatalf("a flat join on a link node that serves sandbox routes = %v", err)
	}
	c.link = nil
	c.cfg.ClusterLinkListenAddr = "127.0.0.1:7443"
	if _, _, err := c.joinReach(context.Background(), JoinRoleIngress, false, nil, netip.MustParseAddr("203.0.113.9")); !errors.Is(err, ErrJoinFlatOnControlOnly) {
		t.Fatalf("a flat join on a node with a link listener = %v", err)
	}
	// A normal cell (no link, routes on) still takes a flat join (dial-back
	// as before).
	c.cfg.ClusterLinkListenAddr = ""
	if _, _, err := c.joinReach(context.Background(), JoinRoleWorker, false, nil, netip.MustParseAddr("203.0.113.9")); errors.Is(err, ErrJoinFlatOnControlOnly) {
		t.Fatal("a flat join refused on a normal cell")
	}
}

// TestLinkMembersCountTowardTheFeatureFloor pins a decision (BYOC M1
// review P2-W3): a member a gateway reports counts toward the feature
// floor like a gossip member. It is a real node the orchestrator calls
// (through a relay), so an old one must hold features back. What a
// reported member can no longer do is put the PAT in a remote answer
// (TestRemoteJoinAnswerNeverCarriesThePAT).
func TestLinkMembersCountTowardTheFeatureFloor(t *testing.T) {
	g := &gossipNode{memberIndex: newGossipMemberIndex()}
	g.memberIndex.upsert(Member{NodeID: "orch-1", Role: config.NodeRoleServer, InternalURL: "https://10.0.0.1:7002",
		Alive: true, FSMOpsVersion: fsmOpsVersion})
	g.upsertLinkMember(Member{NodeID: "w-1", Role: config.NodeRoleWorker, InternalURL: linkInternalURL("w-1"),
		Alive: true, FSMOpsVersion: fsmOpsVersion})
	if !g.liveMembersAtLeast(peerCertAuthFSMOpsVersion) {
		t.Fatal("current members below the floor")
	}
	g.upsertLinkMember(Member{NodeID: "w-old", Role: config.NodeRoleWorker, InternalURL: linkInternalURL("w-old"), Alive: true})
	if g.liveMembersAtLeast(peerCertAuthFSMOpsVersion) {
		t.Fatal("a reported member with no op version did not lower the floor")
	}
}
