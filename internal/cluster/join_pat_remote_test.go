package cluster

import (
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
