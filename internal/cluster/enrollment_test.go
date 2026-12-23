package cluster

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// A request is marked as one that came over the link only by the link's
// call streams: nothing a caller sends can set the mark.
func TestArrivedOverLinkMark(t *testing.T) {
	plain := httptest.NewRequest(http.MethodPost, "/v1/cluster/join-tokens", nil)
	if ArrivedOverLink(plain) || ArrivedOverLink(nil) {
		t.Fatal("a plain request is not a link call")
	}
	tcp := plain.WithContext(context.WithValue(plain.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7002}))
	tcp.Header.Set("X-Cluster-Link", "1")
	if ArrivedOverLink(tcp) {
		t.Fatal("a TCP connection's request, whatever its headers, is not a link call")
	}
	marked := tcp.WithContext(ContextArrivedOverLink(tcp.Context()))
	if !ArrivedOverLink(marked) {
		t.Fatal("a request marked like a link call stream's is a link call")
	}
	// The mark keeps the connection's address for logs.
	if a := marked.Context().Value(http.LocalAddrContextKey).(net.Addr); a.String() != "127.0.0.1:7002" || a.Network() != "tcp" {
		t.Fatalf("marked address = %s %s", a.Network(), a.String())
	}
	bare := ContextArrivedOverLink(context.Background())
	if a := bare.Value(http.LocalAddrContextKey).(net.Addr); a.String() != "link" || a.Network() != "link" {
		t.Fatalf("mark with no address = %s %s", a.Network(), a.String())
	}
}

// End to end: a call a worker makes through its gateway's entry and the
// link reaches the orchestrator's handler marked; the same worker calling
// the internal listener over TCP does not.
func TestArrivedOverLinkOnlyOnLinkCallStreams(t *testing.T) {
	rig := newLinkCellRig(t)
	seen := make(chan bool, 4)
	rig.is.SetExtraHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- ArrivedOverLink(r)
		w.WriteHeader(http.StatusNoContent)
	}))
	call := func(client *http.Client, url string) bool {
		t.Helper()
		resp, err := client.Post(url, "application/json", strings.NewReader(`{"role":"server"}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s = %d", url, resp.StatusCode)
		}
		select {
		case got := <-seen:
			return got
		case <-time.After(10 * time.Second):
			t.Fatal("the handler never ran")
		}
		return false
	}
	overLink, _ := rig.workerClient("w-1")
	if !call(overLink, "https://unused.invalid:7002/v1/cluster/join-tokens") {
		t.Fatal("a call over the link is not marked")
	}
	direct := ClientForPeer(&http.Client{Timeout: 10 * time.Second, Transport: newInternalTransport(rig.tls["w-1"].clientConfig())}, "orch-1")
	if call(direct, "https://"+rig.is.Addr()+"/v1/cluster/join-tokens") {
		t.Fatal("a call over TCP is marked as a link call")
	}
}

func TestRoleNamesServer(t *testing.T) {
	for role, want := range map[string]bool{
		"server": true, "mixed": true, " Server ": true, "worker,server": true, "ingress, MIXED": true,
		"": false, "worker": false, "ingress": false, "worker,ingress": false, "servers": false,
	} {
		if got := roleNamesServer(role); got != want {
			t.Errorf("roleNamesServer(%q) = %v, want %v", role, got, want)
		}
	}
}

// NodeMayBeServer is what the enrollment credential's own-node routes ask:
// it says yes for this node, every Raft server, a node admitted as a
// server and a member whose role names one, and for anything it cannot
// tell; no only for a node known as a worker or gateway, or not known.
func TestNodeMayBeServer(t *testing.T) {
	var nilCluster *Cluster
	if !nilCluster.NodeMayBeServer("w-1") {
		t.Fatal("a cluster with no Raft view cannot tell: yes")
	}
	leader, cleanup := newJoinTestCluster(t, "enr-srv-1", true, nil, joinClusterOpts{caDir: writeSharedCAStore(t)})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	ctx := context.Background()
	if _, err := leader.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdopt, Adopt: &JoinAdoptCommand{Nodes: []AdmittedNode{
		{NodeID: "enr-wkr-1", Role: JoinRoleWorker, KeyHash: testKey("enr-wkr-1")},
		{NodeID: "enr-gw-1", Role: JoinRoleIngress, KeyHash: testKey("enr-gw-1")},
		{NodeID: "enr-srv-2", Role: JoinRoleServer, KeyHash: testKey("enr-srv-2")},
	}}}); err != nil {
		t.Fatal(err)
	}
	if err := leader.raft.raft.AddNonvoter("enr-srv-3", "127.0.0.1:1", 0, 0).Error(); err != nil {
		t.Fatal(err)
	}
	stopGossipRefresh(t, leader)
	index := leader.gossip.currentMemberIndex()
	index.upsert(Member{NodeID: "enr-gossip-wkr", Role: config.NodeRoleWorker, Alive: true})
	index.upsert(Member{NodeID: "enr-gossip-mixed", Role: config.NodeRoleMixed, Alive: true})
	index.upsert(Member{NodeID: "enr-gossip-old", Alive: true})
	// A worker admitted as one but gossiping server is still refused.
	index.upsert(Member{NodeID: "enr-wkr-1", Role: config.NodeRoleServer, Alive: true})

	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"", true},
		{"  ", true},
		{"enr-srv-1", true},        // this node
		{" enr-srv-1 ", true},      // this node, padded
		{"enr-srv-2", true},        // admitted as a server, not in Raft yet
		{"enr-srv-3", true},        // in Raft with no admitted record
		{"enr-gossip-mixed", true}, // gossips mixed
		{"enr-wkr-1", true},        // admitted worker that gossips server
		{"enr-gw-1", false},        // admitted gateway
		{"enr-gossip-wkr", false},  // gossips worker
		{"enr-gossip-old", false},  // gossips no role (an older build): not a Raft server
		{"enr-unknown", false},     // unknown: the route answers 404 as for anyone
	} {
		if got := leader.NodeMayBeServer(tc.id); got != tc.want {
			t.Errorf("NodeMayBeServer(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
	var _ ServerNodeChecker = leader
	if _, ok := any(&Agent{}).(ServerNodeChecker); ok {
		t.Fatal("an Agent cannot tell a server: it must not offer the check")
	}
	if _, ok := any(NewNoop("n1", "", "")).(ServerNodeChecker); ok {
		t.Fatal("Noop has no servers to check")
	}
}

// The leader writes an enrollment token only when every Raft server's
// build accepts the role: an older apply refuses it (TokenRecord.Validate),
// so the replicas would part ways. A revoke and a token of another role are
// not held back by it.
func TestEnrollmentTokenWriteGate(t *testing.T) {
	c, cleanup := newTestCluster(t, "enr-gate-a", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	enroll := newTokenRecord(t, "cell-1-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment)
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: enroll}); err != nil {
		t.Fatalf("one server on this build: %v", err)
	}
	if got, found, _ := c.LookupToken(enroll.ID); !found || got.Role != controlplane.RoleEnrollment || !got.Access().Enrollment() {
		t.Fatalf("stored enrollment token = %+v %v", got, found)
	}
	if err := c.raft.raft.AddNonvoter("enr-gate-b", "127.0.0.1:1", 0, 0).Error(); err != nil {
		t.Fatal(err)
	}
	stopGossipRefresh(t, c)
	index := c.gossip.currentMemberIndex()
	index.upsert(Member{NodeID: "enr-gate-b", Alive: true, FSMOpsVersion: enrollmentTokenFSMOpsVersion - 1})
	second := newTokenRecord(t, "cell-2-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment)
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: second}); !errors.Is(err, ErrClusterVersion) || !strings.Contains(err.Error(), "enrollment tokens need") {
		t.Fatalf("an enrollment token with a server on the previous build: %v", err)
	}
	runner := newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: runner}); err != nil {
		t.Fatalf("a runner token is not held back: %v", err)
	}
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Delete: true, ID: enroll.ID}); err != nil {
		t.Fatalf("revoking an enrollment token is not held back: %v", err)
	}
	index.upsert(Member{NodeID: "enr-gate-b", Alive: true, FSMOpsVersion: fsmOpsVersion})
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: second}); err != nil {
		t.Fatalf("every server upgraded: %v", err)
	}
}
