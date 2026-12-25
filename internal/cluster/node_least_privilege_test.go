package cluster

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// roleCert is a verified node certificate for id signed for role
// (DNS:role:<role>); "" names no role, as one signed before roles.
func roleCert(id, role string) *x509.Certificate {
	names := []string{"node:" + id}
	if role != "" {
		names = append(names, "role:"+role)
	}
	return &x509.Certificate{DNSNames: names}
}

// admittedLog is an FSM with gw-1 admitted as ingress, wkr-1 as a worker
// and srv-2 as a server.
func admittedLog(t *testing.T) *joinLog {
	t.Helper()
	l := newJoinLog(t)
	for i, n := range []struct{ id, role string }{{"gw-1", JoinRoleIngress}, {"wkr-1", JoinRoleWorker}, {"srv-2", JoinRoleServer}} {
		_, tok := testJoinToken(t, n.role, 100, time.Hour, true)
		l.apply(putTokenCmd(tok, 100))
		if _, ok := l.apply(admitCmd(tok.ID, n.id, n.role, testKey(n.id), int64(101+i))).(JoinAdmitResult); !ok {
			t.Fatalf("admit %s", n.id)
		}
	}
	return l
}

// The role a peer was admitted with, as a node can tell, never from
// gossip: on a server the admitted record wins over the certificate (a
// certificate cannot raise a worker), the server role needs Raft
// membership whatever the record or certificate says, and a node with
// neither reads its certificate; a worker or gateway (no FSM) reads the
// certificate alone.
func TestPeerRole(t *testing.T) {
	c := &Cluster{fsm: admittedLog(t).f}
	for _, tc := range []struct {
		peer string
		cert *x509.Certificate
		want string
	}{
		{"wkr-1", roleCert("wkr-1", JoinRoleServer), JoinRoleWorker},
		{"gw-1", roleCert("gw-1", ""), JoinRoleIngress},
		{"srv-2", roleCert("srv-2", JoinRoleServer), ""}, // admitted as a server, not in Raft
		{"new-1", roleCert("new-1", JoinRoleWorker), JoinRoleWorker},
		{"new-2", roleCert("new-2", JoinRoleServer), ""}, // a server's certificate, not in Raft
		{"old-1", roleCert("old-1", ""), ""},
		{"old-1", nil, ""},
		{"", roleCert("x", JoinRoleServer), ""},
	} {
		if got := PeerRole(c, tc.peer, tc.cert); got != tc.want {
			t.Errorf("server's view of %q = %q, want %q", tc.peer, got, tc.want)
		}
	}
	agent := &Agent{}
	if got := PeerRole(agent, "wkr-1", roleCert("wkr-1", JoinRoleIngress)); got != JoinRoleIngress {
		t.Errorf("an agent reads the certificate: %q", got)
	}
	if got := PeerRole(nil, "wkr-1", roleCert("wkr-1", JoinRoleWorker)); got != JoinRoleWorker {
		t.Errorf("no cluster reads the certificate: %q", got)
	}
	if PeerIsServer(c, "srv-2", nil) || PeerIsServer(c, "wkr-1", roleCert("wkr-1", JoinRoleServer)) {
		t.Error("PeerIsServer without Raft membership")
	}
	if got := (*Cluster)(nil).PeerRoleFor("srv-2", JoinRoleServer); got != "" {
		t.Errorf("a nil cluster names a role: %q", got)
	}

	// A Raft server is a server, with no admitted record (a scripted
	// cluster before adopt, whose certificates name no role) or with one
	// that says server. A record that says worker wins over Raft.
	rc, cleanup := newTestCluster(t, "role-peer-a", true, nil)
	defer cleanup()
	waitForLeader(t, rc, 10*time.Second)
	if got := PeerRole(rc, "role-peer-a", roleCert("role-peer-a", "")); got != JoinRoleServer {
		t.Errorf("Raft server = %q", got)
	}
	if got := PeerRole(rc, "stranger", roleCert("stranger", JoinRoleServer)); got != "" {
		t.Errorf("a node neither admitted nor in Raft, with a server's certificate = %q", got)
	}
	if got := PeerRole(rc, "stranger", roleCert("stranger", JoinRoleIngress)); got != JoinRoleIngress {
		t.Errorf("a gateway's certificate, no record = %q", got)
	}
}

// fakeProposalState is the leader's FSM, membership view and configuration
// for the proposal rule.
type fakeProposalState struct {
	placements map[string]Placement
	snapshots  map[string]string
	reclaims   map[string]VolumeReclaim
	// adoptable is the reclaim keys the sender may take over now.
	adoptable map[string]bool
	// signing is whether the server signing record exists.
	signing bool
	// volumes are the volume rows by volumeKey.
	volumes map[string]models.Volume
	// now is the leader's clock in Unix seconds; 0 is time.Now.
	now int64
	// remote is whether the leader serves remote nodes; denied is its deny
	// set.
	remote bool
	denied map[string]bool
	// stale is a leader whose barrier fails: it cannot prove it is still
	// the leader with every committed write applied.
	stale bool
	// notTaken, when set, gets why an abandoned delete was not taken.
	notTaken *abandonedVerdict
}

func (f fakeProposalState) servesRemoteNodes() bool { return f.remote }

func (f fakeProposalState) nodeDeletedForProposal(id string) bool { return f.denied[id] }

func (f fakeProposalState) authoritativeForProposal() error {
	if f.stale {
		return errors.New("stale leader")
	}
	return nil
}

func (f fakeProposalState) noteAbandonedNotTaken(v abandonedVerdict) {
	if f.notTaken != nil {
		*f.notTaken = v
	}
}

func (f fakeProposalState) reclaimAdoptable(cur VolumeReclaim, _ string) bool {
	return f.adoptable[cur.key()]
}

func (f fakeProposalState) serversSign() bool { return f.signing }

func (f fakeProposalState) proposalNowUnix() int64 {
	if f.now != 0 {
		return f.now
	}
	return time.Now().Unix()
}

func (f fakeProposalState) volumeForProposal(tenant, id string) (models.Volume, bool) {
	v, ok := f.volumes[volumeKey(tenant, id)]
	return v, ok
}

func (f fakeProposalState) volumeByNameForProposal(tenant, name string) (models.Volume, bool) {
	for _, v := range f.volumes {
		if v.Tenant == tenant && v.Name == name {
			return v, true
		}
	}
	return models.Volume{}, false
}

func (f fakeProposalState) placementForProposal(id string, _ bool) (Placement, bool) {
	p, ok := f.placements[id]
	return p, ok
}

func (f fakeProposalState) snapshotHomeForProposal(name string) (string, bool) {
	n, ok := f.snapshots[name]
	return n, ok
}

func (f fakeProposalState) volumeReclaimForProposal(r VolumeReclaim) (VolumeReclaim, bool) {
	cur, ok := f.reclaims[r.key()]
	return cur, ok
}

// What each role may propose through the raw apply routes: a server
// anything; a worker, a gateway or an unknown role only the Agent ops,
// each bound to the sender (peer_proposals.go): it places and claims only
// for itself, changes only the sandboxes it owns, reassigns only a WASM
// sandbox to itself, and names only itself as a snapshot home, catalogue
// publisher, obligation reporter, reclaim claimer or drained node.
func TestPeerMayPropose(t *testing.T) {
	serverOnly := []opCode{
		opPutAPIToken, opDeleteAPIToken, opPutIdentityKeys, opPutIdentityRole, opDeleteIdentityRole,
		opPutEgressProfile, opDeleteEgressProfile, opPutTeamQuota, opDeleteTeamQuota, opPutWarmPool,
		opDeleteWarmPool, opSetKubeWarmDepths, opSetRunStates, opRetireNodeStorage, opRevokeNodeStorage,
		opOrphanOwner, opPruneAuditACL, opReserveBatch, opAllocateArtifactEpoch, opDenyNode,
		opPutJoinToken, opDeleteJoinToken, opAdmitNode, opAdoptNodes, opRekeyNode, opAdmitNodeByCert,
		opSetActiveVersion, opRolloutCommand, opRolloutNode, opPutServerSigning, opPutGatewayKeys,
		opSignInProposal, opApproveSignIn,
	}
	var none fakeProposalState
	for _, op := range serverOnly {
		if !peerMayPropose(JoinRoleServer, "srv-2", command{Op: op}, none) {
			t.Errorf("a server may not propose op %d", op)
		}
		for _, role := range []string{JoinRoleWorker, JoinRoleIngress, ""} {
			if peerMayPropose(role, "wkr-1", command{Op: op, NodeID: "wkr-1", OwnerNodeID: "wkr-1"}, none) {
				t.Errorf("a %q node may propose op %d", role, op)
			}
		}
	}
	reclaim := VolumeReclaim{Tenant: "t", VolumeID: "v", NodeID: "wkr-1", RecordedUnixNano: 7}
	otherReclaim := VolumeReclaim{Tenant: "t", VolumeID: "v2", NodeID: "wkr-2", RecordedUnixNano: 7}
	heldReclaim := VolumeReclaim{Tenant: "t", VolumeID: "v3", NodeID: "wkr-2", RecordedUnixNano: 7}
	live := time.Now().Add(time.Hour).Unix()
	reserved := func(id, target, by string) Placement {
		return Placement{SandboxID: id, OwnerNodeID: target, State: PlacementStateReserved, ReservedBy: by, OwnerRef: "team:a", ExpiresUnix: live}
	}
	expired := reserved("sb-res-old", "wkr-2", "wkr-3")
	expired.ExpiresUnix = time.Now().Add(-time.Minute).Unix()
	st := fakeProposalState{
		adoptable: map[string]bool{otherReclaim.key(): true},
		placements: map[string]Placement{
			"sb-res-mine":    reserved("sb-res-mine", "wkr-2", "wkr-1"),
			"sb-res-target":  reserved("sb-res-target", "wkr-1", "srv-1"),
			"sb-res-theirs":  reserved("sb-res-theirs", "wkr-2", "wkr-3"),
			"sb-res-legacy":  reserved("sb-res-legacy", "wkr-2", ""),
			"sb-res-old":     expired,
			"sb-mine":        {SandboxID: "sb-mine", OwnerNodeID: "wkr-1", CustomHostnames: []string{"bound.customer.com"}},
			"sb-theirs":      {SandboxID: "sb-theirs", OwnerNodeID: "wkr-2"},
			"sb-my-orphan":   {SandboxID: "sb-my-orphan", OwnerNodeID: "wkr-1", OwnerState: PlacementOwnerStateOrphaned, OrphanedOwnerNodeID: "wkr-1"},
			"sb-their-orph":  {SandboxID: "sb-their-orph", OwnerState: PlacementOwnerStateOrphaned, OrphanedOwnerNodeID: "wkr-2"},
			"sb-no-orph-own": {SandboxID: "sb-no-orph-own"},
			"sb-wasm":        {SandboxID: "sb-wasm", OwnerNodeID: "wkr-2", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeWasm}},
			"sb-docker":      {SandboxID: "sb-docker", OwnerNodeID: "wkr-2", Spec: &models.CreateSandboxRequest{Runtime: "docker"}},
		},
		snapshots: map[string]string{"snap-mine": "wkr-1", "snap-theirs": "wkr-2"},
		reclaims:  map[string]VolumeReclaim{reclaim.key(): reclaim, otherReclaim.key(): otherReclaim, heldReclaim.key(): heldReclaim},
	}
	fenced := func(op opCode, owner string) command {
		return command{Op: op, SandboxID: "sb-x", ExpectedOwnerNodeID: owner, ExpectedOwnerNodeIDSet: true}
	}
	for _, tc := range []struct {
		name string
		cmd  command
		want bool
	}{
		{"place for itself", command{Op: opPlace, SandboxID: "sb-new", OwnerNodeID: "wkr-1"}, true},
		{"place for another node", command{Op: opPlace, SandboxID: "sb-new", OwnerNodeID: "srv-1"}, false},
		{"claim its own orphan", command{Op: opClaimOrphan, SandboxID: "sb-my-orphan", OwnerNodeID: "wkr-1"}, true},
		{"claim another node's orphan", command{Op: opClaimOrphan, SandboxID: "sb-their-orph", OwnerNodeID: "wkr-1"}, false},
		{"claim an orphan with no recorded owner", command{Op: opClaimOrphan, SandboxID: "sb-no-orph-own", OwnerNodeID: "wkr-1"}, false},
		{"claim for another node", command{Op: opClaimOrphan, SandboxID: "sb-my-orphan", OwnerNodeID: "wkr-2"}, false},
		{"claim of an unknown sandbox", command{Op: opClaimOrphan, SandboxID: "sb-gone", OwnerNodeID: "wkr-1"}, true},
		{"reassign a WASM sandbox to itself", command{Op: opReassign, SandboxID: "sb-wasm", OwnerNodeID: "wkr-1"}, true},
		{"reassign a container sandbox to itself", command{Op: opReassign, SandboxID: "sb-docker", OwnerNodeID: "wkr-1"}, false},
		{"reassign to another node", command{Op: opReassign, SandboxID: "sb-wasm", OwnerNodeID: "wkr-3"}, false},
		{"reassign with a move token", command{Op: opReassign, SandboxID: "sb-wasm", OwnerNodeID: "wkr-1", ExpectedMoveToken: "t"}, false},
		{"reassign of an unknown sandbox", command{Op: opReassign, SandboxID: "sb-gone", OwnerNodeID: "wkr-1"}, false},
		{"spec of its own sandbox", command{Op: opUpsertSpec, SandboxID: "sb-mine"}, true},
		{"spec of another node's", command{Op: opUpsertSpec, SandboxID: "sb-theirs"}, false},
		{"spec of an unknown sandbox", command{Op: opUpsertSpec, SandboxID: "sb-gone"}, false},
		{"port on its own", command{Op: opAddExposedPort, SandboxID: "sb-mine"}, true},
		{"port on another node's", command{Op: opAddExposedPort, SandboxID: "sb-theirs"}, false},
		{"port removal on another node's", command{Op: opRemoveExposedPort, SandboxID: "sb-theirs"}, false},
		{"domain on another node's", command{Op: opAddCustomDomain, SandboxID: "sb-theirs"}, false},
		{"a name its sandbox holds, again", command{Op: opAddCustomDomain, SandboxID: "sb-mine", Hostname: "bound.customer.com"}, true},
		{"a new customer domain on its own", command{Op: opAddCustomDomain, SandboxID: "sb-mine", Hostname: "app.customer.com"}, false},
		{"the base domain on its own", command{Op: opAddCustomDomain, SandboxID: "sb-mine", Hostname: "sb.example.com"}, false},
		{"a name under the base domain on its own", command{Op: opAddCustomDomain, SandboxID: "sb-mine", Hostname: "sb-other.sb.example.com"}, false},
		{"the API host on its own", command{Op: opAddCustomDomain, SandboxID: "sb-mine", Hostname: "api.example.com"}, false},
		{"a held name not in canonical form", command{Op: opAddCustomDomain, SandboxID: "sb-mine", Hostname: "Bound.Customer.com"}, false},
		{"domain removal on its own", command{Op: opRemoveCustomDomain, SandboxID: "sb-mine", Hostname: "api.example.com"}, true},
		{"domain removal on another node's", command{Op: opRemoveCustomDomain, SandboxID: "sb-theirs"}, false},
		{"delete fenced on itself", fenced(opDelete, "wkr-1"), true},
		{"delete fenced on another node", fenced(opDelete, "wkr-2"), false},
		{"delete with no owner fence", command{Op: opDelete, SandboxID: "sb-mine"}, false},
		{"begin delete fenced on another node", fenced(opBeginDelete, "wkr-2"), false},
		{"secret recipients fenced on itself", fenced(opUpdateSecretRecipients, "wkr-1"), true},
		{"secret recipients fenced on no owner", fenced(opUpdateSecretRecipients, ""), false},
		{"move abort for itself", fenced(opMoveHandoff, "wkr-1"), true},
		{"move begin (a token)", func() command { c := fenced(opMoveHandoff, "wkr-1"); c.MoveToken = "t"; return c }(), false},
		{"own drain mark", command{Op: opSetNodeDrainState, NodeID: "wkr-1"}, true},
		{"another node's drain mark", command{Op: opSetNodeDrainState, NodeID: "gw-1"}, false},
		{"snapshot home on itself", command{Op: opRegisterSnapshotNode, SnapshotName: "s", NodeID: "wkr-1"}, true},
		{"snapshot home on another node", command{Op: opRegisterSnapshotNode, SnapshotName: "s", NodeID: "srv-1"}, false},
		{"forget its own snapshot home", command{Op: opForgetSnapshotNode, SnapshotName: "snap-mine"}, true},
		{"forget another node's", command{Op: opForgetSnapshotNode, SnapshotName: "snap-theirs"}, false},
		{"forget an unknown name", command{Op: opForgetSnapshotNode, SnapshotName: "snap-none"}, true},
		{"its catalogue slice", command{Op: opPublishArtifactCatalog, NodeID: "wkr-1"}, true},
		{"another node's catalogue slice", command{Op: opPublishArtifactCatalog, NodeID: "srv-1"}, false},
		{"its obligation report", command{Op: opReportStorageObligations, ObligationReports: []StorageObligationReport{{Reporter: "wkr-1"}}}, true},
		{"another node's obligation report", command{Op: opReportStorageObligations, ObligationReports: []StorageObligationReport{{Reporter: "wkr-1"}, {Reporter: "srv-1"}}}, false},
		{"an empty obligation report", command{Op: opReportStorageObligations}, false},
		{"claim a reclaim it may adopt", command{Op: opClaimVolumeReclaim, VolumeReclaim: &otherReclaim, NodeID: "wkr-1"}, true},
		{"claim a reclaim its holder keeps", command{Op: opClaimVolumeReclaim, VolumeReclaim: &heldReclaim, NodeID: "wkr-1"}, false},
		{"claim its own reclaim", command{Op: opClaimVolumeReclaim, VolumeReclaim: &reclaim, NodeID: "wkr-1"}, true},
		{"claim a reclaim already gone", command{Op: opClaimVolumeReclaim, VolumeReclaim: &VolumeReclaim{Tenant: "t", VolumeID: "gone"}, NodeID: "wkr-1"}, true},
		{"claim with no reclaim", command{Op: opClaimVolumeReclaim, NodeID: "wkr-1"}, false},
		{"claim a reclaim for another node", command{Op: opClaimVolumeReclaim, VolumeReclaim: &reclaim, NodeID: "wkr-3"}, false},
		{"ack its own reclaim", command{Op: opAckVolumeReclaim, VolumeReclaim: &reclaim}, true},
		{"ack another node's reclaim", command{Op: opAckVolumeReclaim, VolumeReclaim: &otherReclaim}, false},
		{"ack a reclaim already gone", command{Op: opAckVolumeReclaim, VolumeReclaim: &VolumeReclaim{Tenant: "t", VolumeID: "gone"}}, true},
		{"ack with no reclaim", command{Op: opAckVolumeReclaim}, false},
		{"reserve on another node", command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-2"}, true},
		{"place a reservation that targets it", command{Op: opPlace, SandboxID: "sb-res-target", OwnerNodeID: "wkr-1"}, true},
		{"place a reservation it made for another node", command{Op: opPlace, SandboxID: "sb-res-mine", OwnerNodeID: "wkr-1"}, false},
		{"place another node's reservation", command{Op: opPlace, SandboxID: "sb-res-theirs", OwnerNodeID: "wkr-1"}, false},
		{"place its own sandbox again", command{Op: opPlace, SandboxID: "sb-mine", OwnerNodeID: "wkr-1"}, true},
		{"place another node's sandbox", command{Op: opPlace, SandboxID: "sb-theirs", OwnerNodeID: "wkr-1"}, false},
		{"retry a reservation it made", command{Op: opReserve, SandboxID: "sb-res-mine", OwnerNodeID: "wkr-2"}, true},
		{"retry a reservation that targets it", command{Op: opReserve, SandboxID: "sb-res-target", OwnerNodeID: "wkr-1"}, true},
		{"retry another node's reservation", command{Op: opReserve, SandboxID: "sb-res-theirs", OwnerNodeID: "wkr-2"}, false},
		{"retry a reservation that names no sender", command{Op: opReserve, SandboxID: "sb-res-legacy", OwnerNodeID: "wkr-2"}, false},
		{"retry its reservation for its own account", command{Op: opReserve, SandboxID: "sb-res-mine", OwnerNodeID: "wkr-2", OwnerRef: "team:a"}, true},
		{"retry its reservation for another account", command{Op: opReserve, SandboxID: "sb-res-mine", OwnerNodeID: "wkr-2", OwnerRef: "team:b"}, false},
		{"reserve over an expired reservation", command{Op: opReserve, SandboxID: "sb-res-old", OwnerNodeID: "wkr-2", OwnerRef: "team:b"}, true},
		{"reserve a live reservation for another target", command{Op: opReserve, SandboxID: "sb-res-theirs", OwnerNodeID: "wkr-1"}, true},
		{"cancel an unknown reservation", command{Op: opCancelReserve, SandboxID: "sb-new"}, true},
		{"cancel a placed sandbox (a no-op)", command{Op: opCancelReserve, SandboxID: "sb-theirs"}, true},
		{"cancel its own reservation", command{Op: opCancelReserve, SandboxID: "sb-res-mine"}, true},
		{"cancel a reservation that targets it", command{Op: opCancelReserve, SandboxID: "sb-res-target"}, true},
		{"cancel another node's reservation", command{Op: opCancelReserve, SandboxID: "sb-res-theirs"}, false},
		{"cancel a reservation that names no sender", command{Op: opCancelReserve, SandboxID: "sb-res-legacy"}, false},
	} {
		for _, role := range []string{JoinRoleWorker, JoinRoleIngress, ""} {
			want := tc.want
			if role == JoinRoleIngress && (tc.cmd.Op == opPlace || tc.cmd.Op == opClaimOrphan || tc.cmd.Op == opReassign) {
				want = false
			}
			if got := peerMayPropose(role, "wkr-1", tc.cmd, st); got != want {
				t.Errorf("%s (%q sender): %v, want %v", tc.name, role, got, want)
			}
		}
		if !peerMayPropose(JoinRoleServer, "srv-2", tc.cmd, st) {
			t.Errorf("%s: a server may not propose it", tc.name)
		}
	}
	if peerMayPropose(JoinRoleWorker, "", command{Op: opPlace}, st) {
		t.Error("a proposal with no sender passed")
	}
	// A gateway owns no sandbox: it never places, claims or takes one, not
	// even for itself.
	for _, cmd := range []command{
		{Op: opPlace, SandboxID: "sb-new", OwnerNodeID: "wkr-1"},
		{Op: opClaimOrphan, SandboxID: "sb-my-orphan", OwnerNodeID: "wkr-1"},
		{Op: opReassign, SandboxID: "sb-wasm", OwnerNodeID: "wkr-1"},
	} {
		if peerMayPropose(JoinRoleIngress, "wkr-1", cmd, st) {
			t.Errorf("a gateway may send op %d", cmd.Op)
		}
	}
}

// Route-wall review round 3 N2: a remote node's DELETE of a sandbox left on
// a deleted node reaches the cell as the node's own exact delete. The
// leader takes it from a worker or gateway only when it serves remote
// nodes and its own deny set holds the node the placement is left on;
// never a placement on a live node or one that only died, a reservation,
// a looser fence or an unknown role. A delete of a placement that is gone
// or no longer matches the fence passes: the FSM deletes no placement, and
// a retry answers as the delete that landed did.
// abandonedNotTakenWant is the reason TestPeerMayProposeAbandonedDelete's
// cases give for a delete in scope that is not taken.
var abandonedNotTakenWant = map[string]string{
	"a leader that cannot prove it is caught up": notTakenBarrier,
	"a placement the leader does not hold":       notTakenGone,
	"a fence the placement no longer has":        notTakenOwnerMoved,
	"another lifetime under the id":              notTakenOtherLifetime,
	"on a node that still exists":                notTakenNodeNotDeleted,
	"orphaned from a node that only died":        notTakenNodeNotDeleted,
	"a reservation on the deleted node":          notTakenReserved,
}

func TestPeerMayProposeAbandonedDelete(t *testing.T) {
	st := fakeProposalState{
		remote: true,
		denied: map[string]bool{"wkr-deleted": true},
		placements: map[string]Placement{
			"sb-on-deleted": {SandboxID: "sb-on-deleted", IncarnationID: "inc-1", OwnerNodeID: "wkr-deleted"},
			"sb-orphan":     {SandboxID: "sb-orphan", IncarnationID: "inc-2", OwnerState: PlacementOwnerStateOrphaned, OrphanedOwnerNodeID: "wkr-deleted"},
			"sb-died":       {SandboxID: "sb-died", IncarnationID: "inc-3", OwnerState: PlacementOwnerStateOrphaned, OrphanedOwnerNodeID: "wkr-died"},
			"sb-live":       {SandboxID: "sb-live", IncarnationID: "inc-4", OwnerNodeID: "wkr-live"},
			"sb-reserved":   {SandboxID: "sb-reserved", IncarnationID: "inc-5", OwnerNodeID: "wkr-deleted", State: PlacementStateReserved},
		},
	}
	flat := st
	flat.remote = false
	stale := st
	stale.stale = true
	exact := func(id, owner, inc string) command {
		return command{Op: opDelete, SandboxID: id, ExpectedOwnerNodeID: owner, ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: inc}
	}
	onDeleted := exact("sb-on-deleted", "wkr-deleted", "inc-1")
	reclaimBy := func(node string) command { c := onDeleted; c.VolumeReclaimNodeID = node; return c }
	for _, tc := range []struct {
		name string
		st   fakeProposalState
		role string
		cmd  command
		want bool
	}{
		{"still on the deleted node, from a gateway", st, JoinRoleIngress, onDeleted, true},
		{"orphaned from the deleted node", st, JoinRoleIngress, exact("sb-orphan", "", "inc-2"), true},
		{"its volume reclaims drained by the sender", st, JoinRoleIngress, reclaimBy("gw-1"), true},
		// Round 4 R4-1: a worker runs tenant code, and the leader cannot
		// check the tenant.
		{"still on the deleted node, from a worker", st, JoinRoleWorker, onDeleted, false},
		{"orphaned from the deleted node, from a worker", st, JoinRoleWorker, exact("sb-orphan", "", "inc-2"), false},
		{"its volume reclaims put on another node", st, JoinRoleIngress, reclaimBy("wkr-live"), false},
		// Round 4 R4-2: only a placement the leader holds, after a barrier.
		{"a leader that cannot prove it is caught up", stale, JoinRoleIngress, onDeleted, false},
		{"a placement the leader does not hold", st, JoinRoleIngress, exact("sb-gone", "wkr-deleted", "inc-9"), false},
		{"a fence the placement no longer has", st, JoinRoleIngress, exact("sb-live", "wkr-deleted", "inc-4"), false},
		{"another lifetime under the id", st, JoinRoleIngress, exact("sb-on-deleted", "wkr-deleted", "inc-old"), false},
		{"on a node that still exists", st, JoinRoleIngress, exact("sb-live", "wkr-live", "inc-4"), false},
		{"orphaned from a node that only died", st, JoinRoleIngress, exact("sb-died", "", "inc-3"), false},
		{"a reservation on the deleted node", st, JoinRoleIngress, exact("sb-reserved", "wkr-deleted", "inc-5"), false},
		{"no incarnation", st, JoinRoleIngress, exact("sb-on-deleted", "wkr-deleted", ""), false},
		{"no owner fence", st, JoinRoleIngress, command{Op: opDelete, SandboxID: "sb-on-deleted", ExpectedOwnerNodeID: "wkr-deleted", ExpectedIncarnationID: "inc-1"}, false},
		{"an unknown role", st, "", onDeleted, false},
		{"a leader that serves no remote nodes", flat, JoinRoleIngress, onDeleted, false},
		{"begin delete is not widened", st, JoinRoleIngress, func() command { c := onDeleted; c.Op = opBeginDelete; return c }(), false},
	} {
		var v abandonedVerdict
		tc.st.notTaken = &v
		if got := peerMayPropose(tc.role, "gw-1", tc.cmd, tc.st); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
		// Round 5 R5-1: a delete in scope that is not taken says why; a
		// role refusal, or a delete taken, says nothing.
		if want := abandonedNotTakenWant[tc.name]; v.reason != want {
			t.Errorf("%s: reason %q, want %q", tc.name, v.reason, want)
		}
	}

	// The leader's own answers: a link listener, and its FSM's deny set.
	c := &Cluster{fsm: newPlacementFSM()}
	ls := leaderProposalState{placementFSM: c.fsm, c: c}
	if ls.servesRemoteNodes() || (leaderProposalState{}).servesRemoteNodes() {
		t.Fatal("a leader with no link listener serves remote nodes")
	}
	c.cfg.ClusterLinkListenAddr = "0.0.0.0:7443"
	if !ls.servesRemoteNodes() {
		t.Fatal("a leader with a link listener does not serve remote nodes")
	}
	set := map[string]bool{"wkr-deleted": true}
	c.fsm.deniedSet.Store(&set)
	if !ls.nodeDeletedForProposal(" wkr-deleted ") || ls.nodeDeletedForProposal("wkr-live") || ls.nodeDeletedForProposal("") ||
		(leaderProposalState{}).nodeDeletedForProposal("wkr-deleted") {
		t.Fatal("the leader's deny set is not what the rule reads")
	}
	// No Raft, no barrier: not authoritative. A real leader's barrier is
	// TestRemoteGatewayDeletesAbandonedSandboxThroughTheCell's.
	if ls.authoritativeForProposal() == nil || (leaderProposalState{}).authoritativeForProposal() == nil {
		t.Fatal("a leader with no Raft is authoritative")
	}
	ls.noteAbandonedNotTaken(abandonedVerdict{reason: notTakenGone}) // no recorder: a no-op
}

// Route-wall review round 4 R4-1, the reviewer's probe kept as a test: a
// worker that never owned a sandbox (a sandbox escape on any worker) may
// not delete another tenant's recreate-policy sandbox orphaned from a
// deleted node, which the leader is still rebuilding elsewhere. A gateway
// may, for a caller it checked; a flat leader takes it from no one.
func TestWorkerMayNotDeleteAnotherTenantsOrphan(t *testing.T) {
	st := fakeProposalState{
		remote: true,
		denied: map[string]bool{"wkr-deleted": true},
		placements: map[string]Placement{
			"sb-other": {
				SandboxID: "sb-other", IncarnationID: "inc-o", OwnerRef: "team-other",
				OwnerState: PlacementOwnerStateOrphaned, OrphanedOwnerNodeID: "wkr-deleted",
				Spec: &models.CreateSandboxRequest{Image: "app", Failover: &models.Failover{Policy: "recreate"}},
			},
		},
	}
	if !placementRebuildsElsewhere(st.placements["sb-other"]) {
		t.Fatal("setup: the orphan is not one the leader rebuilds")
	}
	cmd := command{Op: opDelete, SandboxID: "sb-other", ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: "inc-o"}
	if peerMayPropose(JoinRoleWorker, "wkr-evil", cmd, st) {
		t.Fatal("a worker that never owned it may delete another tenant's recoverable orphan")
	}
	if !peerMayPropose(JoinRoleIngress, "gw-1", cmd, st) {
		t.Fatal("a gateway may not delete it")
	}
	flat := st
	flat.remote = false
	if peerMayPropose(JoinRoleWorker, "wkr-evil", cmd, flat) || peerMayPropose(JoinRoleIngress, "gw-1", cmd, flat) {
		t.Fatal("a flat leader takes it")
	}
}

// Route-wall review round 5 R5-1: the leader logged a gateway's delete
// that its state said no to (a failed barrier, a retry after a delete that
// landed) as a role refusal, at WARN, and operators went looking for a
// rogue gateway. Now such a delete gets ErrAbandonedDeleteNotTaken and an
// INFO line with its reason; only a real role refusal keeps the WARN.
func TestCheckPeerProposalSaysWhyAnAbandonedDeleteWasNotTaken(t *testing.T) {
	var barrierErr error
	var logs bytes.Buffer
	c := &Cluster{fsm: newPlacementFSM(), logger: slog.New(slog.NewTextHandler(&logs, nil)),
		barrierHook: func(time.Duration) error { return barrierErr }}
	c.cfg.ClusterLinkListenAddr = "0.0.0.0:7443"
	for i, p := range []struct{ id, owner string }{{"sb-on-deleted", "wkr-deleted"}, {"sb-live", "wkr-live"}} {
		applyFSMCommand(t, c.fsm, uint64(i+1), command{Op: opPlace, SandboxID: p.id, OwnerNodeID: p.owner, OwnerAPIURL: "http://" + p.owner,
			IncarnationID: "inc-" + p.id, Spec: &models.CreateSandboxRequest{Image: "alpine"}})
	}
	set := map[string]bool{"wkr-deleted": true}
	c.fsm.deniedSet.Store(&set)
	gw := ContextWithApplyPeer(context.Background(), "gw-1", roleCert("gw-1", JoinRoleIngress))
	wkr := ContextWithApplyPeer(context.Background(), "wkr-7", roleCert("wkr-7", JoinRoleWorker))
	del := func(id, owner string) command {
		return command{Op: opDelete, SandboxID: id, ExpectedOwnerNodeID: owner, ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: "inc-" + id}
	}
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		cmd     command
		barrier error
		want    error  // nil: taken
		line    string // in the log, when not taken
	}{
		{"taken", gw, del("sb-on-deleted", "wkr-deleted"), nil, nil, ""},
		{"a retry after a delete that landed", gw, del("sb-gone", "wkr-deleted"), nil, ErrAbandonedDeleteNotTaken, "level=INFO msg=\"cluster: did not take a gateway's delete of a sandbox left on a deleted node\" peer=gw-1 sandbox_id=sb-gone reason=placement_gone"},
		{"a barrier that failed", gw, del("sb-on-deleted", "wkr-deleted"), ErrNotLeader, ErrAbandonedDeleteNotTaken, "reason=barrier_failed"},
		{"a node that is not deleted", gw, del("sb-live", "wkr-live"), nil, ErrAbandonedDeleteNotTaken, "reason=node_not_deleted"},
		{"a worker", wkr, del("sb-on-deleted", "wkr-deleted"), nil, ErrPeerProposalRefused, "level=WARN msg=\"cluster: refused a raw apply a peer's role may not propose\" peer=wkr-7 role=worker"},
	} {
		logs.Reset()
		barrierErr = tc.barrier
		_, _, err := c.checkPeerProposal(tc.ctx, tc.cmd)
		if tc.want == nil {
			if err != nil || logs.Len() != 0 {
				t.Fatalf("%s: %v, log %q; want taken, no line", tc.name, err, logs.String())
			}
			continue
		}
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if tc.want == ErrAbandonedDeleteNotTaken && (errors.Is(err, ErrPeerProposalRefused) || strings.Contains(logs.String(), "level=WARN")) {
			t.Fatalf("%s: still a role refusal: %v, log %q", tc.name, err, logs.String())
		}
		if !strings.Contains(logs.String(), tc.line) {
			t.Fatalf("%s: log %q, want %q", tc.name, logs.String(), tc.line)
		}
		if tc.barrier != nil && (!strings.Contains(err.Error(), tc.barrier.Error()) || !strings.Contains(logs.String(), tc.barrier.Error())) {
			t.Fatalf("%s: %v, log %q: want the barrier's error named", tc.name, err, logs.String())
		}
	}
}

// Route-wall review round 5 R5-2: a mass delete after a big node is
// deleted. The N gateway deletes that arrive while a barrier runs share the
// next barrier, and every one is taken and applies.
func TestConcurrentAbandonedDeletesShareOneBarrier(t *testing.T) {
	g := newGatedBarrier()
	c := &Cluster{fsm: newPlacementFSM(), barrierHook: g.hook}
	c.cfg.ClusterLinkListenAddr = "0.0.0.0:7443"
	const n = 40
	for i := range n {
		applyFSMCommand(t, c.fsm, uint64(i+1), command{Op: opPlace, SandboxID: fmt.Sprintf("sb-%d", i), OwnerNodeID: "wkr-deleted",
			OwnerAPIURL: "http://wkr-deleted", IncarnationID: fmt.Sprintf("inc-%d", i), Spec: &models.CreateSandboxRequest{Image: "alpine"}})
	}
	set := map[string]bool{"wkr-deleted": true}
	c.fsm.deniedSet.Store(&set)
	ctx := context.Background()

	blocker := c.joinBarrierRound() // a barrier already running, as under load
	<-g.started
	taken := make(chan bool, n)
	for i := range n {
		cmd := command{Op: opDelete, SandboxID: fmt.Sprintf("sb-%d", i), ExpectedOwnerNodeID: "wkr-deleted",
			ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: fmt.Sprintf("inc-%d", i)}
		go func() {
			taken <- peerMayPropose(JoinRoleIngress, "gw-1", cmd, leaderProposalState{placementFSM: c.fsm, c: c, now: time.Now(), ctx: ctx})
		}()
	}
	waitJoined(t, c, n)
	g.release <- nil
	<-blocker.done
	<-g.started
	g.release <- nil
	for range n {
		if !<-taken {
			t.Fatal("a delete was not taken")
		}
	}
	if got := g.calls.Load(); got != 2 {
		t.Fatalf("barriers = %d for %d deletes behind one running barrier, want 2 (one each)", got, n)
	}
	for i := range n {
		applyFSMCommand(t, c.fsm, uint64(n+i+1), command{Op: opDelete, SandboxID: fmt.Sprintf("sb-%d", i), ExpectedOwnerNodeID: "wkr-deleted",
			ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: fmt.Sprintf("inc-%d", i)})
		if _, ok := c.fsm.get(fmt.Sprintf("sb-%d", i)); ok {
			t.Fatalf("sb-%d is still placed", i)
		}
	}
}

// Round 4 R4-2, the reviewer's probe kept as a test: a leader that has
// not applied a placement yet refuses a delete of it, so the delete
// cannot land on it once it is applied.
func TestLaggingLeaderRefusesAbandonedDelete(t *testing.T) {
	c := &Cluster{fsm: newPlacementFSM()}
	c.cfg.ClusterLinkListenAddr = "0.0.0.0:7443"
	set := map[string]bool{"wkr-live": true}
	c.fsm.deniedSet.Store(&set)
	cmd := command{Op: opDelete, SandboxID: "sb-live", ExpectedOwnerNodeID: "wkr-live", ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: "inc-live"}
	if peerMayPropose(JoinRoleIngress, "gw-1", cmd, leaderProposalState{placementFSM: c.fsm, c: c, now: time.Now()}) {
		t.Fatal("a leader with no barrier took the delete")
	}
	// Caught up but without the placement: still refused.
	st := fakeProposalState{remote: true, denied: map[string]bool{"wkr-live": true}}
	if peerMayPropose(JoinRoleIngress, "gw-1", cmd, st) {
		t.Fatal("a leader that does not hold the placement took the delete")
	}
}

// Every op the Agent code proposes (a command literal or a command
// builder reached from an Agent method) is one a worker or gateway may
// propose: a new Agent op must be added to agentProposableOps, or the
// leader refuses it from every worker.
func TestAgentProposalsAreProposable(t *testing.T) {
	ops := agentProposedOps(t)
	if len(ops) < 20 {
		t.Fatalf("found only %d Agent ops: the scan is broken: %v", len(ops), ops)
	}
	for _, name := range ops {
		if !agentProposableOpNames()[name] {
			t.Errorf("Agent code proposes %s, which agentProposableOps does not allow", name)
		}
	}
}

// agentProposableOpNames names agentProposableOps' ops, read from this
// package's source.
func agentProposableOpNames() map[string]bool {
	out := map[string]bool{}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "peer_proposals.go", nil, 0)
	if err != nil {
		return out
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok && len(vs.Names) == 1 && vs.Names[0].Name == "agentProposableOps" {
			if cl, ok := vs.Values[0].(*ast.CompositeLit); ok {
				for _, e := range cl.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok {
							out[id.Name] = true
						}
					}
				}
			}
		}
		return true
	})
	return out
}

// agentProposedOps scans the package for the ops Agent methods propose:
// Op: opX in a command literal, x.Op = opX, and the same in any package
// function an Agent method calls that builds a command.
func agentProposedOps(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	funcs := map[string]*ast.FuncDecl{}
	var agentMethods []*ast.FuncDecl
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if fd.Recv == nil {
				funcs[fd.Name.Name] = fd
				continue
			}
			if star, ok := fd.Recv.List[0].Type.(*ast.StarExpr); ok {
				if id, ok := star.X.(*ast.Ident); ok && id.Name == "Agent" {
					agentMethods = append(agentMethods, fd)
				}
			}
		}
	}
	found := map[string]bool{}
	seen := map[string]bool{}
	var walk func(fd *ast.FuncDecl)
	walk = func(fd *ast.FuncDecl) {
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.Ident); ok && k.Name == "Op" {
					if v, ok := x.Value.(*ast.Ident); ok && strings.HasPrefix(v.Name, "op") {
						found[v.Name] = true
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Op" && i < len(x.Rhs) {
						if v, ok := x.Rhs[i].(*ast.Ident); ok && strings.HasPrefix(v.Name, "op") {
							found[v.Name] = true
						}
					}
				}
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && !seen[id.Name] {
					if callee, ok := funcs[id.Name]; ok && returnsCommand(callee) {
						seen[id.Name] = true
						walk(callee)
					}
				}
			}
			return true
		})
	}
	for _, m := range agentMethods {
		walk(m)
	}
	out := make([]string, 0, len(found))
	for name := range found {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func returnsCommand(fd *ast.FuncDecl) bool {
	if fd.Type.Results == nil {
		return false
	}
	for _, r := range fd.Type.Results.List {
		if id, ok := r.Type.(*ast.Ident); ok && id.Name == "command" {
			return true
		}
	}
	return false
}

// The leader refuses a raw apply a worker may not propose, before it is
// proposed, with a 403 every listener gives; a server's passes the role
// check; a request whose sender was not recorded is held to the least.
func TestApplyEncodedChecksTheSendersRole(t *testing.T) {
	c, cleanup := newTestCluster(t, "lp-leader", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	tokenCmd, err := encodeCommand(command{Op: opPutAPIToken, StampUnixNano: time.Now().UnixNano()})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		refused bool
	}{
		{"worker", ContextWithApplyPeer(context.Background(), "wkr-9", roleCert("wkr-9", JoinRoleWorker)), true},
		{"gateway", ContextWithApplyPeer(context.Background(), "gw-9", roleCert("gw-9", JoinRoleIngress)), true},
		{"unknown role", ContextWithApplyPeer(context.Background(), "old-9", roleCert("old-9", "")), true},
		{"no recorded sender", context.Background(), true},
		{"server (Raft member)", ContextWithApplyPeer(context.Background(), "lp-leader", roleCert("lp-leader", "")), false},
	} {
		err := c.ApplyEncoded(tc.ctx, tokenCmd)
		if got := errors.Is(err, ErrPeerProposalRefused); got != tc.refused {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.refused && ApplyErrorStatus(err) != http.StatusForbidden {
			t.Errorf("%s: status %d", tc.name, ApplyErrorStatus(err))
		}
	}
	if page := c.APITokenPage("", 10); len(page.Tokens) != 0 {
		t.Fatal("a refused proposal reached the log")
	}
	// A worker's own ops still go through.
	drainSelf, _ := encodeCommand(command{Op: opSetNodeDrainState, NodeID: "wkr-9", Drained: true, StampUnixNano: time.Now().UnixNano()})
	if err := c.ApplyEncoded(ContextWithApplyPeer(context.Background(), "wkr-9", roleCert("wkr-9", JoinRoleWorker)), drainSelf); err != nil {
		t.Fatalf("a worker's own drain mark: %v", err)
	}
	drainOther, _ := encodeCommand(command{Op: opSetNodeDrainState, NodeID: "lp-leader", Drained: true, StampUnixNano: time.Now().UnixNano()})
	if err := c.ApplyEncoded(ContextWithApplyPeer(context.Background(), "wkr-9", roleCert("wkr-9", JoinRoleWorker)), drainOther); !errors.Is(err, ErrPeerProposalRefused) {
		t.Fatalf("a worker's drain mark on another node: %v", err)
	}
}

// A worker or gateway holds no Raft state: a peer's raw apply that reached
// its listener is answered "not leader" (the peer tries a server), never
// sent on as this node's own proposal.
func TestAgentDoesNotRelayAPeersApply(t *testing.T) {
	a := &Agent{}
	payload, _ := encodeCommand(command{Op: opPutAPIToken})
	if err := a.ApplyEncoded(ContextWithApplyPeer(context.Background(), "wkr-2", nil), payload); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("relay = %v", err)
	}
	if ApplyErrorStatus(ErrNotLeader) != http.StatusServiceUnavailable {
		t.Fatal("not leader must stay retryable")
	}
}

// Who writes cluster-wide settings, and what a worker may write to the
// identity key set: the first key, and a reseal.
func TestSettingsWriters(t *testing.T) {
	l := admittedLog(t)
	c := &Cluster{fsm: l.f}
	// Only a server writes settings; srv-2 is admitted as one but this
	// cluster has no Raft, so nothing here is a server. A gateway also
	// writes the agent-sandbox API's warm depths.
	for peer, want := range map[string][2]bool{
		"gw-1": {false, true}, "srv-2": {false, false}, "wkr-1": {false, false}, "nobody": {false, false},
	} {
		if got := c.IsSettingsWritePeer(peer, roleCert(peer, "")); got != want[0] {
			t.Errorf("IsSettingsWritePeer(%s) = %v", peer, got)
		}
		if got := c.IsKubeWarmWritePeer(peer, roleCert(peer, "")); got != want[1] {
			t.Errorf("IsKubeWarmWritePeer(%s) = %v", peer, got)
		}
	}
	now := time.Unix(1700000000, 0)
	first := identityKeyRec(t, 0, now)
	role := IdentityWriteRequest{Role: &IdentityRoleRecord{Owner: "team:p", Tag: "deploy", MinRole: "runner"}}
	keys := func(gen int64, ks ...cloudidentity.KeyRecord) IdentityWriteRequest {
		return IdentityWriteRequest{Keys: &IdentityKeysWrite{ExpectedGeneration: gen, Keys: ks}}
	}
	// No key yet: a worker may make the first one, and nothing else. A
	// next key alone is no first key: it never signs.
	loneNext := first.Clone()
	loneNext.NotBeforeUnixNano = 1
	for _, tc := range []struct {
		name string
		peer string
		req  IdentityWriteRequest
		want error
	}{
		{"worker role write", "wkr-1", role, ErrIdentityWriterRefused},
		{"worker role delete", "wkr-1", IdentityWriteRequest{Role: role.Role, DeleteRole: true}, ErrIdentityWriterRefused},
		{"gateway role write", "gw-1", role, ErrIdentityWriterRefused},
		{"gateway first key", "gw-1", keys(0, first), nil},
		{"worker first key", "wkr-1", keys(0, first), nil},
		{"worker two first keys", "wkr-1", keys(0, first, identityKeyRec(t, 1, now)), ErrIdentityWriterRefused},
		{"worker first key that is a next key", "wkr-1", keys(0, loneNext), ErrIdentityWriterRefused},
		{"worker stale generation", "wkr-1", keys(3, first), ErrIdentityKeysConflict},
		{"unknown role first key", "old-1", keys(0, first), nil},
	} {
		if err := c.CheckIdentityWriter(tc.peer, roleCert(tc.peer, ""), tc.req); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	// With a key: a worker may reseal it, never rotate or replace it.
	if _, ok := l.apply(command{Op: opPutIdentityKeys, IdentityKeys: &IdentityKeysWrite{ExpectedGeneration: 0, Keys: []cloudidentity.KeyRecord{first}}}).(identityKeysApplyResult); !ok {
		t.Fatal("put the first key")
	}
	gen := l.f.identityKeys().Generation
	resealed := first.Clone()
	resealed.SealedPrivate = append([]byte("resealed:"), first.SealedPrivate...)
	retired := first.Clone()
	retired.RetiredUnixNano = now.Add(time.Hour).UnixNano()
	otherKey := first.Clone()
	otherKey.PublicJWK = identityKeyRec(t, 1, now).PublicJWK
	for _, tc := range []struct {
		name string
		req  IdentityWriteRequest
		want error
	}{
		{"reseal", keys(gen, resealed), nil},
		{"rotate (retire and add)", keys(gen, retired, identityKeyRec(t, 1, now)), ErrIdentityWriterRefused},
		{"retire the key", keys(gen, retired), ErrIdentityWriterRefused},
		{"swap the public key", keys(gen, otherKey), ErrIdentityWriterRefused},
		{"replace with a new first key", keys(gen, identityKeyRec(t, 1, now)), ErrIdentityWriterRefused},
		{"drop every key", keys(gen), ErrIdentityWriterRefused},
	} {
		if err := c.CheckIdentityWriter("wkr-1", roleCert("wkr-1", ""), tc.req); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("worker %s: %v, want %v", tc.name, err, tc.want)
		}
		if err := c.CheckIdentityWriter("gw-1", roleCert("gw-1", ""), tc.req); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("gateway %s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if err := (*Cluster)(nil).CheckIdentityWriter("wkr-1", nil, keys(0, first)); !errors.Is(err, ErrIdentityWriterRefused) {
		t.Errorf("a node with no FSM: %v", err)
	}
	// The next key's time is part of the record: a worker's reseal keeps
	// it. One that clears it would make the next key sign before its lead
	// time, which is a rotation, and one that moves it changes when it may.
	l.apply(activeCmd(identityPendingKeyFSMOpsVersion, 0, "", 1))
	next := identityKeyRec(t, 2, now)
	next.NotBeforeUnixNano = now.Add(time.Hour).UnixNano()
	if _, ok := l.apply(command{Op: opPutIdentityKeys, IdentityKeys: &IdentityKeysWrite{ExpectedGeneration: gen, Keys: []cloudidentity.KeyRecord{first, next}}}).(identityKeysApplyResult); !ok {
		t.Fatal("put the next key")
	}
	nextGen := l.f.identityKeys().Generation
	resealedNext := next.Clone()
	resealedNext.SealedPrivate = append([]byte("resealed:"), next.SealedPrivate...)
	signsNow, moved := resealedNext.Clone(), resealedNext.Clone()
	signsNow.NotBeforeUnixNano = 0
	moved.NotBeforeUnixNano = now.UnixNano()
	for _, tc := range []struct {
		name string
		req  IdentityWriteRequest
		want error
	}{
		{"reseal with a next key", keys(nextGen, resealed, resealedNext), nil},
		{"make the next key active", keys(nextGen, resealed, signsNow), ErrIdentityWriterRefused},
		{"move the next key's time", keys(nextGen, resealed, moved), ErrIdentityWriterRefused},
		{"drop the next key", keys(nextGen, resealed), ErrIdentityWriterRefused},
	} {
		if err := c.CheckIdentityWriter("wkr-1", roleCert("wkr-1", ""), tc.req); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("worker %s: %v, want %v", tc.name, err, tc.want)
		}
	}
	// Once servers sign (fsm_server_signing.go), only a server keeps the
	// keys: not even a reseal comes from anyone else.
	l.apply(command{Op: opPutServerSigning, ServerSigning: &ServerSigningWrite{Signing: ServerSigning{Sealed: []byte("seed"), SinceUnixNano: 1}}})
	for _, peer := range []string{"wkr-1", "gw-1"} {
		if err := c.CheckIdentityWriter(peer, roleCert(peer, ""), keys(gen, resealed)); !errors.Is(err, ErrIdentityWriterRefused) {
			t.Errorf("%s reseal once servers sign: %v", peer, err)
		}
	}
	// The refusal survives the wire as its own code.
	out := IdentityWriteOutcome(ErrIdentityWriterRefused)
	if out.Code != identityCodeWriterRefused || !errors.Is(out.err(), ErrIdentityWriterRefused) {
		t.Fatalf("outcome %+v", out)
	}
}

// The internal listener's apply route hands the apply side the peer it
// verified and that peer's certificate, so the leader can check what the
// peer's role may propose; a refusal is the 403 every listener gives.
func TestInternalApplyCarriesThePeer(t *testing.T) {
	pool, tlsCert, err := generateTestCertForNode("worker-1")
	if err != nil {
		t.Fatal(err)
	}
	ct := &ClusterTLS{nodeCert: tlsCert, caPool: pool}
	var got applyPeer
	srv, err := startInternalServer("127.0.0.1:0", ct, func(ctx context.Context, _ []byte) error {
		got, _ = applyPeerFromContext(ctx)
		return ErrPeerProposalRefused
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.SetPeerAuthorizer(func(id string) bool { return id == "worker-1" })
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: ct.clientConfig()}}
	resp, err := client.Post("https://"+srv.Addr()+InternalAPIPath, "application/octet-stream", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || got.nodeID != "worker-1" || got.leaf == nil || ExtractPeerNodeID(got.leaf) != "worker-1" {
		t.Fatalf("status %d, peer %+v", resp.StatusCode, got)
	}
}
