package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Regression tests for a placement's confidential record (CLAUDE.md
// "Cluster mode is fragile"): set by a server's reservation only, kept by
// every later write the owner node makes, carried by snapshots, applied
// only from the version that brought it, and never proposed by any other
// node.

func confidentialSpec(image string) *models.CreateSandboxRequest {
	return &models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: "arn:aws:iam::111122223333:role/r"}}
}

func recordOf(t *testing.T, f *placementFSM, id string) (bool, string) {
	t.Helper()
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.fullPlacementLocked(id)
	if !ok {
		t.Fatalf("%s: no placement", id)
	}
	return p.Confidential, p.ConfidentialImage
}

// The owner node rewrites its sandbox's spec as it likes (a promote, a spec
// write, an orphan claim): the record stays the server's, image and all.
// Below the version, apply takes no record, on every replica alike.
func TestFSMKeepsTheConfidentialRecord(t *testing.T) {
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const other = "registry.example/app@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	inc := "inc-1"
	for _, active := range []int{confidentialRecordFSMOpsVersion, confidentialRecordFSMOpsVersion - 1} {
		f := newPlacementFSM()
		f.activeFV.Store(int64(active))
		keeps := active >= confidentialRecordFSMOpsVersion
		reserve := command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: inc, OwnerRef: "team:a",
			Spec: confidentialSpec(image), ExpiresUnix: time.Now().Add(time.Hour).Unix(), Confidential: true, ConfidentialImage: image}
		if err, _ := applyFSMCommand(t, f, 1, reserve).(error); err != nil {
			t.Fatalf("fv %d: reserve: %v", active, err)
		}
		steps := []command{
			{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ExpectedIncarnationID: inc, Spec: confidentialSpec(other)},
			{Op: opUpsertSpec, SandboxID: "sb-1", ExpectedIncarnationID: inc, Spec: confidentialSpec(other)},
			{Op: opAddExposedPort, SandboxID: "sb-1", ExpectedIncarnationID: inc, Port: 8080, Protocol: "http"},
			{Op: opOrphanOwner, NodeID: "wkr-1"},
			{Op: opClaimOrphan, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: inc, Spec: confidentialSpec(other)},
			{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ExpectedIncarnationID: inc},
		}
		for i, cmd := range steps {
			if err, _ := applyFSMCommand(t, f, uint64(2+i), cmd).(error); err != nil {
				t.Fatalf("fv %d op %d: %v", active, cmd.Op, err)
			}
			got, gotImage := recordOf(t, f, "sb-1")
			if keeps && (!got || gotImage != image) || !keeps && (got || gotImage != "") {
				t.Errorf("fv %d after op %d: record %v %q", active, cmd.Op, got, gotImage)
			}
		}
		// A delete and a new create of the ID is a new lifetime: the new
		// reservation's record (here, none) is the one that counts.
		if err, _ := applyFSMCommand(t, f, 20, command{Op: opDelete, SandboxID: "sb-1", ExpectedIncarnationID: inc}).(error); err != nil {
			t.Fatalf("fv %d: delete: %v", active, err)
		}
		again := command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "wkr-2", IncarnationID: "inc-2", OwnerRef: "team:a",
			Spec: confidentialSpec(other), ExpiresUnix: time.Now().Add(time.Hour).Unix()}
		if err, _ := applyFSMCommand(t, f, 21, again).(error); err != nil {
			t.Fatalf("fv %d: reserve again: %v", active, err)
		}
		if got, gotImage := recordOf(t, f, "sb-1"); got || gotImage != "" {
			t.Errorf("fv %d: a new lifetime kept the old record: %v %q", active, got, gotImage)
		}
	}
}

// A confidential sandbox's disk move (plans/security-gaps-m1-m4.md D19)
// ends in the leader's swap: opReassign with the move's handoff token. The
// swap keeps the server's record, image and program and all, so the new
// owner's release reads the same record; a swap command that carries a
// record changes nothing. A replay of the swap (a log replayed after a
// leader change, or a second leader's late try) fails the owner fence and
// leaves owner and record as they were, and a move back keeps it too. No
// worker may send a reassign that carries a record.
func TestFSMDiskMoveKeepsTheConfidentialRecord(t *testing.T) {
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const other = "registry.example/app@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	measured := confidential.CommandText([]string{"/srv/app"})
	f := newPlacementFSM()
	f.activeFV.Store(confidentialCommandFSMOpsVersion)
	swap := func(from, to, token string) command {
		return command{Op: opReassign, SandboxID: "sb-1", OwnerNodeID: to, ExpectedIncarnationID: "inc-1",
			ExpectedOwnerNodeID: from, ExpectedOwnerNodeIDSet: true, ExpectedMoveToken: token, ReassignCause: reassignCauseFailover}
	}
	handoff := func(owner, token string) command {
		return command{Op: opMoveHandoff, SandboxID: "sb-1", ExpectedIncarnationID: "inc-1", ExpectedOwnerNodeID: owner, ExpectedOwnerNodeIDSet: true, MoveToken: token}
	}
	carrying := swap("wkr-2", "wkr-1", "tok-2")
	carrying.Confidential, carrying.ConfidentialImage = true, other
	carrying.ConfidentialCommand = confidential.CommandText([]string{"/bin/sh"})
	steps := []struct {
		name    string
		cmd     command
		fails   bool
		owner   string
		version int64
	}{
		{"reserve", command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: "inc-1", OwnerRef: "team:a",
			Spec: commandSpec(image, "/srv/app"), ExpiresUnix: time.Now().Add(time.Hour).Unix(), Confidential: true, ConfidentialImage: image,
			ConfidentialCommand: measured}, false, "wkr-1", 0},
		{"place", command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ExpectedIncarnationID: "inc-1"}, false, "wkr-1", 0},
		{"open the handoff", handoff("wkr-1", "tok-1"), false, "wkr-1", 0},
		{"the swap", swap("wkr-1", "wkr-2", "tok-1"), false, "wkr-2", 0},
		{"the swap replayed", swap("wkr-1", "wkr-2", "tok-1"), true, "wkr-2", 0},
		{"a move back", handoff("wkr-2", "tok-2"), false, "wkr-2", 0},
		{"its swap carries another record", carrying, false, "wkr-1", 0},
	}
	for i, s := range steps {
		res := applyFSMCommand(t, f, uint64(1+i), s.cmd)
		if err, _ := res.(error); (err != nil) != s.fails {
			t.Fatalf("%s: %v", s.name, err)
		}
		p, _ := f.get("sb-1")
		if strings.TrimSpace(p.OwnerNodeID) != s.owner {
			t.Fatalf("%s: owner %q, want %q", s.name, p.OwnerNodeID, s.owner)
		}
		if got, gotImage := recordOf(t, f, "sb-1"); !got || gotImage != image {
			t.Fatalf("%s: record %v %q", s.name, got, gotImage)
		}
		if got := recordCommandOf(t, f, "sb-1"); got != measured {
			t.Fatalf("%s: record's program %q, want %q", s.name, got, measured)
		}
	}
	st := fakeProposalState{placements: map[string]Placement{"sb-1": {SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: "inc-1"}}}
	if peerMayPropose(JoinRoleWorker, "wkr-1", carrying, st) {
		t.Fatal("a worker may send a reassign that carries a record")
	}
}

// A record that is not the reservation's own is refused: an image with no
// flag, a flag with another image, or a flag with no spec.
func TestFSMRefusesAConfidentialRecordNotItsOwn(t *testing.T) {
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	for name, cmd := range map[string]command{
		"an image with no flag": {Confidential: false, ConfidentialImage: image, Spec: confidentialSpec(image)},
		"another image":         {Confidential: true, ConfidentialImage: image + "x", Spec: confidentialSpec(image)},
		"no spec":               {Confidential: true, ConfidentialImage: image},
	} {
		f := newPlacementFSM()
		f.activeFV.Store(confidentialRecordFSMOpsVersion)
		cmd.Op, cmd.SandboxID, cmd.OwnerNodeID, cmd.IncarnationID = opReserve, "sb-1", "wkr-1", "inc-1"
		cmd.ExpiresUnix = time.Now().Add(time.Hour).Unix()
		if err, _ := applyFSMCommand(t, f, 1, cmd).(error); !errors.Is(err, ErrInvalidConfidentialRecord) {
			t.Errorf("%s: %v", name, err)
		}
		if _, ok := f.get("sb-1"); ok {
			t.Errorf("%s: a placement was written", name)
		}
	}
}

// The record rides the snapshot: a replica restored from one keeps it, so
// the plain sign route there still refuses the sandbox.
func TestFSMConfidentialRecordSnapshotRestore(t *testing.T) {
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	f := newPlacementFSM()
	f.activeFV.Store(confidentialRecordFSMOpsVersion)
	reserve := command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: "inc-1",
		Spec: confidentialSpec(image), ExpiresUnix: time.Now().Add(time.Hour).Unix(), Confidential: true, ConfidentialImage: image}
	if err, _ := applyFSMCommand(t, f, 1, reserve).(error); err != nil {
		t.Fatal(err)
	}
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if got, gotImage := recordOf(t, restored, "sb-1"); !got || gotImage != image {
		t.Fatalf("restored record %v %q", got, gotImage)
	}
}

// No node but a server proposes a record, in any op, whether or not
// servers sign yet; a worker's spec write that changes the image is still
// the worker's to make (the record keeps the server's image).
func TestConfidentialRecordOnlyFromServers(t *testing.T) {
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	st := fakeProposalState{placements: map[string]Placement{
		"sb-1": {SandboxID: "sb-1", OwnerNodeID: "wkr-1", Confidential: true, ConfidentialImage: image, Spec: confidentialSpec(image)},
	}}
	plain := func(img string) *models.CreateSandboxRequest { return &models.CreateSandboxRequest{Image: img} }
	for _, signing := range []bool{false, true} {
		st.signing = signing
		for _, tc := range []struct {
			name string
			cmd  command
			want bool
		}{
			{"reserve with a record", command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: plain(image), Confidential: true, ConfidentialImage: image}, false},
			{"reserve with only an image", command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: plain(image), ConfidentialImage: image}, false},
			{"a batch with a record", command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: plain(image), Confidential: true, ConfidentialImage: image}}}, false},
			{"place with a record", command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", Confidential: true, ConfidentialImage: "other"}, false},
			{"a spec write with a record", command{Op: opUpsertSpec, SandboxID: "sb-1", Spec: plain(image), Confidential: true, ConfidentialImage: image}, false},
			{"a spec write that changes the image", command{Op: opUpsertSpec, SandboxID: "sb-1", Spec: plain("other@sha256:22")}, true},
			{"reserve with none", command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: plain(image)}, true},
		} {
			if got := peerMayPropose(JoinRoleWorker, "wkr-1", tc.cmd, st); got != tc.want {
				t.Errorf("signing %v, %s: %v, want %v", signing, tc.name, got, tc.want)
			}
			if got := peerMayPropose(JoinRoleIngress, "gw-1", tc.cmd, st); got && hasConfidentialRecord(tc.cmd) {
				t.Errorf("signing %v, %s: a gateway may", signing, tc.name)
			}
		}
	}
	if !peerMayPropose(JoinRoleServer, "srv-1", command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: plain(image), Confidential: true, ConfidentialImage: image}, st) {
		t.Fatal("a server may not propose a record")
	}
}

// hasConfidentialRecord sees a record wherever a command can carry one: on
// the command, or on any reservation of a batch.
func TestHasConfidentialRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		cmd  command
		want bool
	}{
		{"none", command{Op: opReserve}, false},
		{"the flag", command{Op: opReserve, Confidential: true}, true},
		{"only an image", command{Op: opPlace, ConfidentialImage: "img"}, true},
		{"only a command", command{Op: opUpsertSpec, ConfidentialCommand: "image"}, true},
		{"a batch with none", command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "a"}, {SandboxID: "b"}}}, false},
		{"a batch whose second has the flag", command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "a"}, {SandboxID: "b", Confidential: true}}}, true},
		{"a batch whose first has only an image", command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "a", ConfidentialImage: "img"}}}, true},
		{"a batch whose second has only a command", command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "a"}, {SandboxID: "b", ConfidentialCommand: "sha256:00"}}}, true},
	} {
		if got := hasConfidentialRecord(tc.cmd); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	// A cluster with no FSM (not started) stamps nothing.
	var c *Cluster
	if got, image, cmd := c.confidentialRecord("wkr-1", &models.CreateSandboxRequest{Image: "img", Runtime: models.RuntimeFirecracker}); got || image != "" || cmd != "" {
		t.Fatalf("a nil cluster stamped %v %q %q", got, image, cmd)
	}
}

// Which creates get a record: a Firecracker one (named, or a template with
// no runtime) on a node that runs confidential guests; nothing else. The
// record's command is PCR16's cmd= text: "image" with no
// container_command, else the SHA-256 of its canonical encoding.
func TestConfidentialRecordFor(t *testing.T) {
	const image = "registry.example/app@sha256:11"
	const sh = "sha256:2ffa43b98c24b650046f2297bc0841298a7449ce5ae2ef76a60042b6a19e6890" // ["sh"], pkg/confidential/testdata
	for _, tc := range []struct {
		name        string
		node        bool
		spec        *models.CreateSandboxRequest
		want        bool
		wantImage   string
		wantCommand string
	}{
		{"firecracker-nitro on a confidential node", true, &models.CreateSandboxRequest{Image: " " + image + " ", Runtime: models.RuntimeFirecrackerNitro}, true, image, "image"},
		{"with a container_command", true, &models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro, ContainerCommand: []string{"sh"}}, true, image, sh},
		{"firecracker on a confidential node", true, &models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecracker}, true, image, "image"},
		{"a template with no runtime", true, &models.CreateSandboxRequest{Image: image, TemplateID: "tpl-1"}, true, image, "image"},
		{"docker on a confidential node", true, &models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeDocker, ContainerCommand: []string{"sh"}}, false, "", ""},
		{"no runtime, no template (docker)", true, &models.CreateSandboxRequest{Image: image}, false, "", ""},
		{"firecracker on another node", false, &models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro}, false, "", ""},
		{"no spec", true, nil, false, "", ""},
	} {
		got, gotImage, gotCommand := confidentialRecordFor(tc.node, tc.spec)
		if got != tc.want || gotImage != tc.wantImage || gotCommand != tc.wantCommand {
			t.Errorf("%s: %v %q %q, want %v %q %q", tc.name, got, gotImage, gotCommand, tc.want, tc.wantImage, tc.wantCommand)
		}
	}
}

// A server's reservation of a Firecracker sandbox on a node whose lease
// says it runs confidential guests carries the record to every replica;
// a docker create there, or any create before every server keeps the
// record, carries none.
func TestReserveOnTargetStampsTheConfidentialRecord(t *testing.T) {
	bc := newReserveTestCluster(t, 0, 8)
	worker, ok := bc.leader.gossip.lookupMember(bc.target.NodeID)
	if !ok {
		t.Fatal("no worker member")
	}
	snap := worker.Capacity
	snap.ConfidentialGuests = true
	bc.leader.capacityLeases = newCapacityLeaseCache(bc.leader.nodeID, nil, 0, nil)
	bc.leader.capacityLeases.setReported(bc.target.NodeID, snap, time.Now(), 0)
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	fc := &models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecracker, CPU: 1, MemoryMB: 64}
	docker := &models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeDocker, CPU: 1, MemoryMB: 64}
	ctx := context.Background()
	setFV := func(fv int) {
		for _, f := range bc.fsms {
			f.activeFV.Store(int64(fv))
		}
	}
	waitRecord := func(id string, want bool, wantCommand string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for _, f := range bc.fsms {
			for {
				p, ok := f.get(id)
				if ok {
					if p.Confidential != want || (want && p.ConfidentialImage != image) || p.ConfidentialCommand != wantCommand {
						t.Fatalf("%s on a replica: record %v %q %q, want %v %q", id, p.Confidential, p.ConfidentialImage, p.ConfidentialCommand, want, wantCommand)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s never reached a replica", id)
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}
	setFV(confidentialRecordFSMOpsVersion - 1)
	if err := bc.leader.ReserveOnTarget(ctx, "sb-old", bc.target, fc, PlacementSecrets{}, time.Minute); err != nil {
		t.Fatal(err)
	}
	waitRecord("sb-old", false, "")
	setFV(confidentialRecordFSMOpsVersion)
	if err := bc.leader.ReserveOnTarget(ctx, "sb-fc", bc.target, fc, PlacementSecrets{}, time.Minute); err != nil {
		t.Fatal(err)
	}
	// Version 23: the record, but no command yet (an older server would
	// drop it).
	waitRecord("sb-fc", true, "")
	setFV(confidentialCommandFSMOpsVersion)
	cmdSpec := *fc
	cmdSpec.ContainerCommand = []string{"sh"}
	if err := bc.leader.ReserveOnTarget(ctx, "sb-cmd", bc.target, &cmdSpec, PlacementSecrets{}, time.Minute); err != nil {
		t.Fatal(err)
	}
	waitRecord("sb-cmd", true, confidential.CommandText([]string{"sh"}))
	if err := bc.leader.ReserveOnTarget(ctx, "sb-docker", bc.target, docker, PlacementSecrets{}, time.Minute); err != nil {
		t.Fatal(err)
	}
	waitRecord("sb-docker", false, "")
	// The batch path stamps the same record.
	if err := bc.leader.ReserveBatchOnTargets(ctx, []PlacementReservation{{SandboxID: "sb-batch", Target: bc.target, Redacted: fc, TTL: time.Minute}}); err != nil {
		t.Fatal(err)
	}
	waitRecord("sb-batch", true, "image")
	// A node whose lease does not say so gets no record.
	snap.ConfidentialGuests = false
	bc.leader.capacityLeases.setReported(bc.target.NodeID, snap, time.Now(), 0)
	if err := bc.leader.ReserveOnTarget(ctx, "sb-plain", bc.target, fc, PlacementSecrets{}, time.Minute); err != nil {
		t.Fatal(err)
	}
	waitRecord("sb-plain", false, "")
}

// commandSpec is a confidential create of image whose container_command
// is argv.
func commandSpec(image string, argv ...string) *models.CreateSandboxRequest {
	s := confidentialSpec(image)
	s.ContainerCommand = argv
	return s
}

func recordCommandOf(t *testing.T, f *placementFSM, id string) string {
	t.Helper()
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.fullPlacementLocked(id)
	if !ok {
		t.Fatalf("%s: no placement", id)
	}
	return p.ConfidentialCommand
}

// The record's command (M3 PR 1) is the server's like the rest of it: the
// owner node rewrites the spec's command as it likes (a promote, a spec
// write, an orphan claim), and the record keeps the create's. Apply takes
// it from version 24 only, on every replica alike: at 23 the record has
// its image and no command (a replay of an older log adds none), below
// that no record at all. A snapshot carries it, and a new lifetime of the
// ID does not inherit it.
func TestFSMKeepsTheConfidentialCommand(t *testing.T) {
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	measured := confidential.CommandText([]string{"/srv/app", "--port", "8080"})
	for _, tc := range []struct {
		active      int
		wantFlag    bool
		wantCommand string
	}{
		{confidentialCommandFSMOpsVersion, true, measured},
		{confidentialCommandFSMOpsVersion - 1, true, ""},
		{confidentialRecordFSMOpsVersion - 1, false, ""},
	} {
		f := newPlacementFSM()
		f.activeFV.Store(int64(tc.active))
		inc := "inc-1"
		reserve := command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: inc, OwnerRef: "team:a",
			Spec: commandSpec(image, "/srv/app", "--port", "8080"), ExpiresUnix: time.Now().Add(time.Hour).Unix(),
			Confidential: true, ConfidentialImage: image, ConfidentialCommand: measured}
		if err, _ := applyFSMCommand(t, f, 1, reserve).(error); err != nil {
			t.Fatalf("fv %d: reserve: %v", tc.active, err)
		}
		other := commandSpec(image, "/bin/sh", "-c", "other")
		steps := []command{
			{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ExpectedIncarnationID: inc, Spec: other},
			{Op: opUpsertSpec, SandboxID: "sb-1", ExpectedIncarnationID: inc, Spec: other},
			{Op: opOrphanOwner, NodeID: "wkr-1"},
			{Op: opClaimOrphan, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: inc, Spec: commandSpec(image)},
			{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ExpectedIncarnationID: inc},
		}
		for i, cmd := range steps {
			if err, _ := applyFSMCommand(t, f, uint64(2+i), cmd).(error); err != nil {
				t.Fatalf("fv %d op %d: %v", tc.active, cmd.Op, err)
			}
			flag, _ := recordOf(t, f, "sb-1")
			if got := recordCommandOf(t, f, "sb-1"); flag != tc.wantFlag || got != tc.wantCommand {
				t.Errorf("fv %d after op %d: record %v command %q, want %v %q", tc.active, cmd.Op, flag, got, tc.wantFlag, tc.wantCommand)
			}
		}
		snap, err := f.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		sink := &memSnapshotSink{}
		if err := snap.Persist(sink); err != nil {
			t.Fatal(err)
		}
		restored := newPlacementFSM()
		if err := restored.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
			t.Fatal(err)
		}
		if got := recordCommandOf(t, restored, "sb-1"); got != tc.wantCommand {
			t.Errorf("fv %d: restored command %q, want %q", tc.active, got, tc.wantCommand)
		}
		if err, _ := applyFSMCommand(t, f, 20, command{Op: opDelete, SandboxID: "sb-1", ExpectedIncarnationID: inc}).(error); err != nil {
			t.Fatalf("fv %d: delete: %v", tc.active, err)
		}
		again := command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "wkr-2", IncarnationID: "inc-2", OwnerRef: "team:a",
			Spec: confidentialSpec(image), ExpiresUnix: time.Now().Add(time.Hour).Unix()}
		if err, _ := applyFSMCommand(t, f, 21, again).(error); err != nil {
			t.Fatalf("fv %d: reserve again: %v", tc.active, err)
		}
		if got := recordCommandOf(t, f, "sb-1"); got != "" {
			t.Errorf("fv %d: a new lifetime kept the old command %q", tc.active, got)
		}
	}
}

// A record's command that is not the reservation's own is refused at any
// version: a command with no flag, or a command that is not the spec's
// container_command. A record with no command (a server below version 24)
// is taken.
func TestFSMRefusesAConfidentialCommandNotItsOwn(t *testing.T) {
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	sh := confidential.CommandText([]string{"sh"})
	for _, tc := range []struct {
		name string
		cmd  command
		ok   bool
	}{
		{"a command with no flag", command{ConfidentialCommand: sh, Spec: commandSpec(image, "sh")}, false},
		{"another command", command{Confidential: true, ConfidentialImage: image, ConfidentialCommand: sh, Spec: commandSpec(image, "bash")}, false},
		{"a command for a create with none", command{Confidential: true, ConfidentialImage: image, ConfidentialCommand: sh, Spec: confidentialSpec(image)}, false},
		{"image for a create with a command", command{Confidential: true, ConfidentialImage: image, ConfidentialCommand: "image", Spec: commandSpec(image, "sh")}, false},
		{"the create's own command", command{Confidential: true, ConfidentialImage: image, ConfidentialCommand: sh, Spec: commandSpec(image, "sh")}, true},
		{"image for a create with none", command{Confidential: true, ConfidentialImage: image, ConfidentialCommand: "image", Spec: confidentialSpec(image)}, true},
		{"no command (version 23)", command{Confidential: true, ConfidentialImage: image, Spec: commandSpec(image, "sh")}, true},
	} {
		// Below 24 the command is neither checked nor kept, by any replica
		// (TestFSMConfidentialRecordFieldsBelowTheirVersion).
		for _, fv := range []int{confidentialRecordFSMOpsVersion, confidentialCommandFSMOpsVersion} {
			f := newPlacementFSM()
			f.activeFV.Store(int64(fv))
			cmd := tc.cmd
			cmd.Op, cmd.SandboxID, cmd.OwnerNodeID, cmd.IncarnationID = opReserve, "sb-1", "wkr-1", "inc-1"
			cmd.ExpiresUnix = time.Now().Add(time.Hour).Unix()
			ok := tc.ok || fv < confidentialCommandFSMOpsVersion
			err, _ := applyFSMCommand(t, f, 1, cmd).(error)
			if ok != (err == nil) || (!ok && !errors.Is(err, ErrInvalidConfidentialRecord)) {
				t.Errorf("fv %d, %s: %v", fv, tc.name, err)
			}
			if _, written := f.get("sb-1"); written != ok {
				t.Errorf("fv %d, %s: placement written %v", fv, tc.name, written)
			}
			if ok && fv < confidentialCommandFSMOpsVersion {
				if got := recordCommandOf(t, f, "sb-1"); got != "" {
					t.Errorf("fv %d, %s: command %q kept", fv, tc.name, got)
				}
			}
		}
	}
}

// A rolling upgrade (rule 6): a replica on an older build drops a record
// field it does not know, and a leader on that build passes a worker's
// proposal on as it came. So below a field's version a replica on this
// build must end in the same state as one that never saw the field: it
// neither refuses the entry for that field nor keeps it. From the version
// on, the same entry is refused.
func TestFSMConfidentialRecordFieldsBelowTheirVersion(t *testing.T) {
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	sh := confidential.CommandText([]string{"sh"})
	for _, tc := range []struct {
		name  string
		fv    int
		cmd   command
		strip func(command) command // what a replica on the older build decodes
	}{
		{"a command not the spec's, at 23", confidentialRecordFSMOpsVersion,
			command{Confidential: true, ConfidentialImage: image, ConfidentialCommand: sh, Spec: commandSpec(image, "bash")},
			func(c command) command { c.ConfidentialCommand = ""; return c }},
		{"a command with no flag, at 23", confidentialRecordFSMOpsVersion,
			command{ConfidentialCommand: sh, Spec: commandSpec(image, "sh")},
			func(c command) command { c.ConfidentialCommand = ""; return c }},
		{"an image not the spec's, at 22", confidentialRecordFSMOpsVersion - 1,
			command{Confidential: true, ConfidentialImage: image + "x", ConfidentialCommand: sh, Spec: commandSpec(image, "sh")},
			func(c command) command {
				c.Confidential, c.ConfidentialImage, c.ConfidentialCommand = false, "", ""
				return c
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var states []string
			for _, cmd := range []command{tc.cmd, tc.strip(tc.cmd)} {
				f := newPlacementFSM()
				f.activeFV.Store(int64(tc.fv))
				cmd.Op, cmd.SandboxID, cmd.OwnerNodeID, cmd.IncarnationID = opReserve, "sb-1", "wkr-1", "inc-1"
				cmd.ExpiresUnix = time.Now().Add(time.Hour).Unix()
				if err, _ := applyFSMCommand(t, f, 1, cmd).(error); err != nil {
					t.Fatalf("fv %d: %v", tc.fv, err)
				}
				flag, img := recordOf(t, f, "sb-1")
				p, _ := f.get("sb-1")
				states = append(states, fmt.Sprintf("owner %s record %v %q %q", p.OwnerNodeID, flag, img, recordCommandOf(t, f, "sb-1")))
			}
			if states[0] != states[1] {
				t.Fatalf("this build: %s; an older build: %s", states[0], states[1])
			}
			// From the field's version, the same entry is refused.
			f := newPlacementFSM()
			f.activeFV.Store(confidentialCommandFSMOpsVersion)
			cmd := tc.cmd
			cmd.Op, cmd.SandboxID, cmd.OwnerNodeID, cmd.IncarnationID = opReserve, "sb-1", "wkr-1", "inc-1"
			cmd.ExpiresUnix = time.Now().Add(time.Hour).Unix()
			if err, _ := applyFSMCommand(t, f, 1, cmd).(error); !errors.Is(err, ErrInvalidConfidentialRecord) {
				t.Fatalf("at %d: %v", confidentialCommandFSMOpsVersion, err)
			}
		})
	}
}

// No node but a server proposes a record's command, in any op; a worker's
// spec write that changes the command is still the worker's to make (the
// record keeps the server's, and the release checks the record).
func TestConfidentialCommandOnlyFromServers(t *testing.T) {
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	sh := confidential.CommandText([]string{"sh"})
	st := fakeProposalState{placements: map[string]Placement{
		"sb-1": {SandboxID: "sb-1", OwnerNodeID: "wkr-1", Confidential: true, ConfidentialImage: image, ConfidentialCommand: sh, Spec: commandSpec(image, "sh")},
	}}
	for _, tc := range []struct {
		name string
		cmd  command
		want bool
	}{
		{"reserve with only a command", command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: commandSpec(image, "sh"), ConfidentialCommand: sh}, false},
		{"a batch with only a command", command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: commandSpec(image, "sh"), ConfidentialCommand: sh}}}, false},
		{"place with a command", command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ConfidentialCommand: "image"}, false},
		{"a spec write with a command", command{Op: opUpsertSpec, SandboxID: "sb-1", Spec: commandSpec(image, "bash"), ConfidentialCommand: confidential.CommandText([]string{"bash"})}, false},
		{"a spec write that changes the command", command{Op: opUpsertSpec, SandboxID: "sb-1", Spec: commandSpec(image, "bash")}, true},
	} {
		if got := peerMayPropose(JoinRoleWorker, "wkr-1", tc.cmd, st); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if !peerMayPropose(JoinRoleServer, "srv-1", command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: commandSpec(image, "sh"),
		Confidential: true, ConfidentialImage: image, ConfidentialCommand: sh}, st) {
		t.Fatal("a server may not propose a record with a command")
	}
}

// The batch form carries the command both ways.
func TestReservationCommandCarriesTheConfidentialCommand(t *testing.T) {
	c := command{Op: opReserve, SandboxID: "sb-1", Confidential: true, ConfidentialImage: "img", ConfidentialCommand: "sha256:00"}
	r := reservationFromCommand(c)
	if r.ConfidentialCommand != "sha256:00" || commandFromReservation(r).ConfidentialCommand != "sha256:00" {
		t.Fatalf("reservation %+v", r)
	}
}
