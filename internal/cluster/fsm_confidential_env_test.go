package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Regression tests for the record's sealed env (M3 PR 4, cluster version
// 25; CLAUDE.md "Cluster mode is fragile"): the digest of the create's
// sealed env, which the guest measures into PCR16 (env=) and a release
// reads from the record only. Like the record's command: stamped only by a
// server's reservation, kept by every later write the owner node makes,
// carried by snapshots and disk moves, applied and checked only from its
// version, never proposed by any other node.

// envSpec is a confidential create of image with box as its sealed env
// (nil for none). The FSM reads only the box's bytes, through its digest.
func envSpec(image string, box []byte) *models.CreateSandboxRequest {
	s := confidentialSpec(image)
	if box != nil {
		s.Confidential = &models.ConfidentialRequest{Profile: "sealed", SealedEnv: box}
	}
	return s
}

func recordEnvOf(t *testing.T, f *placementFSM, id string) string {
	t.Helper()
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.fullPlacementLocked(id)
	if !ok {
		t.Fatalf("%s: no placement", id)
	}
	return p.ConfidentialEnv
}

const envImage = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"

var (
	envBox     = []byte("aerolvm-envbox/1 the create's box")
	swappedBox = []byte("aerolvm-envbox/1 another box")
)

// The owner node rewrites its spec as it likes (a place, a spec write with
// another box, an orphan claim with none, a disk move's swap): the record
// keeps the create's env. Apply takes it from version 25 only, on every
// replica alike: at 24 the record has its image and command and no env.
// A snapshot carries it, and a new lifetime of the ID does not inherit it.
func TestFSMKeepsTheConfidentialEnv(t *testing.T) {
	digest := envbox.Digest(envBox)
	for _, tc := range []struct {
		active  int
		wantEnv string
	}{
		{confidentialEnvFSMOpsVersion, digest},
		{confidentialEnvFSMOpsVersion - 1, ""},
	} {
		f := newPlacementFSM()
		f.activeFV.Store(int64(tc.active))
		inc := "inc-1"
		reserve := command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: inc, OwnerRef: "team:a",
			Spec: envSpec(envImage, envBox), ExpiresUnix: time.Now().Add(time.Hour).Unix(),
			Confidential: true, ConfidentialImage: envImage, ConfidentialCommand: "image", ConfidentialEnv: digest}
		if err, _ := applyFSMCommand(t, f, 1, reserve).(error); err != nil {
			t.Fatalf("fv %d: reserve: %v", tc.active, err)
		}
		swap := func(from, to, token string) command {
			return command{Op: opReassign, SandboxID: "sb-1", OwnerNodeID: to, ExpectedIncarnationID: inc,
				ExpectedOwnerNodeID: from, ExpectedOwnerNodeIDSet: true, ExpectedMoveToken: token, ReassignCause: reassignCauseFailover}
		}
		carrying := swap("wkr-2", "wkr-1", "tok-2")
		carrying.Confidential, carrying.ConfidentialImage, carrying.ConfidentialEnv = true, envImage, envbox.Digest(swappedBox)
		steps := []command{
			{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ExpectedIncarnationID: inc, Spec: envSpec(envImage, swappedBox)},
			{Op: opUpsertSpec, SandboxID: "sb-1", ExpectedIncarnationID: inc, Spec: envSpec(envImage, nil)},
			{Op: opMoveHandoff, SandboxID: "sb-1", ExpectedIncarnationID: inc, ExpectedOwnerNodeID: "wkr-1", ExpectedOwnerNodeIDSet: true, MoveToken: "tok-1"},
			swap("wkr-1", "wkr-2", "tok-1"),
			{Op: opMoveHandoff, SandboxID: "sb-1", ExpectedIncarnationID: inc, ExpectedOwnerNodeID: "wkr-2", ExpectedOwnerNodeIDSet: true, MoveToken: "tok-2"},
			carrying,
			{Op: opOrphanOwner, NodeID: "wkr-1"},
			{Op: opClaimOrphan, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: inc, Spec: envSpec(envImage, swappedBox)},
			{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ExpectedIncarnationID: inc},
		}
		for i, cmd := range steps {
			if err, _ := applyFSMCommand(t, f, uint64(2+i), cmd).(error); err != nil {
				t.Fatalf("fv %d step %d (op %d): %v", tc.active, i, cmd.Op, err)
			}
			if got := recordEnvOf(t, f, "sb-1"); got != tc.wantEnv {
				t.Errorf("fv %d after step %d (op %d): env %q, want %q", tc.active, i, cmd.Op, got, tc.wantEnv)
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
		if got := recordEnvOf(t, restored, "sb-1"); got != tc.wantEnv {
			t.Errorf("fv %d: restored env %q, want %q", tc.active, got, tc.wantEnv)
		}
		if err, _ := applyFSMCommand(t, f, 30, command{Op: opDelete, SandboxID: "sb-1", ExpectedIncarnationID: inc}).(error); err != nil {
			t.Fatalf("fv %d: delete: %v", tc.active, err)
		}
		again := command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "wkr-2", IncarnationID: "inc-2", OwnerRef: "team:a",
			Spec: confidentialSpec(envImage), ExpiresUnix: time.Now().Add(time.Hour).Unix()}
		if err, _ := applyFSMCommand(t, f, 31, again).(error); err != nil {
			t.Fatalf("fv %d: reserve again: %v", tc.active, err)
		}
		if got := recordEnvOf(t, f, "sb-1"); got != "" {
			t.Errorf("fv %d: a new lifetime kept the old env %q", tc.active, got)
		}
	}
}

// From version 25 a record's env must be the spec's box's digest exactly:
// an env with no flag, another box's, one for a spec with none, and none
// for a spec with a box are all refused. Below 25 the env is neither
// checked nor kept.
func TestFSMRefusesAConfidentialEnvNotItsOwn(t *testing.T) {
	digest := envbox.Digest(envBox)
	record := func(env string, spec *models.CreateSandboxRequest) command {
		return command{Confidential: true, ConfidentialImage: envImage, ConfidentialCommand: "image", ConfidentialEnv: env, Spec: spec}
	}
	for _, tc := range []struct {
		name string
		cmd  command
		ok   bool
	}{
		{"an env with no flag", command{ConfidentialEnv: digest, Spec: envSpec(envImage, envBox)}, false},
		{"a swapped box's", record(envbox.Digest(swappedBox), envSpec(envImage, envBox)), false},
		{"an env for a create with none", record(digest, envSpec(envImage, nil)), false},
		{"no env for a create with a box", record("", envSpec(envImage, envBox)), false},
		{"the create's own box", record(digest, envSpec(envImage, envBox)), true},
		{"none for a create with none", record("", envSpec(envImage, nil)), true},
	} {
		for _, fv := range []int{confidentialEnvFSMOpsVersion - 1, confidentialEnvFSMOpsVersion} {
			f := newPlacementFSM()
			f.activeFV.Store(int64(fv))
			cmd := tc.cmd
			cmd.Op, cmd.SandboxID, cmd.OwnerNodeID, cmd.IncarnationID = opReserve, "sb-1", "wkr-1", "inc-1"
			cmd.ExpiresUnix = time.Now().Add(time.Hour).Unix()
			ok := tc.ok || fv < confidentialEnvFSMOpsVersion
			err, _ := applyFSMCommand(t, f, 1, cmd).(error)
			if ok != (err == nil) || (!ok && !errors.Is(err, ErrInvalidConfidentialRecord)) {
				t.Errorf("fv %d, %s: %v", fv, tc.name, err)
			}
			if _, written := f.get("sb-1"); written != ok {
				t.Errorf("fv %d, %s: placement written %v", fv, tc.name, written)
			}
			if ok && fv < confidentialEnvFSMOpsVersion {
				if got := recordEnvOf(t, f, "sb-1"); got != "" {
					t.Errorf("fv %d, %s: env %q kept", fv, tc.name, got)
				}
			}
		}
	}
}

// A rolling upgrade (rule 6): below 25 a replica on this build ends in the
// same state as one on an older build, which drops the field it does not
// know; from 25 the same entry is refused.
func TestFSMConfidentialEnvBelowItsVersion(t *testing.T) {
	for name, cmd := range map[string]command{
		"an env not the spec's": {Confidential: true, ConfidentialImage: envImage, ConfidentialCommand: "image",
			ConfidentialEnv: envbox.Digest(swappedBox), Spec: envSpec(envImage, envBox)},
		"an env with no flag": {ConfidentialEnv: envbox.Digest(envBox), Spec: envSpec(envImage, envBox)},
	} {
		t.Run(name, func(t *testing.T) {
			strip := cmd
			strip.ConfidentialEnv = ""
			var states []string
			for _, c := range []command{cmd, strip} {
				f := newPlacementFSM()
				f.activeFV.Store(confidentialEnvFSMOpsVersion - 1)
				c.Op, c.SandboxID, c.OwnerNodeID, c.IncarnationID = opReserve, "sb-1", "wkr-1", "inc-1"
				c.ExpiresUnix = time.Now().Add(time.Hour).Unix()
				if err, _ := applyFSMCommand(t, f, 1, c).(error); err != nil {
					t.Fatalf("fv %d: %v", confidentialEnvFSMOpsVersion-1, err)
				}
				flag, img := recordOf(t, f, "sb-1")
				states = append(states, fmt.Sprintf("record %v %q %q %q", flag, img, recordCommandOf(t, f, "sb-1"), recordEnvOf(t, f, "sb-1")))
			}
			if states[0] != states[1] {
				t.Fatalf("this build: %s; an older build: %s", states[0], states[1])
			}
			f := newPlacementFSM()
			f.activeFV.Store(confidentialEnvFSMOpsVersion)
			c := cmd
			c.Op, c.SandboxID, c.OwnerNodeID, c.IncarnationID = opReserve, "sb-1", "wkr-1", "inc-1"
			c.ExpiresUnix = time.Now().Add(time.Hour).Unix()
			if err, _ := applyFSMCommand(t, f, 1, c).(error); !errors.Is(err, ErrInvalidConfidentialRecord) {
				t.Fatalf("at %d: %v", confidentialEnvFSMOpsVersion, err)
			}
		})
	}
}

// No node but a server proposes a record's env, in any op; a worker's spec
// write that changes the box is still the worker's to make (the record
// keeps the server's, and the release checks the record). The batch form
// carries the env both ways.
func TestConfidentialEnvOnlyFromServers(t *testing.T) {
	digest := envbox.Digest(envBox)
	st := fakeProposalState{placements: map[string]Placement{
		"sb-1": {SandboxID: "sb-1", OwnerNodeID: "wkr-1", Confidential: true, ConfidentialImage: envImage, ConfidentialCommand: "image",
			ConfidentialEnv: digest, Spec: envSpec(envImage, envBox)},
	}}
	for _, tc := range []struct {
		name string
		cmd  command
		want bool
	}{
		{"reserve with only an env", command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: envSpec(envImage, envBox), ConfidentialEnv: digest}, false},
		{"a batch with only an env", command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: envSpec(envImage, envBox), ConfidentialEnv: digest}}}, false},
		{"place with an env", command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ConfidentialEnv: digest}, false},
		{"a spec write with an env", command{Op: opUpsertSpec, SandboxID: "sb-1", Spec: envSpec(envImage, swappedBox), ConfidentialEnv: envbox.Digest(swappedBox)}, false},
		{"a spec write that changes the box", command{Op: opUpsertSpec, SandboxID: "sb-1", Spec: envSpec(envImage, swappedBox)}, true},
	} {
		if got := peerMayPropose(JoinRoleWorker, "wkr-1", tc.cmd, st); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
		if got := peerMayPropose(JoinRoleIngress, "gw-1", tc.cmd, st); got && hasConfidentialRecord(tc.cmd) {
			t.Errorf("%s: a gateway may", tc.name)
		}
	}
	if !peerMayPropose(JoinRoleServer, "srv-1", command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-1", Spec: envSpec(envImage, envBox),
		Confidential: true, ConfidentialImage: envImage, ConfidentialCommand: "image", ConfidentialEnv: digest}, st) {
		t.Fatal("a server may not propose a record with an env")
	}
	c := command{Op: opReserve, SandboxID: "sb-1", Confidential: true, ConfidentialImage: "img", ConfidentialEnv: digest}
	if r := reservationFromCommand(c); r.ConfidentialEnv != digest || commandFromReservation(r).ConfidentialEnv != digest {
		t.Fatalf("reservation %+v", r)
	}
	if !hasConfidentialRecord(command{Op: opReserveBatch, Reservations: []reservationCommand{{SandboxID: "a"}, {SandboxID: "b", ConfidentialEnv: digest}}}) {
		t.Fatal("a batch whose second has only an env")
	}
}

// A server stamps the env's digest on a sealed-env create from version 25.
// It refuses such a create, with ErrConfidentialUnavailable (409), when the
// record could not name the box: below version 25 (a server that drops the
// field would leave the guest with no release), or on a node whose lease
// says it runs no confidential guests. A create with no box gets a record
// with none.
func TestReserveOnTargetStampsTheConfidentialEnv(t *testing.T) {
	bc := newReserveTestCluster(t, 0, 8)
	worker, ok := bc.leader.gossip.lookupMember(bc.target.NodeID)
	if !ok {
		t.Fatal("no worker member")
	}
	snap := worker.Capacity
	snap.ConfidentialGuests = true
	bc.leader.capacityLeases = newCapacityLeaseCache(bc.leader.nodeID, nil, 0, nil)
	bc.leader.capacityLeases.setReported(bc.target.NodeID, snap, time.Now(), 0)
	// Runtime firecracker, as TestReserveOnTargetStampsTheConfidentialRecord:
	// the bench worker's capacity is sized for it.
	sealed := &models.CreateSandboxRequest{Image: envImage, Runtime: models.RuntimeFirecracker, CPU: 1, MemoryMB: 64,
		Confidential: &models.ConfidentialRequest{Profile: "sealed", SealedEnv: envBox}}
	plain := &models.CreateSandboxRequest{Image: envImage, Runtime: models.RuntimeFirecracker, CPU: 1, MemoryMB: 64}
	ctx := context.Background()
	setFV := func(fv int) {
		for _, f := range bc.fsms {
			f.activeFV.Store(int64(fv))
		}
	}
	waitEnv := func(id, want string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for _, f := range bc.fsms {
			for {
				p, ok := f.get(id)
				if ok {
					if !p.Confidential || p.ConfidentialEnv != want {
						t.Fatalf("%s on a replica: record %v env %q, want %q", id, p.Confidential, p.ConfidentialEnv, want)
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
	setFV(confidentialEnvFSMOpsVersion - 1)
	if err := bc.leader.ReserveOnTarget(ctx, "sb-old", bc.target, sealed, PlacementSecrets{}, time.Minute); !errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("a sealed env at version %d = %v", confidentialEnvFSMOpsVersion-1, err)
	}
	if err := bc.leader.ReserveBatchOnTargets(ctx, []PlacementReservation{{SandboxID: "sb-old-batch", Target: bc.target, Redacted: sealed, TTL: time.Minute}}); !errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("a batched sealed env at version %d = %v", confidentialEnvFSMOpsVersion-1, err)
	}
	for _, f := range bc.fsms {
		if _, ok := f.get("sb-old"); ok {
			t.Fatal("a refused reservation was written")
		}
	}
	setFV(confidentialEnvFSMOpsVersion)
	if err := bc.leader.ReserveOnTarget(ctx, "sb-env", bc.target, sealed, PlacementSecrets{}, time.Minute); err != nil {
		t.Fatal(err)
	}
	waitEnv("sb-env", envbox.Digest(envBox))
	if err := bc.leader.ReserveBatchOnTargets(ctx, []PlacementReservation{{SandboxID: "sb-batch", Target: bc.target, Redacted: sealed, TTL: time.Minute}}); err != nil {
		t.Fatal(err)
	}
	waitEnv("sb-batch", envbox.Digest(envBox))
	if err := bc.leader.ReserveOnTarget(ctx, "sb-none", bc.target, plain, PlacementSecrets{}, time.Minute); err != nil {
		t.Fatal(err)
	}
	waitEnv("sb-none", "")
	// A node whose lease does not say it runs confidential guests: no
	// record, so no sealed env.
	snap.ConfidentialGuests = false
	bc.leader.capacityLeases.setReported(bc.target.NodeID, snap, time.Now(), 0)
	if err := bc.leader.ReserveOnTarget(ctx, "sb-plain-node", bc.target, sealed, PlacementSecrets{}, time.Minute); !errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("a sealed env on a node with no confidential guests = %v", err)
	}
}

// A reservation's retry, or a second reserve of the same ID, that carries
// another box never swaps the record's env or the spec's box: the same
// owner's retry only refreshes the reservation, another target's reserve
// and a reserve of a placed sandbox are refused.
func TestFSMReserveRetryKeepsTheFirstEnv(t *testing.T) {
	f := newPlacementFSM()
	f.activeFV.Store(int64(confidentialEnvFSMOpsVersion))
	exp := time.Now().Add(time.Hour).Unix()
	first := command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: "inc-1", OwnerRef: "team:a",
		Spec: envSpec(envImage, envBox), ExpiresUnix: exp,
		Confidential: true, ConfidentialImage: envImage, ConfidentialCommand: "image", ConfidentialEnv: envbox.Digest(envBox)}
	if err, _ := applyFSMCommand(t, f, 1, first).(error); err != nil {
		t.Fatal(err)
	}
	keeps := func(step string) {
		t.Helper()
		f.mu.RLock()
		p, ok := f.fullPlacementLocked("sb-1")
		f.mu.RUnlock()
		if !ok || p.ConfidentialEnv != envbox.Digest(envBox) || p.Spec == nil || p.Spec.Confidential == nil ||
			!bytes.Equal(p.Spec.Confidential.SealedEnv, envBox) {
			t.Fatalf("%s: the record's env is %q and the spec's box changed", step, p.ConfidentialEnv)
		}
	}
	retry := first
	retry.Spec = envSpec(envImage, swappedBox)
	retry.ConfidentialEnv = envbox.Digest(swappedBox)
	for _, step := range []struct {
		name string
		cmd  command
		want error // nil: applied, and changes neither
	}{
		{"the same owner's retry", retry, nil},
		{"another target's reserve", func() command { c := retry; c.OwnerNodeID = "wkr-2"; return c }(), ErrReservationConflict},
	} {
		err, _ := applyFSMCommand(t, f, 2, step.cmd).(error)
		if (step.want == nil) != (err == nil) || (step.want != nil && !errors.Is(err, step.want)) {
			t.Fatalf("%s = %v, want %v", step.name, err, step.want)
		}
		keeps(step.name)
	}
	place := command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", ExpectedIncarnationID: "inc-1", Spec: envSpec(envImage, envBox)}
	if err, _ := applyFSMCommand(t, f, 3, place).(error); err != nil {
		t.Fatal(err)
	}
	if err, _ := applyFSMCommand(t, f, 4, retry).(error); !errors.Is(err, ErrReservationConflict) {
		t.Fatalf("a reserve of a placed sandbox = %v", err)
	}
	keeps("placed")
}
