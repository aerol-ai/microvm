package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"
)

// reusedIDStep is one entry of a reused-ID log and wkr-x's storage job
// after it: open, listed as a reused ID's job, and listed as drained.
type reusedIDStep struct {
	name    string
	cmd     command
	open    bool
	reused  bool
	drained bool
}

// reusedIDLog: at the gate, wkr-x is deleted at del (the deny, then the
// cordon), then the steps of between, then a new machine joins as wkr-x
// at joinAt, which takes the cordon away; join says what wkr-x's job
// looks like after that. wkr-live is a member that was never deleted.
// before runs ahead of the delete.
func reusedIDLog(t *testing.T, del int64, before []command, between []reusedIDStep, joinAt int64, join reusedIDStep) []reusedIDStep {
	t.Helper()
	const stamp = int64(10_000_000_000)
	_, tok := testJoinToken(t, JoinRoleWorker, stamp, 0, true)
	log := []reusedIDStep{
		{name: "active", cmd: activeCmd(applyFixesFSMOpsVersion, 0, "v0.8.0", stamp)},
		{name: "token", cmd: putTokenCmd(tok, stamp)},
		{name: "admit old", cmd: admitCmd(tok.ID, "wkr-x", JoinRoleWorker, testKey("old"), stamp)},
		{name: "admit live", cmd: admitCmd(tok.ID, "wkr-live", JoinRoleWorker, testKey("live"), stamp)},
	}
	for _, cmd := range before {
		log = append(log, reusedIDStep{name: "before the delete", cmd: cmd})
	}
	log = append(log,
		reusedIDStep{name: "deny", cmd: denyCmd("wkr-x", del)},
		reusedIDStep{name: "cordon", cmd: drainCmd("wkr-x", true, false, del)},
	)
	log = append(log, between...)
	join.name, join.cmd = "fresh join", admitCmd(tok.ID, "wkr-x", JoinRoleWorker, testKey("new"), joinAt)
	return append(log, join)
}

// owesX is owner w1's report at the stamp at: owed deletes to wkr-x and
// one to wkr-live.
func owesX(seq uint64, owed int, at int64) command {
	return command{Op: opReportStorageObligations, StampUnixNano: at, ObligationReports: []StorageObligationReport{
		{Reporter: "w1", Seq: seq, Owed: map[string]int{"wkr-x": owed, "wkr-live": 1}},
	}}
}

func attestX(at int64) command {
	return command{Op: opRetireNodeStorage, NodeID: "wkr-x", StampUnixNano: at,
		StorageRetirement: &NodeStorageRetirement{NodeID: "wkr-x", AttestedUnixNano: at}}
}

// The late report's job of a reused ID (#2683 r2 review): a report opens
// the old machine's job only within reusedIDReportWindow of the delete,
// either way, measured on the entries' own stamps, and never once the
// ID's storage was attested at or after the delete. Without the bound a
// report named the ID for the tombstone's whole life, so an uncordon or
// an attestation did not hold (the review's probe3 and probe4); without
// the lower bound, a report a lagging leader stamped long before the
// delete opened one (r3 review P3-1, probe5). The job is listed as a
// reused ID's from the fresh join on, a drain of the new machine too (r3
// review P3-2), with the cordon as its own field. wkr-live, never
// deleted, never gets a job. Each row also replays from a snapshot at
// every cut.
func TestReusedIDReportWindow(t *testing.T) {
	const del = int64(10_000_000_000) + 1
	window := int64(reusedIDReportWindow)
	day := int64(24 * time.Hour)
	// lateDel leaves room for a stamp a window before the delete.
	lateDel := del + 2*int64(time.Hour)
	rows := []struct {
		name    string
		del     int64
		before  []command
		between []reusedIDStep
		joinAt  int64
		join    reusedIDStep
		tail    []reusedIDStep
	}{
		{name: "a report in the window", tail: []reusedIDStep{
			{name: "report", cmd: owesX(1, 3, del+2), open: true, reused: true},
		}},
		{name: "a report at the window's end", tail: []reusedIDStep{
			{name: "report", cmd: owesX(1, 3, del+window), open: true, reused: true},
		}},
		{name: "a report past the window", tail: []reusedIDStep{
			{name: "report", cmd: owesX(1, 3, del+window+1)},
		}},
		{name: "an unstamped report", tail: []reusedIDStep{
			{name: "report", cmd: owesX(1, 3, 0)},
		}},
		// r3 review P3-1: a leader whose clock is behind stamps the report
		// before the delete, though it applies after the fresh join.
		{name: "a report stamped the window before the delete", del: lateDel, tail: []reusedIDStep{
			{name: "report", cmd: owesX(1, 3, lateDel-window), open: true, reused: true},
		}},
		{name: "a report stamped further before the delete", del: lateDel, tail: []reusedIDStep{
			{name: "report", cmd: owesX(1, 3, lateDel-window-1)},
		}},
		// probe3: an uncordon holds once the window has passed.
		{name: "an uncordon, then reports for 89 days", tail: []reusedIDStep{
			{name: "late report", cmd: owesX(1, 3, del+2), open: true, reused: true},
			{name: "uncordon", cmd: drainCmd("wkr-x", false, false, del+3)},
			{name: "report 30 days later", cmd: owesX(2, 1, del+30*day)},
			{name: "uncordon again", cmd: drainCmd("wkr-x", false, false, del+30*day+1)},
			{name: "report 89 days later", cmd: owesX(3, 1, del+89*day)},
		}},
		// probe4: the attestation of the old disk holds.
		{name: "an attestation, then a debt to the new machine a day later", tail: []reusedIDStep{
			{name: "late report", cmd: owesX(1, 3, del+2), open: true, reused: true},
			{name: "report clears", cmd: owesX(2, 0, del+3), open: true, reused: true},
			{name: "attest old disk", cmd: attestX(del + 4)},
			{name: "debt to new, 1 day", cmd: owesX(3, 1, del+day)},
		}},
		{name: "an attestation holds inside the window too", tail: []reusedIDStep{
			{name: "late report", cmd: owesX(1, 3, del+2), open: true, reused: true},
			{name: "attest old disk", cmd: attestX(del + 3)},
			{name: "report in the window", cmd: owesX(2, 2, del+4)},
		}},
		// r3 review P2-1 and P3-3: the leader moves a reused ID's fence to
		// the delete's stamp (clampRetirementToReusedID), so that equal
		// stamp must count as attested since the delete.
		{name: "an attestation fenced at the delete's own stamp holds", tail: []reusedIDStep{
			{name: "late report", cmd: owesX(1, 3, del+2), open: true, reused: true},
			{name: "attest old disk, clamped", cmd: attestX(del)},
			{name: "report in the window", cmd: owesX(2, 2, del+4)},
		}},
		{name: "an attestation from before the delete does not hold", before: []command{attestX(del - 1)}, tail: []reusedIDStep{
			{name: "report", cmd: owesX(1, 3, del+2), open: true, reused: true},
		}},
		// The cordon is still on when the report lands, after the window:
		// the drained check opens the job, and the fresh join leaves it.
		{name: "a job the cordon opened stays after a late fresh join",
			between: []reusedIDStep{{name: "report while cordoned", cmd: owesX(1, 3, del+window+1), open: true, drained: true}},
			joinAt:  del + window + 2, join: reusedIDStep{open: true, reused: true},
			tail: []reusedIDStep{{name: "report after it", cmd: owesX(2, 3, del+window+3), open: true, reused: true}},
		},
		// r3 review P3-2: a drain of the new machine cordons the ID again,
		// but the job is still the old disk's.
		{name: "a drain of the new machine keeps the reused ID's mark", tail: []reusedIDStep{
			{name: "late report", cmd: owesX(1, 3, del+2), open: true, reused: true},
			{name: "uncordon", cmd: drainCmd("wkr-x", false, false, del+3)},
			{name: "drain the new machine", cmd: drainCmd("wkr-x", true, false, del+day), open: true, reused: true, drained: true},
		}},
		{name: "a drain inside the window keeps the mark", tail: []reusedIDStep{
			{name: "late report", cmd: owesX(1, 3, del+2), open: true, reused: true},
			{name: "drain the new machine", cmd: drainCmd("wkr-x", true, false, del+3), open: true, reused: true, drained: true},
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			rowDel := row.del
			if rowDel == 0 {
				rowDel = del
			}
			joinAt := row.joinAt
			if joinAt == 0 {
				joinAt = rowDel + 1
			}
			log := append(reusedIDLog(t, rowDel, row.before, row.between, joinAt, row.join), row.tail...)
			f := newPlacementFSM()
			for i, s := range log {
				applyDenyLogAt(t, f, uint64(i+1), s.cmd)
				want := reusedIDJob{open: s.open, reused: s.reused, drained: s.drained}
				if got := reusedIDJobView(f); got != want {
					t.Fatalf("after %s: wkr-x job %+v, want %+v (live: whether wkr-live has a job)", s.name, got, want)
				}
			}
			replayEveryCut(t, log, func(f *placementFSM) any {
				return []any{reusedIDJobView(f), f.drainedNodesSnapshot(), f.nodeStorageRetirementsSnapshot()}
			})
		})
	}
}

type reusedIDJob struct{ open, reused, drained, live bool }

// reusedIDJobView reads wkr-x's job through the operator's view, and
// whether wkr-live has one.
func reusedIDJobView(f *placementFSM) reusedIDJob {
	var out reusedIDJob
	for _, v := range f.storageObligationViews(nil, time.Unix(0, 0)) {
		if v.NoJob {
			// A debt with no job open is listed too; it is not a job.
			continue
		}
		switch v.NodeID {
		case "wkr-x":
			out.open, out.reused, out.drained = true, v.ReusedID, v.Drained
		case "wkr-live":
			out.live = true
		}
	}
	return out
}

// An attestation of a reused ID covers the old machine only (#2683 r3
// review P2-1). The runbook asks for one attestation of the old disk; its
// fence was the serving node's clock, so after a fresh join it also
// discharged the deletes of copies the new machine got after its join.
// The proposing side now moves the fence back to the delete's stamp: the
// serving node (RetireNodeStorage) and the leader (stampProposal), each
// from its own FSM. A copy sent before the delete is then discharged and
// one sent after the join is kept, by the outbox's rule (a copy newer
// than the fence still needs an ACK: dischargeRetiredStorageRecipients).
// An ID nobody rejoined, or an earlier fence, is left as it is.
func TestRetirementOfAReusedIDCoversTheOldMachineOnly(t *testing.T) {
	const del = int64(10_000_000_000) + 1
	minute := int64(time.Minute)
	joinAt := del + minute
	log := reusedIDLog(t, del, nil, nil, joinAt, reusedIDStep{})
	f := newPlacementFSM()
	for i, s := range log {
		applyDenyLogAt(t, f, uint64(i+1), s.cmd)
	}
	attestedLater := joinAt + 60*minute
	for _, tc := range []struct {
		name  string
		cmd   command
		fence int64
		moved bool
	}{
		{"after the fresh join", attestX(attestedLater), del, true},
		{"at the delete", attestX(del), del, false},
		{"before the delete", attestX(del - 1), del - 1, false},
		{"an ID nobody rejoined", command{Op: opRetireNodeStorage, NodeID: "wkr-live",
			StorageRetirement: &NodeStorageRetirement{NodeID: "wkr-live", AttestedUnixNano: attestedLater}}, attestedLater, false},
		{"another op", command{Op: opRevokeNodeStorage, NodeID: "wkr-x"}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent := tc.cmd
			clamped, moved := f.clampRetirementToReusedID(sent)
			if moved != tc.moved {
				t.Fatalf("moved %v, want %v", moved, tc.moved)
			}
			if tc.fence > 0 && clamped.StorageRetirement.AttestedUnixNano != tc.fence {
				t.Fatalf("fence %d, want %d", clamped.StorageRetirement.AttestedUnixNano, tc.fence)
			}
			if sent.StorageRetirement != nil && moved && sent.StorageRetirement.AttestedUnixNano != attestedLater {
				t.Fatal("the clamp changed the caller's attestation in place")
			}
			// The leader's stamp does the same to a forwarded proposal.
			c := &Cluster{nodeID: "s-1", fsm: f}
			payload := mustEncode(t, tc.cmd)
			out, cmd, err := c.stampProposal(payload, tc.cmd, "s-2", true)
			if err != nil {
				t.Fatal(err)
			}
			if tc.fence > 0 && cmd.StorageRetirement.AttestedUnixNano != tc.fence {
				t.Fatalf("leader's fence %d, want %d", cmd.StorageRetirement.AttestedUnixNano, tc.fence)
			}
			if decoded, err := decodeCommand(out); err != nil || (tc.fence > 0 && decoded.StorageRetirement.AttestedUnixNano != tc.fence) {
				t.Fatalf("the leader's payload: %+v, %v", decoded.StorageRetirement, err)
			}
		})
	}
	if _, moved := (*placementFSM)(nil).clampRetirementToReusedID(attestX(attestedLater)); moved {
		t.Fatal("a nil FSM moved a fence")
	}
	// The serving node clamps too (RetireNodeStorage), for a leader whose
	// build does not.
	serving := &Cluster{nodeID: "s-2", fsm: f}
	for _, tc := range []struct {
		nodeID string
		fence  int64
	}{{"wkr-x", del}, {"wkr-live", attestedLater}} {
		cmd := serving.retirementCommand(tc.nodeID, " op ", " disk gone ", time.Unix(0, attestedLater))
		r := cmd.StorageRetirement
		if cmd.Op != opRetireNodeStorage || cmd.NodeID != tc.nodeID || r == nil || r.NodeID != tc.nodeID ||
			r.Actor != "op" || r.Reason != "disk gone" || r.AttestedUnixNano != tc.fence {
			t.Fatalf("the serving node's attestation of %s: %+v, %+v; want the fence %d", tc.nodeID, cmd, r, tc.fence)
		}
	}
	before := time.Now().UnixNano()
	if r := (&Cluster{}).retirementCommand("wkr-x", "op", "", time.Time{}).StorageRetirement; r.AttestedUnixNano < before {
		t.Fatalf("an attestation with no time got %d, want now", r.AttestedUnixNano)
	}
	if _, moved := newPlacementFSM().clampRetirementToReusedID(attestX(attestedLater)); moved {
		t.Fatal("an FSM with no trust view yet moved a fence")
	}

	// The clamp takes no FSM lock: a proposal never waits behind an apply
	// that holds it (TestAuthoritativeRetirementReadHonoursItsDeadline
	// parks the FSM that way, then proposes an attestation).
	f.mu.Lock()
	fenced := make(chan int64, 1)
	go func() {
		cmd, _ := f.clampRetirementToReusedID(attestX(attestedLater))
		fenced <- cmd.StorageRetirement.AttestedUnixNano
	}()
	select {
	case got := <-fenced:
		f.mu.Unlock()
		if got != del {
			t.Fatalf("fence under a held FSM lock %d, want %d", got, del)
		}
	case <-time.After(5 * time.Second):
		f.mu.Unlock()
		t.Fatal("the clamp waited on the FSM's lock")
	}

	// A snapshot restore rebuilds what the clamp reads.
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	snap.Release()
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if cmd, moved := restored.clampRetirementToReusedID(attestX(attestedLater)); !moved || cmd.StorageRetirement.AttestedUnixNano != del {
		t.Fatalf("after a restore: moved %v, fence %d; want %d", moved, cmd.StorageRetirement.AttestedUnixNano, del)
	}

	// Applied, the clamped attestation keeps the new machine's deletes and
	// discharges the old machine's, and a report in the window opens no
	// job again.
	clamped, _ := f.clampRetirementToReusedID(attestX(attestedLater))
	applyDenyLogAt(t, f, uint64(len(log)+1), clamped)
	fence := time.Unix(0, f.nodeStorageRetirementsSnapshot()[0].AttestedUnixNano)
	if oldCopy := time.Unix(0, del-minute); oldCopy.After(fence) {
		t.Fatalf("a copy sent to the old machine at %v is newer than the fence %v: its delete would stay owed", oldCopy, fence)
	}
	if newCopy := time.Unix(0, joinAt+minute); !newCopy.After(fence) {
		t.Fatalf("a copy sent to the new machine at %v is not newer than the fence %v: its delete would be dropped", newCopy, fence)
	}
	applyDenyLogAt(t, f, uint64(len(log)+2), owesX(1, 3, del+2))
	if got := reusedIDJobView(f); got.open {
		t.Fatalf("a report after the clamped attestation opened a job: %+v", got)
	}
}

// TestAttestationWaitsForAViewBehindTheJoin: a server that restarted and
// has applied the log only up to the delete has no record of the fresh
// join yet, so its clamp would not move the fence. Neither the serving
// node nor the leader takes an attestation until its view has caught up;
// the operator gets a 503 to retry, on either side of a forward. Other
// ops are not held back.
func TestAttestationWaitsForAViewBehindTheJoin(t *testing.T) {
	const del = int64(10_000_000_000) + 1
	minute := int64(time.Minute)
	joinAt := del + minute
	log := reusedIDLog(t, del, nil, nil, joinAt, reusedIDStep{})
	behind := newPlacementFSM()
	for i, s := range log[:len(log)-1] {
		applyDenyLogAt(t, behind, uint64(i+1), s.cmd)
	}
	attestedLater := joinAt + 60*minute
	if _, moved := behind.clampRetirementToReusedID(attestX(attestedLater)); moved {
		t.Fatal("a view behind the join moved the fence: the test's view is not behind")
	}

	c := &Cluster{nodeID: "s-1", fsm: behind}
	c.catchingUp.Store(true)
	if err := c.RetireNodeStorage(context.Background(), "wkr-x", "op", "disk gone", time.Unix(0, attestedLater)); !errors.Is(err, ErrNotCaughtUp) {
		t.Fatalf("the serving node behind the join: %v, want ErrNotCaughtUp", err)
	}
	if got := behind.nodeStorageRetirementsSnapshot(); len(got) != 0 {
		t.Fatalf("a refused attestation was recorded: %+v", got)
	}
	if _, _, err := c.stampProposal(mustEncode(t, attestX(attestedLater)), attestX(attestedLater), "s-2", true); !errors.Is(err, ErrNotCaughtUp) {
		t.Fatalf("the leader behind the join: %v, want ErrNotCaughtUp", err)
	}
	report := owesX(1, 3, joinAt)
	if _, _, err := c.stampProposal(mustEncode(t, report), report, "s-2", true); err != nil {
		t.Fatalf("a catching-up leader refused another op: %v", err)
	}

	// The refusal crosses a forward as itself: 503, Retry-After, and the
	// sentinel back on the sender's side, not a leader change.
	if got := ApplyErrorStatus(ErrNotCaughtUp); got != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", got)
	}
	if got := ApplyErrorRetryAfterSeconds(ErrNotCaughtUp); got != CatchUpRetryAfterSeconds {
		t.Fatalf("Retry-After %d, want %d", got, CatchUpRetryAfterSeconds)
	}
	if err := forwardApplyStatus(http.StatusServiceUnavailable, ErrNotCaughtUp.Error()); !errors.Is(err, ErrNotCaughtUp) || errors.Is(err, ErrNotLeader) {
		t.Fatalf("forwarded refusal %v, want ErrNotCaughtUp", err)
	}

	// Caught up, with the join applied, both sides clamp to the delete.
	applyDenyLogAt(t, behind, uint64(len(log)), log[len(log)-1].cmd)
	c.catchingUp.Store(false)
	if _, cmd, err := c.stampProposal(mustEncode(t, attestX(attestedLater)), attestX(attestedLater), "s-2", true); err != nil || cmd.StorageRetirement.AttestedUnixNano != del {
		t.Fatalf("the caught-up leader: %v, fence %d; want %d", err, cmd.StorageRetirement.AttestedUnixNano, del)
	}
	if r := c.retirementCommand("wkr-x", "op", "", time.Unix(0, attestedLater)).StorageRetirement; r.AttestedUnixNano != del {
		t.Fatalf("the caught-up serving node's fence %d, want %d", r.AttestedUnixNano, del)
	}
}

// replayEveryCut checks replay safety: a snapshot taken after any prefix
// of log, restored, then the rest applied, ends in the same view as the
// whole log applied in one go.
func replayEveryCut(t *testing.T, log []reusedIDStep, view func(*placementFSM) any) {
	t.Helper()
	full := newPlacementFSM()
	for i, s := range log {
		applyDenyLogAt(t, full, uint64(i+1), s.cmd)
	}
	want := view(full)
	for cut := 1; cut < len(log); cut++ {
		prefix := newPlacementFSM()
		for i := 0; i < cut; i++ {
			applyDenyLogAt(t, prefix, uint64(i+1), log[i].cmd)
		}
		snap, err := prefix.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		sink := &memSnapshotSink{}
		if err := snap.Persist(sink); err != nil {
			t.Fatal(err)
		}
		snap.Release()
		resumed := newPlacementFSM()
		if err := resumed.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
			t.Fatal(err)
		}
		for i := cut; i < len(log); i++ {
			applyDenyLogAt(t, resumed, uint64(i+1), log[i].cmd)
		}
		if got := view(resumed); !reflect.DeepEqual(got, want) {
			t.Fatalf("cut after %s: resumed %+v, want %+v", log[cut-1].name, got, want)
		}
	}
}
