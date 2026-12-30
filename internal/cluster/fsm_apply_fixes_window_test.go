package cluster

import (
	"bytes"
	"io"
	"reflect"
	"testing"
	"time"
)

// reusedIDStep is one entry of a reused-ID log and wkr-x's storage job
// after it: open, and listed as a reused ID's job.
type reusedIDStep struct {
	name   string
	cmd    command
	open   bool
	reused bool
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
// measured on the entries' own stamps, and never once the ID's storage
// was attested after the delete. Without the bound a report named the ID
// for the tombstone's whole life, so an uncordon or an attestation did
// not hold (the review's probe3 and probe4). The job is listed as a
// reused ID's while the new machine holds the ID, and not once the new
// machine is drained. wkr-live, never deleted, never gets a job. Each
// row also replays from a snapshot at every cut.
func TestReusedIDReportWindow(t *testing.T) {
	const del = int64(10_000_000_000) + 1
	window := int64(reusedIDReportWindow)
	day := int64(24 * time.Hour)
	rows := []struct {
		name    string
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
		{name: "an attestation from before the delete does not hold", before: []command{attestX(del - 1)}, tail: []reusedIDStep{
			{name: "report", cmd: owesX(1, 3, del+2), open: true, reused: true},
		}},
		// The cordon is still on when the report lands, after the window:
		// the drained check opens the job, and the fresh join leaves it.
		{name: "a job the cordon opened stays after a late fresh join",
			between: []reusedIDStep{{name: "report while cordoned", cmd: owesX(1, 3, del+window+1), open: true}},
			joinAt:  del + window + 2, join: reusedIDStep{open: true, reused: true},
			tail: []reusedIDStep{{name: "report after it", cmd: owesX(2, 3, del+window+3), open: true, reused: true}},
		},
		{name: "a drain of the new machine is not a reused ID's job", tail: []reusedIDStep{
			{name: "late report", cmd: owesX(1, 3, del+2), open: true, reused: true},
			{name: "uncordon", cmd: drainCmd("wkr-x", false, false, del+3)},
			{name: "drain the new machine", cmd: drainCmd("wkr-x", true, false, del+day), open: true},
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			joinAt := row.joinAt
			if joinAt == 0 {
				joinAt = del + 1
			}
			log := append(reusedIDLog(t, del, row.before, row.between, joinAt, row.join), row.tail...)
			f := newPlacementFSM()
			for i, s := range log {
				applyDenyLogAt(t, f, uint64(i+1), s.cmd)
				if got := reusedIDJobView(f); got.open != s.open || got.reused != s.reused || got.live {
					t.Fatalf("after %s: wkr-x job open %v reused %v, wkr-live job %v; want open %v reused %v and no wkr-live job",
						s.name, got.open, got.reused, got.live, s.open, s.reused)
				}
			}
			replayEveryCut(t, log, func(f *placementFSM) any {
				return []any{reusedIDJobView(f), f.drainedNodesSnapshot(), f.nodeStorageRetirementsSnapshot()}
			})
		})
	}
}

type reusedIDJob struct{ open, reused, live bool }

// reusedIDJobView reads wkr-x's job through the operator's view, and
// whether wkr-live has one.
func reusedIDJobView(f *placementFSM) reusedIDJob {
	var out reusedIDJob
	for _, v := range f.storageObligationViews(nil, time.Unix(0, 0)) {
		switch v.NodeID {
		case "wkr-x":
			out.open, out.reused = true, v.ReusedID
		case "wkr-live":
			out.live = true
		}
	}
	return out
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
