package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/pkg/models"
	secretspkg "github.com/aerol-ai/microvm/pkg/secrets"
)

// crFSM is a csFSM with a cell generation id and one share issued to
// holder 1 on gateway gw-1.
type crFSM struct {
	*csFSM
	gen string
	seq uint64
}

func newCRFSM(t *testing.T) *crFSM {
	t.Helper()
	h := &crFSM{csFSM: newCSFSM(t), gen: genID('a')}
	if got := h.apply(genChangeCmd(genBoot(h.gen))); asError(got) != nil {
		t.Fatalf("generation: %v", got)
	}
	r := h.issue(1, h.grant(20), csAmount(5, 5000, 5000))
	if !r.Changed {
		t.Fatalf("issue = %+v", r)
	}
	h.seq = r.Share.ShareSeq
	return h
}

// row is a journal row from holder 1's share, made on w1 for team risk,
// with its name keyed as the leader writes it (cutoffViewKeyed).
func (h *crFSM) row(id string) CutoffRegisterRow {
	return CutoffRegisterRow{SandboxID: id, IncarnationID: "cinc-" + id, WorkerID: "w1", GatewayID: "gw-1",
		HolderID: csHolder(1), ShareSeq: h.seq, Generation: h.gen, Amount: csAmount(1, 1000, 1000),
		View: CutoffPlacementView{OwnerAPIURL: "http://w1", OwnerRef: "team:risk",
			Spec: &models.CreateSandboxRequest{Image: "alpine", Name: crName("team:risk", id)}}}
}

// crName is sandbox id's test name, keyed for owner.
func crName(owner, id string) string { return QualifiedSandboxName(owner, "n-"+id) }

func (h *crFSM) register(rc CutoffRegisterCommand) CutoffRegisterResult {
	h.t.Helper()
	if rc.Generation == "" && rc.Keep == nil {
		rc.Generation = h.gen
	}
	if rc.WorkerID == "" && rc.Keep == nil {
		rc.WorkerID = "w1"
	}
	if rc.AuditExpiresUnix == 0 {
		rc.AuditExpiresUnix = time.Now().Add(time.Hour).Unix()
	}
	res := h.apply(command{Op: opRegisterCutoff, CutoffRegister: &rc})
	r, ok := res.(CutoffRegisterResult)
	if !ok {
		h.t.Fatalf("register answered %T %v", res, res)
	}
	h.checkLedger()
	return r
}

func (h *crFSM) one(r CutoffRegisterRow) CutoffRowOutcome {
	h.t.Helper()
	res := h.register(CutoffRegisterCommand{Rows: []CutoffRegisterRow{r}})
	if len(res.Rows) != 1 || res.Refused != "" {
		h.t.Fatalf("one row answered %+v", res)
	}
	return res.Rows[0]
}

func (h *crFSM) must(cmd command) {
	h.t.Helper()
	if got := h.apply(cmd); asError(got) != nil {
		h.t.Fatalf("op %d on %s: %v", cmd.Op, cmd.SandboxID, got)
	}
}

func (h *crFSM) placement(id string) (Placement, bool) {
	h.f.mu.RLock()
	defer h.f.mu.RUnlock()
	return h.f.fullPlacementLocked(id)
}

func (h *crFSM) outcome(id string) (CutoffStoredOutcome, bool) {
	l := h.ledger()
	s, ok := l.outcomes[cutoffRecordKey(id, "cinc-"+id)]
	return s, ok
}

func crPlace(id, owner, inc, ownerRef, name string) command {
	return command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, OwnerAPIURL: "http://" + owner, IncarnationID: inc,
		OwnerRef: ownerRef, Spec: &models.CreateSandboxRequest{Image: "alpine", Name: name}}
}

func crReserve(id, owner, inc string) command {
	return command{Op: opReserve, SandboxID: id, OwnerNodeID: owner, IncarnationID: inc, OwnerRef: "team:risk",
		ExpiresUnix: time.Now().Add(time.Hour).Unix(), Spec: &models.CreateSandboxRequest{Image: "alpine", Name: crName("team:risk", id)}}
}

func crDelete(id, inc string) command {
	return command{Op: opDelete, SandboxID: id, ExpectedIncarnationID: inc, ExpiresUnix: time.Now().Add(time.Hour).Unix()}
}

// TestCutoffRegisterDecisionTable: one case per row of the design note's
// 9.2 table, in its order. Every outcome is stored, a re-sent row gets the
// same answer and changes nothing, and only rows 6 to 9 place the copy:
// on its worker, with its own incarnation.
func TestCutoffRegisterDecisionTable(t *testing.T) {
	const id = "sb-x"
	cases := []struct {
		name     string
		setup    func(h *crFSM)
		edit     func(r *CutoffRegisterRow)
		want     string
		name2    bool // NameDropped
		quota    bool // OverQuota
		placed   bool // the copy is the row afterwards
		settles  bool // the share's spend is touched (it is issued here, so: never)
		ownerWas string
	}{
		{name: "2b another share", edit: func(r *CutoffRegisterRow) { r.ShareSeq += 7 }, want: CutoffOutcomeNotIssued},
		{name: "2b another gateway", edit: func(r *CutoffRegisterRow) { r.GatewayID = "gw-2" }, want: CutoffOutcomeNotIssued},
		{name: "2b another holder", edit: func(r *CutoffRegisterRow) { r.HolderID = csHolder(2) }, want: CutoffOutcomeNotIssued},
		{name: "3 this lifetime deleted", setup: func(h *crFSM) {
			h.must(crPlace(id, "w1", "cinc-"+id, "team:risk", ""))
			h.must(crDelete(id, "cinc-"+id))
		}, want: CutoffOutcomeDeleted},
		{name: "4 deleted in the cut", edit: func(r *CutoffRegisterRow) { r.DeletedInCut = true }, want: CutoffOutcomeDeletedInCut},
		{name: "5 placed", setup: func(h *crFSM) { h.must(crPlace(id, "w2", "inc-w2", "team:risk", "")) },
			want: CutoffOutcomeLostToPlaced, ownerWas: "w2"},
		{name: "5 orphaned", setup: func(h *crFSM) {
			h.must(crPlace(id, "w2", "inc-w2", "team:risk", ""))
			h.must(command{Op: opReassign, SandboxID: id, ExpectedIncarnationID: "inc-w2"})
		}, want: CutoffOutcomeLostToPlaced},
		{name: "5 deleting", setup: func(h *crFSM) {
			h.must(crPlace(id, "w2", "inc-w2", "team:risk", ""))
			h.must(command{Op: opBeginDelete, SandboxID: id, ExpectedIncarnationID: "inc-w2", ExpectedOwnerNodeID: "w2",
				ExpectedOwnerNodeIDSet: true, ExpiresUnix: time.Now().Add(time.Hour).Unix()})
		}, want: CutoffOutcomeLostToPlaced, ownerWas: "w2"},
		{name: "5b tombstone of the tenant", setup: func(h *crFSM) {
			h.window(cutoffWindowOpen, cutoffOpenTermStart)
			h.must(crPlace(id, "w2", "inc-w2", "team:risk", ""))
			h.must(command{Op: opDelete, SandboxID: id, ExpectedIncarnationID: "inc-w2"})
		}, want: CutoffOutcomeLostToDeleted},
		{name: "5b tombstone with no tenant", setup: func(h *crFSM) {
			h.window(cutoffWindowOpen, cutoffOpenTermStart)
			h.must(crPlace(id, "w2", "inc-w2", "", ""))
			h.must(command{Op: opDelete, SandboxID: id, ExpectedIncarnationID: "inc-w2"})
		}, want: CutoffOutcomeLostToDeleted},
		{name: "5b deleted lifecycle, another incarnation", setup: func(h *crFSM) {
			h.must(crPlace(id, "w2", "inc-w2", "team:risk", ""))
			h.must(crDelete(id, "inc-w2"))
		}, want: CutoffOutcomeLostToDeleted},
		{name: "5b another tenant's delete does not match", setup: func(h *crFSM) {
			h.window(cutoffWindowOpen, cutoffOpenTermStart)
			h.must(crPlace(id, "w2", "inc-w2", "team:other", ""))
			h.must(crDelete(id, "inc-w2"))
		}, want: CutoffOutcomeRegistered, placed: true},
		{name: "6 a reservation gives way", setup: func(h *crFSM) { h.must(crReserve(id, "w2", "rinc")) },
			want: CutoffOutcomeReplacedReservation, placed: true},
		{name: "7 name taken in the team", setup: func(h *crFSM) { h.must(crPlace("sb-other", "w2", "inc-o", "team:risk", crName("team:risk", id))) },
			want: CutoffOutcomeNameDropped, name2: true, placed: true},
		{name: "7 another team's same name is no clash", setup: func(h *crFSM) {
			h.must(crPlace("sb-other", "w2", "inc-o", "team:x", crName("team:x", id)))
		}, want: CutoffOutcomeRegistered, placed: true},
		{name: "7 an operator's same plain name is no clash", setup: func(h *crFSM) {
			h.must(crPlace("sb-other", "w2", "inc-o", "", "n-"+id))
		}, want: CutoffOutcomeRegistered, placed: true},
		{name: "8 over quota", setup: func(h *crFSM) {
			h.must(command{Op: opPutTeamQuota, StampUnixNano: 1, TeamQuota: &TeamQuotaRecord{Team: "risk", MaxSandboxes: 1}})
			h.must(crPlace("sb-other", "w2", "inc-o", "team:risk", ""))
		}, want: CutoffOutcomeOverQuota, quota: true, placed: true},
		{name: "7 and 8", setup: func(h *crFSM) {
			h.must(command{Op: opPutTeamQuota, StampUnixNano: 1, TeamQuota: &TeamQuotaRecord{Team: "risk", MaxSandboxes: 1}})
			h.must(crPlace("sb-other", "w2", "inc-o", "team:risk", crName("team:risk", id)))
		}, want: CutoffOutcomeNameDropped, name2: true, quota: true, placed: true},
		{name: "9 registered", want: CutoffOutcomeRegistered, placed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCRFSM(t)
			if tc.setup != nil {
				tc.setup(h)
			}
			r := h.row(id)
			if tc.edit != nil {
				tc.edit(&r)
			}
			before, existed := h.placement(id)
			u := h.ledger().outstanding
			o := h.one(r)
			if o.Outcome != tc.want || o.NameDropped != tc.name2 || o.OverQuota != tc.quota || o.Repeat || o.DecidedUnix == 0 {
				t.Fatalf("answer = %+v, want %s (name dropped %t, over quota %t)", o, tc.want, tc.name2, tc.quota)
			}
			if s, ok := h.f.cutoff.outcomes[cutoffRecordKey(r.SandboxID, r.IncarnationID)]; !ok || s.Outcome != tc.want ||
				s.HolderID != r.HolderID || s.ShareSeq != r.ShareSeq || s.DecidedUnix != o.DecidedUnix {
				t.Fatalf("stored = %+v, %t", s, ok)
			}
			if got := h.ledger().outstanding; got != u {
				t.Fatalf("U moved for a record of an issued share: %+v -> %+v", u, got)
			}
			after, exists := h.placement(id)
			if tc.placed {
				if !exists || after.IsReserved() || after.OwnerNodeID != "w1" || after.IncarnationID != r.IncarnationID ||
					after.OwnerRef != "team:risk" || after.OwnerAPIURL != "http://w1" {
					t.Fatalf("placement after = %+v, %t", after, exists)
				}
				if wantName := map[bool]string{true: "", false: crName("team:risk", id)}[tc.name2]; after.Spec == nil || after.Spec.Name != wantName {
					t.Fatalf("placed with name %q, want %q", after.Spec.Name, wantName)
				}
			} else if exists != existed || exists && (after.Version != before.Version || after.OwnerNodeID != tc.ownerWas) {
				t.Fatalf("a non-placing row changed the placement: %+v -> %+v", before, after)
			}
			// Row 2: the same answer, nothing changes.
			again := h.one(r)
			if again.Outcome != o.Outcome || !again.Repeat || again.DecidedUnix != o.DecidedUnix ||
				again.NameDropped != o.NameDropped || again.OverQuota != o.OverQuota {
				t.Fatalf("re-sent row = %+v, first %+v", again, o)
			}
			if p, ok := h.placement(id); ok != exists || ok && p.Version != after.Version {
				t.Fatal("a re-sent row changed the placement")
			}
		})
	}
}

// TestCutoffRegisterRowEffects pins what the table's FSM-change column
// says beyond the outcome: row 4's lifecycle record and tombstone, row 6's
// reservation that cannot be promoted after, and that a record from a share
// is proof of a cut (round-4 review P3-1).
func TestCutoffRegisterRowEffects(t *testing.T) {
	t.Run("4 writes the lifecycle record and a tombstone", func(t *testing.T) {
		h := newCRFSM(t)
		r := h.row("sb-del")
		r.DeletedInCut = true
		r.View = CutoffPlacementView{OwnerRef: "team:risk"} // a deleted row needs no placement
		if o := h.one(r); o.Outcome != CutoffOutcomeDeletedInCut {
			t.Fatalf("answer = %+v", o)
		}
		h.f.mu.RLock()
		retained := h.f.deletedLifecycleRetainedLocked("sb-del", "cinc-sb-del")
		tomb := h.f.cutoffTombstoneMatchLocked("sb-del", "team:risk")
		acl := h.f.auditACLs[auditACLKey("sb-del", "cinc-sb-del")]
		h.f.mu.RUnlock()
		if !retained || !tomb || acl.OwnerRef != "team:risk" || !reflect.DeepEqual(acl.AuditNodeIDs, []string{"w1"}) {
			t.Fatalf("lifecycle %t, tombstone %t, acl %+v", retained, tomb, acl)
		}
		if w := h.ledger().window; !w.open || !w.sawCut {
			t.Fatalf("window = %+v", w)
		}
		// The same lifetime sent again by another path is row 3 now.
		r2 := r
		r2.DeletedInCut = false
		r2.View = h.row("sb-del").View
		r2.IncarnationID = "cinc-sb-del"
		h.f.mu.Lock()
		delete(h.f.cutoff.outcomes, cutoffRecordKey("sb-del", "cinc-sb-del"))
		h.f.mu.Unlock()
		if o := h.one(r2); o.Outcome != CutoffOutcomeDeleted {
			t.Fatalf("after row 4, the lifetime = %+v", o)
		}
	})
	t.Run("6 the reserving node's promote then fails", func(t *testing.T) {
		h := newCRFSM(t)
		h.must(crReserve("sb-r", "w2", "rinc"))
		if o := h.one(h.row("sb-r")); o.Outcome != CutoffOutcomeReplacedReservation {
			t.Fatalf("answer = %+v", o)
		}
		got := h.apply(command{Op: opPlace, SandboxID: "sb-r", OwnerNodeID: "w2", ExpectedIncarnationID: "rinc"})
		if !errors.Is(asError(got), ErrIncarnationConflict) {
			t.Fatalf("the late promote = %v", got)
		}
		if p, _ := h.placement("sb-r"); p.OwnerNodeID != "w1" || p.IncarnationID != "cinc-sb-r" {
			t.Fatalf("placement = %+v", p)
		}
	})
	t.Run("a register is proof of a cut", func(t *testing.T) {
		h := newCRFSM(t)
		if w := h.ledger().window; w.open {
			t.Fatal("the window is open before")
		}
		h.one(h.row("sb-a"))
		if w := h.ledger().window; !w.open || !w.sawCut {
			t.Fatalf("window after a register = %+v", w)
		}
		// A row that is not_issued proves nothing.
		h2 := newCRFSM(t)
		r := h2.row("sb-b")
		r.ShareSeq += 9
		h2.one(r)
		if w := h2.ledger().window; w.open {
			t.Fatalf("a not_issued row opened the window: %+v", w)
		}
	})
}

// TestCutoffRegisterGeneration: the batch carries the id its worker
// confirmed, and a row's own generation decides restore_hold (design note
// 9.1, 10.1; 16.1 P3-5).
func TestCutoffRegisterGeneration(t *testing.T) {
	h := newCRFSM(t)
	// A batch for another id is refused whole, before any row is read.
	r := h.row("sb-a")
	if res := h.register(CutoffRegisterCommand{Generation: genID('b'), Rows: []CutoffRegisterRow{r}}); res.Refused != cutoffRegisterRefusedGeneration || len(res.Rows) != 0 {
		t.Fatalf("batch of another id = %+v", res)
	}
	if _, ok := h.outcome("sb-a"); ok {
		t.Fatal("a refused batch stored an outcome")
	}
	// Under the bootstrap id, a record signed before the cell had an id
	// registers.
	r.Generation = ""
	if o := h.one(r); o.Outcome != CutoffOutcomeRegistered {
		t.Fatalf("an empty generation under the bootstrap id = %+v", o)
	}

	// After a restore, both the old id and an empty one are held, with no
	// change and no stored outcome; only the admin's keep places them.
	h.must(genChangeCmd(genRestore(genID('b'), h.gen, h.index)))
	h.gen = genID('b')
	u := h.ledger().outstanding
	for _, gen := range []string{genID('a'), ""} {
		r := h.row("sb-old" + gen)
		r.Generation = gen
		if o := h.one(r); o.Outcome != CutoffOutcomeRestoreHold || o.Repeat || o.DecidedUnix != 0 {
			t.Fatalf("row of generation %q = %+v", gen, o)
		}
		if _, ok := h.placement(r.SandboxID); ok {
			t.Fatal("a held row was placed")
		}
		if _, ok := h.outcome(r.SandboxID); ok {
			t.Fatal("a held row stored an outcome")
		}
	}
	if h.ledger().outstanding != u {
		t.Fatal("a held row settled spend")
	}
	if !cutoffGenerationCurrent(genID('b'), CellGeneration{ID: genID('b'), Reason: CellGenerationRestore}) ||
		cutoffGenerationCurrent("", CellGeneration{ID: genID('b'), Reason: CellGenerationRecoverQuorum}) {
		t.Fatal("cutoffGenerationCurrent")
	}
	// A cell with no id refuses every batch.
	h2 := newCSFSM(t)
	res := h2.apply(command{Op: opRegisterCutoff, CutoffRegister: &CutoffRegisterCommand{WorkerID: "w1", Generation: genID('a'), Rows: []CutoffRegisterRow{r}}})
	if got, ok := res.(CutoffRegisterResult); !ok || got.Refused != cutoffRegisterRefusedGeneration {
		t.Fatalf("a cell with no id = %+v", res)
	}
}

// TestCutoffRegisterSettles: a decided record leaves U one record at a
// time (design note 9.5), and an ack after the register does not count it
// again (16.1 P3-1).
func TestCutoffRegisterSettles(t *testing.T) {
	t.Run("an acked record leaves unsettled", func(t *testing.T) {
		h := newCRFSM(t)
		rec := CutoffShareRecord{SandboxID: "sb-a", IncarnationID: "cinc-sb-a", WorkerID: "w1", Amount: csAmount(1, 1000, 1000)}
		h.share(opAckCutoffShare, CutoffShareCommand{HolderID: csHolder(1), ShareSeq: h.seq, Records: []CutoffShareRecord{rec,
			{SandboxID: "sb-b", IncarnationID: "cinc-sb-b", WorkerID: "w1", Amount: csAmount(1, 1000, 1000)}}})
		if u := h.ledger().outstanding; u != csAmount(2, 2000, 2000) {
			t.Fatalf("U after the ack = %+v", u)
		}
		if o := h.one(h.row("sb-a")); o.Outcome != CutoffOutcomeRegistered {
			t.Fatalf("answer = %+v", o)
		}
		l := h.ledger()
		if _, open := l.unsettled[cutoffRecordKey("sb-a", "cinc-sb-a")]; open || l.outstanding != csAmount(1, 1000, 1000) {
			t.Fatalf("after the register: unsettled %v, U %+v", l.unsettled, l.outstanding)
		}
		// Row 2b reads the acked record itself: one from that share that
		// the ack did not list was never spent from it.
		r := h.row("sb-z")
		if o := h.one(r); o.Outcome != CutoffOutcomeNotIssued {
			t.Fatalf("a record the ack did not list = %+v", o)
		}
		// An acked record names its share: another holder's seq does not
		// match it.
		r = h.row("sb-b")
		r.HolderID = csHolder(3)
		if o := h.one(r); o.Outcome != CutoffOutcomeNotIssued {
			t.Fatalf("an acked record under another holder = %+v", o)
		}
	})
	t.Run("an ack after the register skips the record", func(t *testing.T) {
		h := newCRFSM(t)
		h.one(h.row("sb-a"))
		if u := h.ledger().outstanding; u != csAmount(5, 5000, 5000) {
			t.Fatalf("U while the share is issued = %+v", u)
		}
		h.share(opAckCutoffShare, CutoffShareCommand{HolderID: csHolder(1), ShareSeq: h.seq, Records: []CutoffShareRecord{
			{SandboxID: "sb-a", IncarnationID: "cinc-sb-a", WorkerID: "w1", Amount: csAmount(1, 1000, 1000)},
			{SandboxID: "sb-b", IncarnationID: "cinc-sb-b", WorkerID: "w1", Amount: csAmount(1, 1000, 1000)}}})
		l := h.ledger()
		if _, back := l.unsettled[cutoffRecordKey("sb-a", "cinc-sb-a")]; back || len(l.unsettled) != 1 || l.outstanding != csAmount(1, 1000, 1000) {
			t.Fatalf("after the ack: unsettled %v, U %+v", l.unsettled, l.outstanding)
		}
		// The over-share check still counts every record of the ack.
		h2 := newCRFSM(t)
		h2.one(h2.row("sb-a"))
		recs := make([]CutoffShareRecord, 0, 6)
		for _, id := range []string{"sb-a", "sb-1", "sb-2", "sb-3", "sb-4", "sb-5"} {
			recs = append(recs, CutoffShareRecord{SandboxID: id, IncarnationID: "cinc-" + id, WorkerID: "w1", Amount: csAmount(1, 0, 0)})
		}
		if r := h2.share(opAckCutoffShare, CutoffShareCommand{HolderID: csHolder(1), ShareSeq: h2.seq, Records: recs}); r.Refused != cutoffRefusedOverShare {
			t.Fatalf("six records from a five share = %+v", r)
		}
	})
	t.Run("a record of an expired share lowers it", func(t *testing.T) {
		h := newCRFSM(t)
		h.share(opExpireCutoffShare, CutoffShareCommand{HolderID: csHolder(1), ShareSeq: h.seq})
		h.one(h.row("sb-a"))
		l := h.ledger()
		if s := l.unknown[h.seq]; s.Amount != csAmount(4, 4000, 4000) || l.outstanding != csAmount(4, 4000, 4000) {
			t.Fatalf("unknown %+v, U %+v", s, l.outstanding)
		}
		// Never below zero: a record larger than what is left takes the rest.
		r := h.row("sb-big")
		r.Amount = csAmount(1, 9000, 9000)
		h.one(r)
		if s := h.ledger().unknown[h.seq]; s.Amount != csAmount(3, 0, 0) {
			t.Fatalf("unknown after a large record = %+v", s)
		}
		// An expired share names its holder and its gateway: a record with
		// its seq under another holder, or from another gateway, was never
		// spent from it, and takes nothing from it.
		for name, edit := range map[string]func(*CutoffRegisterRow){
			"another holder":  func(r *CutoffRegisterRow) { r.HolderID = csHolder(3) },
			"another gateway": func(r *CutoffRegisterRow) { r.GatewayID = "gw-2" },
		} {
			r := h.row("sb-" + strings.ReplaceAll(name, " ", "-"))
			edit(&r)
			if o := h.one(r); o.Outcome != CutoffOutcomeNotIssued {
				t.Fatalf("a record of the expired share under %s = %+v", name, o)
			}
			if s := h.ledger().unknown[h.seq]; s.Amount != csAmount(3, 0, 0) {
				t.Fatalf("a record under %s lowered the share: %+v", name, s)
			}
		}
	})
}

// TestCutoffRegister2bDependsOnOrder: row 2b is checked per record, so
// the answer to one row depends on whether it comes before or after its
// share's ack (#2142). Before the ack the share is issued, and the row
// registers. After an ack that did not report it, the share no longer
// counts as issued and nothing names the record, so the row is not_issued.
func TestCutoffRegister2bDependsOnOrder(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ackFirst bool
		want     string
	}{
		{name: "before the ack", want: CutoffOutcomeRegistered},
		{name: "after an ack that did not report it", ackFirst: true, want: CutoffOutcomeNotIssued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCRFSM(t)
			ack := func() {
				h.share(opAckCutoffShare, CutoffShareCommand{HolderID: csHolder(1), ShareSeq: h.seq})
			}
			if tc.ackFirst {
				ack()
			}
			if o := h.one(h.row("sb-a")); o.Outcome != tc.want {
				t.Fatalf("the row's answer = %+v, want %s", o, tc.want)
			}
			h.checkLedger()
		})
	}
}

// TestCutoffRegisterPrunesClosedRows: a closed row's outcome goes once its
// share has settled, and stays while it has not.
func TestCutoffRegisterPrunesClosedRows(t *testing.T) {
	h := newCRFSM(t)
	h.one(h.row("sb-a"))
	closed := []CutoffRecordRef{{SandboxID: "sb-a", IncarnationID: "cinc-sb-a"}, {SandboxID: "sb-none", IncarnationID: "i"}}
	h.register(CutoffRegisterCommand{Closed: closed})
	if _, ok := h.outcome("sb-a"); !ok {
		t.Fatal("pruned while the share is issued")
	}
	h.share(opExpireCutoffShare, CutoffShareCommand{HolderID: csHolder(1), ShareSeq: h.seq})
	h.register(CutoffRegisterCommand{Closed: closed})
	if _, ok := h.outcome("sb-a"); !ok {
		t.Fatal("pruned while the share is unknown")
	}
	h.f.mu.Lock()
	delete(h.f.cutoff.unknown, h.seq) // released, as a report does (part 2)
	h.f.cutoff.outstanding = CutoffAmount{}
	h.f.cutoff.unknownSandboxes = 0 // a release keeps the gauges' sum too
	h.f.mu.Unlock()
	h.register(CutoffRegisterCommand{Closed: closed})
	if _, ok := h.outcome("sb-a"); ok || cutoffSharesOutcomes.Value() != 0 {
		t.Fatalf("a closed row of a settled share kept its outcome (gauge %d)", cutoffSharesOutcomes.Value())
	}

	// An acked record still unsettled keeps its outcome too.
	h2 := newCRFSM(t)
	h2.share(opAckCutoffShare, CutoffShareCommand{HolderID: csHolder(1), ShareSeq: h2.seq, Records: []CutoffShareRecord{
		{SandboxID: "sb-a", IncarnationID: "cinc-sb-a", WorkerID: "w1", Amount: csAmount(1, 1000, 1000)}}})
	h2.f.mu.Lock()
	h2.f.cutoff.outcomes = map[string]CutoffStoredOutcome{cutoffRecordKey("sb-a", "cinc-sb-a"): {SandboxID: "sb-a",
		IncarnationID: "cinc-sb-a", WorkerID: "w1", Outcome: CutoffOutcomeRegistered, HolderID: csHolder(1), ShareSeq: h2.seq}}
	h2.f.mu.Unlock()
	h2.register(CutoffRegisterCommand{Closed: closed[:1]})
	if _, ok := h2.outcome("sb-a"); !ok {
		t.Fatal("pruned while the record is unsettled")
	}
}

// TestCutoffRegisterActionLogRule: a refused batch or keep changed nothing,
// so a stamped one writes no event; a kept copy or a batch that ran does.
// The rule is part of the op (actionLogUnchanged), so it is pinned here.
func TestCutoffRegisterActionLogRule(t *testing.T) {
	for name, tc := range map[string]struct {
		res  CutoffRegisterResult
		want bool
	}{
		"a refused batch":          {CutoffRegisterResult{Refused: cutoffRegisterRefusedGeneration}, true},
		"a batch that ran":         {CutoffRegisterResult{Rows: []CutoffRowOutcome{{Outcome: CutoffOutcomeRegistered}}}, false},
		"a batch of re-sends only": {CutoffRegisterResult{Rows: []CutoffRowOutcome{{Outcome: CutoffOutcomeRegistered, Repeat: true}}}, false},
		"a batch of closes only":   {CutoffRegisterResult{}, false},
		"a kept copy":              {CutoffRegisterResult{Keep: &CutoffKeepResult{Outcome: CutoffKeepKept}}, false},
		"a keep's retry":           {CutoffRegisterResult{Keep: &CutoffKeepResult{Outcome: CutoffKeepRowChanged}}, true},
		"another tenant's row":     {CutoffRegisterResult{Keep: &CutoffKeepResult{Outcome: CutoffKeepOtherTenant}}, true},
	} {
		if got := tc.res.unchangedForActionLog(); got != tc.want {
			t.Errorf("%s: unchanged = %v, want %v", name, got, tc.want)
		}
	}
}

// TestCutoffCloseIsTheSendersOwn: a worker closes only rows it sent. B's
// close of A's row is refused whole, in apply and on the leader, and A's
// outcome stays, so A's re-send after a lost answer still reads it.
func TestCutoffCloseIsTheSendersOwn(t *testing.T) {
	h := newCRFSM(t)
	h.one(h.row("sb-a")) // w1's row
	if s, ok := h.outcome("sb-a"); !ok || s.WorkerID != "w1" {
		t.Fatalf("stored outcome = %+v, %v; want worker w1", s, ok)
	}
	// Settle the share, so only the sender check keeps the outcome.
	h.share(opExpireCutoffShare, CutoffShareCommand{HolderID: csHolder(1), ShareSeq: h.seq})
	h.f.mu.Lock()
	delete(h.f.cutoff.unknown, h.seq)
	h.f.cutoff.outstanding = CutoffAmount{}
	h.f.cutoff.unknownSandboxes = 0
	h.f.mu.Unlock()

	mine := CutoffRecordRef{SandboxID: "sb-a", IncarnationID: "cinc-sb-a"}
	other := h.row("sb-b")
	other.WorkerID = "w2"
	for name, rc := range map[string]CutoffRegisterCommand{
		"a close of another's row": {WorkerID: "w2", Closed: []CutoffRecordRef{mine}},
		"with its own row":         {WorkerID: "w2", Rows: []CutoffRegisterRow{other}, Closed: []CutoffRecordRef{mine}},
		"among unknown refs":       {WorkerID: "w2", Closed: []CutoffRecordRef{{SandboxID: "sb-none", IncarnationID: "i"}, mine}},
	} {
		rc.Generation, rc.AuditExpiresUnix = h.gen, time.Now().Add(time.Hour).Unix()
		if got := h.apply(command{Op: opRegisterCutoff, CutoffRegister: &rc}); !errors.Is(asError(got), errCutoffRegisterInvalid) {
			t.Fatalf("%s: apply = %v", name, got)
		}
		if _, ok := h.outcome("sb-a"); !ok {
			t.Fatalf("%s pruned w1's outcome", name)
		}
		if _, ok := h.outcome("sb-b"); ok {
			t.Fatalf("%s placed its row anyway", name)
		}
	}
	// The row's own worker closes it.
	h.register(CutoffRegisterCommand{Closed: []CutoffRecordRef{mine}})
	if _, ok := h.outcome("sb-a"); ok {
		t.Fatal("w1's own close kept the outcome")
	}
}

// TestCutoffRegisterSnapshotAndReplay: stored outcomes survive a snapshot
// and a replay, and a cell with none writes the snapshot it wrote before.
func TestCutoffRegisterSnapshotAndReplay(t *testing.T) {
	h := &crFSM{csFSM: newCSFSM(t), gen: genID('a')}
	var logs []*raft.Log
	// The first run and the replay apply the same entries, each with one
	// AppendedAt as the leader sets it: an entry without one applies at
	// the local clock (applyNow), and an outcome's DecidedUnix is the
	// apply time, so runs a second apart would decide differently.
	appended := time.Now()
	rec := func(cmd command) {
		payload, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		h.index++
		lg := &raft.Log{Index: h.index, Data: payload, AppendedAt: appended}
		logs = append(logs, lg)
		h.f.Apply(lg)
	}
	rec(genChangeCmd(genBoot(h.gen)))
	rec(ccCmd(0, false, "", ccGrant(20)))
	gid := h.f.createControlRecord().GrantID
	rec(command{Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), GatewayID: "gw-1", GrantID: gid, Amount: csAmount(5, 5000, 5000)}})
	h.seq = h.ledger().issued[csHolder(1)].ShareSeq
	exp := time.Now().Add(time.Hour).Unix()
	gone := h.row("sb-b")
	gone.ShareSeq += 3
	rec(command{Op: opRegisterCutoff, CutoffRegister: &CutoffRegisterCommand{WorkerID: "w1", Generation: h.gen, AuditExpiresUnix: exp,
		Rows: []CutoffRegisterRow{h.row("sb-a"), gone}}})

	replayed := newPlacementFSM()
	for _, lg := range logs {
		replayed.Apply(lg)
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, h.f))); err != nil {
		t.Fatal(err)
	}
	want := h.ledger().outcomes
	if len(want) != 2 {
		t.Fatalf("outcomes = %+v", want)
	}
	for name, f := range map[string]*placementFSM{"replay": replayed, "restore": restored} {
		f.mu.RLock()
		got := f.cutoff.outcomes
		p, ok := f.fullPlacementLocked("sb-a")
		f.mu.RUnlock()
		if !reflect.DeepEqual(got, want) || !ok || p.IncarnationID != "cinc-sb-a" {
			t.Fatalf("%s outcomes = %+v, placement %+v", name, got, p)
		}
	}
	if n := cutoffSharesOutcomes.Value(); n != 2 {
		t.Fatalf("outcomes gauge after restore = %d", n)
	}

	// A snapshot with no outcomes has no Outcomes key.
	fresh := newCRFSM(t)
	snap, err := fresh.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Release()
	if p := snap.(*fsmSnapshot).cutoff; p == nil || p.Outcomes != nil {
		t.Fatalf("a ledger with no outcomes = %+v", p)
	}
	if strings.Contains(persistFSMSnapshot(t, snap).String(), `"Outcomes"`) {
		t.Fatal("a snapshot with no outcomes writes the key")
	}
	// Outcomes alone keep the ledger in the snapshot.
	only := newPlacementFSM()
	only.cutoff.outcomes = want
	if s, err := only.Snapshot(); err != nil || s.(*fsmSnapshot).cutoff == nil || len(s.(*fsmSnapshot).cutoff.Outcomes) != 2 {
		t.Fatalf("outcomes alone: %v", err)
	}
}

// TestCutoffKeep: the admin's keep is a compare-and-set on the list's view,
// and places the copy on its node with its incarnation, whatever the row
// was, except one being deleted.
func TestCutoffKeep(t *testing.T) {
	const id = "sb-k"
	view := CutoffPlacementView{OwnerAPIURL: "http://w9", OwnerRef: "team:risk", Spec: &models.CreateSandboxRequest{Image: "alpine", Name: crName("team:risk", "k")}}
	// A placed row of the old lifetime, with its secret handle.
	placeWithSecrets := func(h *crFSM) {
		p := crPlace(id, "w2", "inc-w2", "team:risk", "n-placed")
		p.SecretRef, p.SecretVersion = secretspkg.FormatRef(id, "inc-w2", secretspkg.RefVersion), secretspkg.RefVersion
		p.SecretSealGeneration, p.SecretRecipients = 1, []string{"w2", "w3"}
		h.must(p)
		if got, _ := h.placement(id); validatePlacementSecretHandle(id, secretsFromPlacement(got)) != nil {
			h.t.Fatalf("the old lifetime's handle is not a valid one: %+v", secretsFromPlacement(got))
		}
	}
	keep := func(h *crFSM, edit func(k *CutoffKeep)) CutoffKeepResult {
		t.Helper()
		k := CutoffKeep{SandboxID: id, NodeID: "w9", IncarnationID: "copy-inc", View: view, Expect: CutoffKeepExpect{Generation: h.gen}}
		if p, ok := h.placement(id); ok {
			k.Expect.Version, k.Expect.IncarnationID = p.Version, p.IncarnationID
		}
		if edit != nil {
			edit(&k)
		}
		res := h.register(CutoffRegisterCommand{Keep: &k})
		if res.Keep == nil || len(res.Rows) != 0 {
			t.Fatalf("keep answered %+v", res)
		}
		return *res.Keep
	}
	cases := []struct {
		name  string
		setup func(h *crFSM)
		edit  func(k *CutoffKeep)
		want  string
	}{
		{name: "generation changed", edit: func(k *CutoffKeep) { k.Expect.Generation = genID('c') }, want: CutoffKeepGenerationChanged},
		{name: "a row where the list had none", setup: func(h *crFSM) { h.must(crPlace(id, "w2", "inc-w2", "team:risk", "")) },
			edit: func(k *CutoffKeep) { k.Expect = CutoffKeepExpect{Generation: k.Expect.Generation} }, want: CutoffKeepRowChanged},
		{name: "no row where the list had one", edit: func(k *CutoffKeep) { k.Expect.Version, k.Expect.IncarnationID = 4, "inc-w2" },
			want: CutoffKeepRowChanged},
		{name: "the version moved", setup: func(h *crFSM) { h.must(crPlace(id, "w2", "inc-w2", "team:risk", "")) },
			edit: func(k *CutoffKeep) { k.Expect.Version-- }, want: CutoffKeepRowChanged},
		{name: "another incarnation", setup: func(h *crFSM) { h.must(crPlace(id, "w2", "inc-w2", "team:risk", "")) },
			edit: func(k *CutoffKeep) { k.Expect.IncarnationID = "inc-other" }, want: CutoffKeepRowChanged},
		{name: "deleting", setup: func(h *crFSM) {
			h.must(crPlace(id, "w2", "inc-w2", "team:risk", ""))
			h.must(command{Op: opBeginDelete, SandboxID: id, ExpectedIncarnationID: "inc-w2", ExpectedOwnerNodeID: "w2",
				ExpectedOwnerNodeIDSet: true, ExpiresUnix: time.Now().Add(time.Hour).Unix()})
		}, want: CutoffKeepDeleting},
		{name: "the copy's own lifetime was deleted", setup: func(h *crFSM) {
			h.must(crPlace(id, "w2", "copy-inc", "team:risk", ""))
			h.must(crDelete(id, "copy-inc"))
		}, want: CutoffKeepDeleted},
		{name: "another tenant's placed row", setup: func(h *crFSM) { h.must(crPlace(id, "w2", "inc-w2", "team:other", "")) },
			want: CutoffKeepOtherTenant},
		{name: "an operator's placed row", setup: func(h *crFSM) { h.must(crPlace(id, "w2", "inc-w2", "", "")) },
			want: CutoffKeepOtherTenant},
		{name: "another tenant's reservation", setup: func(h *crFSM) {
			r := crReserve(id, "w2", "rinc")
			r.OwnerRef, r.Spec = "team:other", &models.CreateSandboxRequest{Image: "alpine"}
			h.must(r)
		}, want: CutoffKeepOtherTenant},
		{name: "kept: a new row", want: CutoffKeepKept},
		{name: "kept: a reservation", setup: func(h *crFSM) { h.must(crReserve(id, "w2", "rinc")) }, want: CutoffKeepKept},
		{name: "kept: a placed row with a secret handle", setup: placeWithSecrets, want: CutoffKeepKept},
		{name: "kept: a placed row", setup: func(h *crFSM) {
			h.must(volCmd(models.Volume{ID: "vol-1", Tenant: "t-a", Name: "data", Backend: "s3", Source: "s/d"}, 0))
			h.must(crPlace(id, "w2", "inc-w2", "team:risk", "n-placed"))
			h.must(command{Op: opPutVolumeAttach, VolumeAttachments: []models.VolumeAttachment{{Tenant: "t-a", VolumeID: "vol-1",
				SandboxID: id, IncarnationID: "inc-w2", Target: "/data", Source: "s/d"}}})
		}, want: CutoffKeepKept},
		{name: "kept: an orphaned row", setup: func(h *crFSM) {
			h.must(crPlace(id, "w2", "inc-w2", "team:risk", "n-placed"))
			h.must(command{Op: opReassign, SandboxID: id, ExpectedIncarnationID: "inc-w2"})
		}, want: CutoffKeepKept},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCRFSM(t)
			if tc.setup != nil {
				tc.setup(h)
			}
			before, existed := h.placement(id)
			got := keep(h, tc.edit)
			if got.Outcome != tc.want {
				t.Fatalf("keep = %+v, want %s", got, tc.want)
			}
			after, exists := h.placement(id)
			if tc.want != CutoffKeepKept {
				if exists != existed || exists && after.Version != before.Version {
					t.Fatalf("a refused keep changed the row: %+v -> %+v", before, after)
				}
				return
			}
			if !exists || after.IsReserved() || after.IsOrphaned() || after.OwnerNodeID != "w9" || after.IncarnationID != "copy-inc" ||
				after.Version != h.index {
				t.Fatalf("kept row = %+v", after)
			}
			if existed && !before.IsReserved() {
				// Re-pointed: the row keeps its own spec.
				if after.Spec == nil || after.Spec.Name != "n-placed" || after.CreatedUnix != before.CreatedUnix {
					t.Fatalf("a re-pointed row lost its spec: %+v", after.Spec)
				}
				h.f.mu.RLock()
				vols := len(h.f.volumeAttachmentsBySandbox[id])
				h.f.mu.RUnlock()
				if vols != 0 {
					t.Fatalf("the old lifetime's volume attachments stayed: %d", vols)
				}
			}
			// No handle of the old lifetime stays: the kept row has none,
			// and any handle it had would have to pass the check every
			// write path and secret open applies.
			if h := secretsFromPlacement(after); h.Ref != "" || h.Version != 0 || h.SealGeneration != 0 || len(h.Recipients) != 0 {
				if err := validatePlacementSecretHandle(id, h); err != nil {
					t.Fatalf("the kept row holds a handle no node can open: %+v: %v", h, err)
				}
				t.Fatalf("the kept row holds a secret handle: %+v", h)
			}
			// The list is stale now: the same keep again is refused.
			if again := keep(h, func(k *CutoffKeep) { k.Expect.Version, k.Expect.IncarnationID = before.Version, before.IncarnationID }); again.Outcome != CutoffKeepRowChanged {
				t.Fatalf("the same keep again = %+v", again)
			}
		})
	}
}

// TestCutoffNamesArePerOwner: a copy's name is unique per owner, as every
// create's is (name_key.go). The leader writes the worker's plain name as
// the row's owner's key, and moves a key for another owner to the row's
// own; apply refuses a key that is not the row's owner's. So team b's "x"
// never resolves to team a's sandbox, through a row or a keep.
func TestCutoffNamesArePerOwner(t *testing.T) {
	keyed := func(owner, name string) string {
		return cutoffViewKeyed(CutoffPlacementView{OwnerRef: owner, Spec: &models.CreateSandboxRequest{Name: name}}).Spec.Name
	}
	for _, tc := range []struct{ owner, name, want string }{
		{"team:a", "x", QualifiedSandboxName("team:a", "x")},
		{"team:a", QualifiedSandboxName("team:b", "x"), QualifiedSandboxName("team:a", "x")},
		{"team:a", QualifiedSandboxName("team:a", "x"), QualifiedSandboxName("team:a", "x")},
		{"", QualifiedSandboxName("team:b", "x"), "x"},
		{"", "x", "x"},
		{"team:a", "", ""},
		{"team:a", models.SandboxNameOwnerPrefix + "zz", ""},
	} {
		if got := keyed(tc.owner, tc.name); got != tc.want {
			t.Errorf("owner %q, name %q: keyed %q, want %q", tc.owner, tc.name, got, tc.want)
		}
	}
	spec := &models.CreateSandboxRequest{Name: "x"}
	cutoffViewKeyed(CutoffPlacementView{OwnerRef: "team:a", Spec: spec})
	if spec.Name != "x" || cutoffViewKeyed(CutoffPlacementView{}).Spec != nil {
		t.Fatal("keying changed the caller's spec, or made one")
	}

	// A view as the leader proposes it, from a worker's view of team a
	// whose name carries team b's key.
	forged := func(name string) CutoffPlacementView {
		return cutoffViewKeyed(CutoffPlacementView{OwnerAPIURL: "http://w1", OwnerRef: "team:a",
			Spec: &models.CreateSandboxRequest{Image: "alpine", Name: QualifiedSandboxName("team:b", name)}})
	}
	owns := func(h *crFSM, name, id string) {
		t.Helper()
		if got, ok := h.f.sandboxIDByOwnerName("team:b", name); ok && got == id {
			t.Fatalf("team:b's %s resolves to team:a's %s", name, id)
		}
		if got, ok := h.f.sandboxIDByOwnerName("team:a", name); !ok || got != id {
			t.Fatalf("team:a's %s = %q, %v; want %s", name, got, ok, id)
		}
	}
	for _, bOwns := range []bool{false, true} {
		h := newCRFSM(t)
		if bOwns {
			h.must(crPlace("sb-b1", "w2", "inc-b1", "team:b", QualifiedSandboxName("team:b", "x")))
			h.must(crPlace("sb-b2", "w2", "inc-b2", "team:b", QualifiedSandboxName("team:b", "y")))
		}
		r := h.row("sb-a")
		r.View = forged("x")
		if o := h.one(r); o.Outcome != CutoffOutcomeRegistered || o.NameDropped {
			t.Fatalf("team b holds its names = %v: team a's row answered %+v", bOwns, o)
		}
		owns(h, "x", "sb-a")
		k := CutoffKeep{SandboxID: "sb-k", NodeID: "w9", IncarnationID: "copy-inc", View: forged("y"),
			Expect: CutoffKeepExpect{Generation: h.gen}}
		if res := h.register(CutoffRegisterCommand{Keep: &k}); res.Keep == nil || res.Keep.Outcome != CutoffKeepKept || res.Keep.NameDropped {
			t.Fatalf("keep = %+v", res)
		}
		owns(h, "y", "sb-k")
	}
}

// TestCutoffRegisterRefusesMalformed: every command the leader would not
// build is an apply error and changes nothing.
func TestCutoffRegisterRefusesMalformed(t *testing.T) {
	h := newCRFSM(t)
	ok := h.row("sb-a")
	long := strings.Repeat("x", 129)
	rows := func(edit func(r *CutoffRegisterRow)) *CutoffRegisterCommand {
		r := ok
		edit(&r)
		return &CutoffRegisterCommand{Generation: h.gen, Rows: []CutoffRegisterRow{r}}
	}
	keep := func(edit func(k *CutoffKeep)) *CutoffRegisterCommand {
		k := CutoffKeep{SandboxID: "sb-k", NodeID: "w9", IncarnationID: "i", View: ok.View, Expect: CutoffKeepExpect{Generation: h.gen}}
		edit(&k)
		return &CutoffRegisterCommand{Keep: &k}
	}
	// A well-formed keep, so a case built on it fails for its own reason.
	if err := keep(func(*CutoffKeep) {}).validate(); err != nil {
		t.Fatalf("the well-formed keep was refused: %v", err)
	}
	keepWith := func(edit func(c *CutoffRegisterCommand)) *CutoffRegisterCommand {
		c := keep(func(*CutoffKeep) {})
		edit(c)
		return c
	}
	many := make([]CutoffRegisterRow, maxCutoffRegisterRows+1)
	manyClosed := make([]CutoffRecordRef, maxCutoffRegisterRows+1)
	for i := range many {
		many[i] = ok
		many[i].SandboxID, many[i].IncarnationID = "sb-"+strings.Repeat("y", i+1), "inc-1"
		manyClosed[i] = CutoffRecordRef{SandboxID: "c", IncarnationID: "i"}
	}
	cases := map[string]*CutoffRegisterCommand{
		"none":            nil,
		"keep and rows":   keepWith(func(c *CutoffRegisterCommand) { c.Rows = []CutoffRegisterRow{ok} }),
		"keep and closed": keepWith(func(c *CutoffRegisterCommand) { c.Closed = []CutoffRecordRef{{SandboxID: "a", IncarnationID: "b"}} }),
		"no generation":   {Rows: []CutoffRegisterRow{ok}},
		"empty batch":     {Generation: h.gen},
		"too many rows":   {Generation: h.gen, Rows: many},
		"too many closed": {Generation: h.gen, Closed: manyClosed},
		"a name keyed for another owner": rows(func(r *CutoffRegisterRow) {
			r.View.Spec = &models.CreateSandboxRequest{Image: "alpine", Name: QualifiedSandboxName("team:b", "x")}
		}),
		"an operator's row with a key": rows(func(r *CutoffRegisterRow) {
			r.View.OwnerRef, r.View.Spec = "", &models.CreateSandboxRequest{Image: "alpine", Name: QualifiedSandboxName("team:b", "x")}
		}),
		"a name with the prefix that is no key": rows(func(r *CutoffRegisterRow) {
			r.View.Spec = &models.CreateSandboxRequest{Image: "alpine", Name: models.SandboxNameOwnerPrefix + "zz"}
		}),
		// No key decodes to the empty owner, so an operator's row is the
		// one place where only "is it a key" refuses such a name.
		"an operator's row with the prefix that is no key": rows(func(r *CutoffRegisterRow) {
			r.View.OwnerRef, r.View.Spec = "", &models.CreateSandboxRequest{Image: "alpine", Name: models.SandboxNameOwnerPrefix + "zz"}
		}),
		"a keep's name keyed for another owner": keep(func(k *CutoffKeep) {
			k.View.Spec = &models.CreateSandboxRequest{Image: "alpine", Name: QualifiedSandboxName("team:b", "x")}
		}),
		"a row twice":       {Generation: h.gen, Rows: []CutoffRegisterRow{ok, ok}},
		"closed with no id": {Generation: h.gen, Closed: []CutoffRecordRef{{IncarnationID: "i"}}},
		"no sandbox":        rows(func(r *CutoffRegisterRow) { r.SandboxID = "" }),
		"long incarnation":  rows(func(r *CutoffRegisterRow) { r.IncarnationID = long[:65] }),
		"no worker":         rows(func(r *CutoffRegisterRow) { r.WorkerID = "" }),
		"long gateway":      rows(func(r *CutoffRegisterRow) { r.GatewayID = long }),
		"bad holder":        rows(func(r *CutoffRegisterRow) { r.HolderID = "h" }),
		"no share seq":      rows(func(r *CutoffRegisterRow) { r.ShareSeq = 0 }),
		"bad generation":    rows(func(r *CutoffRegisterRow) { r.Generation = "g" }),
		"two sandboxes":     rows(func(r *CutoffRegisterRow) { r.Amount.Sandboxes = 2 }),
		"negative cpu":      rows(func(r *CutoffRegisterRow) { r.Amount.MilliCPU = -1 }),
		"negative memory":   rows(func(r *CutoffRegisterRow) { r.Amount.MemoryMB = -1 }),
		"cpu past the cap":  rows(func(r *CutoffRegisterRow) { r.Amount.MilliCPU = maxCutoffRecordMilliCPU + 1 }),
		"no owner URL":      rows(func(r *CutoffRegisterRow) { r.View.OwnerAPIURL = " " }),
		"long owner ref": rows(func(r *CutoffRegisterRow) {
			r.View.OwnerRef = strings.Repeat("o", 2*maxCutoffSandboxIDLen+1)
			r.View.Spec = &models.CreateSandboxRequest{Image: "alpine", Name: QualifiedSandboxName(r.View.OwnerRef, "n")}
		}),
		"long URL":           rows(func(r *CutoffRegisterRow) { r.View.OwnerAPIURL = strings.Repeat("u", 2049) }),
		"long host":          rows(func(r *CutoffRegisterRow) { r.View.OwnerDataPlaneHost = strings.Repeat("h", 2049) }),
		"keep: no sandbox":   keep(func(k *CutoffKeep) { k.SandboxID = "" }),
		"keep: no node":      keep(func(k *CutoffKeep) { k.NodeID = "" }),
		"keep: bad gen":      keep(func(k *CutoffKeep) { k.Expect.Generation = "" }),
		"keep: half a row":   keep(func(k *CutoffKeep) { k.Expect.Version = 3 }),
		"keep: half a row 2": keep(func(k *CutoffKeep) { k.Expect.IncarnationID = "i" }),
		"keep: no URL":       keep(func(k *CutoffKeep) { k.View.OwnerAPIURL = "" }),
		// Closes only: a row would fail on its own WorkerID first, and a
		// ref to no stored row passes the close check.
		"no sender":               {Generation: h.gen, Closed: []CutoffRecordRef{{SandboxID: "sb-none", IncarnationID: "i"}}},
		"a row of another worker": rows(func(r *CutoffRegisterRow) { r.WorkerID = "w2" }),
	}
	// Every batch but "no sender" comes from w1, so each case is refused
	// for its own reason; the same batch with nothing wrong passes.
	for name, rc := range cases {
		if rc != nil && rc.Keep == nil && name != "no sender" {
			rc.WorkerID = "w1"
		}
	}
	if base := rows(func(*CutoffRegisterRow) {}); base.validate() == nil {
		t.Fatal("a batch with no sender passed")
	} else if base.WorkerID = "w1"; base.validate() != nil {
		t.Fatalf("the well-formed batch was refused: %v", base.validate())
	}
	for name, rc := range cases {
		got := h.apply(command{Op: opRegisterCutoff, CutoffRegister: rc})
		if !errors.Is(asError(got), errCutoffRegisterInvalid) {
			t.Fatalf("%s: apply = %v", name, got)
		}
		if l := h.ledger(); len(l.outcomes) != 0 {
			t.Fatalf("%s stored an outcome", name)
		}
	}
	// A deleted-in-cut row needs no placement view.
	r := ok
	r.DeletedInCut, r.View = true, CutoffPlacementView{}
	if err := r.validate(); err != nil {
		t.Fatalf("a deleted row without a view: %v", err)
	}
}

// TestCutoffRegisterLimitsAreFixed: apply checks these limits, so a change
// to one needs an FSM ops version gate. Each is pinned at both edges with a
// literal, not the constant, so a changed constant fails here.
func TestCutoffRegisterLimitsAreFixed(t *testing.T) {
	h := newCRFSM(t)
	batch := func(n int) *CutoffRegisterCommand {
		rc := &CutoffRegisterCommand{WorkerID: "w1", Generation: h.gen}
		for i := 0; i < n; i++ {
			r := h.row("sb-" + strings.Repeat("z", i+1))
			r.IncarnationID = "inc-1" // unique by id; a long id would pass the incarnation's limit
			rc.Rows = append(rc.Rows, r)
		}
		return rc
	}
	closed := func(n int) *CutoffRegisterCommand {
		rc := &CutoffRegisterCommand{WorkerID: "w1", Generation: h.gen}
		for i := 0; i < n; i++ {
			rc.Closed = append(rc.Closed, CutoffRecordRef{SandboxID: "c", IncarnationID: "i"})
		}
		return rc
	}
	// The name stays its owner's key, so only the edited limit decides.
	view := func(edit func(v *CutoffPlacementView)) error {
		r := h.row("sb-a")
		edit(&r.View)
		r.View.Spec = &models.CreateSandboxRequest{Image: "alpine", Name: QualifiedSandboxName(r.View.OwnerRef, "n")}
		return r.validate()
	}
	for name, err := range map[string]error{
		"100 rows":              batch(100).validate(),
		"100 closed":            closed(100).validate(),
		"owner ref 256 bytes":   view(func(v *CutoffPlacementView) { v.OwnerRef = strings.Repeat("o", 256) }),
		"URL 2048 bytes":        view(func(v *CutoffPlacementView) { v.OwnerAPIURL = strings.Repeat("u", 2048) }),
		"data plane 2048 bytes": view(func(v *CutoffPlacementView) { v.OwnerDataPlaneHost = strings.Repeat("h", 2048) }),
	} {
		if err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"101 rows":              batch(101).validate(),
		"101 closed":            closed(101).validate(),
		"owner ref 257 bytes":   view(func(v *CutoffPlacementView) { v.OwnerRef = strings.Repeat("o", 257) }),
		"URL 2049 bytes":        view(func(v *CutoffPlacementView) { v.OwnerAPIURL = strings.Repeat("u", 2049) }),
		"data plane 2049 bytes": view(func(v *CutoffPlacementView) { v.OwnerDataPlaneHost = strings.Repeat("h", 2049) }),
	} {
		if !errors.Is(err, errCutoffRegisterInvalid) {
			t.Fatalf("%s = %v", name, err)
		}
	}
	if maxCutoffRegisterBytes != 262144 {
		t.Fatalf("the batch byte bound moved: %d", maxCutoffRegisterBytes)
	}
}

// TestCutoffViewCarriesNoSecrets: a row's placement view has no secret
// handle and no field for one, and its spec must come redacted, as every
// spec in the log does. A copy registers with no secret in the cell.
func TestCutoffViewCarriesNoSecrets(t *testing.T) {
	// The view's fields are pinned: a new one is a decision, not a drift.
	var names []string
	vt := reflect.TypeOf(CutoffPlacementView{})
	for i := 0; i < vt.NumField(); i++ {
		names = append(names, vt.Field(i).Name)
	}
	if want := []string{"OwnerAPIURL", "OwnerDataPlaneHost", "OwnerRef", "Spec"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("view fields = %v, want %v", names, want)
	}
	// No field of a full row, keep or command that names a secret holds a
	// value (the spec's own types write some such keys empty).
	h := newCRFSM(t)
	row := h.row("sb-a")
	row.View.OwnerDataPlaneHost = "dp.example"
	row.View.Spec = &models.CreateSandboxRequest{Image: "alpine", Name: "n",
		Registry: &models.RegistryAuth{Server: "r.example", Username: "u"},
		Mounts:   []models.MountSpec{{Type: "s3", Target: "/data", Source: "bucket"}}}
	k := CutoffKeep{SandboxID: "sb-k", NodeID: "w9", IncarnationID: "i", View: row.View, Expect: CutoffKeepExpect{Generation: h.gen, Version: 3, IncarnationID: "i0"}}
	cmd := command{Op: opRegisterCutoff, CutoffRegister: &CutoffRegisterCommand{WorkerID: "w1", Generation: h.gen, Rows: []CutoffRegisterRow{row},
		Closed: []CutoffRecordRef{{SandboxID: "c", IncarnationID: "i"}}, AuditExpiresUnix: 1, AuditIndexMax: 1}}
	for name, v := range map[string]any{"row": row, "keep": k, "command": cmd.CutoffRegister} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var tree any
		if err := json.Unmarshal(b, &tree); err != nil {
			t.Fatal(err)
		}
		var walk func(path string, n any)
		walk = func(path string, n any) {
			switch x := n.(type) {
			case map[string]any:
				for key, child := range x {
					l := strings.ToLower(key)
					for _, bad := range []string{"secret", "password", "credential", "token", "env"} {
						if strings.Contains(l, bad) && !crEmptyJSON(child) {
							t.Fatalf("%s carries %s.%s = %v", name, path, key, child)
						}
					}
					walk(path+"."+key, child)
				}
			case []any:
				for _, child := range x {
					walk(path+"[]", child)
				}
			}
		}
		walk(name, tree)
	}
	// A spec that is not redacted is refused, at the leader and in apply.
	for name, spec := range map[string]*models.CreateSandboxRequest{
		"env":               {Image: "alpine", Env: map[string]string{"K": "v"}},
		"registry password": {Image: "alpine", Registry: &models.RegistryAuth{Server: "r", Username: "u", Password: "p"}},
		"mount credentials": {Image: "alpine", Mounts: []models.MountSpec{{Type: "s3", Target: "/d", Credentials: map[string]string{"k": "v"}}}},
	} {
		r := h.row("sb-s")
		r.View.Spec = spec
		got := h.apply(command{Op: opRegisterCutoff, CutoffRegister: &CutoffRegisterCommand{WorkerID: "w1", Generation: h.gen, Rows: []CutoffRegisterRow{r}}})
		if !errors.Is(asError(got), errCutoffRegisterInvalid) {
			t.Fatalf("a row whose spec carries %s = %v", name, got)
		}
		kk := k
		kk.View.Spec = spec
		if err := kk.validate(); !errors.Is(err, errCutoffRegisterInvalid) {
			t.Fatalf("a keep whose spec carries %s = %v", name, err)
		}
		if _, ok := h.placement("sb-s"); ok {
			t.Fatalf("a spec with %s was placed", name)
		}
	}
	if cutoffSpecCarriesSecrets(nil) || cutoffSpecCarriesSecrets(row.View.Spec) {
		t.Fatal("a redacted spec reads as carrying secrets")
	}
}

// crEmptyJSON reports a decoded JSON value that holds nothing.
func crEmptyJSON(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case float64:
		return x == 0
	case map[string]any:
		return len(x) == 0
	case []any:
		return len(x) == 0
	}
	return false
}

// crRecorder keeps the cut-off outcomes' audit events.
type crRecorder struct {
	ccRecorder
	cr []CutoffOutcomeEvent
}

func (r *crRecorder) RecordCutoffOutcome(ev CutoffOutcomeEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cr = append(r.cr, ev)
}

func (r *crRecorder) cutoffEvents() []CutoffOutcomeEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]CutoffOutcomeEvent(nil), r.cr...)
}

// TestCutoffRegisterOnALeader drives both forms on a real Raft leader. It
// pins that the admin's keep is the only way past restore_hold: a worker's
// batch with an old-generation row gets restore_hold and proposes nothing,
// and a raw forward of either form is refused before it is proposed.
func TestCutoffRegisterOnALeader(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "ldr-cutoff-register", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	cur := waitCellGeneration(t, c, 10*time.Second)
	ctx := context.Background()
	rec := &crRecorder{}
	c.AttachRecreator(rec)

	applyRaftCommand(t, c, ccCmd(0, false, "", ccGrant(20)))
	share, err := c.proposeCutoffShare(ctx, opIssueCutoffShare, CutoffShareCommand{HolderID: csHolder(1), GatewayID: "gw-1",
		GrantID: c.fsm.createControlRecord().GrantID, Amount: csAmount(5, 5000, 5000)})
	if err != nil {
		t.Fatal(err)
	}
	h := &crFSM{gen: cur.ID, seq: share.Share.ShareSeq}
	self := c.SelfNodeID()
	row := func(id string) CutoffRegisterRow {
		r := h.row(id)
		r.WorkerID = self
		return r
	}

	// The worker sends the user's name; the leader writes it as the
	// owner's key, as every proposer does. (A plain name would still
	// resolve for its owner through the legacy fallback, so the row's
	// stored name is checked, not a lookup.)
	plainName := func(r CutoffRegisterRow) CutoffRegisterRow {
		spec := *r.View.Spec
		spec.Name = "n-" + r.SandboxID
		r.View.Spec = &spec
		return r
	}
	keyed := func(id string) bool {
		p, ok := c.fsm.get(id)
		return ok && p.Name == QualifiedSandboxName("team:risk", "n-"+id)
	}

	// A worker's batch: one row of the current id, one signed under
	// another, which is answered restore_hold without an op.
	old := row("sb-old")
	old.Generation = genID('e')
	res, err := c.RegisterCutoffRows(ctx, self, CutoffRegisterCommand{Generation: cur.ID, Rows: []CutoffRegisterRow{plainName(row("sb-a")), old}})
	if err != nil || len(res.Rows) != 2 || res.Rows[0].Outcome != CutoffOutcomeRegistered || res.Rows[1].Outcome != CutoffOutcomeRestoreHold {
		t.Fatalf("batch = %+v, %v", res, err)
	}
	if p, err := c.OwnerOf("sb-a"); err != nil || p.NodeID != self {
		t.Fatalf("registered row = %+v, %v", p, err)
	}
	if !keyed("sb-a") {
		t.Fatal("a registered row's plain name was not written as its owner's key")
	}
	if evs := rec.cutoffEvents(); len(evs) != 1 || evs[0].SandboxID != "sb-a" || evs[0].Outcome != CutoffOutcomeRegistered ||
		evs[0].Source != CutoffSourceRegister || evs[0].DecidedUnix == 0 || evs[0].OwnerRef != "team:risk" || evs[0].NodeID != self {
		t.Fatalf("audit events = %+v", evs)
	}
	before := c.raft.raft.LastIndex()
	res, err = c.RegisterCutoffRows(ctx, self, CutoffRegisterCommand{Generation: cur.ID, Rows: []CutoffRegisterRow{old}})
	if err != nil || len(res.Rows) != 1 || res.Rows[0].Outcome != CutoffOutcomeRestoreHold || c.raft.raft.LastIndex() != before {
		t.Fatalf("a batch of held rows = %+v, %v; index %d -> %d", res, err, before, c.raft.raft.LastIndex())
	}
	if _, err := c.OwnerOf("sb-old"); !errors.Is(err, ErrUnknownSandbox) {
		t.Fatalf("a held row was placed: %v", err)
	}
	// A re-sent row: the same answer, and its record written again with
	// the same time (the audit read shows it once).
	res, err = c.RegisterCutoffRows(ctx, self, CutoffRegisterCommand{Generation: cur.ID, Rows: []CutoffRegisterRow{row("sb-a")}})
	if evs := rec.cutoffEvents(); err != nil || !res.Rows[0].Repeat || len(evs) != 2 || evs[1] != evs[0] {
		t.Fatalf("re-sent = %+v, %v; events %+v", res, err, evs)
	}

	// A raw forward of either form is refused and proposes nothing.
	keep := CutoffKeep{SandboxID: "sb-old", NodeID: self, IncarnationID: "cinc-sb-old", View: plainName(old).View, Expect: CutoffKeepExpect{Generation: cur.ID}}
	before = c.raft.raft.LastIndex()
	for _, rc := range []CutoffRegisterCommand{{Keep: &keep}, {Generation: cur.ID, Rows: []CutoffRegisterRow{old}}} {
		payload, err := encodeCommand(command{Op: opRegisterCutoff, CutoffRegister: &rc})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, self, nil), payload); !errors.Is(err, errCutoffShareOpNotForwardable) {
			t.Fatalf("forwarded register = %v", err)
		}
	}
	if after := c.raft.raft.LastIndex(); after != before {
		t.Fatalf("a refused forward was proposed: %d -> %d", before, after)
	}
	if _, err := c.OwnerOf("sb-old"); !errors.Is(err, ErrUnknownSandbox) {
		t.Fatalf("a forward placed the held row: %v", err)
	}

	// The admin's keep places it, and writes its own record.
	if _, err := c.KeepCutoffCopy(ctx, BrakeActor{}, keep); !errors.Is(err, ErrCreateControlActorRequired) {
		t.Fatalf("a keep with no person = %v", err)
	}
	if _, err := c.KeepCutoffCopy(ctx, brakeAdmin("alice"), CutoffKeep{}); !errors.Is(err, errCutoffRegisterInvalid) {
		t.Fatalf("a malformed keep = %v", err)
	}
	got, err := c.KeepCutoffCopy(ctx, brakeAdmin("alice"), keep)
	if err != nil || got.Outcome != CutoffKeepKept {
		t.Fatalf("keep = %+v, %v", got, err)
	}
	if p, ok := c.fsm.get("sb-old"); !ok || p.OwnerNodeID != self || p.IncarnationID != "cinc-sb-old" {
		t.Fatalf("kept row = %+v, %v", p, err)
	}
	if !keyed("sb-old") {
		t.Fatal("a kept row's plain name was not written as its owner's key")
	}
	evs := rec.cutoffEvents()
	if last := evs[len(evs)-1]; last.Source != CutoffSourceAdminKeep || last.Actor.ID != "alice" || last.Outcome != CutoffKeepKept ||
		last.OwnerRef != "team:risk" || last.NodeID != self {
		t.Fatalf("keep event = %+v", last)
	}
	// A refused keep writes no record.
	if got, err := c.KeepCutoffCopy(ctx, brakeAdmin("alice"), keep); err != nil || got.Outcome != CutoffKeepRowChanged || len(rec.cutoffEvents()) != len(evs) {
		t.Fatalf("a stale keep = %+v, %v", got, err)
	}

	// The worker check, and malformed batches.
	if _, err := c.RegisterCutoffRows(ctx, "w-other", CutoffRegisterCommand{Generation: cur.ID, Rows: []CutoffRegisterRow{row("sb-b")}}); !errors.Is(err, errCutoffRegisterInvalid) {
		t.Fatalf("a row of another worker = %v", err)
	}
	// Another worker's close of self's row is refused before any propose,
	// whatever WorkerID its batch claims, and the outcome stays.
	before = c.raft.raft.LastIndex()
	for _, claimed := range []string{"", self} {
		if _, err := c.RegisterCutoffRows(ctx, "w-other", CutoffRegisterCommand{WorkerID: claimed, Generation: cur.ID,
			Closed: []CutoffRecordRef{{SandboxID: "sb-a", IncarnationID: "cinc-sb-a"}}}); !errors.Is(err, errCutoffRegisterInvalid) {
			t.Fatalf("a close of another worker's row (claiming %q) = %v", claimed, err)
		}
	}
	// A batch that names self as its sender and carries self's rows, with
	// and without a close: the sender is the session's mTLS id whatever the
	// batch says, so the rows are another worker's and the batch is
	// refused. Only the leader's overwrite of WorkerID refuses the
	// rows-only batch: apply would take it as self's.
	for name, closed := range map[string][]CutoffRecordRef{
		"rows":             nil,
		"rows and a close": {{SandboxID: "sb-a", IncarnationID: "cinc-sb-a"}},
	} {
		if _, err := c.RegisterCutoffRows(ctx, "w-other", CutoffRegisterCommand{WorkerID: self, Generation: cur.ID,
			Rows: []CutoffRegisterRow{row("sb-b")}, Closed: closed}); !errors.Is(err, errCutoffRegisterInvalid) {
			t.Fatalf("a batch of %s claiming another worker's id = %v", name, err)
		}
	}
	if c.raft.raft.LastIndex() != before {
		t.Fatalf("a refused close proposed: index %d -> %d", before, c.raft.raft.LastIndex())
	}
	c.fsm.mu.RLock()
	_, kept := c.fsm.cutoff.outcomes[cutoffRecordKey("sb-a", "cinc-sb-a")]
	c.fsm.mu.RUnlock()
	if !kept {
		t.Fatal("another worker's close pruned the outcome")
	}
	if _, err := c.RegisterCutoffRows(ctx, self, CutoffRegisterCommand{Keep: &keep}); !errors.Is(err, errCutoffRegisterInvalid) {
		t.Fatalf("a batch with a keep = %v", err)
	}
	if _, err := c.RegisterCutoffRows(ctx, self, CutoffRegisterCommand{Generation: cur.ID}); !errors.Is(err, errCutoffRegisterInvalid) {
		t.Fatalf("an empty batch = %v", err)
	}
	// Another id, or a pending marker: the whole batch waits, refused on
	// the leader before it is proposed (apply would refuse it too, but
	// only after it took a log entry).
	before = c.raft.raft.LastIndex()
	if _, err := c.RegisterCutoffRows(ctx, self, CutoffRegisterCommand{Generation: genID('e'), Rows: []CutoffRegisterRow{row("sb-b")}}); !errors.Is(err, ErrCutoffGenerationPending) {
		t.Fatalf("a batch of another id = %v", err)
	}
	if after := c.raft.raft.LastIndex(); after != before {
		t.Fatalf("a batch of another id was proposed: %d -> %d", before, after)
	}
	c.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('n'), CutIndex: 1, Reason: CellGenerationRestore})
	if _, err := c.RegisterCutoffRows(ctx, self, CutoffRegisterCommand{Generation: cur.ID, Rows: []CutoffRegisterRow{row("sb-b")}}); !errors.Is(err, ErrCutoffGenerationPending) {
		t.Fatalf("a batch under a pending marker = %v", err)
	}
	if _, err := c.KeepCutoffCopy(ctx, brakeAdmin("alice"), keep); !errors.Is(err, ErrCutoffGenerationPending) {
		t.Fatalf("a keep under a pending marker = %v", err)
	}
	c.cellGen.marker.Store(nil)
	// A batch past the byte bound is refused before it is proposed.
	big := row("sb-big")
	big.View.Spec = &models.CreateSandboxRequest{Image: strings.Repeat("i", maxCutoffRegisterBytes)}
	if _, err := c.RegisterCutoffRows(ctx, self, CutoffRegisterCommand{Generation: cur.ID, Rows: []CutoffRegisterRow{big}}); !errors.Is(err, errCutoffRegisterInvalid) {
		t.Fatalf("a batch past 256 KiB = %v", err)
	}

	// Below the version, nothing is proposed.
	prevFV := c.fsm.activeFV.Swap(int64(cutoffRegisterFSMOpsVersion - 1))
	if _, err := c.KeepCutoffCopy(ctx, brakeAdmin("alice"), keep); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("keep below the version = %v", err)
	}
	c.fsm.activeFV.Store(prevFV)

	// Off the leader, nothing is proposed.
	follower := &Cluster{fsm: newPlacementFSM()}
	if _, err := follower.KeepCutoffCopy(ctx, brakeAdmin("alice"), keep); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("keep off the leader = %v", err)
	}
	if _, err := follower.RegisterCutoffRows(ctx, self, CutoffRegisterCommand{Generation: cur.ID, Rows: []CutoffRegisterRow{row("sb-b")}}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("a batch off the leader = %v", err)
	}
}
