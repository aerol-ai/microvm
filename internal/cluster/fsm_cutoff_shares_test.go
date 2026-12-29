package cluster

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// csFSM applies cut-off ops to one FSM at rising indexes.
type csFSM struct {
	t     *testing.T
	f     *placementFSM
	index uint64
}

func newCSFSM(t *testing.T) *csFSM {
	t.Helper()
	return &csFSM{t: t, f: newPlacementFSM()}
}

func (h *csFSM) apply(cmd command) any {
	h.t.Helper()
	payload, err := encodeCommand(cmd)
	if err != nil {
		h.t.Fatal(err)
	}
	h.index++
	return h.f.Apply(&raft.Log{Index: h.index, Data: payload})
}

// grant sets a grant of n sandboxes, 40 vCPU and 80 GiB, and answers its
// grant id.
func (h *csFSM) grant(n int) uint64 {
	h.t.Helper()
	if _, ok := h.apply(ccCmd(h.f.createControlRecord().Version, false, "", ccGrant(n))).(createControlApplyResult); !ok {
		h.t.Fatal("the grant did not apply")
	}
	return h.f.createControlRecord().GrantID
}

func (h *csFSM) share(op opCode, sc CutoffShareCommand) cutoffShareApplyResult {
	h.t.Helper()
	res := h.apply(command{Op: op, CutoffShare: &sc})
	r, ok := res.(cutoffShareApplyResult)
	if !ok {
		h.t.Fatalf("op %d answered %T %v", op, res, res)
	}
	h.checkLedger()
	return r
}

func (h *csFSM) window(action, reason string) cutoffWindowApplyResult {
	h.t.Helper()
	res := h.apply(command{Op: opCutoffWindow, CutoffWindow: &CutoffWindowCommand{Action: action, Reason: reason}})
	r, ok := res.(cutoffWindowApplyResult)
	if !ok {
		h.t.Fatalf("window %s answered %T %v", action, res, res)
	}
	return r
}

func (h *csFSM) issue(holder int, grantID uint64, amount CutoffAmount) cutoffShareApplyResult {
	h.t.Helper()
	return h.share(opIssueCutoffShare, CutoffShareCommand{HolderID: csHolder(holder), GatewayID: fmt.Sprintf("gw-%d", holder),
		GrantID: grantID, Amount: amount})
}

func (h *csFSM) ledger() cutoffLedger {
	h.f.mu.RLock()
	defer h.f.mu.RUnlock()
	return h.f.cutoff
}

// checkLedger holds U to the sum of its entries, and the gauges' running
// sums to a recount of the shares (#2112).
func (h *csFSM) checkLedger() {
	h.t.Helper()
	l := h.ledger()
	if got := csSum(l); got != l.outstanding {
		h.t.Fatalf("U = %+v, its entries add up to %+v", l.outstanding, got)
	}
	if issued, unknown := csShareSandboxes(l); issued != l.issuedSandboxes || unknown != l.unknownSandboxes {
		h.t.Fatalf("running sums issued %d unknown %d, a recount says %d and %d", l.issuedSandboxes, l.unknownSandboxes, issued, unknown)
	}
}

// csShareSandboxes counts the sandboxes of issued and of unknown share by
// share, as the gauges did before they kept running sums.
func csShareSandboxes(l cutoffLedger) (issued, unknown int64) {
	for _, s := range l.issued {
		issued += s.Amount.Sandboxes
	}
	for _, s := range l.unknown {
		unknown += s.Amount.Sandboxes
	}
	return issued, unknown
}

func csSum(l cutoffLedger) CutoffAmount {
	var sum CutoffAmount
	for _, s := range l.issued {
		sum = sum.add(s.Amount)
	}
	for _, s := range l.unknown {
		sum = sum.add(s.Amount)
	}
	for _, r := range l.unsettled {
		sum = sum.add(r.Amount)
	}
	return sum
}

func csHolder(n int) string { return fmt.Sprintf("%032x", n) }

func csAmount(sandboxes, milliCPU, memoryMB int64) CutoffAmount {
	return CutoffAmount{Sandboxes: sandboxes, MilliCPU: milliCPU, MemoryMB: memoryMB}
}

func csRecord(id string, milliCPU, memoryMB int64) CutoffShareRecord {
	return CutoffShareRecord{SandboxID: id, IncarnationID: "inc-" + id, WorkerID: "w1", Amount: csAmount(1, milliCPU, memoryMB)}
}

// TestCutoffShareIssue: an issue needs a live grant that is not paused and
// is the one the leader read, gives a holder one share only, and is lowered
// to what U leaves, so two issues can never pass the grant.
func TestCutoffShareIssue(t *testing.T) {
	h := newCSFSM(t)
	want := csAmount(10, 20000, 40960)
	if r := h.issue(1, 1, want); r.Changed || r.Refused != cutoffRefusedNoGrant {
		t.Fatalf("no grant = %+v", r)
	}
	gid := h.grant(20)
	if r := h.issue(1, gid+1, want); r.Changed || r.Refused != cutoffRefusedStaleGrant {
		t.Fatalf("stale grant = %+v", r)
	}
	h.apply(ccCmd(h.f.createControlRecord().Version, true, "db migration", ccGrant(20)))
	if r := h.issue(1, gid, want); r.Changed || r.Refused != cutoffRefusedPaused {
		t.Fatalf("paused = %+v", r)
	}
	h.apply(ccCmd(h.f.createControlRecord().Version, false, "", ccGrant(20)))
	if h.f.createControlRecord().GrantID != gid {
		t.Fatal("a pause and resume moved the grant id")
	}

	a := h.issue(1, gid, want)
	if !a.Changed || a.Share.ShareSeq != h.index || a.Share.Amount != want || a.Share.HolderID != csHolder(1) || a.Share.GatewayID != "gw-1" || a.Share.GrantID != gid {
		t.Fatalf("first issue = %+v (index %d)", a, h.index)
	}
	// A retried issue for the same holder gets the share it made.
	if r := h.issue(1, gid, want); r.Changed || r.Refused != cutoffRefusedHolderHasShare || r.Share != a.Share {
		t.Fatalf("second issue to one holder = %+v", r)
	}
	// The second share is lowered to what is left: 10 sandboxes, 20 vCPU,
	// 40960 MB.
	b := h.issue(2, gid, csAmount(15, 30000, 50000))
	if !b.Changed || b.Share.Amount != csAmount(10, 20000, 40960) {
		t.Fatalf("second share = %+v", b)
	}
	if r := h.issue(3, gid, csAmount(1, 1, 1)); r.Changed || r.Refused != cutoffRefusedNoRoom {
		t.Fatalf("issue with no room = %+v", r)
	}
	if l := h.ledger(); l.outstanding != grantAmount(*ccGrant(20)) || len(l.issued) != 2 {
		t.Fatalf("ledger = %+v", l)
	}
	// A grant lowered below U leaves no room, and changes no share.
	gid = h.grant(5)
	if r := h.issue(3, gid, csAmount(1, 1, 1)); r.Refused != cutoffRefusedNoRoom {
		t.Fatalf("issue under a lowered grant = %+v", r)
	}
	// A grant removed: no issue.
	h.apply(ccCmd(h.f.createControlRecord().Version, false, "", nil))
	if r := h.issue(3, gid, csAmount(1, 1, 1)); r.Refused != cutoffRefusedNoGrant {
		t.Fatalf("issue with the grant removed = %+v", r)
	}
	if len(h.ledger().issued) != 2 {
		t.Fatal("removing the grant dropped shares that are out")
	}

	// A share needs room in every resource: sandboxes left with no vCPU,
	// or no memory, left is no room.
	for _, tc := range []struct {
		name  string
		first CutoffAmount
	}{
		{"no vCPU left", csAmount(5, 40000, 1024)},
		{"no memory left", csAmount(5, 1000, 81920)},
	} {
		h := newCSFSM(t)
		gid := h.grant(20)
		if r := h.issue(1, gid, tc.first); !r.Changed {
			t.Fatalf("%s: first share = %+v", tc.name, r)
		}
		if r := h.issue(2, gid, csAmount(5, 1000, 1024)); r.Changed || r.Refused != cutoffRefusedNoRoom {
			t.Fatalf("%s: second share = %+v, want no_room", tc.name, r)
		}
	}
}

// TestCutoffShareAck: an ack names the holder's share, its records are at
// most the share, and it moves them to unsettled: U never grows. Records
// open the window with saw_cut.
func TestCutoffShareAck(t *testing.T) {
	h := newCSFSM(t)
	gid := h.grant(20)
	a := h.issue(1, gid, csAmount(10, 20000, 40960)).Share
	b := h.issue(2, gid, csAmount(10, 20000, 40960)).Share

	ack := func(holder int, seq uint64, recs ...CutoffShareRecord) cutoffShareApplyResult {
		return h.share(opAckCutoffShare, CutoffShareCommand{HolderID: csHolder(holder), ShareSeq: seq, Records: recs})
	}
	if r := ack(1, a.ShareSeq+100); r.Changed || r.Refused != cutoffRefusedNoShare {
		t.Fatalf("ack of another share = %+v", r)
	}
	if r := ack(1, a.ShareSeq, csRecord("sb-1", 15000, 1024), csRecord("sb-2", 6000, 1024)); r.Changed || r.Refused != cutoffRefusedOverShare {
		t.Fatalf("records over the share in vCPU = %+v", r)
	}
	if r := ack(1, a.ShareSeq, csRecord("sb-1", 1000, 40000), csRecord("sb-2", 1000, 961)); r.Changed || r.Refused != cutoffRefusedOverShare {
		t.Fatalf("records over the share in memory = %+v", r)
	}
	eleven := make([]CutoffShareRecord, 11)
	for i := range eleven {
		eleven[i] = csRecord(fmt.Sprintf("sb-%d", i), 1, 1)
	}
	if r := ack(1, a.ShareSeq, eleven...); r.Changed || r.Refused != cutoffRefusedOverShare {
		t.Fatalf("records over the share in sandboxes = %+v", r)
	}
	if r := ack(1, a.ShareSeq, csRecord("sb-1", 1000, 1024), csRecord("sb-1", 1000, 1024)); r.Changed || r.Refused != cutoffRefusedRecordKnown {
		t.Fatalf("a record twice = %+v", r)
	}
	if w := h.ledger().window; w.open {
		t.Fatal("a refused ack opened the window")
	}
	before := h.ledger().outstanding
	r := ack(1, a.ShareSeq, csRecord("sb-1", 2000, 1024), csRecord("sb-2", 1000, 512))
	if !r.Changed || r.Share != a {
		t.Fatalf("ack = %+v", r)
	}
	l := h.ledger()
	if _, ok := l.issued[a.HolderID]; ok || len(l.unsettled) != 2 {
		t.Fatalf("after the ack: %+v", l)
	}
	if want := before.sub(a.Amount).add(csAmount(2, 3000, 1536)); l.outstanding != want {
		t.Fatalf("U after the ack = %+v, want %+v", l.outstanding, want)
	}
	if u := l.unsettled[cutoffRecordKey("sb-2", "inc-sb-2")]; u.HolderID != a.HolderID || u.ShareSeq != a.ShareSeq || u.WorkerID != "w1" ||
		u.SandboxID != "sb-2" || u.IncarnationID != "inc-sb-2" {
		t.Fatalf("unsettled record = %+v", u)
	}
	if !l.window.open || !l.window.sawCut || l.window.openedIndex != h.index {
		t.Fatalf("window after an ack with records = %+v", l.window)
	}
	// A re-sent ack is no news.
	if r := ack(1, a.ShareSeq, csRecord("sb-1", 2000, 1024)); r.Changed || r.Refused != cutoffRefusedNoShare {
		t.Fatalf("re-sent ack = %+v", r)
	}
	// Another holder cannot report a record already unsettled.
	if r := ack(2, b.ShareSeq, csRecord("sb-1", 2000, 1024)); r.Changed || r.Refused != cutoffRefusedRecordKnown {
		t.Fatalf("a record already unsettled = %+v", r)
	}
	// An ack with no records returns the whole share and leaves the window.
	opened := h.ledger().window.openedIndex
	if r := ack(2, b.ShareSeq); !r.Changed {
		t.Fatalf("empty ack = %+v", r)
	}
	if l := h.ledger(); l.outstanding != csAmount(2, 3000, 1536) || len(l.issued) != 0 || l.window.openedIndex != opened {
		t.Fatalf("after the empty ack: %+v", l)
	}
	// The holder can get its next share, with a higher seq.
	if r := h.issue(1, gid, csAmount(5, 5000, 5000)); !r.Changed || r.Share.ShareSeq <= a.ShareSeq {
		t.Fatalf("next share = %+v", r)
	}
}

// TestCutoffShareExpire: an expiry moves the whole share to unknown, so U
// does not change, and opens the window with saw_cut.
func TestCutoffShareExpire(t *testing.T) {
	h := newCSFSM(t)
	gid := h.grant(20)
	a := h.issue(1, gid, csAmount(10, 20000, 40960)).Share
	h.window(cutoffWindowOpen, cutoffOpenTermStart)
	before := h.ledger()
	if before.window.sawCut {
		t.Fatal("a term-start open set saw_cut")
	}
	if r := h.share(opExpireCutoffShare, CutoffShareCommand{HolderID: a.HolderID, ShareSeq: a.ShareSeq + 1}); r.Changed || r.Refused != cutoffRefusedNoShare {
		t.Fatalf("expiry of another share = %+v", r)
	}
	r := h.share(opExpireCutoffShare, CutoffShareCommand{HolderID: a.HolderID, ShareSeq: a.ShareSeq})
	l := h.ledger()
	if !r.Changed || len(l.issued) != 0 || l.unknown[a.ShareSeq] != a || l.outstanding != before.outstanding {
		t.Fatalf("expiry = %+v, ledger %+v", r, l)
	}
	if !l.window.sawCut || l.window.openedIndex != before.window.openedIndex {
		t.Fatalf("window after an expiry = %+v", l.window)
	}
	if r := h.share(opExpireCutoffShare, CutoffShareCommand{HolderID: a.HolderID, ShareSeq: a.ShareSeq}); r.Changed {
		t.Fatalf("second expiry = %+v", r)
	}
	// An expired share is still counted: no room for another share of 20.
	if r := h.issue(2, gid, csAmount(11, 1, 1)); !r.Changed || r.Share.Amount.Sandboxes != 10 {
		t.Fatalf("issue next to an unknown share = %+v", r)
	}
	// The window cannot close while a share's spend is unknown.
	if w := h.window(cutoffWindowClose, ""); w.Changed || w.Refused != cutoffRefusedWindowUnsettled || !w.Window.Open {
		t.Fatalf("close with an unknown share = %+v", w)
	}
}

// TestCutoffShareOpsRefuseMalformed: a malformed op is an apply error and
// changes nothing.
func TestCutoffShareOpsRefuseMalformed(t *testing.T) {
	h := newCSFSM(t)
	gid := h.grant(20)
	good := csAmount(1, 1000, 1024)
	// One byte over a limit; TestCutoffSharesAtSize takes ids at the limits.
	over := func(limit int) string { return strings.Repeat("x", limit+1) }
	rec := func(sandbox, incarnation, worker string) []CutoffShareRecord {
		return []CutoffShareRecord{{SandboxID: sandbox, IncarnationID: incarnation, WorkerID: worker, Amount: csAmount(1, 1, 1)}}
	}
	for name, cmd := range map[string]command{
		"long gateway":       {Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), GatewayID: over(maxCutoffNodeIDLen), GrantID: gid, Amount: good}},
		"ack long sandbox":   {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: rec(over(maxCutoffSandboxIDLen), "i", "w")}},
		"ack long inc":       {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: rec("sb", over(maxCutoffIncarnationIDLen), "w")}},
		"ack long worker":    {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: rec("sb", "i", over(maxCutoffNodeIDLen))}},
		"no payload":         {Op: opIssueCutoffShare},
		"short holder":       {Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: "abc", GatewayID: "gw", GrantID: gid, Amount: good}},
		"upper-case holder":  {Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: "ABCDEF0123456789ABCDEF0123456789", GatewayID: "gw", GrantID: gid, Amount: good}},
		"issue no gateway":   {Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), GrantID: gid, Amount: good}},
		"issue no grant id":  {Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), GatewayID: "gw", Amount: good}},
		"issue no memory":    {Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), GatewayID: "gw", GrantID: gid, Amount: csAmount(1, 1, 0)}},
		"issue with records": {Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), GatewayID: "gw", GrantID: gid, Amount: good, Records: []CutoffShareRecord{csRecord("sb-1", 1, 1)}}},
		"ack no seq":         {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1)}},
		"ack two sandboxes":  {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: []CutoffShareRecord{{SandboxID: "sb", IncarnationID: "i", WorkerID: "w", Amount: csAmount(2, 1, 1)}}}},
		"ack no sandbox":     {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: []CutoffShareRecord{{SandboxID: "sb", IncarnationID: "i", WorkerID: "w", Amount: csAmount(0, 1, 1)}}}},
		"ack -1 sandbox":     {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: []CutoffShareRecord{{SandboxID: "sb", IncarnationID: "i", WorkerID: "w", Amount: csAmount(-1, 1, 1)}}}},
		"ack no incarnation": {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: []CutoffShareRecord{{SandboxID: "sb", WorkerID: "w", Amount: csAmount(1, 1, 1)}}}},
		"ack no worker":      {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: []CutoffShareRecord{{SandboxID: "sb", IncarnationID: "i", Amount: csAmount(1, 1, 1)}}}},
		"ack negative cpu":   {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: []CutoffShareRecord{{SandboxID: "sb", IncarnationID: "i", WorkerID: "w", Amount: csAmount(1, -1, 1)}}}},
		"ack padded id":      {Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: []CutoffShareRecord{{SandboxID: " sb", IncarnationID: "i", WorkerID: "w", Amount: csAmount(1, 1, 1)}}}},
		"expire no seq":      {Op: opExpireCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1)}},
		"expire records":     {Op: opExpireCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: 9, Records: []CutoffShareRecord{csRecord("sb-1", 1, 1)}}},
		"window no payload":  {Op: opCutoffWindow},
		"window bad action":  {Op: opCutoffWindow, CutoffWindow: &CutoffWindowCommand{Action: "reopen"}},
		"window bad reason":  {Op: opCutoffWindow, CutoffWindow: &CutoffWindowCommand{Action: cutoffWindowOpen, Reason: "because"}},
		"close with reason":  {Op: opCutoffWindow, CutoffWindow: &CutoffWindowCommand{Action: cutoffWindowClose, Reason: cutoffOpenTermStart}},
	} {
		before := h.ledger()
		err, ok := h.apply(cmd).(error)
		if !ok || !errors.Is(err, ErrCutoffShareInvalid) {
			t.Fatalf("%s: answered %v", name, err)
		}
		if after := h.ledger(); !reflect.DeepEqual(after, before) {
			t.Fatalf("%s changed the ledger", name)
		}
	}
}

// TestCutoffShareIDLimitsAreFixed pins each id limit at both edges with a
// literal. The apply checks these limits, so a node that took a longer id
// would keep an entry that an older node refuses: changing one needs an
// FSM ops version gate, not only a new constant.
func TestCutoffShareIDLimitsAreFixed(t *testing.T) {
	good := csAmount(1, 1000, 1024)
	issue := func(gateway string) error {
		cmd := &CutoffShareCommand{HolderID: csHolder(1), GatewayID: gateway, GrantID: 1, Amount: good}
		return cmd.validate(opIssueCutoffShare)
	}
	record := func(sandbox, incarnation, worker string) error {
		return CutoffShareRecord{SandboxID: sandbox, IncarnationID: incarnation, WorkerID: worker, Amount: csAmount(1, 1, 1)}.validate()
	}
	for _, tc := range []struct {
		name  string
		limit int
		check func(id string) error
	}{
		{"gateway", 128, issue},
		{"sandbox", 128, func(id string) error { return record(id, "i", "w") }},
		{"incarnation", 64, func(id string) error { return record("sb", id, "w") }},
		{"worker", 128, func(id string) error { return record("sb", "i", id) }},
	} {
		if err := tc.check(strings.Repeat("x", tc.limit)); err != nil {
			t.Fatalf("%s id of %d bytes refused: %v", tc.name, tc.limit, err)
		}
		if err := tc.check(strings.Repeat("x", tc.limit+1)); !errors.Is(err, ErrCutoffShareInvalid) {
			t.Fatalf("%s id of %d bytes answered %v", tc.name, tc.limit+1, err)
		}
	}
}

// TestCutoffWindowApply: open, mark and close, in log order.
func TestCutoffWindowApply(t *testing.T) {
	h := newCSFSM(t)
	if w := h.window(cutoffWindowClose, ""); w.Changed || w.Window.Open {
		t.Fatalf("close of a closed window = %+v", w)
	}
	w := h.window(cutoffWindowOpen, cutoffOpenTermStart)
	if !w.Changed || !w.Window.Open || w.Window.SawCut || w.Window.OpenedIndex != h.index {
		t.Fatalf("term-start open = %+v", w)
	}
	opened := h.index
	// An open on an open window changes nothing, whatever its reason.
	if w := h.window(cutoffWindowOpen, cutoffOpenMissedSync); w.Changed || w.Window.SawCut || w.Window.OpenedIndex != opened {
		t.Fatalf("second open = %+v", w)
	}
	if w := h.window(cutoffWindowMarkCut, ""); !w.Changed || !w.Window.SawCut || w.Window.OpenedIndex != opened {
		t.Fatalf("mark_cut = %+v", w)
	}
	if w := h.window(cutoffWindowMarkCut, ""); w.Changed {
		t.Fatalf("second mark_cut = %+v", w)
	}
	// An election during the cut: saw_cut stays.
	if w := h.window(cutoffWindowOpen, cutoffOpenTermStart); w.Changed || !w.Window.SawCut {
		t.Fatalf("term-start open during a cut = %+v", w)
	}
	if w := h.window(cutoffWindowClose, ""); !w.Changed || !w.ClosedAfterCut || w.Window.Open || w.Window.SawCut {
		t.Fatalf("close after a cut = %+v", w)
	}
	// The reasons that say a cut happened open with saw_cut.
	for _, reason := range []string{cutoffOpenMissedSync, cutoffOpenUnsettled} {
		if w := h.window(cutoffWindowOpen, reason); !w.Changed || !w.Window.SawCut {
			t.Fatalf("open (%s) = %+v", reason, w)
		}
		h.window(cutoffWindowClose, "")
	}
	// mark_cut on a closed window opens it.
	if w := h.window(cutoffWindowMarkCut, ""); !w.Changed || !w.Window.Open || !w.Window.SawCut || w.Window.OpenedIndex != h.index {
		t.Fatalf("mark_cut on a closed window = %+v", w)
	}
	// A no-cut window with an unsettled entry does not close.
	gid := h.grant(20)
	a := h.issue(1, gid, csAmount(5, 5000, 5000)).Share
	h.window(cutoffWindowClose, "")
	h.window(cutoffWindowOpen, cutoffOpenTermStart)
	h.share(opAckCutoffShare, CutoffShareCommand{HolderID: a.HolderID, ShareSeq: a.ShareSeq, Records: []CutoffShareRecord{csRecord("sb-1", 1000, 1000)}})
	if w := h.window(cutoffWindowClose, ""); w.Changed || w.Refused != cutoffRefusedWindowUnsettled {
		t.Fatalf("close with an unsettled record = %+v", w)
	}
}

// TestCutoffSharesSnapshotAndReplay: replay and a snapshot give the same
// ledger and window, U is counted again on restore, and a cell that never
// used cut-off shares writes no ledger.
func TestCutoffSharesSnapshotAndReplay(t *testing.T) {
	h := newCSFSM(t)
	var logs []*raft.Log
	rec := func(cmd command) {
		payload, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		logs = append(logs, &raft.Log{Index: h.index + 1, Data: payload})
		h.apply(cmd)
	}
	rec(ccCmd(0, false, "", ccGrant(20)))
	gid := h.f.createControlRecord().GrantID
	for i := 1; i <= 3; i++ {
		rec(command{Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(i), GatewayID: "gw", GrantID: gid, Amount: csAmount(5, 5000, 5000)}})
	}
	l := h.ledger()
	rec(command{Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: l.issued[csHolder(1)].ShareSeq,
		Records: []CutoffShareRecord{csRecord("sb-1", 1000, 1024)}}})
	rec(command{Op: opExpireCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(2), ShareSeq: l.issued[csHolder(2)].ShareSeq}})
	rec(command{Op: opPlace, SandboxID: "sb-9", OwnerNodeID: "w1", IncarnationID: "inc-9", OwnerRef: "team-a"})
	rec(command{Op: opDelete, SandboxID: "sb-9", ExpectedIncarnationID: "inc-9"})

	replayed := newPlacementFSM()
	for _, lg := range logs {
		replayed.Apply(lg)
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, h.f))); err != nil {
		t.Fatal(err)
	}
	want := h.ledger()
	for name, f := range map[string]*placementFSM{"replay": replayed, "restore": restored} {
		f.mu.RLock()
		got := f.cutoff
		f.mu.RUnlock()
		if !reflect.DeepEqual(got.issued, want.issued) || !reflect.DeepEqual(got.unknown, want.unknown) ||
			!reflect.DeepEqual(got.unsettled, want.unsettled) || got.outstanding != want.outstanding {
			t.Fatalf("%s ledger = %+v, want %+v", name, got, want)
		}
		if got.window.open != want.window.open || got.window.sawCut != want.window.sawCut || got.window.openedIndex != want.window.openedIndex ||
			!reflect.DeepEqual(got.window.tombstones, want.window.tombstones) || !f.cutoffTombstoneMatchLocked("sb-9", "team-a") {
			t.Fatalf("%s window = %+v, want %+v", name, got.window, want.window)
		}
	}
	if cutoffSharesIssued.Value() != 5 || cutoffSharesUnknown.Value() != 5 || cutoffSharesUnsettled.Value() != 1 {
		t.Fatalf("gauges after restore: issued %d, unknown %d, unsettled %d", cutoffSharesIssued.Value(), cutoffSharesUnknown.Value(), cutoffSharesUnsettled.Value())
	}
	if cutoffWindowSawCut.Value() != 1 || cutoffTombstonesExact.Value() != 1 {
		t.Fatalf("window gauges after restore: saw_cut %d, exact %d", cutoffWindowSawCut.Value(), cutoffTombstonesExact.Value())
	}

	// A cell that never used them writes no ledger, and restoring that
	// snapshot empties a ledger.
	fresh := newPlacementFSM()
	snap, err := fresh.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if p := snap.(*fsmSnapshot).cutoff; p != nil {
		t.Fatalf("an unused ledger is in the snapshot: %+v", p)
	}
	snap.Release()
	if err := restored.Restore(io.NopCloser(persistFSM(t, fresh))); err != nil {
		t.Fatal(err)
	}
	if l := restored.cutoff; len(l.issued) != 0 || len(l.unknown) != 0 || len(l.unsettled) != 0 || l.outstanding != (CutoffAmount{}) ||
		l.window.open || cutoffSharesIssued.Value() != 0 || cutoffWindowSawCut.Value() != 0 {
		t.Fatalf("restore of a snapshot without a ledger left %+v", l)
	}
}

// TestCutoffSharesInTheStatus: GET shows the shares, U and the open window,
// and nothing on a cell that never used them.
func TestCutoffSharesInTheStatus(t *testing.T) {
	h := newCSFSM(t)
	if st, w := h.f.cutoffStatus(); st.Shares != nil || st.Outstanding != nil || w != nil {
		t.Fatalf("an unused ledger answers %+v, %+v", st, w)
	}
	gid := h.grant(20)
	a := h.issue(1, gid, csAmount(5, 2500, 5000)).Share
	b := h.issue(2, gid, csAmount(5, 2500, 5000)).Share
	h.share(opExpireCutoffShare, CutoffShareCommand{HolderID: a.HolderID, ShareSeq: a.ShareSeq})
	st, w := h.f.cutoffStatus()
	want := []CutoffShareView{
		{State: "unknown", HolderID: a.HolderID, GatewayID: "gw-1", GrantID: gid, ShareSeq: a.ShareSeq, Amount: CutoffAmountView{Sandboxes: 5, VCPU: 2.5, MemoryMB: 5000}},
		{State: "issued", HolderID: b.HolderID, GatewayID: "gw-2", GrantID: gid, ShareSeq: b.ShareSeq, Amount: CutoffAmountView{Sandboxes: 5, VCPU: 2.5, MemoryMB: 5000}},
	}
	if !reflect.DeepEqual(st.Shares, want) || st.Outstanding == nil ||
		st.Outstanding.CutoffAmountView != (CutoffAmountView{Sandboxes: 10, VCPU: 5, MemoryMB: 10000}) || st.Outstanding.UnsettledRecords != 0 {
		t.Fatalf("status = %+v / %+v", st, st.Outstanding)
	}
	if w == nil || !w.Open || !w.SawCut {
		t.Fatalf("window status = %+v", w)
	}
}

// TestCutoffSharesStatusListsTheOldest: GET lists at most
// maxCutoffShareViews shares, the oldest first, and counts them all (#2112).
// Before, it listed and sorted every share: 100,000 at a 1,000,000-sandbox
// grant with 10-sandbox shares.
func TestCutoffSharesStatusListsTheOldest(t *testing.T) {
	h := newCSFSM(t)
	gid := h.grant(maxCutoffShareViews + 500)
	var seqs []uint64
	const total = maxCutoffShareViews + 200
	issued, unknown := 0, 0
	for i := 1; i <= total; i++ {
		sh := h.issue(i, gid, csAmount(1, 1, 1)).Share
		seqs = append(seqs, sh.ShareSeq)
		if i%3 == 0 {
			h.share(opExpireCutoffShare, CutoffShareCommand{HolderID: sh.HolderID, ShareSeq: sh.ShareSeq})
			unknown++
		} else {
			issued++
		}
	}
	h.checkLedger()
	st, _ := h.f.cutoffStatus()
	if len(st.Shares) != maxCutoffShareViews || !st.SharesTruncated || st.SharesIssued != issued || st.SharesUnknown != unknown {
		t.Fatalf("status lists %d shares (truncated %v), counts %d issued and %d unknown; want %d listed of %d and %d",
			len(st.Shares), st.SharesTruncated, st.SharesIssued, st.SharesUnknown, maxCutoffShareViews, issued, unknown)
	}
	for i, v := range st.Shares {
		wantState := "issued"
		if (i+1)%3 == 0 {
			wantState = "unknown"
		}
		if v.ShareSeq != seqs[i] || v.State != wantState || v.HolderID != csHolder(i+1) {
			t.Fatalf("share %d = %+v, want seq %d %s of holder %s", i, v, seqs[i], wantState, csHolder(i+1))
		}
	}
	if st.Outstanding == nil || st.Outstanding.Sandboxes != total {
		t.Fatalf("U = %+v, want every share's %d sandboxes", st.Outstanding, total)
	}

	// A ledger under the cap lists every share and says nothing is left out.
	small := newCSFSM(t)
	sgid := small.grant(5)
	small.issue(1, sgid, csAmount(1, 1, 1))
	if st, _ := small.f.cutoffStatus(); len(st.Shares) != 1 || st.SharesTruncated || st.SharesIssued != 1 || st.SharesUnknown != 0 {
		t.Fatalf("small ledger status = %+v", st)
	}
}

// TestOldestCutoffShares: the k lowest share_seqs of both maps, in order,
// for k below, at and above the share count.
func TestOldestCutoffShares(t *testing.T) {
	l := cutoffLedger{issued: map[string]CutoffShare{}, unknown: map[uint64]CutoffShare{}}
	for _, seq := range []uint64{40, 7, 19, 3, 88, 12} {
		sh := CutoffShare{HolderID: csHolder(int(seq)), ShareSeq: seq}
		if seq%2 == 0 {
			l.issued[sh.HolderID] = sh
		} else {
			l.unknown[seq] = sh
		}
	}
	for _, tc := range []struct {
		k    int
		want []uint64
	}{
		{0, nil},
		{1, []uint64{3}},
		{4, []uint64{3, 7, 12, 19}},
		{6, []uint64{3, 7, 12, 19, 40, 88}},
		{10, []uint64{3, 7, 12, 19, 40, 88}},
	} {
		var got []uint64
		for _, s := range oldestCutoffShares(l, tc.k) {
			got = append(got, s.ShareSeq)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("k=%d: %v, want %v", tc.k, got, tc.want)
		}
	}
	// oldestCutoffShares never pops, but container/heap needs Pop: it
	// must still hand back the highest ShareSeq first, so the heap stays
	// a max-heap for any later caller.
	h := &cutoffShareMaxHeap{}
	for _, seq := range []uint64{40, 7, 19, 3, 88, 12} {
		heap.Push(h, CutoffShare{ShareSeq: seq})
	}
	var popped []uint64
	for h.Len() > 0 {
		popped = append(popped, heap.Pop(h).(CutoffShare).ShareSeq)
	}
	if want := []uint64{88, 40, 19, 12, 7, 3}; !reflect.DeepEqual(popped, want) {
		t.Fatalf("pops %v, want %v", popped, want)
	}
}

// TestCutoffShareOpsOnALeader: the ops are written on a real leader once
// every server applies them, never through the forward path, and the
// leader counts a window's close by its rule.
func TestCutoffShareOpsOnALeader(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "ldr-cutoff-shares", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()

	applyRaftCommand(t, c, ccCmd(0, false, "", ccGrant(20)))
	gid := c.fsm.createControlRecord().GrantID
	issue := CutoffShareCommand{HolderID: csHolder(1), GatewayID: "gw-1", GrantID: gid, Amount: csAmount(5, 5000, 5000)}
	r, err := c.proposeCutoffShare(ctx, opIssueCutoffShare, issue)
	if err != nil || !r.Changed || r.Share.ShareSeq == 0 {
		t.Fatalf("issue on the leader = %+v, %v", r, err)
	}
	if st := c.CreateControlStatus(); len(st.Shares) != 1 || st.Outstanding == nil || st.Outstanding.Sandboxes != 5 {
		t.Fatalf("status after the issue = %+v", st)
	}

	// The forward path refuses every cut-off op.
	before := c.raft.raft.LastIndex()
	for _, cmd := range []command{
		{Op: opIssueCutoffShare, CutoffShare: &issue},
		{Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: r.Share.ShareSeq}},
		{Op: opExpireCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1), ShareSeq: r.Share.ShareSeq}},
		{Op: opCutoffWindow, CutoffWindow: &CutoffWindowCommand{Action: cutoffWindowClose}},
	} {
		payload, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, c.SelfNodeID(), nil), payload); !errors.Is(err, errCutoffShareOpNotForwardable) {
			t.Fatalf("forwarded op %d = %v", cmd.Op, err)
		}
	}
	if after := c.raft.raft.LastIndex(); after != before {
		t.Fatalf("a refused forward was proposed: last index %d -> %d", before, after)
	}
	if _, err := c.proposeCutoffOp(ctx, ccCmd(0, false, "", nil)); !errors.Is(err, ErrCutoffShareInvalid) {
		t.Fatalf("another op through proposeCutoffOp = %v", err)
	}

	// A close counts by its rule, on the leader.
	if _, err := c.setCutoffWindow(ctx, CutoffWindowCommand{Action: cutoffWindowOpen, Reason: cutoffOpenTermStart}); err != nil {
		t.Fatal(err)
	}
	if st := c.CreateControlStatus(); st.CutoffWindow == nil || !st.CutoffWindow.Open {
		t.Fatalf("status with the window open = %+v", st.CutoffWindow)
	}
	noCut := csCloses("no_cut")
	if w, err := c.setCutoffWindow(ctx, CutoffWindowCommand{Action: cutoffWindowClose}); err != nil || !w.Changed || csCloses("no_cut") != noCut+1 {
		t.Fatalf("close = %+v, %v; closes %d -> %d", w, err, noCut, csCloses("no_cut"))
	}
	if _, err := c.setCutoffWindow(ctx, CutoffWindowCommand{Action: cutoffWindowMarkCut}); err != nil {
		t.Fatal(err)
	}
	afterCut := csCloses("after_cut")
	if w, err := c.setCutoffWindow(ctx, CutoffWindowCommand{Action: cutoffWindowClose}); err != nil || !w.ClosedAfterCut || csCloses("after_cut") != afterCut+1 {
		t.Fatalf("close after a cut = %+v, %v", w, err)
	}
	// A malformed op is the apply's error.
	if _, err := c.setCutoffWindow(ctx, CutoffWindowCommand{Action: "reopen"}); !errors.Is(err, ErrCutoffShareInvalid) {
		t.Fatalf("a malformed window op = %v", err)
	}
	if _, err := c.proposeCutoffShare(ctx, opIssueCutoffShare, CutoffShareCommand{}); !errors.Is(err, ErrCutoffShareInvalid) {
		t.Fatalf("a malformed share op = %v", err)
	}

	// Below the version, nothing is proposed.
	prevFV := c.fsm.activeFV.Swap(int64(cutoffSharesFSMOpsVersion - 1))
	defer c.fsm.activeFV.Store(prevFV)
	if _, err := c.proposeCutoffShare(ctx, opIssueCutoffShare, issue); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("issue below the version = %v", err)
	}
	if _, err := c.setCutoffWindow(ctx, CutoffWindowCommand{Action: cutoffWindowMarkCut}); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("window below the version = %v", err)
	}
	c.fsm.activeFV.Store(prevFV)

	// Off the leader, nothing is proposed.
	follower := &Cluster{fsm: newPlacementFSM()}
	if _, err := follower.proposeCutoffShare(ctx, opIssueCutoffShare, issue); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("issue off the leader = %v", err)
	}
}

func csCloses(key string) int64 {
	v, _ := cutoffWindowCloses.Get(key).(interface{ Value() int64 })
	if v == nil {
		return 0
	}
	return v.Value()
}

// csLiveHeap is the live heap. It collects twice: the first collection
// moves sync.Pool caches (json's encoder buffers among them) to the
// victim cache and only the second frees them, so a pooled buffer is not
// counted on one side of a difference only.
func csLiveHeap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// TestCutoffSharesAtSize: a share is capped at maxCutoffShareSandboxes,
// with vCPU and memory lowered by the same ratio, so the ack that returns
// it (one Raft entry) stays small. A grant of ten shares goes out to ten
// holders, all under U <= grant, and comes back in ten acks. It logs what
// that costs, since unsettled lives on every server: the largest entry,
// and the heap each unsettled record keeps.
func TestCutoffSharesAtSize(t *testing.T) {
	const holders, perShare = 10, maxCutoffShareSandboxes
	const n = holders * perShare
	h := newCSFSM(t)
	if _, ok := h.apply(ccCmd(0, false, "", &CutoffGrant{DataPlane: "dp-eu", Sandboxes: n, VCPU: 2 * n, MemoryMB: 2048 * n,
		LifeSeconds: 3600})).(createControlApplyResult); !ok {
		t.Fatal("the grant did not apply")
	}
	gid := h.f.createControlRecord().GrantID
	full := csAmount(perShare, 2000*perShare, 2048*perShare)

	// At the cap, a share is taken as asked.
	if r := h.issue(1, gid, full); !r.Changed || r.Share.Amount != full {
		t.Fatalf("a share at the cap = %+v", r)
	}
	// Above it, every resource is lowered by the same ratio, rounded down:
	// 15,000 sandboxes, 30,000 vCPU and 30,720,001 MB become 10,000,
	// 20,000 and 20,480,000.
	if r := h.issue(2, gid, csAmount(15_000, 30_000_000, 30_720_001)); !r.Changed || r.Share.Amount != full {
		t.Fatalf("a share above the cap = %+v", r)
	}
	for i := 3; i <= holders; i++ {
		if r := h.issue(i, gid, csAmount(15_000, 30_000_000, 30_720_000)); !r.Changed || r.Share.Amount != full {
			t.Fatalf("share %d = %+v", i, r)
		}
	}
	grant := csAmount(n, 2000*n, 2048*n)
	if u := h.ledger().outstanding; u != grant {
		t.Fatalf("U after ten shares = %+v, want the grant %+v", u, grant)
	}
	if r := h.issue(holders+1, gid, full); r.Changed || r.Refused != cutoffRefusedNoRoom {
		t.Fatalf("an issue past the grant = %+v", r)
	}
	// With the room below the target, the cap's ratio is taken from the
	// room: a grant of 15,000 sandboxes, 30,000 vCPU and 20,000,000 MB, and
	// a target of 20,000, 40,000 and 40,960,000, give 10,000 sandboxes,
	// 20,000 vCPU and 13,333,333 MB (two thirds of the room, rounded down).
	small := newCSFSM(t)
	if _, ok := small.apply(ccCmd(0, false, "", &CutoffGrant{DataPlane: "dp-eu", Sandboxes: 15_000, VCPU: 30_000, MemoryMB: 20_000_000,
		LifeSeconds: 3600})).(createControlApplyResult); !ok {
		t.Fatal("the small grant did not apply")
	}
	if r := small.issue(1, small.f.createControlRecord().GrantID, csAmount(20_000, 40_000_000, 40_960_000)); !r.Changed ||
		r.Share.Amount != csAmount(maxCutoffShareSandboxes, 20_000_000, 13_333_333) {
		t.Fatalf("a capped share with the room below the target = %+v", r)
	}

	// Every holder returns its share spent in full. Ids as the cluster
	// makes them: "sb-" and 16 hex; an incarnation of 32 hex; a worker's
	// node id, 64 workers.
	payloads := make([][]byte, holders)
	for hi := range payloads {
		recs := make([]CutoffShareRecord, perShare)
		for i := range recs {
			id := hi*perShare + i
			recs[i] = CutoffShareRecord{SandboxID: fmt.Sprintf("sb-%016x", id), IncarnationID: fmt.Sprintf("%032x", id),
				WorkerID: fmt.Sprintf("wkr-%016x", id%64), Amount: csAmount(1, 2000, 2048)}
		}
		ack := CutoffShareCommand{HolderID: csHolder(hi + 1), ShareSeq: h.ledger().issued[csHolder(hi+1)].ShareSeq, Records: recs}
		var err error
		if payloads[hi], err = encodeCommand(command{Op: opAckCutoffShare, CutoffShare: &ack}); err != nil {
			t.Fatal(err)
		}
	}
	// The entries stay live across both reads, so the difference is what
	// the applies keep: unsettled and its strings.
	var largest int
	var slowest time.Duration
	before := csLiveHeap()
	for _, p := range payloads {
		start := time.Now()
		res := h.f.Apply(&raft.Log{Index: h.index + 1, Data: p})
		slowest = max(slowest, time.Since(start))
		h.index++
		largest = max(largest, len(p))
		if r, ok := res.(cutoffShareApplyResult); !ok || !r.Changed {
			t.Fatalf("ack = %+v", res)
		}
	}
	kept := csLiveHeap() - before
	runtime.KeepAlive(payloads)
	h.checkLedger()
	if l := h.ledger(); len(l.unsettled) != n || len(l.issued) != 0 || l.outstanding != grant {
		t.Fatalf("after the acks: %d unsettled, %d issued, U = %+v", len(l.unsettled), len(l.issued), l.outstanding)
	}
	t.Logf("%d acks of %d records: the largest entry %.2f MiB (%d bytes a record), the slowest apply %v; unsettled heap for %d records %.1f MiB (%d bytes a record)",
		holders, perShare, float64(largest)/(1<<20), largest/perShare, slowest.Round(time.Millisecond), n, float64(kept)/(1<<20), kept/n)

	// The worst case: one ack at the cap with every id at its limit, and
	// 2,000 workers. It must stay under csMaxAckBytes.
	lim := newCSFSM(t)
	if _, ok := lim.apply(ccCmd(0, false, "", &CutoffGrant{DataPlane: "dp-eu", Sandboxes: perShare, VCPU: 2 * perShare,
		MemoryMB: 2048 * perShare, LifeSeconds: 3600})).(createControlApplyResult); !ok {
		t.Fatal("the grant at the limits did not apply")
	}
	gw := strings.Repeat("g", maxCutoffNodeIDLen)
	share := lim.share(opIssueCutoffShare, CutoffShareCommand{HolderID: csHolder(1), GatewayID: gw,
		GrantID: lim.f.createControlRecord().GrantID, Amount: csAmount(perShare, 2000*perShare, 2048*perShare)}).Share
	recs := make([]CutoffShareRecord, perShare)
	for i := range recs {
		recs[i] = CutoffShareRecord{SandboxID: fmt.Sprintf("sb-%0*x", maxCutoffSandboxIDLen-3, i),
			IncarnationID: fmt.Sprintf("%0*x", maxCutoffIncarnationIDLen, i),
			WorkerID:      fmt.Sprintf("w%0*x", maxCutoffNodeIDLen-1, i%2000), Amount: csAmount(1, 2000, 2048)}
	}
	payload, err := encodeCommand(command{Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(1),
		ShareSeq: share.ShareSeq, Records: recs}})
	if err != nil {
		t.Fatal(err)
	}
	before = csLiveHeap()
	if r, ok := lim.f.Apply(&raft.Log{Index: lim.index + 1, Data: payload}).(cutoffShareApplyResult); !ok || !r.Changed {
		t.Fatalf("the ack at the limits = %+v", r)
	}
	kept = csLiveHeap() - before
	runtime.KeepAlive(payload)
	runtime.KeepAlive(recs)
	runtime.KeepAlive(lim.f) // what the apply kept must stay live across the read
	if len(payload) > csMaxAckBytes {
		t.Fatalf("an ack at the id limits is %d bytes, over %d", len(payload), csMaxAckBytes)
	}
	t.Logf("an ack of %d records with ids at their limits: %.2f MiB (%d bytes a record); unsettled heap %d bytes a record",
		perShare, float64(len(payload))/(1<<20), len(payload)/perShare, kept/perShare)
}

// csMaxAckBytes bounds one ack's entry at the share cap with every id at
// its limit (4.13 MiB when measured).
const csMaxAckBytes = 5 << 20
