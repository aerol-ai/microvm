package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// importHeadRig is a move onto worker-b whose two oldest carried records
// are old enough for retention to cut. worker-b has one record and a
// regular head on it; the test ships each later regular head itself.
type importHeadRig struct {
	src, dst *Service
	dstSink  *fileAuditSink
	wA, wB   *recordingWitness
	logs     *syncBuffer
	now      time.Time
}

func newImportHeadRig(t *testing.T) *importHeadRig {
	t.Helper()
	r := &importHeadRig{wA: &recordingWitness{}, wB: &recordingWitness{}, logs: &syncBuffer{}, now: time.Now().UTC()}
	var done func()
	r.src, r.dst, _, r.dstSink, _, done = kmsAuditPair(t, false, r.wA)
	t.Cleanup(done)
	r.dst.logger = slog.New(slog.NewTextHandler(r.logs, nil))
	// Open the boot gate without waking the ship loop: its first ship
	// would land at a time the test does not choose.
	r.dst.SetWitness(r.wB)
	r.dst.witnessBootPending.Store(false)
	old := func(id, kind string, age time.Duration) SecretAuditEvent {
		ev := auditRec(id, "sb-kms", "inc-1", kind)
		ev.Time = r.now.Add(-age)
		return ev
	}
	emitAudit(t, r.src, old("att-old", KindGuestAttestation, 48*time.Hour), old("release-old", KindIdentityTokenIssued, 47*time.Hour),
		auditRec("open-new", "sb-kms", "inc-1", secretAuditKindSecretOpen))
	emitAudit(t, r.dst, auditRec("b-own-0", "sb-other", "inc-1", secretAuditKindSecretOpen))
	if err := r.dst.shipSecretAuditHead(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

// cutAndVerify writes one more record, lets retention cut the moved
// records it can, ships a regular head on the tip, and runs the offline
// verifier forty days on: the cut records are past the 30-day retention
// by then, and every head was stored before that cutoff.
func (r *importHeadRig) cutAndVerify(t *testing.T) auditlog.NodeReport {
	t.Helper()
	ctx := context.Background()
	emitAudit(t, r.dst, auditRec("b-after-0", "sb-other", "inc-1", secretAuditKindSecretOpen))
	chain := readAuditChain(t, r.dstSink)
	if err := r.dstSink.pruneWithAnchor(r.now.Add(-24*time.Hour), "", "", pruneAnchor{required: true, head: chain[len(chain)-1].EventHash}); err != nil {
		t.Fatal(err)
	}
	if got := stubbedIDs(readAuditChain(t, r.dstSink)); !slices.Equal(got, []string{"att-old", "release-old"}) {
		t.Fatalf("retention cut %v, want the two old moved records", got)
	}
	if err := r.dst.shipSecretAuditHead(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(r.dstSink.path)
	if err != nil {
		t.Fatal(err)
	}
	r.wB.mu.Lock()
	var heads []auditlog.WitnessedHead
	for i, h := range r.wB.shipped {
		heads = append(heads, auditlog.WitnessedHead{HeadHex: h.HeadHex, At: h.Observed, Ref: fmt.Sprintf("head %d", i)})
	}
	r.wB.mu.Unlock()
	// The check runs as if 40 days on, and every head is old by then. Its
	// cutoff is half an hour after now, a day after the checkpoint this
	// prune wrote, as a node that prunes daily keeps it: a checkpoint more
	// than a day older would say the node keeps records longer than
	// --retention, which is never a pass (pkg/auditlog judgeStubs).
	rep, err := auditlog.VerifyNode(ctx, auditlog.NodeInput{NodeID: "worker-b", Since: r.now.Add(-72 * time.Hour), Now: r.now.Add(40 * 24 * time.Hour),
		MaxLag: 41 * 24 * time.Hour, Local: bytes.NewReader(raw), Heads: heads, Pins: witnessesPins{"worker-a": r.wA}, Retention: 40*24*time.Hour - 30*time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func (r *importHeadRig) setShipErr(err error) {
	r.wB.mu.Lock()
	defer r.wB.mu.Unlock()
	r.wB.shipErr = err
}

// The move's oldest records, once retention cuts them, are proven only
// when a witnessed head names the record right before the move's header
// (pkg/auditlog stubProof). The regular head is up to 30 s old, so on a
// busy node no head named that record, and an honest move read as
// INCOMPLETE. Now the import ships a head on it, read from the batch as
// written. If the witness fails, the move still goes on, is counted and
// logged, and reads as INCOMPLETE, as before.
func TestImportShipsAHeadOnTheRecordBeforeItsHeader(t *testing.T) {
	for _, tc := range []struct {
		name string
		// busy: worker-b writes two records after its last regular head.
		busy bool
		// wedged: a record lands after the import starts and right before
		// its batch: a tip read before the write is behind by then.
		wedged bool
		// down: the witness refuses heads while the import runs.
		down bool
		// head is the record the import's head names; "" when it ships
		// none of its own.
		head string
		pass bool
	}{
		{name: "a busy node", busy: true, head: "b-busy-1", pass: true},
		{name: "a record lands right before the batch", busy: true, wedged: true, head: "b-wedged", pass: true},
		// The regular head already names the record: the import reads the
		// witness and writes nothing.
		{name: "an idle node", pass: true},
		{name: "the witness is down", busy: true, down: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			r := newImportHeadRig(t)
			if tc.busy {
				emitAudit(t, r.dst, auditRec("b-busy-0", "sb-other", "inc-1", auditlog.KindAPI), auditRec("b-busy-1", "sb-other", "inc-1", auditlog.KindAPI))
			}
			if tc.down {
				r.setShipErr(errors.New("witness down"))
			}
			unwitnessed := auditMoveImportUnwitnessedTotal.Value()
			if tc.wedged {
				// The import's batch is the writer's next write. Its hook
				// runs on the writer, just before the write, and writes
				// another record first.
				var armed atomic.Bool
				armed.Store(true)
				r.dstSink.writeHook = func() {
					if armed.CompareAndSwap(true, false) {
						if err := r.dstSink.writeEventBatch([]SecretAuditEvent{auditRec("b-wedged", "sb-other", "inc-1", auditlog.KindAPI)}, true, false); err != nil {
							t.Error(err)
						}
					}
				}
				sb, err := r.src.store.Get(ctx, "sb-kms")
				if err != nil {
					t.Fatal(err)
				}
				a, err := r.src.handOffAudit(ctx, sb, "inc-1", "worker-b")
				if err != nil {
					t.Fatal(err)
				}
				if err := r.dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", a, 0); err != nil {
					t.Fatal(err)
				}
			} else {
				if got := r.src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
					t.Fatalf("release = %q", got)
				}
				if err := r.dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
					t.Fatalf("import: %v", err)
				}
			}
			r.setShipErr(nil)

			chain := readAuditChain(t, r.dstSink)
			at := slices.IndexFunc(chain, func(ev SecretAuditEvent) bool { return ev.Kind == auditlog.KindAuditImport })
			if at < 1 {
				t.Fatalf("no import frame after a record: %v", ids(chain))
			}
			before := chain[at-1]
			if chain[at].PrevHash != before.EventHash {
				t.Fatalf("the header does not follow %s", before.EventID)
			}
			heads := r.wB.heads()
			regular := chain[0].EventHash
			switch {
			case tc.head != "" && before.EventID != tc.head:
				t.Fatalf("the header follows %s, want %s", before.EventID, tc.head)
			case tc.head != "" && !slices.Equal(heads, []string{regular, before.EventHash}):
				t.Fatalf("heads %v, want the regular one, then one on %s %s", heads, tc.head, before.EventHash)
			case tc.head == "" && slices.ContainsFunc(heads, func(h string) bool { return h != regular }):
				t.Fatalf("the import shipped a head of its own: %v (regular %s)", heads, regular)
			}
			if tc.head != "" {
				// The head names its record by id too, when the batch's link
				// agrees with the tip the writer read before it: the witness
				// keeps the id beside the hash. The wedged record is written
				// on the writer itself, after that read, which no caller can
				// do: the id is then unknown, never another record's.
				wantID := before.EventID
				if tc.wedged {
					wantID = ""
				}
				r.wB.mu.Lock()
				last := r.wB.shipped[len(r.wB.shipped)-1]
				r.wB.mu.Unlock()
				if last.HeadHex != before.EventHash || last.EventID != wantID {
					t.Fatalf("the import's head is %q (%s), want %q (%s)", last.EventID, last.HeadHex, wantID, before.EventHash)
				}
			}
			counted := auditMoveImportUnwitnessedTotal.Value() - unwitnessed
			warned := strings.Contains(r.logs.String(), "no witnessed head names the record before them")
			if counted != map[bool]int64{true: 1}[tc.down] || warned != tc.down {
				t.Fatalf("unwitnessed imports +%d, warned %v; want them only when the witness is down:\n%s", counted, warned, r.logs.String())
			}

			rep := r.cutAndVerify(t)
			var unproven []string
			for _, st := range rep.UnprovenStubList {
				unproven = append(unproven, st.EventID)
			}
			switch {
			case tc.pass && rep.Result != auditlog.ResultPass:
				t.Fatalf("verify = %s, unproven %v; problems %q warnings %q", rep.Result, unproven, rep.Problems, rep.Warnings)
			case !tc.pass && (rep.Result != auditlog.ResultIncomplete || !slices.Equal(unproven, []string{"att-old"})):
				t.Fatalf("verify = %s, unproven %v; want INCOMPLETE with only the move's oldest record, att-old", rep.Result, unproven)
			}
			if len(rep.Imports) != 1 || !rep.Imports[0].ProvesStubs {
				t.Fatalf("imports %+v: the move's pin does not prove its stubs", rep.Imports)
			}
		})
	}
}

// heldShipWitness answers reads at once and holds every head it is sent
// until the call's context ends: a witness that stopped answering writes.
type heldShipWitness struct{ entered chan struct{} }

func (w *heldShipWitness) WitnessHeads(ctx context.Context, _ []controlplane.AuditHead) (controlplane.WitnessReceipt, error) {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return controlplane.WitnessReceipt{}, ctx.Err()
}

func (w *heldShipWitness) LastWitnessedHead(context.Context, string) (string, bool, error) {
	return "", false, nil
}

// The import holds the witness's ship lock while it ships, up to the
// pin's budget. That lock holds back only other heads: the node's other
// records go to the audit writer, which never takes it. An api record
// written while the import's ship hangs is on disk before the ship ends.
// Then the ship uses its whole budget, and the import goes on without it.
func TestImportHeadDoesNotHoldBackOtherRecords(t *testing.T) {
	ctx := context.Background()
	src, dst, _, dstSink, _, done := kmsAuditPair(t, false, &recordingWitness{})
	defer done()
	clock := newFakePinClock()
	dst.testPinClock = clock
	held := &heldShipWitness{entered: make(chan struct{}, 1)}
	dst.SetWitness(held)
	dst.witnessBootPending.Store(false)
	emitAudit(t, dst, auditRec("b-own-0", "sb-other", "inc-1", auditlog.KindAPI))
	emitAudit(t, src, auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation))
	sb, err := src.store.Get(ctx, "sb-kms")
	if err != nil {
		t.Fatal(err)
	}
	a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b")
	if err != nil {
		t.Fatal(err)
	}
	unwitnessed := auditMoveImportUnwitnessedTotal.Value()
	imported := make(chan error, 1)
	go func() { imported <- dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", a, 0) }()
	select {
	case <-held.entered:
	case err := <-imported:
		t.Fatalf("the import answered without shipping a head: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the import never shipped its head")
	}

	wrote := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		dst.secretAudit.Emit(auditRec("b-api-during", "sb-other", "inc-1", auditlog.KindAPI))
		if err := dstSink.Sync(); err != nil {
			t.Error(err)
		}
		wrote <- time.Since(start)
	}()
	select {
	case took := <-wrote:
		t.Logf("an api record written while the import's head was held took %s", took)
	case <-time.After(10 * time.Second):
		t.Fatal("an api record waited behind the import's head")
	}
	select {
	case err := <-imported:
		t.Fatalf("the import answered before its ship ended: %v", err)
	default:
	}

	clock.Advance(moveAuditPinBudget)
	select {
	case err := <-imported:
		if err != nil {
			t.Fatalf("an import whose head ran out of budget failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the import did not end with its ship's budget")
	}
	if auditMoveImportUnwitnessedTotal.Value() != unwitnessed+1 || !dst.witnessShipFailing.Load() {
		t.Fatalf("unwitnessed imports +%d, witness failing %v: a head that ran out of budget was not counted",
			auditMoveImportUnwitnessedTotal.Value()-unwitnessed, dst.witnessShipFailing.Load())
	}
	chain := readAuditChain(t, dstSink)
	at := slices.IndexFunc(chain, func(ev SecretAuditEvent) bool { return ev.Kind == auditlog.KindAuditImport })
	if got := ids(chain); at != 1 || !slices.Equal(got[at+3:], []string{"b-api-during"}) {
		t.Fatalf("chain %v: want b-own-0, the import frame, then the api record", got)
	}
}

// A log that starts with the import has no record before its header to
// name: the import ships nothing, and counts nothing as unwitnessed.
func TestImportThatStartsTheLogShipsNoHead(t *testing.T) {
	ctx := context.Background()
	src, dst, _, dstSink, _, done := kmsAuditPair(t, false, &recordingWitness{})
	defer done()
	w := &recordingWitness{}
	dst.SetWitness(w)
	dst.witnessBootPending.Store(false)
	emitAudit(t, src, auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation))
	sb, err := src.store.Get(ctx, "sb-kms")
	if err != nil {
		t.Fatal(err)
	}
	a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b")
	if err != nil {
		t.Fatal(err)
	}
	unwitnessed := auditMoveImportUnwitnessedTotal.Value()
	if err := dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", a, 0); err != nil {
		t.Fatal(err)
	}
	chain := readAuditChain(t, dstSink)
	if len(chain) == 0 || chain[0].Kind != auditlog.KindAuditImport || chain[0].PrevHash != auditlog.GenesisPrevHash {
		t.Fatalf("chain %v: the import does not start it", ids(chain))
	}
	if heads := w.heads(); len(heads) != 0 || auditMoveImportUnwitnessedTotal.Value() != unwitnessed {
		t.Fatalf("heads %v, unwitnessed +%d: an import that starts the log shipped or counted something", heads, auditMoveImportUnwitnessedTotal.Value()-unwitnessed)
	}
}

// A gVisor move's import waits for the ship lock only the checkpoint wait,
// as its handoff does (TestHandOffAuditWaitsByTheKindOfMove): the whole
// move has 60 s. Behind a held lock it gives up on its head, counts it,
// and the move goes on.
func TestImportHeadWaitsByTheKindOfMove(t *testing.T) {
	ctx := context.Background()
	oldWait, oldCheckpoint := moveAuditPinLockWait, moveAuditCheckpointPinLockWait
	moveAuditPinLockWait, moveAuditCheckpointPinLockWait = 5*time.Second, 300*time.Millisecond
	t.Cleanup(func() { moveAuditPinLockWait, moveAuditCheckpointPinLockWait = oldWait, oldCheckpoint })
	src, dst, _, _, _ := gvisorMovePair(t)
	src.cfg.MoveCarriesAuditRecords = true
	withAuditLog(t, src, false, nil)
	dstSink := withAuditLog(t, dst, false, nil)
	dst.SetWitness(&recordingWitness{})
	dst.witnessBootPending.Store(false)
	emitAudit(t, src, auditRec("att-1", "sb-g", "inc-1", KindGuestAttestation))
	emitAudit(t, dst, auditRec("b-own-0", "sb-other", "inc-1", auditlog.KindAPI))
	if got := src.ReleaseForSnapshotMove(ctx, "sb-g", "worker-b", "inc-1", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	unwitnessed := auditMoveImportUnwitnessedTotal.Value()
	dst.auditWitnessShipMu.Lock()
	start := time.Now()
	err := dst.ImportMove(ctx, "sb-g", "worker-a", nil)
	took := time.Since(start)
	dst.auditWitnessShipMu.Unlock()
	if err != nil || took > 2*time.Second {
		t.Fatalf("a gVisor import behind a held lock: %v after %s, want it within the checkpoint wait", err, took)
	}
	if got := auditMoveImportUnwitnessedTotal.Value() - unwitnessed; got != 1 {
		t.Fatalf("unwitnessed imports +%d, want 1", got)
	}
	chain := readAuditChain(t, dstSink)
	if !slices.ContainsFunc(chain, func(ev SecretAuditEvent) bool { return ev.Kind == auditlog.KindAuditImport }) {
		t.Fatalf("chain %v: no import frame", ids(chain))
	}
}
