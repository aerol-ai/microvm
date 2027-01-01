package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// recordingWitness keeps every head it locked, in order, as an Object Lock
// bucket keeps every version.
type recordingWitness struct {
	mu      sync.Mutex
	shipped []controlplane.AuditHead
	shipErr error
	// noNotes: the witness keeps a head's handoff note nowhere.
	noNotes bool
}

func (w *recordingWitness) WitnessHeads(_ context.Context, heads []controlplane.AuditHead) (controlplane.WitnessReceipt, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.shipErr != nil {
		return controlplane.WitnessReceipt{}, w.shipErr
	}
	w.shipped = append(w.shipped, heads...)
	return controlplane.WitnessReceipt{ReceiptID: fmt.Sprintf("v%d", len(w.shipped)), RecordedAt: time.Now().UTC(),
		HandoffNoted: heads[0].Handoff != nil && !w.noNotes}, nil
}

func (w *recordingWitness) LastWitnessedHead(context.Context, string) (string, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.shipped) == 0 {
		return "", false, nil
	}
	return w.shipped[len(w.shipped)-1].HeadHex, true, nil
}

func (w *recordingWitness) heads() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, len(w.shipped))
	for i, h := range w.shipped {
		out[i] = h.HeadHex
	}
	return out
}

// witnessesPins is the offline verifier's view of several nodes' witnesses.
type witnessesPins map[string]*recordingWitness

func (p witnessesPins) Pinned(_ context.Context, node, head string, _ time.Time) (auditlog.Pin, bool, error) {
	w, ok := p[node]
	if !ok {
		return auditlog.Pin{}, false, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, h := range w.shipped {
		if h.HeadHex != head {
			continue
		}
		pin := auditlog.Pin{At: time.Now()}
		if n := h.Handoff; n != nil && !w.noNotes {
			pin.Note = &auditlog.PinNote{Target: n.Target, Records: n.Records, Sandbox: n.Sandbox}
		}
		return pin, true, nil
	}
	return auditlog.Pin{}, false, nil
}

// withAuditLog gives a move worker a real audit log (and its read index
// when index is set), and a witness when w is not nil.
func withAuditLog(t *testing.T, svc *Service, index bool, w *recordingWitness) *fileAuditSink {
	t.Helper()
	svc.cfg.DBPath = filepath.Join(t.TempDir(), "state.db")
	svc.cfg.SecretAuditRetentionDays = 30
	svc.cfg.AuditIndexEnabled = index
	svc.cfg.AuditQueueMax = 16384
	svc.cfg.SecretAuditWitnessInterval = time.Hour
	t.Cleanup(svc.CloseSecretAuditSink)
	sink, ok := svc.secretAuditSink().(*fileAuditSink)
	if !ok {
		t.Fatalf("sink = %T (init err %v)", svc.secretAudit, svc.secretAuditInitErr)
	}
	if index {
		waitAuditIndexReady(t, svc)
	}
	if w != nil {
		svc.SetWitness(w)
		svc.markSecretAuditWitnessValidated()
	}
	return sink
}

func waitAuditIndexReady(t *testing.T, svc *Service) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !svc.secretAuditIndex.isReady() {
		if time.Now().After(deadline) {
			t.Fatal("audit index never became ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// emitAudit writes evs and waits for them to be on disk.
func emitAudit(t *testing.T, svc *Service, evs ...SecretAuditEvent) {
	t.Helper()
	for _, ev := range evs {
		ensureSecretAuditEventID(&ev)
		svc.secretAudit.Emit(ev)
	}
	if err := svc.secretAuditFile.Sync(); err != nil {
		t.Fatal(err)
	}
}

func auditRec(id, sandbox, inc, kind string) SecretAuditEvent {
	return SecretAuditEvent{Time: time.Now().UTC(), EventID: id, Actor: "worker-a", NodeID: "worker-a", SandboxID: sandbox, IncarnationID: inc,
		Kind: kind, Result: secretAuditResultSuccess, Reason: secretAuditReasonOK}
}

// readAuditChain is every record in the node's log, in chain order.
func readAuditChain(t *testing.T, sink *fileAuditSink) []SecretAuditEvent {
	t.Helper()
	// Drain the sink first (#2802): Emit only queues a record, and the
	// writer appends each batch of queued records with one write. A read
	// that runs while a large batch is being written can see the file
	// end mid-line (Linux grows a file page by page during a write), and
	// the last record then fails to parse. Sync goes through the same
	// queue, so it returns once every record accepted before it is
	// written. A closed sink has written everything; Sync is then a no-op.
	if err := sink.Sync(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	var out []SecretAuditEvent
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 1<<20), auditlog.MaxLineBytes)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var ev SecretAuditEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func ofKind(evs []SecretAuditEvent, kind string) []SecretAuditEvent {
	var out []SecretAuditEvent
	for _, ev := range evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func ids(evs []SecretAuditEvent) []string {
	out := make([]string, len(evs))
	for i, ev := range evs {
		out[i] = ev.EventID
	}
	return out
}

// frameAt returns the import frame that starts at header i: the header,
// the handoff, then its records.
func frameAt(t *testing.T, chain []SecretAuditEvent, i int) (auditlog.ImportHeader, []SecretAuditEvent) {
	t.Helper()
	hdr, err := auditlog.ParseImportHeader(chain[i].Ref)
	if err != nil {
		t.Fatal(err)
	}
	if i+2+hdr.Records > len(chain) {
		t.Fatalf("frame at %d runs past the chain", i)
	}
	return hdr, chain[i+1 : i+2+hdr.Records]
}

// verifyAuditCopy runs the offline verifier on a copy of a node's log.
func verifyAuditCopy(t *testing.T, node string, sink *fileAuditSink, pins auditlog.PinLookup) auditlog.NodeReport {
	t.Helper()
	if err := sink.Sync(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rep, err := auditlog.VerifyNode(context.Background(), auditlog.NodeInput{NodeID: node, Since: now.Add(-time.Hour), Now: now.Add(time.Minute),
		MaxLag: time.Hour, Local: bytes.NewReader(raw), NoWitness: true, Pins: pins})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// kmsAuditPair is a confidential source and target with audit logs, the
// target pulling from the source.
func kmsAuditPair(t *testing.T, index bool, srcWitness *recordingWitness) (src, dst *Service, srcSink, dstSink *fileAuditSink, dstC *signingMoveCluster, done func()) {
	t.Helper()
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	src, srcRT, _ := kmsMoveWorker(t, "worker-a", cipher)
	srcRT.snapshot = []byte("ciphertext disk")
	srcSink = withAuditLog(t, src, index, srcWitness)
	kmsSandboxOn(t, src, "sb-kms")
	srv := serveBundles(src, "worker-b")
	dst, _, dstC = kmsMoveWorker(t, "worker-b", cipher)
	dstC.srv = srv
	dstSink = withAuditLog(t, dst, index, nil)
	return src, dst, srcSink, dstSink, dstC, srv.Close
}

// A confidential sandbox's move carries its evidence: the source pins its
// handoff in its witness, the target's chain holds the records unchanged
// after one header, and the offline verifier ties them to the source. Only
// this sandbox's records of this lifetime, of the carried kinds, travel.
func TestMoveCarriesTheSandboxsEvidence(t *testing.T) {
	for _, index := range []bool{true, false} {
		t.Run(fmt.Sprintf("index=%v", index), func(t *testing.T) {
			ctx := context.Background()
			w := &recordingWitness{}
			src, dst, srcSink, dstSink, _, done := kmsAuditPair(t, index, w)
			defer done()

			src.RecordGuestAttestation(ctx, runtime.GuestAttestation{SandboxID: "sb-kms", Verified: true, Check: runtime.GuestAttestationVerified,
				PCR0: strings.Repeat("a", 96)})
			emitAudit(t, src,
				auditRec("other-tenant", "sb-other", "inc-1", KindGuestAttestation),
				auditRec("release-1", "sb-kms", "inc-1", KindIdentityTokenIssued),
				auditRec("egress-1", "sb-kms", "inc-1", secretAuditKindEgress),
				auditRec("api-1", "sb-kms", "inc-1", auditlog.KindAPI),
				auditRec("old-lifetime", "sb-kms", "inc-0", KindGuestAttestation),
				auditRec("open-1", "sb-kms", "inc-1", secretAuditKindSecretOpen),
			)
			if index {
				waitAuditIndexCaughtUp(t, src, srcSink)
			}
			attID := ofKind(readAuditChain(t, srcSink), KindGuestAttestation)[0].EventID
			handoffsBefore := auditMoveHandoffsTotal.Value()

			if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
				t.Fatalf("release = %q", got)
			}
			if err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
				t.Fatalf("import: %v", err)
			}

			handoffs := ofKind(readAuditChain(t, srcSink), auditlog.KindAuditHandoff)
			if len(handoffs) != 1 || auditMoveHandoffsTotal.Value() != handoffsBefore+1 {
				t.Fatalf("source handoffs = %+v", handoffs)
			}
			handoff := handoffs[0]
			h, err := auditlog.ParseHandoff(handoff.Ref)
			if err != nil || h.Target != "worker-b" || h.Records != 3 || !h.Complete() {
				t.Fatalf("handoff ref = %+v, %v", h, err)
			}
			if heads := w.heads(); len(heads) == 0 || heads[len(heads)-1] != handoff.EventHash {
				t.Fatalf("the witness's newest head %v is not the handoff %s", heads, handoff.EventHash)
			}

			chain := readAuditChain(t, dstSink)
			if len(chain) == 0 || chain[0].Kind != auditlog.KindAuditImport {
				t.Fatalf("target chain = %v", ids(chain))
			}
			hdr, frame := frameAt(t, chain, 0)
			if hdr.Source != "worker-a" || hdr.Hash != handoff.EventHash || hdr.Prev != handoff.PrevHash {
				t.Fatalf("header = %+v", hdr)
			}
			if got, want := ids(frame), []string{handoff.EventID, attID, "release-1", "open-1"}; !slices.Equal(got, want) {
				t.Fatalf("carried %v, want %v (in chain order, this sandbox and lifetime, carried kinds only)", got, want)
			}
			if _, _, err := auditlog.CheckCarry(frame[0], nil); err == nil {
				t.Fatal("a relinked handoff still checked as if it kept its source links")
			}

			page, _, err := dst.ListSecretAuditLocal(ctx, "sb-kms", SecretAuditQuery{Limit: 100, IncarnationID: "inc-1"})
			if err != nil {
				t.Fatal(err)
			}
			if got := ids(page); !slices.Contains(got, attID) || !slices.Contains(got, "release-1") || slices.Contains(got, "egress-1") {
				t.Fatalf("the target's read = %v", got)
			}
			from, err := dst.AuditCarriedFrom(ctx, "sb-kms", "inc-1")
			if err != nil || len(from) != 1 || from[0].NodeID != "worker-a" || !from[0].Complete || len(from[0].Handoffs) != 1 {
				t.Fatalf("carried from = %+v, %v", from, err)
			}

			rep := verifyAuditCopy(t, "worker-b", dstSink, witnessesPins{"worker-a": w})
			// ProvesStubs: the note the real move writes is the one the verifier
			// asks for (#2666 review fix 3).
			if rep.Result != auditlog.ResultPass || len(rep.Imports) != 1 || !rep.Imports[0].Pinned || rep.Imports[0].Records != 3 || !rep.Imports[0].ProvesStubs {
				t.Fatalf("verify = %s %+v problems %q", rep.Result, rep.Imports, rep.Problems)
			}
		})
	}
}

// waitAuditIndexCaughtUp waits until the index covers the whole file.
func waitAuditIndexCaughtUp(t *testing.T, svc *Service, sink *fileAuditSink) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		meta, ok, err := svc.store.GetSecretAuditIndexMeta(context.Background())
		st, serr := os.Stat(sink.path)
		if err == nil && ok && serr == nil && meta.IndexedThrough == st.Size() && svc.secretAuditIndex.isReady() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("audit index never caught up")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A record still queued for the writer when the move exports is carried:
// the source syncs its log before it collects. The writer is held so the
// record cannot reach the file before the move gets there. A gap marker
// the drain writes after the sandbox's first record makes the carry
// incomplete, and the handoff says so.
func TestMoveCarriesARecordStillQueued(t *testing.T) {
	ctx := context.Background()
	src, dst, srcSink, dstSink, _, done := kmsAuditPair(t, false, nil)
	defer done()
	emitAudit(t, src, auditRec("att-0", "sb-kms", "inc-1", KindGuestAttestation))
	gate := make(chan struct{})
	// Set before the writer gets more work: the spill lock and the channel
	// send below order this write before the writer's read.
	srcSink.writeHook = func() { <-gate }
	if err := srcSink.appendSpill(SecretAuditEvent{Kind: secretAuditKindGap, Result: secretAuditResultGap, Dropped: 2}); err != nil {
		t.Fatal(err)
	}
	src.secretAudit.Emit(auditRec("queued-att", "sb-kms", "inc-1", KindGuestAttestation))
	timer := time.AfterFunc(300*time.Millisecond, func() { close(gate) })
	defer timer.Stop()
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
		t.Fatalf("import: %v", err)
	}
	chain := readAuditChain(t, dstSink)
	_, frame := frameAt(t, chain, 0)
	if !slices.Contains(ids(frame), "queued-att") {
		t.Fatalf("the queued attestation was not carried: %v", ids(frame))
	}
	h, err := auditlog.ParseHandoff(frame[0].Ref)
	if err != nil || h.Gaps != 1 || h.Complete() || h.RetentionDays != 30 {
		t.Fatalf("handoff = %+v, %v: the gap marker is not counted", h, err)
	}
	from, err := dst.AuditCarriedFrom(ctx, "sb-kms", "inc-1")
	if err != nil || len(from) != 1 || from[0].Complete {
		t.Fatalf("carried from = %+v, %v: an incomplete carry reads as complete", from, err)
	}
}

// The setting decides for a sandbox that is not confidential: off, a KVM
// move carries nothing; on, it carries the same way.
func TestMoveCarriesAuditRecordsSetting(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(fmt.Sprintf("on=%v", on), func(t *testing.T) {
			ctx := context.Background()
			cipher, _ := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
			src, srcRT, _ := moveWorker(t, "worker-a", cipher)
			srcRT.snapshot = []byte("vm memory")
			src.cfg.MoveCarriesAuditRecords = on
			srcSink := withAuditLog(t, src, false, nil)
			if err := src.store.Create(ctx, &models.Sandbox{ID: "sb-vm", Name: "sb-vm", Image: "alpine", Runtime: models.RuntimeFirecracker,
				Status: models.SandboxStatusStarted, ContainerID: "vm", ToolboxToken: "guest-token"}); err != nil {
				t.Fatal(err)
			}
			emitAudit(t, src, auditRec("open-1", "sb-vm", "inc-1", secretAuditKindSecretOpen))
			srv := serveBundles(src, "worker-b")
			defer srv.Close()
			dst, _, dstC := moveWorker(t, "worker-b", cipher)
			dstC.srv = srv
			dstSink := withAuditLog(t, dst, false, nil)
			if got := src.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "", "", ""); got != MoveReleased {
				t.Fatalf("release = %q", got)
			}
			if err := dst.ImportMove(ctx, "sb-vm", "worker-a", nil); err != nil {
				t.Fatalf("import: %v", err)
			}
			handoffs := ofKind(readAuditChain(t, srcSink), auditlog.KindAuditHandoff)
			if err := dstSink.Sync(); err != nil { // the import's records written (#2802)
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(dstSink.path)
			if on != (len(handoffs) == 1) || on != bytes.Contains(raw, []byte(`"event_id":"open-1"`)) {
				t.Fatalf("setting %v: %d handoffs, target holds the record: %v", on, len(handoffs), bytes.Contains(raw, []byte("open-1")))
			}
			// Either way the source answers for this release: a carry, or
			// nothing, never "no word".
			handed, known := src.HandedOffAudit("sb-vm", "worker-b", "")
			if !known || on != (handed != nil) {
				t.Fatalf("setting %v: handed %+v, known %v", on, handed, known)
			}
		})
	}
}

// The handoff's hash is the head the witness locks, holding the ship lock
// across the write and the ship: with records arriving all the time, each
// pinned ship names its own handoff, the heads go out in chain order, and
// the regular ship after it sees no foreign head.
//
// Each pin's head is looked for among the heads shipped since the pin
// started, not as the last one: once the pin lets go of the ship lock, the
// busy goroutine's regular ship may send a newer head before this test
// reads the witness (4 of 10 runs on a loaded runner, #2599).
func TestPinnedHandoffShipsInChainOrder(t *testing.T) {
	ctx := context.Background()
	svc := &Service{}
	w := &recordingWitness{}
	sink := withAuditLog(t, svc, false, w)
	foreignBefore := secretAuditWitnessForeignHeads.Value()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			svc.secretAudit.Emit(auditRec(fmt.Sprintf("busy-%d", i), "sb-busy", "inc-1", secretAuditKindSecretOpen))
			if i%7 == 0 {
				_ = svc.shipSecretAuditHead(ctx)
			}
		}
	}()
	var pinned []string
	for i := range 40 {
		ev := auditRec(fmt.Sprintf("handoff-%d", i), "sb-kms", "inc-1", auditlog.KindAuditHandoff)
		before := len(w.heads())
		pin, err := svc.appendPinnedSecretAuditRecord(ctx, ev, nil, 0)
		linked := pin.linked
		if err != nil || !pin.pinned || pin.shipErr != nil {
			t.Fatalf("pin %d: %+v err=%v", i, pin, err)
		}
		if since := w.heads()[before:]; !slices.Contains(since, linked.EventHash) {
			t.Fatalf("pin %d did not ship its handoff %s; heads shipped since it started: %v", i, linked.EventHash, since)
		}
		pinned = append(pinned, linked.EventHash)
	}
	close(stop)
	wg.Wait()
	if err := svc.shipSecretAuditHead(ctx); err != nil {
		t.Fatal(err)
	}
	pos := map[string]int{}
	for i, ev := range readAuditChain(t, sink) {
		pos[ev.EventHash] = i
	}
	last := -1
	for _, h := range w.heads() {
		p, ok := pos[h]
		if !ok || p < last {
			t.Fatalf("witnessed head %s is not on the chain after the one before it", h)
		}
		last = p
	}
	for _, h := range pinned {
		if !slices.Contains(w.heads(), h) {
			t.Fatalf("pinned head %s is not witnessed", h)
		}
	}
	if secretAuditWitnessForeignHeads.Value() != foreignBefore {
		t.Fatal("a pinned ship read as a foreign head")
	}
}

// No witness, a witness still in its boot gate, or a ship that fails: the
// record is written either way, and only a real ship failure counts.
func TestPinnedHandoffWithoutAWorkingWitness(t *testing.T) {
	ctx := context.Background()
	t.Run("no witness", func(t *testing.T) {
		svc := &Service{}
		withAuditLog(t, svc, false, nil)
		pin, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec("h", "sb", "inc", auditlog.KindAuditHandoff), nil, 0)
		if err != nil || pin.pinned || pin.shipErr != nil || pin.linked.EventHash == "" {
			t.Fatalf("%+v err=%v", pin, err)
		}
	})
	t.Run("boot gate pending", func(t *testing.T) {
		svc := &Service{}
		withAuditLog(t, svc, false, nil)
		svc.SetWitness(&recordingWitness{})
		pin, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec("h", "sb", "inc", auditlog.KindAuditHandoff), nil, 0)
		if err != nil || pin.pinned || !errors.Is(pin.shipErr, errSecretAuditWitnessBootPending) {
			t.Fatalf("%+v err=%v", pin, err)
		}
	})
	t.Run("no audit log", func(t *testing.T) {
		if _, err := (&Service{}).appendPinnedSecretAuditRecord(ctx, SecretAuditEvent{}, nil, 0); err == nil {
			t.Fatal("a node with no audit log wrote a handoff")
		}
	})
}

// A ship that fails does not stop the move: the records still travel,
// unpinned, counted and logged, and the verifier says they are not proven.
func TestMoveGoesOnWhenThePinFails(t *testing.T) {
	ctx := context.Background()
	w := &recordingWitness{}
	src, dst, _, dstSink, _, done := kmsAuditPair(t, false, w)
	defer done()
	var logs bytes.Buffer
	src.logger = slog.New(slog.NewTextHandler(&logs, nil))
	emitAudit(t, src, auditRec("open-1", "sb-kms", "inc-1", secretAuditKindSecretOpen))
	w.mu.Lock()
	w.shipErr = errors.New("s3 down")
	w.mu.Unlock()
	before := auditMoveHandoffUnpinnedTotal.Value()
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
		t.Fatalf("an unpinned handoff stopped the move: %v", err)
	}
	if auditMoveHandoffUnpinnedTotal.Value() != before+1 || !strings.Contains(logs.String(), "not pinned") {
		t.Fatalf("unpinned count %d (was %d), logs:\n%s", auditMoveHandoffUnpinnedTotal.Value(), before, logs.String())
	}
	rep := verifyAuditCopy(t, "worker-b", dstSink, witnessesPins{"worker-a": w})
	if rep.Result != auditlog.ResultPass || len(rep.Imports) != 1 || rep.Imports[0].Pinned || !strings.Contains(strings.Join(rep.Warnings, "\n"), "not proven") {
		t.Fatalf("verify = %s %+v %q", rep.Result, rep.Imports, rep.Warnings)
	}
}

// The target refuses a bundle whose records are not what the handoff
// lists, or not the moving sandbox's, and appends nothing.
func TestTargetRefusesCarriedRecordsThatDoNotMatch(t *testing.T) {
	ctx := context.Background()
	src, dst, _, dstSink, _, done := kmsAuditPair(t, false, nil)
	defer done()
	emitAudit(t, src, auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation), auditRec("open-1", "sb-kms", "inc-1", secretAuditKindSecretOpen))
	sb, err := src.store.Get(ctx, "sb-kms")
	if err != nil {
		t.Fatal(err)
	}
	good, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b")
	if err != nil || good.Handoff == nil || len(good.Records) != 2 {
		t.Fatalf("handoff = %+v, %v", good, err)
	}
	edit := func(f func(a *moveAudit)) moveAudit {
		a := moveAudit{Records: slices.Clone(good.Records)}
		h := *good.Handoff
		a.Handoff = &h
		f(&a)
		return a
	}
	// relinkedHandoff keeps a handoff valid after editing what it says.
	relinkedHandoff := func(a *moveAudit, ref string) {
		a.Handoff.Ref = ref
		auditlog.LinkEvent(a.Handoff.PrevHash, a.Handoff)
	}
	hashes := auditlog.CarriedHashes(good.Records)
	for _, tc := range []struct {
		name  string
		audit moveAudit
		want  string
	}{
		{"a changed record", edit(func(a *moveAudit) { a.Records[0].Reason = "made_up" }), "digest"},
		{"a record dropped", edit(func(a *moveAudit) { a.Records = a.Records[:1] }), "carries 1"},
		{"records without a handoff", edit(func(a *moveAudit) { a.Handoff = nil }), "without a handoff"},
		{"a handoff for another target", edit(func(a *moveAudit) {
			relinkedHandoff(a, auditlog.Handoff{Target: "worker-c", Records: 2, Digest: auditlog.CarryDigest(hashes)}.Ref())
		}), "target"},
		{"a handoff from another node", edit(func(a *moveAudit) { a.Handoff.NodeID = "worker-z"; auditlog.LinkEvent(a.Handoff.PrevHash, a.Handoff) }), "source"},
		{"a handoff for another sandbox", edit(func(a *moveAudit) {
			a.Handoff.SandboxID = "sb-other"
			auditlog.LinkEvent(a.Handoff.PrevHash, a.Handoff)
		}), "is for"},
		{"a handoff for another tenant", edit(func(a *moveAudit) {
			a.Handoff.OwnerRef = "team:other"
			auditlog.LinkEvent(a.Handoff.PrevHash, a.Handoff)
		}), "tenant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, _ := os.Stat(dstSink.path)
			if err := dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", tc.audit, 0); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if err := dstSink.Sync(); err != nil {
				t.Fatal(err)
			}
			if after, _ := os.Stat(dstSink.path); before != nil && after.Size() != before.Size() {
				t.Fatal("a refused import appended records")
			}
		})
	}
	// Records the handoff vouches for, but not this sandbox's, not this
	// lifetime's, another tenant's, or of a kind a move does not carry.
	for _, tc := range []struct {
		name string
		rec  func(ev *SecretAuditEvent)
		want string
	}{
		{"another sandbox's record", func(ev *SecretAuditEvent) { ev.SandboxID = "sb-other" }, "is for"},
		{"another lifetime's record", func(ev *SecretAuditEvent) { ev.IncarnationID = "inc-0" }, "is for"},
		{"another tenant's record", func(ev *SecretAuditEvent) { ev.OwnerRef = "team:other" }, "another tenant"},
		{"an egress record", func(ev *SecretAuditEvent) { ev.Kind = secretAuditKindEgress }, "does not carry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := edit(func(a *moveAudit) { tc.rec(&a.Records[1]) })
			relinkedHandoff(&a, auditlog.Handoff{Target: "worker-b", Records: 2, Digest: auditlog.CarryDigest(auditlog.CarriedHashes(a.Records))}.Ref())
			if err := dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", a, 0); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// An operator-owned sandbox (no tenant) takes no record that names one.
	tenanted := edit(func(a *moveAudit) { a.Records[1].OwnerRef = "team:other" })
	relinkedHandoff(&tenanted, auditlog.Handoff{Target: "worker-b", Records: 2, Digest: auditlog.CarryDigest(auditlog.CarriedHashes(tenanted.Records))}.Ref())
	if err := dst.importMoveAudit(ctx, "sb-kms", "inc-1", "", "worker-a", tenanted, 0); err == nil || !strings.Contains(err.Error(), "another tenant") {
		t.Fatalf("an operator-owned sandbox took a tenant's record: %v", err)
	}
	// Nothing at all: a bundle from a sandbox that carries nothing.
	if err := dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", moveAudit{}, 0); err != nil {
		t.Fatalf("an empty section: %v", err)
	}
	if err := dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", good, 0); err != nil {
		t.Fatalf("the good section: %v", err)
	}
}

// The records are on disk before the import answers, so the leader's swap
// comes after them; a write that fails fails the import, and the target
// keeps nothing of the move.
func TestImportFailsWhenTheCarriedRecordsCannotBeWritten(t *testing.T) {
	ctx := context.Background()
	src, dst, _, dstSink, _, done := kmsAuditPair(t, false, nil)
	defer done()
	emitAudit(t, src, auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation))
	dstSink.chainMu.Lock()
	dstSink.writePoison = errors.New("disk gone")
	dstSink.chainMu.Unlock()
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil)
	if err == nil || !strings.Contains(err.Error(), "audit records") {
		t.Fatalf("import with a broken audit log: %v", err)
	}
	if _, gerr := dst.store.Get(ctx, "sb-kms"); gerr == nil {
		t.Fatal("a failed import left the sandbox's row")
	}

	bare := &Service{cluster: dst.cluster}
	bare.secretAuditOnce.Do(func() { bare.secretAudit = unavailableSecretAuditSink{} })
	good := moveAudit{}
	sb, _ := src.store.Get(ctx, "sb-kms")
	if good, err = src.handOffAudit(ctx, sb, "inc-1", "worker-b"); err != nil {
		t.Fatal(err)
	}
	if err := bare.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", good, 0); err == nil || !strings.Contains(err.Error(), "no audit log") {
		t.Fatalf("a target with no audit log took records: %v", err)
	}
}

// A busy target never puts another record inside an import frame.
func TestImportFrameStaysWholeUnderLoad(t *testing.T) {
	ctx := context.Background()
	src, dst, _, dstSink, _, done := kmsAuditPair(t, false, nil)
	defer done()
	var evs []SecretAuditEvent
	for i := range 300 {
		evs = append(evs, auditRec(fmt.Sprintf("open-%d", i), "sb-kms", "inc-1", secretAuditKindSecretOpen))
	}
	emitAudit(t, src, evs...)
	sb, _ := src.store.Get(ctx, "sb-kms")
	a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b")
	if err != nil || len(a.Records) != 300 {
		t.Fatalf("handoff: %d records, %v", len(a.Records), err)
	}
	stop := make(chan struct{})
	var busy atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			dst.secretAudit.Emit(auditRec(fmt.Sprintf("busy-%d", i), "sb-other", "inc-1", secretAuditKindSecretOpen))
			busy.Add(1)
		}
	}()
	if err := dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", a, 0); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()
	chain := readAuditChain(t, dstSink)
	for i, ev := range chain {
		if ev.Kind != auditlog.KindAuditImport {
			continue
		}
		_, frame := frameAt(t, chain, i)
		for _, rec := range frame {
			if rec.SandboxID != "sb-kms" {
				t.Fatalf("record %s landed inside the import frame (%d busy records)", rec.EventID, busy.Load())
			}
		}
	}
	if rep := verifyAuditCopy(t, "worker-b", dstSink, nil); rep.Result != auditlog.ResultPass {
		t.Fatalf("verify = %s %q", rep.Result, rep.Problems)
	}
}

// A move tried twice leaves two copies on the target; its read shows each
// record once, and the carry is listed once.
func TestRetriedMoveShowsEachRecordOnce(t *testing.T) {
	ctx := context.Background()
	src, dst, _, _, _, done := kmsAuditPair(t, false, nil)
	defer done()
	emitAudit(t, src, auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation))
	sb, _ := src.store.Get(ctx, "sb-kms")
	for range 2 {
		a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b")
		if err != nil {
			t.Fatal(err)
		}
		if err := dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", a, 0); err != nil {
			t.Fatal(err)
		}
	}
	dst.AttachCluster(&deniedMembersCluster{
		stubMembersCluster: &stubMembersCluster{
			Noop:      cluster.NewNoop("worker-b", "http://self", ""),
			members:   []cluster.Member{{NodeID: "worker-b", Alive: true}},
			placement: cluster.Placement{SandboxID: "sb-kms", OwnerNodeID: "worker-b", IncarnationID: "inc-1", AuditNodeIDs: []string{"worker-a", "worker-b"}},
		},
		denied: map[string]bool{"worker-a": true},
	})
	page, err := dst.ListSecretAudit(ctx, "sb-kms", SecretAuditQuery{Limit: 100, IncarnationID: "inc-1", Kind: KindGuestAttestation})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(page.Events); !slices.Equal(got, []string{"att-1"}) {
		t.Fatalf("read = %v, want the record once", got)
	}
	from, _ := dst.AuditCarriedFrom(ctx, "sb-kms", "inc-1")
	if len(from) != 1 {
		t.Fatalf("carried from = %+v", from)
	}
}

// A sandbox that moved A→B→C keeps every attestation once A and B are
// deleted: C's read returns them, a read of a carried kind is complete,
// any other read still lists A and B as removed and says what was carried,
// and the verifier ties both moves to their sources' witnesses.
func TestMovesAcrossThreeWorkersKeepEveryAttestation(t *testing.T) {
	ctx := context.Background()
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	wA, wB := &recordingWitness{}, &recordingWitness{}
	a, aRT, _ := kmsMoveWorker(t, "worker-a", cipher)
	aRT.snapshot = []byte("disk")
	withAuditLog(t, a, true, wA)
	kmsSandboxOn(t, a, "sb-kms")
	a.RecordGuestAttestation(ctx, runtime.GuestAttestation{SandboxID: "sb-kms", Verified: true, Check: runtime.GuestAttestationVerified})
	emitAudit(t, a, auditRec("release-a", "sb-kms", "inc-1", KindIdentityTokenIssued))
	srvA := serveBundles(a, "worker-b")
	defer srvA.Close()

	b, bRT, bC := kmsMoveWorker(t, "worker-b", cipher)
	bC.srv = srvA
	withAuditLog(t, b, false, wB)
	if got := a.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
		t.Fatalf("release on a = %q", got)
	}
	if err := b.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
		t.Fatalf("import on b: %v", err)
	}
	bC.owner = "worker-b"
	if err := b.StartMoved(ctx, "sb-kms", "inc-1", nil); err != nil {
		t.Fatalf("start on b: %v", err)
	}
	bRT.snapshot = []byte("disk")
	b.RecordGuestAttestation(ctx, runtime.GuestAttestation{SandboxID: "sb-kms", Verified: true, Check: runtime.GuestAttestationVerified, PCR0: strings.Repeat("b", 96)})
	srvB := serveBundles(b, "worker-c")
	defer srvB.Close()

	c, _, cC := kmsMoveWorker(t, "worker-c", cipher)
	cC.srv, cC.owner = srvB, "worker-b"
	cSink := withAuditLog(t, c, true, nil)
	if got := b.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-c", "inc-1", "", ""); got != MoveReleased {
		t.Fatalf("release on b = %q", got)
	}
	if err := c.ImportMove(ctx, "sb-kms", "worker-b", nil); err != nil {
		t.Fatalf("import on c: %v", err)
	}
	waitAuditIndexCaughtUp(t, c, cSink)

	// A and B are deleted; only C answers.
	c.AttachCluster(&deniedMembersCluster{
		stubMembersCluster: &stubMembersCluster{
			Noop:      cluster.NewNoop("worker-c", "http://self", ""),
			members:   []cluster.Member{{NodeID: "worker-c", Alive: true}},
			placement: cluster.Placement{SandboxID: "sb-kms", OwnerNodeID: "worker-c", IncarnationID: "inc-1", AuditNodeIDs: []string{"worker-a", "worker-b", "worker-c"}},
		},
		denied: map[string]bool{"worker-a": true, "worker-b": true},
	})
	page, err := c.ListSecretAudit(ctx, "sb-kms", SecretAuditQuery{Limit: 100, IncarnationID: "inc-1", Kind: KindGuestAttestation})
	if err != nil {
		t.Fatal(err)
	}
	nodes := map[string]int{}
	for _, ev := range page.Events {
		nodes[ev.NodeID]++
	}
	if nodes["worker-a"] != 1 || nodes["worker-b"] != 1 || len(page.Coverage.Removed) != 0 || page.Coverage.Partial {
		t.Fatalf("a read of attestation records: %v, coverage %+v", nodes, page.Coverage)
	}
	all, err := c.ListSecretAudit(ctx, "sb-kms", SecretAuditQuery{Limit: 100, IncarnationID: "inc-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(all.Coverage.Removed, []string{"worker-a", "worker-b"}) || !all.Coverage.Partial ||
		!strings.Contains(all.Coverage.Hint, "A move carried this sandbox's") || !strings.Contains(all.Coverage.Hint, "worker-a, worker-b") {
		t.Fatalf("a read of every kind: coverage %+v", all.Coverage)
	}

	rep := verifyAuditCopy(t, "worker-c", cSink, witnessesPins{"worker-a": wA, "worker-b": wB})
	// The inner move's note names worker-b, the node the outer move came
	// from, so both pins prove their stubs.
	if rep.Result != auditlog.ResultPass || len(rep.Imports) != 2 || !rep.Imports[0].Pinned || !rep.Imports[1].Pinned ||
		!rep.Imports[0].ProvesStubs || !rep.Imports[1].ProvesStubs ||
		rep.Imports[0].Source != "worker-b" || rep.Imports[1].Source != "worker-a" {
		t.Fatalf("verify = %s %+v %q", rep.Result, rep.Imports, rep.Problems)
	}
}

// fakeCarriedFetcher is a peer that answers pages and carried lists.
type fakeCarriedFetcher struct {
	fakeAuditFetcher
	carried map[string][]cluster.AuditCarriedSource
	err     error
	asked   atomic.Int32
}

func (f *fakeCarriedFetcher) FetchSandboxAuditCarriedFromPeer(_ context.Context, nodeID, _, _ string) ([]cluster.AuditCarriedSource, error) {
	f.asked.Add(1)
	return f.carried[nodeID], f.err
}

// The rule reads the holder's answer over the network too, and a peer that
// cannot say, or a carry that left records behind, keeps the node removed.
func TestRemovedRuleAsksTheHolder(t *testing.T) {
	members := func(oldAlive bool) []cluster.Member {
		out := []cluster.Member{{NodeID: "node-self", Alive: true}, {NodeID: "node-new", InternalURL: "https://new", Alive: true}}
		if oldAlive {
			out = append(out, cluster.Member{NodeID: "node-old", InternalURL: "https://old", Alive: true})
		}
		return out
	}
	for _, tc := range []struct {
		name        string
		carried     []cluster.AuditCarriedSource
		err         error
		kind        string
		wantRemoved []string
		notRemoved  bool
	}{
		{name: "the holder carried it in full", carried: []cluster.AuditCarriedSource{{NodeID: "node-old", Complete: true}}, kind: KindGuestAttestation},
		{name: "a read of every kind", carried: []cluster.AuditCarriedSource{{NodeID: "node-old", Complete: true}}, wantRemoved: []string{"node-old"}},
		{name: "an egress read", carried: []cluster.AuditCarriedSource{{NodeID: "node-old", Complete: true}}, kind: secretAuditKindEgress, wantRemoved: []string{"node-old"}},
		{name: "the carry left records behind", carried: []cluster.AuditCarriedSource{{NodeID: "node-old"}}, kind: KindGuestAttestation, wantRemoved: []string{"node-old"}},
		{name: "the peer cannot say", err: errors.New("old peer"), kind: KindGuestAttestation, wantRemoved: []string{"node-old"}},
		// No node is gone: a plain read asks no one what was carried.
		{name: "a plain read", kind: KindGuestAttestation, notRemoved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			denied := map[string]bool{"node-old": true}
			if tc.notRemoved {
				denied = nil
			}
			fetcher := &fakeCarriedFetcher{
				fakeAuditFetcher: fakeAuditFetcher{pages: map[string]cluster.AuditPeerPage{"node-new": {}, "node-old": {}}},
				carried:          map[string][]cluster.AuditCarriedSource{"node-new": tc.carried},
				err:              tc.err,
			}
			s := &Service{
				cluster: &deniedMembersCluster{
					stubMembersCluster: &stubMembersCluster{
						Noop:      cluster.NewNoop("node-self", "http://self", ""),
						members:   members(tc.notRemoved),
						placement: cluster.Placement{SandboxID: "sb-moved", OwnerNodeID: "node-new", AuditNodeIDs: []string{"node-old", "node-new"}},
					},
					denied: denied,
				},
				testAuditFetcher: fetcher,
			}
			t.Cleanup(s.CloseSecretAuditSink)
			page, err := s.ListSecretAudit(context.Background(), "sb-moved", SecretAuditQuery{Limit: 10, Kind: tc.kind})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(page.Coverage.Removed, tc.wantRemoved) || page.Coverage.Partial != (len(tc.wantRemoved) > 0) {
				t.Fatalf("coverage %+v, want removed %v", page.Coverage, tc.wantRemoved)
			}
			if len(tc.wantRemoved) > 0 && len(tc.carried) > 0 && !strings.Contains(page.Coverage.Hint, "A move carried") {
				t.Fatalf("hint %q does not say what was carried", page.Coverage.Hint)
			}
			if len(tc.carried) > 0 && !tc.carried[0].Complete && !strings.Contains(page.Coverage.Hint, "it did from node-old") {
				t.Fatalf("hint %q does not say the carry left records behind", page.Coverage.Hint)
			}
			if asked := fetcher.asked.Load(); (asked == 0) != tc.notRemoved {
				t.Fatalf("carried asked %d times, with removed %v", asked, page.Coverage.Removed)
			}
		})
	}
}

// The source carries nothing it cannot vouch for, and says why.
func TestHandOffAuditEdges(t *testing.T) {
	ctx := context.Background()
	t.Run("a node id a ref cannot hold", func(t *testing.T) {
		src, _, _, _, _, done := kmsAuditPair(t, false, nil)
		defer done()
		sb, _ := src.store.Get(ctx, "sb-kms")
		if _, err := src.handOffAudit(ctx, sb, "inc-1", "worker b"); err == nil {
			t.Fatal("a handoff named a target with a space")
		}
	})
	t.Run("no audit log", func(t *testing.T) {
		cipher, _ := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
		src, _, _ := kmsMoveWorker(t, "worker-a", cipher)
		kmsSandboxOn(t, src, "sb-kms")
		sb, _ := src.store.Get(ctx, "sb-kms")
		if a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b"); err != nil || a.Handoff != nil {
			t.Fatalf("handoff = %+v, %v", a, err)
		}
	})
	t.Run("a chain that failed verification", func(t *testing.T) {
		src, _, _, _, _, done := kmsAuditPair(t, false, nil)
		defer done()
		src.secretAuditChainBroken.Store(true)
		var logs bytes.Buffer
		src.logger = slog.New(slog.NewTextHandler(&logs, nil))
		sb, _ := src.store.Get(ctx, "sb-kms")
		if a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b"); err != nil || a.Handoff != nil || !strings.Contains(logs.String(), "failed verification") {
			t.Fatalf("handoff = %+v, %v, logs %s", a, err, logs.String())
		}
		if _, err := src.AuditCarriedFrom(ctx, "sb-kms", "inc-1"); !errors.Is(err, ErrSecretAuditChainBroken) {
			t.Fatalf("carried from on a broken chain: %v", err)
		}
	})
	t.Run("a write that fails", func(t *testing.T) {
		src, _, srcSink, _, _, done := kmsAuditPair(t, false, nil)
		defer done()
		srcSink.chainMu.Lock()
		srcSink.writePoison = errors.New("disk gone")
		srcSink.chainMu.Unlock()
		sb, _ := src.store.Get(ctx, "sb-kms")
		if _, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b"); err == nil {
			t.Fatal("a handoff that could not be written passed")
		}
	})
}

// The backstop keeps the newest records and says how many stayed behind.
func TestCarryCollectorKeepsTheNewest(t *testing.T) {
	var c carryCollector
	for i := range auditlog.MaxCarriedRecords + 3 {
		c.keep(SecretAuditEvent{EventID: fmt.Sprintf("r%d", i)}, 10)
	}
	if len(c.recs) != auditlog.MaxCarriedRecords || c.left != 3 || c.recs[0].EventID != "r3" {
		t.Fatalf("kept %d, left %d, first %s", len(c.recs), c.left, c.recs[0].EventID)
	}
	var big carryCollector
	big.keep(SecretAuditEvent{EventID: "huge"}, auditlog.MaxCarriedBytes)
	big.keep(SecretAuditEvent{EventID: "next"}, 1)
	if len(big.recs) != 1 || big.left != 1 || big.recs[0].EventID != "next" {
		t.Fatalf("byte cap: kept %v, left %d", ids(big.recs), big.left)
	}
}

// The bundle's audit section frames like the row and refuses a bad length.
func TestMoveAuditSectionFraming(t *testing.T) {
	var b bytes.Buffer
	ev := auditRec("h", "sb", "inc", auditlog.KindAuditHandoff)
	if err := writeMoveAudit(&b, moveAudit{Handoff: &ev}); err != nil {
		t.Fatal(err)
	}
	got, err := readMoveAudit(&b)
	if err != nil || got.Handoff == nil || got.Handoff.EventID != "h" {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
	for name, raw := range map[string][]byte{
		"zero length": {0, 0, 0, 0},
		"too long":    {0xff, 0xff, 0xff, 0xff},
		"short":       {0, 0, 0, 9, '{'},
		"no length":   {0},
		"not json":    {0, 0, 0, 1, 'x'},
	} {
		if _, err := readMoveAudit(bytes.NewReader(raw)); err == nil {
			t.Errorf("%s: read passed", name)
		}
	}
}

// The carried kinds in pkg/auditlog are this package's kind constants.
func TestCarriedKindsAreTheServiceKinds(t *testing.T) {
	want := []string{KindGuestAttestation, KindIdentityTokenIssued, secretAuditKindSecretOpen, auditKindFailoverRefused, KindDecommissionNotice, KindSnapshotFormatConversion,
		auditlog.KindAuditHandoff, auditlog.KindAuditImport}
	slices.Sort(want)
	if got := auditlog.CarriedKinds(); !slices.Equal(got, want) {
		t.Fatalf("carried kinds %v, want %v", got, want)
	}
}

// The index and the scan collect the same records, in file order, with
// the same gap count; an index that lies (a blob that does not decode, a
// list that names another sandbox's records) leaves the whole file to the
// scan, and no record is collected twice.
func TestCollectCarriedAuditIndexAndScanAgree(t *testing.T) {
	f := newIndexedAuditFixture(t)
	f.waitReady(t)
	base := time.Unix(1_800_000_000, 0).UTC()
	f.emitMixedWorkload(t, base, 12)
	f.waitReady(t)
	ctx := context.Background()
	scanned, _, scanGaps, err := f.scan.collectCarriedAudit(ctx, "sb-c", "inc-1")
	if err != nil || len(scanned) != 8 {
		t.Fatalf("scan collected %d, %v", len(scanned), err)
	}
	indexed, _, indexGaps, err := f.svc.collectCarriedAudit(ctx, "sb-c", "inc-1")
	if err != nil || !slices.Equal(ids(indexed), ids(scanned)) || indexGaps != scanGaps {
		t.Fatalf("index collected %v (gaps %d), scan %v (gaps %d), %v", ids(indexed), indexGaps, ids(scanned), scanGaps, err)
	}
	key := storepkg.SecretAuditIndexKey{SandboxID: "sb-c", IncarnationID: "inc-1"}
	_, chunks, _, err := f.st.ReadSecretAuditIndex(ctx, key, -1<<62)
	if err != nil {
		t.Fatal(err)
	}
	var own storepkg.SecretAuditIndexChunk
	for _, c := range chunks {
		if c.SecretAuditIndexKey == key {
			own = c
		}
	}
	_, other, _, _ := f.st.ReadSecretAuditIndex(ctx, storepkg.SecretAuditIndexKey{SandboxID: "sb-b", IncarnationID: "inc-1"}, -1<<62)
	var theirs storepkg.SecretAuditIndexChunk
	for _, c := range other {
		if c.SandboxID == "sb-b" {
			theirs = c
		}
	}
	garbage := own
	garbage.Entries = []byte{0xff, 0xff}
	stolen := theirs
	stolen.SecretAuditIndexKey, stolen.Seq = key, own.Seq
	for name, bad := range map[string]storepkg.SecretAuditIndexChunk{"undecodable blob": garbage, "mislabeled list": stolen} {
		f.waitReady(t)
		meta, _, _ := f.st.GetSecretAuditIndexMeta(ctx)
		if err := f.st.WriteSecretAuditIndex(ctx, meta, meta, []storepkg.SecretAuditIndexChunk{bad}); err != nil {
			t.Fatal(err)
		}
		f.idx.mu.Lock()
		f.idx.meta = meta
		f.idx.mu.Unlock()
		got, _, _, err := f.svc.collectCarriedAudit(ctx, "sb-c", "inc-1")
		if err != nil || !slices.Equal(ids(got), ids(scanned)) {
			t.Fatalf("%s: collected %v, want %v (%v)", name, ids(got), ids(scanned), err)
		}
	}
	// No audit log at all: nothing to collect.
	if got, _, _, err := (&Service{}).collectCarriedAudit(ctx, "sb-c", "inc-1"); err != nil || len(got) != 0 {
		t.Fatalf("no log: %v, %v", got, err)
	}
	empty := &Service{cfg: config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")}, secretAudit: unavailableSecretAuditSink{}}
	if got, _, _, err := empty.collectCarriedAudit(ctx, "sb-c", "inc-1"); err != nil || len(got) != 0 {
		t.Fatalf("no file: %v, %v", got, err)
	}
}

// EmitDurableBatch refuses what it cannot write, and a section too big for
// a bundle, or a writer that fails, stops the export.
func TestAuditBatchAndSectionEdges(t *testing.T) {
	var nilSink *fileAuditSink
	if _, err := nilSink.EmitDurableBatch([]SecretAuditEvent{{}}); err == nil {
		t.Fatal("a nil sink took a batch")
	}
	svc := &Service{}
	sink := withAuditLog(t, svc, false, nil)
	if _, err := sink.EmitDurableBatch(nil); err == nil {
		t.Fatal("an empty batch passed")
	}
	sink.Close()
	if _, err := sink.EmitDurableBatch([]SecretAuditEvent{{}}); err == nil {
		t.Fatal("a closed sink took a batch")
	}
	big := moveAudit{Records: []SecretAuditEvent{{Ref: strings.Repeat("x", maxMoveAudit)}}}
	if err := writeMoveAudit(io.Discard, big); err == nil || !strings.Contains(err.Error(), "above") {
		t.Fatalf("a section past the bound: %v", err)
	}
	for n := range 2 {
		if err := writeMoveAudit(&failAfter{n: n}, moveAudit{}); err == nil {
			t.Fatalf("a writer failing after %d writes passed", n)
		}
	}
}

// failAfter fails every write after the first n.
type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n == 0 {
		return 0, errors.New("pipe closed")
	}
	f.n--
	return len(p), nil
}

// A record changed on disk fails its own hash: the collect stops with an
// integrity error, by the index and by the scan, rather than carry it; so
// does a line that is not JSON, and a cancelled context.
func TestCollectCarriedAuditRefusesATamperedLog(t *testing.T) {
	for _, index := range []bool{true, false} {
		t.Run(fmt.Sprintf("index=%v", index), func(t *testing.T) {
			ctx := context.Background()
			st, err := storepkg.Open(filepath.Join(t.TempDir(), "index.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			svc := &Service{store: st}
			sink := withAuditLog(t, svc, index, nil)
			svc.AttachCluster(cluster.NewNoop("node-a", "", ""))
			emitAudit(t, svc, auditRec("att-1", "sb-1", "inc-1", KindGuestAttestation), auditRec("att-2", "sb-1", "inc-1", KindGuestAttestation))
			if index {
				waitAuditIndexCaughtUp(t, svc, sink)
			}
			if got, _, _, err := svc.collectCarriedAudit(ctx, "sb-1", "inc-1"); err != nil || len(got) != 2 {
				t.Fatalf("collect = %v, %v", ids(got), err)
			}
			// A lifetime the records do not have: nothing, though the index
			// hands over the other lifetime's lists.
			if got, _, _, err := svc.collectCarriedAudit(ctx, "sb-1", ""); err != nil || len(got) != 0 {
				t.Fatalf("another lifetime = %v, %v", ids(got), err)
			}
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if _, _, _, err := svc.collectCarriedAudit(cancelled, "sb-1", "inc-1"); !errors.Is(err, context.Canceled) {
				t.Fatalf("a cancelled collect = %v", err)
			}
			raw, err := os.ReadFile(sink.path)
			if err != nil {
				t.Fatal(err)
			}
			// The last record, same length: the file's first line, which names
			// its generation, and the index's offsets stay as they were.
			at := bytes.LastIndex(raw, []byte(`"reason":"ok"`))
			tampered := append(append(append([]byte(nil), raw[:at]...), []byte(`"reason":"no"`)...), raw[at+len(`"reason":"ok"`):]...)
			if err := os.WriteFile(sink.path, tampered, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := svc.collectCarriedAudit(ctx, "sb-1", "inc-1"); err == nil || !strings.Contains(err.Error(), "integrity") {
				t.Fatalf("a tampered record = %v", err)
			}
			// The move's export stops on it too, rather than carry it.
			if _, err := svc.handOffAudit(ctx, &models.Sandbox{ID: "sb-1"}, "inc-1", "node-b"); err == nil {
				t.Fatal("a handoff over a tampered record passed")
			}
			if !index {
				garbage := []byte("{\"sandbox_id\":\"sb-1\",\"kind\":\"audit_import\" not json\n")
				if err := os.WriteFile(sink.path, append(garbage, raw...), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, _, _, err := svc.collectCarriedAudit(ctx, "sb-1", "inc-1"); err == nil {
					t.Fatal("a line that is not JSON passed")
				}
				if _, err := svc.AuditCarriedFrom(ctx, "sb-1", "inc-1"); err == nil {
					t.Fatal("the carried answer read past a line that is not JSON")
				}
				long := append([]byte(`{"sandbox_id":"sb-1","ref":"`), bytes.Repeat([]byte("x"), auditlog.MaxLineBytes)...)
				if err := os.WriteFile(sink.path, append(append(append([]byte(nil), raw...), long...), []byte("\"}\n")...), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, _, _, err := svc.collectCarriedAudit(ctx, "sb-1", "inc-1"); err == nil || !strings.Contains(err.Error(), "exceeds") {
					t.Fatalf("a line past the bound = %v", err)
				}
			}
		})
	}
}

// Past the byte backstop the oldest records stay behind; the handoff says
// how many, and the move logs it.
func TestHandOffAuditLeavesTheOldestPastTheBackstop(t *testing.T) {
	ctx := context.Background()
	src, _, _, _, _, done := kmsAuditPair(t, false, nil)
	defer done()
	var logs bytes.Buffer
	src.logger = slog.New(slog.NewTextHandler(&logs, nil))
	big := strings.Repeat("a", 900_000)
	for i := range 10 {
		ev := auditRec(fmt.Sprintf("big-%d", i), "sb-kms", "inc-1", KindGuestAttestation)
		ev.Ref = big
		emitAudit(t, src, ev)
	}
	sb, _ := src.store.Get(ctx, "sb-kms")
	a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b")
	if err != nil {
		t.Fatal(err)
	}
	h, _ := auditlog.ParseHandoff(a.Handoff.Ref)
	if h.Truncated == 0 || h.Complete() || len(a.Records)+h.Truncated != 10 || a.Records[len(a.Records)-1].EventID != "big-9" ||
		!strings.Contains(logs.String(), "the oldest stay here") {
		t.Fatalf("carried %d, truncated %d, logs:\n%s", len(a.Records), h.Truncated, logs.String())
	}
}

// The carried answer of a node with no log, or for a read that names no
// lifetime, which takes the sandbox's own.
func TestAuditCarriedFromEdges(t *testing.T) {
	ctx := context.Background()
	if got, err := (*Service)(nil).AuditCarriedFrom(ctx, "sb", "inc"); got != nil || err != nil {
		t.Fatalf("nil service = %v, %v", got, err)
	}
	bare := &Service{}
	bare.secretAuditOnce.Do(func() { bare.secretAudit = unavailableSecretAuditSink{} })
	if got, err := bare.AuditCarriedFrom(ctx, "sb", "inc"); got != nil || err != nil {
		t.Fatalf("no log = %v, %v", got, err)
	}
	src, dst, _, _, _, done := kmsAuditPair(t, false, nil)
	defer done()
	emitAudit(t, src, auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation))
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
		t.Fatal(err)
	}
	// The stub placement's lifetime is inc-1.
	if got, err := dst.AuditCarriedFrom(ctx, "sb-kms", ""); err != nil || len(got) != 1 {
		t.Fatalf("no lifetime named = %+v, %v", got, err)
	}
}

// hangingWitness never answers: every call waits for its context. With a
// clock, the wait runs on it: the clock jumps to the call's deadline.
type hangingWitness struct {
	calls atomic.Int32
	clock *fakePinClock
}

func (h *hangingWitness) hang(ctx context.Context) error {
	h.calls.Add(1)
	if dl, ok := ctx.Deadline(); ok && h.clock != nil {
		h.clock.AdvanceTo(dl)
	}
	<-ctx.Done()
	return ctx.Err()
}

func (h *hangingWitness) WitnessHeads(ctx context.Context, _ []controlplane.AuditHead) (controlplane.WitnessReceipt, error) {
	return controlplane.WitnessReceipt{}, h.hang(ctx)
}

func (h *hangingWitness) LastWitnessedHead(ctx context.Context, _ string) (string, bool, error) {
	return "", false, h.hang(ctx)
}

// The reviewer's probe: a witness that hangs used to hold each handoff pin
// for the regular ship's 10 s read and 10 s write, one move after another.
// Now eight moves side by side take one pin budget in all; once a pin has
// timed out the next ones skip the witness at once; a regular ship that
// works turns pins back on. Every handoff is written either way.
//
// The pins run on a clock that moves only while the witness hangs, so the
// one budget is held exactly. The wall time also holds the eight records'
// writes, fsynced one after another on the sink's one writer: on a loaded
// runner they took 3.6 s against a 3.5 s bound (Actions run 48396066444),
// and that says nothing about the pins (#2599).
func TestHandoffPinUnderAHangingWitness(t *testing.T) {
	ctx := context.Background()
	svc := &Service{}
	sink := withAuditLog(t, svc, false, nil)
	var logs bytes.Buffer
	svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
	clock := newFakePinClock()
	svc.testPinClock = clock
	hang := &hangingWitness{clock: clock}
	svc.SetWitness(hang)
	// Open the boot gate without waking the ship loop, whose first ship
	// would hang on its own and hold the lock.
	svc.witnessBootPending.Store(false)
	failures := secretAuditWitnessFailures.Value()
	start := clock.Now()
	var wg sync.WaitGroup
	var spent, skipped atomic.Int32
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, ok, shipErr, err := pinRecord(ctx, svc, auditRec(fmt.Sprintf("h-%d", i), "sb", "inc", auditlog.KindAuditHandoff))
			switch {
			case err != nil || ok:
				t.Errorf("pin %d: ok=%v ship=%v err=%v", i, ok, shipErr, err)
			case errors.Is(shipErr, context.DeadlineExceeded):
				spent.Add(1)
			case errors.Is(shipErr, errMoveAuditPinSkipped):
				skipped.Add(1)
			default:
				t.Errorf("pin %d: ship=%v, want its budget spent or skipped", i, shipErr)
			}
		}(i)
	}
	wg.Wait()
	// The rule is one pin budget in all: the first pin spends its budget at
	// the witness and trips the latch, and the seven others skip without
	// calling it, none waiting out its 30 s lock wait (that would end
	// errMoveAuditPinBusy). A pin held to a regular ship's 10 s read
	// instead of the budget would move the clock 10 s.
	if took, n := clock.Now().Sub(start), hang.calls.Load(); n != 1 || took != moveAuditPinBudget || spent.Load() != 1 || skipped.Load() != 7 {
		t.Fatalf("eight handoffs side by side: %d witness calls in %s, %d spent the budget, %d skipped; want 1 call in one budget (%s), 1 and 7",
			n, took, spent.Load(), skipped.Load(), moveAuditPinBudget)
	}
	if !svc.witnessShipFailing.Load() || secretAuditWitnessFailures.Value() == failures {
		t.Fatalf("a pin that ran out of budget was not counted as a witness failure (failing %v, calls %d)", svc.witnessShipFailing.Load(), hang.calls.Load())
	}
	if !strings.Contains(logs.String(), "did not answer within a handoff pin") {
		t.Fatalf("no warning for the pin that ran out of budget:\n%s", logs.String())
	}
	start = clock.Now()
	calls := hang.calls.Load()
	_, ok, shipErr, err := pinRecord(ctx, svc, auditRec("h-next", "sb", "inc", auditlog.KindAuditHandoff))
	// It skips without a call, so it spends no time on the pins' clock.
	if err != nil || ok || !errors.Is(shipErr, errMoveAuditPinSkipped) || hang.calls.Load() != calls || !clock.Now().Equal(start) {
		t.Fatalf("a pin after a failed one: ok=%v ship=%v err=%v calls +%d after %s", ok, shipErr, err, hang.calls.Load()-calls, clock.Now().Sub(start))
	}
	written := 0
	for _, ev := range readAuditChain(t, sink) {
		if ev.Kind == auditlog.KindAuditHandoff {
			written++
		}
	}
	if written != 9 {
		t.Fatalf("%d of 9 handoffs written", written)
	}

	w := &recordingWitness{}
	svc.SetWitness(w)
	svc.witnessBootPending.Store(false)
	if err := svc.shipSecretAuditHead(ctx); err != nil {
		t.Fatal(err)
	}
	linked, ok, shipErr, err := pinRecord(ctx, svc, auditRec("h-after", "sb", "inc", auditlog.KindAuditHandoff))
	if err != nil || !ok || shipErr != nil || !slices.Contains(w.heads(), linked.EventHash) {
		t.Fatalf("a pin once the witness works again: ok=%v ship=%v err=%v", ok, shipErr, err)
	}
}

// A ship in flight that holds the lock past the budget does not hold the
// move: the handoff is written unpinned. A move that stops while it waits
// gets its own error back.
func TestHandoffPinDoesNotWaitOutAShipInFlight(t *testing.T) {
	ctx := context.Background()
	svc := &Service{}
	sink := withAuditLog(t, svc, false, &recordingWitness{})
	wait := moveAuditPinLockWait
	moveAuditPinLockWait = 500 * time.Millisecond
	t.Cleanup(func() { moveAuditPinLockWait = wait })
	svc.auditWitnessShipMu.Lock()
	start := time.Now()
	linked, ok, shipErr, err := pinRecord(ctx, svc, auditRec("h-busy", "sb", "inc", auditlog.KindAuditHandoff))
	took := time.Since(start)
	if err != nil || ok || !errors.Is(shipErr, errMoveAuditPinBusy) || took < moveAuditPinLockWait || took > moveAuditPinLockWait+time.Second {
		t.Fatalf("a pin behind a held lock: ok=%v ship=%v err=%v after %s", ok, shipErr, err, took)
	}
	stopped, cancel := context.WithCancel(ctx)
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, ok, shipErr, err := pinRecord(stopped, svc, auditRec("h-stopped", "sb", "inc", auditlog.KindAuditHandoff)); err != nil || ok || !errors.Is(shipErr, context.Canceled) {
		t.Fatalf("a pin whose move stopped: ok=%v ship=%v err=%v", ok, shipErr, err)
	}
	svc.auditWitnessShipMu.Unlock()
	if svc.witnessShipFailing.Load() {
		t.Fatal("a busy lock was counted as a witness failure")
	}
	ids := map[string]bool{}
	for _, ev := range readAuditChain(t, sink) {
		ids[ev.EventID] = true
	}
	if !ids[linked.EventID] || !ids["h-stopped"] {
		t.Fatal("an unpinned handoff was not written")
	}
}

// The reviewer found the carried ask read every one of the sandbox's
// record lines on every ask, and the audit read asks every node on every
// page while a node is gone. Now an ask starts where the last one stopped
// in the same file generation: an old line changed in place is not read
// again (the proof that it was skipped), new lines are, and a rewrite by
// retention (a new generation) reads the file again.
func TestAuditCarriedFromReadsOnlyWhatIsNew(t *testing.T) {
	for _, index := range []bool{true, false} {
		t.Run(fmt.Sprintf("index=%v", index), func(t *testing.T) {
			ctx := context.Background()
			st, err := storepkg.Open(filepath.Join(t.TempDir(), "index.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			svc := &Service{store: st}
			sink := withAuditLog(t, svc, index, nil)
			importFrom := func(source string) []SecretAuditEvent {
				handoff := auditRec("handoff-"+source, "sb-1", "inc-1", auditlog.KindAuditHandoff)
				handoff.Ref = auditlog.Handoff{Target: "worker-a", Digest: auditlog.CarryDigest(nil)}.Ref()
				header := auditRec("import-"+source, "sb-1", "inc-1", auditlog.KindAuditImport)
				header.Ref = auditlog.ImportHeader{Source: source, HandoffID: handoff.EventID, Prev: auditlog.GenesisPrevHash, Hash: strings.Repeat("c", 64)}.Ref()
				return []SecretAuditEvent{header, handoff}
			}
			ask := func(want ...string) {
				t.Helper()
				if index {
					waitAuditIndexCaughtUp(t, svc, sink)
				}
				got, err := svc.AuditCarriedFrom(ctx, "sb-1", "inc-1")
				var nodes []string
				for _, c := range got {
					nodes = append(nodes, c.NodeID)
				}
				if err != nil || !slices.Equal(nodes, want) {
					t.Fatalf("carried from %v (%v), want %v", nodes, err, want)
				}
			}
			emitAudit(t, svc, auditRec("first", "sb-1", "inc-1", KindGuestAttestation))
			emitAudit(t, svc, importFrom("node-x")...)
			ask("node-x")
			if m := svc.carriedFromMemo("sb-1", "inc-1"); m.mark.through == 0 || len(m.imports) != 1 {
				t.Fatalf("memo = %+v", m)
			}
			raw, err := os.ReadFile(sink.path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sink.path, bytes.Replace(raw, []byte("source=node-x"), []byte("source=node-q"), 1), 0o600); err != nil {
				t.Fatal(err)
			}
			emitAudit(t, svc, importFrom("node-z")...)
			ask("node-x", "node-z")
			// Put the line back: retention checks the chain before it rewrites.
			if raw, err = os.ReadFile(sink.path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sink.path, bytes.Replace(raw, []byte("source=node-q"), []byte("source=node-x"), 1), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := sink.Prune(time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			ask()
		})
	}
}

// The reviewer's probe, end to end: the source pins an honest handoff, and
// a target writes a frame of its own choosing in its place. With the
// source's witness, the offline verifier passes only the honest frame.
func TestVerifyCatchesATargetThatRewritesItsFrame(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(hdr, handoff *SecretAuditEvent, recs []SecretAuditEvent) []SecretAuditEvent
		want   string
	}{
		{"honest", func(h, ho *SecretAuditEvent, r []SecretAuditEvent) []SecretAuditEvent {
			return append([]SecretAuditEvent{*h, *ho}, r...)
		}, ""},
		{"one record changed", func(h, ho *SecretAuditEvent, r []SecretAuditEvent) []SecretAuditEvent {
			r[0].Reason = "forged"
			return append([]SecretAuditEvent{*h, *ho}, r...)
		}, "is not the one"},
		{"one record dropped", func(h, ho *SecretAuditEvent, r []SecretAuditEvent) []SecretAuditEvent {
			return append([]SecretAuditEvent{*h, *ho}, r[1:]...)
		}, "is not the one"},
		{"one record dropped behind a fresh stub", func(h, ho *SecretAuditEvent, r []SecretAuditEvent) []SecretAuditEvent {
			stub := auditlog.RedactForRetention(r[0])
			stub.Time = time.Now().UTC()
			stub.PrevHash, stub.EventHash = "", ""
			r[0] = stub
			return append([]SecretAuditEvent{*h, *ho}, r...)
		}, "but the handoff listed"},
		{"the handoff stubbed, every record forged", func(h, ho *SecretAuditEvent, r []SecretAuditEvent) []SecretAuditEvent {
			stub := auditlog.RedactForRetention(*ho)
			stub.PrevHash, stub.EventHash = "", ""
			for i := range r {
				r[i].Ref = "forged"
			}
			return append([]SecretAuditEvent{*h, stub}, r...)
		}, "was cut to a stub"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			w := &recordingWitness{}
			src, dst, _, dstSink, _, done := kmsAuditPair(t, false, w)
			defer done()
			emitAudit(t, src,
				auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation),
				auditRec("release-1", "sb-kms", "inc-1", KindIdentityTokenIssued),
				auditRec("open-1", "sb-kms", "inc-1", secretAuditKindSecretOpen))
			sb, err := src.store.Get(ctx, "sb-kms")
			if err != nil {
				t.Fatal(err)
			}
			a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b")
			if err != nil || a.Handoff == nil {
				t.Fatalf("handoff: %+v %v", a, err)
			}
			_, hashes, err := auditlog.CheckCarry(*a.Handoff, a.Records)
			if err != nil {
				t.Fatal(err)
			}
			hdr := auditlog.ImportHeader{Source: "worker-a", HandoffID: a.Handoff.EventID, Prev: a.Handoff.PrevHash, Hash: a.Handoff.EventHash,
				Records: len(a.Records), Hashes: hashes}
			header := SecretAuditEvent{Time: time.Now().UTC(), Actor: "worker-b", NodeID: "worker-b", SandboxID: "sb-kms", IncarnationID: "inc-1",
				Result: secretAuditResultSuccess, Reason: auditlog.ReasonMove, Kind: auditlog.KindAuditImport, Ref: hdr.Ref(),
				Caller: dst.auditCaller(controlplane.ContextWithSystemCaller(context.Background(), auditSubsystemMove))}
			ensureSecretAuditEventID(&header)
			handoff := *a.Handoff
			if _, err := dstSink.EmitDurableBatch(tc.tamper(&header, &handoff, slices.Clone(a.Records))); err != nil {
				t.Fatal(err)
			}
			// The target runs the sandbox afterwards.
			emitAudit(t, dst, auditRec("b-boot", "sb-kms", "inc-1", KindGuestAttestation))
			rep := verifyAuditCopy(t, "worker-b", dstSink, witnessesPins{"worker-a": w})
			if tc.want == "" {
				if rep.Result != auditlog.ResultPass || len(rep.Imports) != 1 || !rep.Imports[0].Pinned {
					t.Fatalf("the honest frame: %s %+v %q", rep.Result, rep.Imports, rep.Problems)
				}
				return
			}
			if rep.Result != auditlog.ResultFail || !strings.Contains(strings.Join(rep.Problems, "\n"), tc.want) {
				t.Fatalf("%s: %s %q, want a FAIL that says %q", tc.name, rep.Result, rep.Problems, tc.want)
			}
		})
	}
}

// The pinned head carries a note of where the records went: the target,
// how many, and the sandbox by a hash of its id and lifetime, never the id. A witness that
// keeps no note leaves the head pinned, counted and logged.
func TestHandoffPinCarriesItsNote(t *testing.T) {
	for _, noNotes := range []bool{false, true} {
		t.Run(fmt.Sprintf("noNotes=%v", noNotes), func(t *testing.T) {
			ctx := context.Background()
			w := &recordingWitness{noNotes: noNotes}
			src, dst, _, _, _, done := kmsAuditPair(t, false, w)
			defer done()
			var logs bytes.Buffer
			src.logger = slog.New(slog.NewTextHandler(&logs, nil))
			emitAudit(t, src, auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation))
			before := auditMoveHandoffUnnotedTotal.Value()
			if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
				t.Fatalf("release = %q", got)
			}
			if err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
				t.Fatal(err)
			}
			w.mu.Lock()
			last := w.shipped[len(w.shipped)-1]
			w.mu.Unlock()
			n := last.Handoff
			if n == nil || n.Target != "worker-b" || n.Records != 1 || n.Sandbox != auditlog.HandoffSandboxKey("sb-kms", "inc-1") || strings.Contains(n.Sandbox, "sb-kms") ||
				n.RetentionDays != 30 {
				t.Fatalf("note = %+v", n)
			}
			if got := auditMoveHandoffUnnotedTotal.Value() - before; got != map[bool]int64{false: 0, true: 1}[noNotes] ||
				noNotes != strings.Contains(logs.String(), "kept no note") {
				t.Fatalf("unnoted count +%d, logs:\n%s", got, logs.String())
			}
		})
	}
}

// A pin whose write fails returns the write's error, and ships nothing.
func TestHandoffPinWriteFails(t *testing.T) {
	svc := &Service{}
	w := &recordingWitness{}
	sink := withAuditLog(t, svc, false, w)
	sink.chainMu.Lock()
	sink.writePoison = errors.New("disk gone")
	sink.chainMu.Unlock()
	if _, ok, _, err := pinRecord(context.Background(), svc, auditRec("h", "sb", "inc", auditlog.KindAuditHandoff)); err == nil || ok || len(w.heads()) != 0 {
		t.Fatalf("a failed write: ok=%v err=%v heads %v", ok, err, w.heads())
	}
	// The same with no witness to pin to.
	bare := &Service{}
	bareSink := withAuditLog(t, bare, false, nil)
	bareSink.chainMu.Lock()
	bareSink.writePoison = errors.New("disk gone")
	bareSink.chainMu.Unlock()
	if _, ok, _, err := pinRecord(context.Background(), bare, auditRec("h", "sb", "inc", auditlog.KindAuditHandoff)); err == nil || ok {
		t.Fatalf("a failed unpinned write: ok=%v err=%v", ok, err)
	}
}

// The carried-ask memory keeps at most maxCarriedFromMemos lifetimes.
func TestCarriedFromMemoIsBounded(t *testing.T) {
	svc := &Service{}
	for i := range maxCarriedFromMemos + 10 {
		svc.rememberCarriedFrom(fmt.Sprintf("sb-%d", i), "inc", carriedFromState{mark: auditWalkMark{generation: "g", through: int64(i)}})
	}
	if n := len(svc.carriedFrom); n != maxCarriedFromMemos {
		t.Fatalf("%d lifetimes remembered", n)
	}
	last := fmt.Sprintf("sb-%d", maxCarriedFromMemos+9)
	if m := svc.carriedFromMemo(last, "inc"); m.mark.through != int64(maxCarriedFromMemos+9) {
		t.Fatalf("the newest lifetime was dropped: %+v", m)
	}
	svc.rememberCarriedFrom(last, "inc", carriedFromState{mark: auditWalkMark{generation: "g", through: 1}})
	if n := len(svc.carriedFrom); n != maxCarriedFromMemos {
		t.Fatalf("an update made room it did not need: %d", n)
	}
}

// A handoff pins the retention this node runs with: off pins "never cut",
// 0 the crash buffer, a number of days that number.
func TestAuditRetentionDaysPinned(t *testing.T) {
	s := &Service{}
	for days, want := range map[int]int{-1: 0, 0: secretAuditCrashBufferDays, 30: 30, 90000: auditlog.MaxRetentionDays} {
		s.cfg.SecretAuditRetentionDays = days
		if got := s.auditRetentionDays(); got != want {
			t.Fatalf("days %d: pinned %d, want %d", days, got, want)
		}
	}
}

// slowWitness is a healthy witness that takes per for every call: the
// read before a ship, and the ship.
// slowWitness answers each call after per. With a clock, the call takes
// per on it (fakePinClock.spend) and no wall time.
type slowWitness struct {
	per   time.Duration
	clock *fakePinClock
	recordingWitness
}

func (w *slowWitness) wait(ctx context.Context) error {
	if w.clock != nil {
		return w.clock.spend(ctx, w.per)
	}
	select {
	case <-time.After(w.per):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *slowWitness) WitnessHeads(ctx context.Context, heads []controlplane.AuditHead) (controlplane.WitnessReceipt, error) {
	if err := w.wait(ctx); err != nil {
		return controlplane.WitnessReceipt{}, err
	}
	if len(heads) > 0 && heads[0].Handoff != nil {
		// A noted head is one more write: the note under its own key.
		if err := w.wait(ctx); err != nil {
			return controlplane.WitnessReceipt{}, err
		}
	}
	return w.recordingWitness.WitnessHeads(ctx, heads)
}

func (w *slowWitness) LastWitnessedHead(ctx context.Context, node string) (string, bool, error) {
	if err := w.wait(ctx); err != nil {
		return "", false, err
	}
	return w.recordingWitness.LastWitnessedHead(ctx, node)
}

// The reviewer's round-2 rows: a burst of moves on a healthy but slow
// witness used to lose pins, because the budget counted the wait for the
// lock behind the other pins, and the latch then tripped on a healthy
// witness. Now every pin lands and the latch stays off, and no pin gives up
// at once: on a healthy witness the pins ahead fit the wait.
//
// The pins run on a clock that moves only with the witness's calls. Each
// pin also pays about five fsyncs under the lock (its record, the receipt
// and the tip), which do not shrink with the call time: on the wall clock a
// loaded runner stretched those past the 30 s wait and 33 of 64 pinned
// (#2599). That is the disk, not the rule this test holds.
func TestHandoffPinBurstOnASlowHealthyWitness(t *testing.T) {
	for _, tc := range []struct {
		per time.Duration
		n   int
	}{{100 * time.Millisecond, 16}, {150 * time.Millisecond, 8},
		// Round 3: 64 moves at once, scaled down: 64 moves at 100 ms a call
		// pin in about 19 s against the 30 s wait; at 10 ms a call, 2 s.
		{10 * time.Millisecond, 64}} {
		t.Run(fmt.Sprintf("%s-a-call/%d-moves", tc.per, tc.n), func(t *testing.T) {
			ctx := context.Background()
			svc := &Service{}
			withAuditLog(t, svc, false, nil)
			clock := newFakePinClock()
			svc.testPinClock = clock
			w := &slowWitness{per: tc.per, clock: clock}
			svc.SetWitness(w)
			svc.witnessBootPending.Store(false)
			var pinned atomic.Int32
			var slowest atomic.Int64
			var wg sync.WaitGroup
			var unpinned atomic.Int32
			for i := range tc.n {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					start := clock.Now()
					defer func() {
						for took := int64(clock.Now().Sub(start)); ; {
							if old := slowest.Load(); took <= old || slowest.CompareAndSwap(old, took) {
								return
							}
						}
					}()
					note := &controlplane.AuditHandoffNote{Target: "worker-b", Records: 1, Sandbox: "sha256:x", RetentionDays: 30}
					if pin, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec(fmt.Sprintf("h-%d", i), "sb", "inc", auditlog.KindAuditHandoff), note, 0); pin.pinned && pin.noted {
						pinned.Add(1)
					} else if err == nil && errors.Is(pin.shipErr, errMoveAuditPinQueued) {
						t.Errorf("pin %d gave up at once on a healthy witness (hold estimate %s)", i, time.Duration(svc.moveAuditPinHold.Load()))
					} else if err != nil || !errors.Is(pin.shipErr, errMoveAuditPinBusy) {
						t.Errorf("pin %d: ship=%v err=%v", i, pin.shipErr, err)
					} else {
						unpinned.Add(1)
					}
				}(i)
			}
			wg.Wait()
			if pinned.Load() != int32(tc.n) || svc.witnessShipFailing.Load() {
				t.Fatalf("%d of %d pinned (%d waited out the lock); witness marked failing %v", pinned.Load(), tc.n, unpinned.Load(), svc.witnessShipFailing.Load())
			}
			// The slowest pin stays inside the lock wait plus one budget, so a
			// gVisor move (60 s in all) keeps room for the rest of its export.
			if took := time.Duration(slowest.Load()); took > moveAuditPinLockWait+moveAuditPinBudget {
				t.Fatalf("the slowest pin took %s", took)
			}
			t.Logf("%d of %d pinned with their notes (%d waited out the lock); the slowest took %s", pinned.Load(), tc.n, unpinned.Load(), time.Duration(slowest.Load()).Round(10*time.Millisecond))
		})
	}
}

// A retention rewrite starts a new file generation. When the new file
// grows past where the last ask stopped, the next ask must still read it
// from the start: the mark belongs to the old generation.
func TestAuditCarriedFromRereadsANewGeneration(t *testing.T) {
	ctx := context.Background()
	svc := &Service{}
	sink := withAuditLog(t, svc, false, nil)
	importFrom := func(source string, at time.Time) []SecretAuditEvent {
		handoff := auditRec("handoff-"+source, "sb-1", "inc-1", auditlog.KindAuditHandoff)
		handoff.Ref = auditlog.Handoff{Target: "worker-a", Digest: auditlog.CarryDigest(nil)}.Ref()
		header := auditRec("import-"+source, "sb-1", "inc-1", auditlog.KindAuditImport)
		header.Ref = auditlog.ImportHeader{Source: source, HandoffID: handoff.EventID, Prev: auditlog.GenesisPrevHash, Hash: strings.Repeat("c", 64)}.Ref()
		header.Time, handoff.Time = at, at
		return []SecretAuditEvent{header, handoff}
	}
	filler := func(n int, at time.Time) []SecretAuditEvent {
		out := make([]SecretAuditEvent, n)
		for i := range out {
			out[i] = auditRec(fmt.Sprintf("fill-%d-%d", at.UnixNano(), i), "sb-other", "inc-1", KindGuestAttestation)
			out[i].Time = at
		}
		return out
	}
	old := time.Now().Add(-2 * time.Hour).UTC()
	emitAudit(t, svc, filler(40, old)...)
	emitAudit(t, svc, importFrom("node-x", old)...)
	if got, err := svc.AuditCarriedFrom(ctx, "sb-1", "inc-1"); err != nil || len(got) != 1 || got[0].NodeID != "node-x" {
		t.Fatalf("first ask = %+v, %v", got, err)
	}
	mark := svc.carriedFromMemo("sb-1", "inc-1").mark
	if err := sink.Prune(time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	emitAudit(t, svc, importFrom("node-z", time.Now().UTC())...)
	emitAudit(t, svc, filler(80, time.Now().UTC())...)
	if st, err := os.Stat(sink.path); err != nil || st.Size() <= mark.through {
		t.Fatalf("the new file (%v) did not grow past the old mark %d", st, mark.through)
	}
	got, err := svc.AuditCarriedFrom(ctx, "sb-1", "inc-1")
	if err != nil || len(got) != 1 || got[0].NodeID != "node-z" {
		t.Fatalf("after the rewrite = %+v, %v; want node-z only", got, err)
	}
}

// pinRecord is appendPinnedSecretAuditRecord with no note, in the shape
// the pin tests read.
func pinRecord(ctx context.Context, svc *Service, ev SecretAuditEvent) (SecretAuditEvent, bool, error, error) {
	pin, err := svc.appendPinnedSecretAuditRecord(ctx, ev, nil, 0)
	return pin.linked, pin.pinned, pin.shipErr, err
}

// waitForQueuedPins waits until n pins count in the queue. A pin that
// returns on done first did not wait, which fails the test at once rather
// than leave it spinning on a count that will not come.
func waitForQueuedPins(t *testing.T, svc *Service, n int64, done <-chan error) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for svc.moveAuditPinsWaiting.Load() < n {
		select {
		case err := <-done:
			t.Fatalf("a pin returned instead of waiting for the lock: %v", err)
		case <-deadline:
			t.Fatalf("%d pins waiting after 10 s, want %d", svc.moveAuditPinsWaiting.Load(), n)
		case <-time.After(time.Millisecond):
		}
	}
}

// Each side remembers its half of the move for the leader's compare: the
// source what it handed off, the target what it took in, and the two are
// the same summary.
func TestMoveRemembersItsAuditSummary(t *testing.T) {
	ctx := context.Background()
	src, dst, _, _, _, done := kmsAuditPair(t, false, nil)
	defer done()
	emitAudit(t, src, auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation))
	if _, known := src.HandedOffAudit("sb-kms", "worker-b", "inc-1"); known {
		t.Fatal("a summary before any move")
	}
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
		t.Fatal(err)
	}
	handed, ok1 := src.HandedOffAudit("sb-kms", "worker-b", "inc-1")
	imported, ok2 := dst.ImportedAudit("sb-kms", "worker-a")
	if !ok1 || !ok2 || handed == nil || imported == nil || *handed != *imported || handed.From != "worker-a" || handed.To != "worker-b" ||
		handed.Records != 1 || !handed.Complete || len(handed.Handoff) != 64 {
		t.Fatalf("handed %+v (%v), imported %+v (%v)", handed, ok1, imported, ok2)
	}
	// Another release, another source, another sandbox: no word.
	for name, known := range map[string]bool{
		"another target":   second(src.HandedOffAudit("sb-kms", "worker-c", "inc-1")),
		"another lifetime": second(src.HandedOffAudit("sb-kms", "worker-b", "inc-0")),
		"another source":   second(dst.ImportedAudit("sb-kms", "worker-z")),
		"another sandbox":  second(dst.ImportedAudit("sb-other", "worker-a")),
	} {
		if known {
			t.Fatalf("%s: the memory answered for a release it does not hold", name)
		}
	}
}

func second[A, B any](_ A, b B) B { return b }

// The reviewer's probe: an export that carries nothing (here, a chain
// that failed verification) used to leave the last carry's summary in
// place, and the leader's compare then failed every try of the move.
// Every export now answers for its own release.
func TestAnExportThatCarriesNothingReplacesTheLastSummary(t *testing.T) {
	ctx := context.Background()
	src, dst, _, _, _, done := kmsAuditPair(t, false, nil)
	defer done()
	emitAudit(t, src, auditRec("att-1", "sb-kms", "inc-1", KindGuestAttestation))
	sb, err := src.store.Get(ctx, "sb-kms")
	if err != nil {
		t.Fatal(err)
	}
	if a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-b"); err != nil || a.Handoff == nil {
		t.Fatalf("first export: %+v %v", a, err)
	}
	src.secretAuditChainBroken.Store(true)
	if a, err := src.handOffAudit(ctx, sb, "inc-1", "worker-c"); err != nil || a.Handoff != nil {
		t.Fatalf("second export: %+v %v", a, err)
	}
	if h, known := src.HandedOffAudit("sb-kms", "worker-c", "inc-1"); !known || h != nil {
		t.Fatalf("the export that carried nothing: %+v, known %v", h, known)
	}
	if _, known := src.HandedOffAudit("sb-kms", "worker-b", "inc-1"); known {
		t.Fatal("the earlier export still answers")
	}
	// The same on the target side: an import that takes nothing in
	// replaces what the last one took in.
	if err := dst.importMoveAudit(ctx, "sb-kms", "inc-1", "team:payments", "worker-a", moveAudit{}, 0); err != nil {
		t.Fatal(err)
	}
	if h, known := dst.ImportedAudit("sb-kms", "worker-a"); !known || h != nil {
		t.Fatalf("an import of nothing: %+v, known %v", h, known)
	}
}

// Each side keeps at most maxMoveAuditEntries sandboxes.
func TestMoveAuditMemoIsBounded(t *testing.T) {
	var m moveAuditMemo
	for i := range maxMoveAuditEntries + 5 {
		m.handed(fmt.Sprintf("sb-%d", i), moveAuditEntry{peer: "t"})
	}
	if n := len(m.handOffs); n != maxMoveAuditEntries {
		t.Fatalf("%d entries", n)
	}
	m.handed(fmt.Sprintf("sb-%d", maxMoveAuditEntries+4), moveAuditEntry{peer: "t2"})
	if n := len(m.handOffs); n != maxMoveAuditEntries {
		t.Fatalf("an update made room it did not need: %d", n)
	}
}

// The cluster recorded a move from a deleted node: the read checks that a
// node that answered still holds that handoff. One that took it in at the
// move but no longer holds it keeps the deleted node in removed, even for a
// carried kind, and the hint names the move.
func TestRemovedRuleCatchesADroppedHandoff(t *testing.T) {
	for _, tc := range []struct {
		name        string
		at          time.Time
		holds       []string
		err         error
		wantRemoved []string
		wantHint    bool
	}{
		{name: "the holder still holds it", holds: []string{strings.Repeat("a", 64)}},
		{name: "the holder dropped it", holds: []string{strings.Repeat("b", 64)}, wantRemoved: []string{"node-old"}, wantHint: true},
		{name: "the holder cannot say", err: errors.New("old peer"), wantRemoved: []string{"node-old"}},
		// The reviewer's probe: retention on the holder has since cut the
		// move's records, as it should. Not a drop.
		{name: "retention passed the move", at: time.Now().AddDate(0, 0, -40), holds: []string{strings.Repeat("b", 64)}},
		{name: "a move inside retention", at: time.Now().AddDate(0, 0, -20), holds: []string{strings.Repeat("b", 64)}, wantRemoved: []string{"node-old"}, wantHint: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorded := []cluster.AuditHandoff{{From: "node-old", To: "node-new", Handoff: strings.Repeat("a", 64), Records: 4, Complete: true, Index: 9, At: tc.at}}
			s := &Service{
				cluster: &deniedMembersCluster{
					stubMembersCluster: &stubMembersCluster{
						Noop:    cluster.NewNoop("node-self", "http://self", ""),
						members: []cluster.Member{{NodeID: "node-self", Alive: true}, {NodeID: "node-new", InternalURL: "https://new", Alive: true}},
						placement: cluster.Placement{SandboxID: "sb-moved", OwnerNodeID: "node-new", AuditNodeIDs: []string{"node-old", "node-new"},
							AuditHandoffs: recorded},
					},
					denied: map[string]bool{"node-old": true},
				},
				testAuditFetcher: &fakeCarriedFetcher{
					fakeAuditFetcher: fakeAuditFetcher{pages: map[string]cluster.AuditPeerPage{"node-new": {}}},
					carried:          map[string][]cluster.AuditCarriedSource{"node-new": {{NodeID: "node-old", Complete: true, Handoffs: tc.holds}}},
					err:              tc.err,
				},
			}
			s.cfg.SecretAuditRetentionDays = 30
			t.Cleanup(s.CloseSecretAuditSink)
			page, err := s.ListSecretAudit(context.Background(), "sb-moved", SecretAuditQuery{Limit: 10, Kind: KindGuestAttestation})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(page.Coverage.Removed, tc.wantRemoved) {
				t.Fatalf("coverage %+v, want removed %v", page.Coverage, tc.wantRemoved)
			}
			if got := strings.Contains(page.Coverage.Hint, "no longer holds: 4 records moved from node-old to node-new"); got != tc.wantHint {
				t.Fatalf("hint %q, want the dropped move named: %v", page.Coverage.Hint, tc.wantHint)
			}
		})
	}
	if droppedAuditHandoffs(nil, []string{"x"}, nil, nil, time.Time{}) != nil || droppedAuditHint(nil, nil) != "" {
		t.Fatal("nothing recorded, nothing dropped")
	}
}

// The cutoff follows the audit log's retention setting: off (negative)
// judges every move, zero keeps the crash buffer, a number of days that.
func TestAuditRetentionCutoff(t *testing.T) {
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	s := &Service{}
	for days, want := range map[int]time.Time{-1: {}, 0: now.AddDate(0, 0, -secretAuditCrashBufferDays), 30: now.AddDate(0, 0, -30)} {
		s.cfg.SecretAuditRetentionDays = days
		if got := s.auditRetentionCutoff(now); !got.Equal(want) {
			t.Fatalf("days %d: cutoff %v, want %v", days, got, want)
		}
	}
}

// The reviewer's degraded witness: 780 ms a call, 64 gVisor checkpoint
// moves at once, whose whole move has 60 s. Scaled ten times down: 78 ms a
// call and a 1 s checkpoint wait (10 s for real). Every pin returns inside
// the wait plus one ship budget, so the move keeps its time; most go
// unpinned, a few pin, and nothing trips the latch on a witness that does
// answer. Once a hold time is known, a second burst's late pins give up at
// once instead of waiting the wait out.
//
// The pins run on a clock that moves only with the witness's calls, so
// their waits and holds count the witness and nothing else. On the wall
// clock the slowest pin also held the 64 records' writes, fsynced one after
// another on the sink's one writer: a loaded runner made that 28 s against
// a 9.9 s bound (#2599), with every pin inside its wait and budget.
func TestHandoffPinOnADegradedWitnessKeepsAGvisorMoveInBudget(t *testing.T) {
	old := moveAuditCheckpointPinLockWait
	moveAuditCheckpointPinLockWait = time.Second
	t.Cleanup(func() { moveAuditCheckpointPinLockWait = old })
	ctx := context.Background()
	svc := &Service{}
	svc.cfg.GvisorCheckpointMoves = true
	withAuditLog(t, svc, false, nil)
	clock := newFakePinClock()
	svc.testPinClock = clock
	svc.SetWitness(&slowWitness{per: 78 * time.Millisecond, clock: clock})
	svc.witnessBootPending.Store(false)
	gvisor := &models.Sandbox{ID: "sb-g", Runtime: models.RuntimeGvisor}
	if svc.moveAuditPinLockWaitFor(gvisor) != time.Second || svc.moveAuditPinLockWaitFor(&models.Sandbox{ID: "sb-k", Runtime: models.RuntimeFirecracker}) != moveAuditPinLockWait {
		t.Fatal("the wait does not follow the kind of move")
	}
	// The 64 moves start at once: the test holds the ship lock until each
	// pin waits for it or has given up at once, so what each one decides
	// does not hang on when the runner gets to its goroutine.
	burst := func(tag string) (pinned, busy, quick int, slowest time.Duration) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		var returned atomic.Int64
		svc.auditWitnessShipMu.Lock()
		for i := range 64 {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				defer returned.Add(1)
				note := &controlplane.AuditHandoffNote{Target: "worker-b", Records: 1, Sandbox: "sha256:x", RetentionDays: 30}
				start := clock.Now()
				pin, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec(fmt.Sprintf("%s-%d", tag, i), "sb", "inc", auditlog.KindAuditHandoff), note, svc.moveAuditPinLockWaitFor(gvisor))
				took := clock.Now().Sub(start)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err != nil:
					t.Errorf("pin %s-%d: %v", tag, i, err)
				case pin.pinned:
					pinned++
				case errors.Is(pin.shipErr, errMoveAuditPinBusy):
					busy++
					if errors.Is(pin.shipErr, errMoveAuditPinQueued) {
						quick++
					}
				default:
					t.Errorf("pin %s-%d: ship=%v", tag, i, pin.shipErr)
				}
				slowest = max(slowest, took)
			}(i)
		}
		// No deadline here: a pin that gave up at once is back only after
		// its record's write, and those queue on the sink's one writer (on
		// a slow disk, a minute or more for 58 of them). A pin that never
		// comes back fails the test at go test's -timeout.
		for svc.moveAuditPinsWaiting.Load()+returned.Load() < 64 {
			time.Sleep(time.Millisecond)
		}
		svc.auditWitnessShipMu.Unlock()
		wg.Wait()
		return
	}
	pinned, busy, _, slowest := burst("a")
	t.Logf("first burst: %d pinned, %d busy; the slowest took %s on the pins' clock", pinned, busy, slowest.Round(time.Millisecond))
	// It catches a pin that waits out a 10 s or 30 s lock wait, or ships
	// past its budget.
	inBudget := moveAuditCheckpointPinLockWait + moveAuditPinBudget
	if pinned == 0 || busy == 0 || slowest > inBudget || svc.witnessShipFailing.Load() {
		t.Fatalf("first burst: %d pinned, %d busy, slowest %s, latch %v", pinned, busy, slowest, svc.witnessShipFailing.Load())
	}
	pinned, busy, quick, slowest := burst("b")
	t.Logf("second burst: %d pinned, %d busy (%d at once); the slowest took %s on the pins' clock", pinned, busy, quick, slowest.Round(time.Millisecond))
	if quick < 48 || slowest > inBudget {
		t.Fatalf("second burst: only %d of 64 gave up at once; slowest %s", quick, slowest)
	}
}

// A regular ship whose read times out trips the latch at once, and handoff
// pins waiting behind it for the lock wake and skip, rather than wait out
// the ship's write too (10 s more on a witness that hangs). A latch that
// trips while pins wait wakes them, whoever trips it.
func TestHandoffPinsWakeWhenTheLatchTrips(t *testing.T) {
	ctx := context.Background()
	t.Run("a regular ship's read times out", func(t *testing.T) {
		old := secretAuditWitnessReadTimeout
		secretAuditWitnessReadTimeout = 300 * time.Millisecond
		t.Cleanup(func() { secretAuditWitnessReadTimeout = old })
		svc := &Service{}
		withAuditLog(t, svc, false, nil)
		svc.SetWitness(&hangingWitness{})
		svc.witnessBootPending.Store(false)
		emitAudit(t, svc, auditRec("rec", "sb", "inc", KindGuestAttestation))
		shipCtx, stopShip := context.WithCancel(ctx)
		defer stopShip()
		shipped := make(chan error, 1)
		go func() { shipped <- svc.shipSecretAuditHead(shipCtx) }()
		for svc.auditWitnessShipMu.TryLock() {
			svc.auditWitnessShipMu.Unlock() // the ship has not taken the lock yet
			time.Sleep(time.Millisecond)
		}
		start := time.Now()
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if _, ok, shipErr, err := pinRecord(ctx, svc, auditRec(fmt.Sprintf("h-%d", i), "sb", "inc", auditlog.KindAuditHandoff)); err != nil || ok || !errors.Is(shipErr, errMoveAuditPinSkipped) {
					t.Errorf("pin %d: ok=%v ship=%v err=%v", i, ok, shipErr, err)
				}
			}(i)
		}
		wg.Wait()
		took := time.Since(start)
		// The pins came back while the regular ship still holds the lock in
		// its write: the latch woke them. Without the wake they wait for the
		// lock until that write's own 10 s timeout. The wall time also holds
		// the eight records' writes, fsynced one after another, so it is
		// bounded only by that timeout.
		select {
		case err := <-shipped:
			t.Fatalf("the pins came back only after the regular ship let go of the lock (ship err %v, after %s)", err, took)
		default:
		}
		if took > secretAuditWitnessShipTimeout {
			t.Fatalf("pins behind a hung read took %s", took)
		}
		// The regular ship is still in its write, holding the lock; the
		// latch tripped on the read alone.
		if !svc.witnessShipFailing.Load() {
			t.Fatal("a read that timed out did not trip the latch")
		}
		stopShip()
		if err := <-shipped; err == nil {
			t.Fatal("the regular ship to a hung witness worked")
		}
	})
	t.Run("the latch trips while pins wait", func(t *testing.T) {
		svc := &Service{}
		withAuditLog(t, svc, false, nil)
		// No ship loop: only the pins below take the lock.
		svc.SetWitness(&recordingWitness{})
		svc.witnessBootPending.Store(false)
		svc.auditWitnessShipMu.Lock()
		results := make(chan error, 4)
		for i := range 4 {
			go func(i int) {
				_, _, shipErr, err := pinRecord(ctx, svc, auditRec(fmt.Sprintf("w-%d", i), "sb", "inc", auditlog.KindAuditHandoff))
				if err != nil {
					shipErr = err
				}
				results <- shipErr
			}(i)
		}
		waitForQueuedPins(t, svc, 4, results)
		start := time.Now()
		svc.markWitnessShip(false)
		for range 4 {
			if err := <-results; !errors.Is(err, errMoveAuditPinSkipped) {
				t.Fatalf("a waiting pin = %v, want skipped", err)
			}
		}
		// Skipped while the lock is still held: woken, not timed out (their
		// wait is 30 s). The time, which holds four fsynced writes, is
		// bounded only at half that.
		if took := time.Since(start); took > moveAuditPinLockWait/2 {
			t.Fatalf("waiting pins took %s to wake", took)
		}
		svc.auditWitnessShipMu.Unlock()
		svc.markWitnessShip(true)
		if _, ok, shipErr, err := pinRecord(ctx, svc, auditRec("after", "sb", "inc", auditlog.KindAuditHandoff)); err != nil || !ok {
			t.Fatalf("a pin once the latch clears: ok=%v ship=%v err=%v", ok, shipErr, err)
		}
	})
}

// A gVisor checkpoint move's handoff waits for the ship lock only the
// checkpoint wait, not the 30 s other moves get.
func TestHandOffAuditWaitsByTheKindOfMove(t *testing.T) {
	ctx := context.Background()
	oldWait, oldCheckpoint := moveAuditPinLockWait, moveAuditCheckpointPinLockWait
	moveAuditPinLockWait, moveAuditCheckpointPinLockWait = 5*time.Second, 300*time.Millisecond
	t.Cleanup(func() { moveAuditPinLockWait, moveAuditCheckpointPinLockWait = oldWait, oldCheckpoint })
	src, _, _, _, _, done := kmsAuditPair(t, false, &recordingWitness{})
	defer done()
	src.cfg.GvisorCheckpointMoves = true
	emitAudit(t, src, auditRec("att-1", "sb-g", "inc-1", KindGuestAttestation))
	src.auditWitnessShipMu.Lock()
	defer src.auditWitnessShipMu.Unlock()
	start := time.Now()
	a, err := src.handOffAudit(ctx, &models.Sandbox{ID: "sb-g", Runtime: models.RuntimeGvisor}, "inc-1", "worker-b")
	if took := time.Since(start); err != nil || a.Handoff == nil || took > 2*time.Second {
		t.Fatalf("a gVisor handoff behind a held lock: %v after %s", err, took)
	}
}

// A pin that gets the lock and only then finds the latch tripped lets go
// of the lock before it writes, and a latch already tripped hands a new
// waiter a closed channel.
func TestHandoffPinFindsTheLatchTrippedWithTheLock(t *testing.T) {
	ctx := context.Background()
	svc := &Service{}
	sink := withAuditLog(t, svc, false, nil)
	// Open the boot gate without waking the ship loop: its first regular
	// ship would take the lock the moment the pin lets go of it, and the
	// check below would blame the pin.
	svc.SetWitness(&recordingWitness{})
	svc.witnessBootPending.Store(false)
	svc.auditWitnessShipMu.Lock()
	result := make(chan error, 1)
	go func() {
		_, _, shipErr, err := pinRecord(ctx, svc, auditRec("late", "sb", "inc", auditlog.KindAuditHandoff))
		if err != nil {
			shipErr = err
		}
		result <- shipErr
	}()
	waitForQueuedPins(t, svc, 1, result)
	// Tripped behind the waiter's back: no wake, so it takes the lock.
	// Its record's write is held, and the lock must be free meanwhile.
	gate, writing := make(chan struct{}), make(chan struct{}, 1)
	sink.writeHook = func() {
		writing <- struct{}{}
		<-gate
	}
	svc.witnessShipFailing.Store(true)
	svc.auditWitnessShipMu.Unlock()
	select {
	case <-writing:
	case <-time.After(5 * time.Second):
		t.Fatal("the skipped pin never wrote its record")
	}
	free := svc.auditWitnessShipMu.TryLock()
	if free {
		svc.auditWitnessShipMu.Unlock()
	}
	close(gate)
	if err := <-result; !errors.Is(err, errMoveAuditPinSkipped) {
		t.Fatalf("pin = %v, want skipped", err)
	}
	if !free {
		t.Fatal("a skipped pin held the ship lock while it wrote its record")
	}
	if !slices.ContainsFunc(readAuditChain(t, sink), func(ev SecretAuditEvent) bool { return ev.EventID == "late" }) {
		t.Fatal("the skipped pin's record was not written")
	}
	svc.witnessTripped = nil
	select {
	case <-svc.witnessTrippedChan():
	default:
		t.Fatal("a latch already tripped handed out an open channel")
	}
}

// A latch that clears hands later waiters a new channel. One that kept the
// closed channel would wake a pin that waits after the clear, so it would
// skip a witness that works, and the next trip would close it again and
// panic.
func TestWitnessLatchClearStartsANewChannel(t *testing.T) {
	ctx := context.Background()
	svc := &Service{}
	withAuditLog(t, svc, false, nil)
	svc.SetWitness(&recordingWitness{})
	svc.witnessBootPending.Store(false)
	first := svc.witnessTrippedChan()
	svc.markWitnessShip(false)
	select {
	case <-first:
	default:
		t.Fatal("a trip left the channel open")
	}
	svc.markWitnessShip(true)
	svc.auditWitnessShipMu.Lock()
	defer svc.auditWitnessShipMu.Unlock()
	result := make(chan error, 1)
	go func() {
		_, _, shipErr, err := pinRecord(ctx, svc, auditRec("after-clear", "sb", "inc", auditlog.KindAuditHandoff))
		if err != nil {
			shipErr = err
		}
		result <- shipErr
	}()
	waitForQueuedPins(t, svc, 1, result)
	select {
	case err := <-result:
		t.Fatalf("a pin that waits after the latch cleared = %v; want it still waiting", err)
	case <-time.After(200 * time.Millisecond):
	}
	svc.markWitnessShip(false) // the second trip: a closed channel here panics
	select {
	case err := <-result:
		if !errors.Is(err, errMoveAuditPinSkipped) {
			t.Fatalf("a waiting pin after the second trip = %v, want skipped", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second trip did not wake the waiting pin")
	}
}

// A pin that gives up leaves the queue before it writes its unpinned
// record: it will not take the lock, so later pins must not count it as
// one ahead of them, however long its write takes.
func TestHandoffPinLeavesTheQueueBeforeItsUnpinnedWrite(t *testing.T) {
	ctx := context.Background()
	svc := &Service{}
	sink := withAuditLog(t, svc, false, nil)
	svc.SetWitness(&recordingWitness{})
	svc.witnessBootPending.Store(false)
	// Hold the first unpinned write, once.
	var hooked atomic.Bool
	gate, writing := make(chan struct{}), make(chan struct{}, 1)
	sink.writeHook = func() {
		if hooked.CompareAndSwap(false, true) {
			writing <- struct{}{}
			<-gate
		}
	}
	// Pins hold the lock about their whole budget, so a pin with one ahead
	// of it and a 1 s wait gives up at once.
	svc.moveAuditPinHold.Store(int64(moveAuditPinBudget))
	svc.auditWitnessShipMu.Lock()
	waiter := make(chan error, 1)
	go func() {
		_, ok, shipErr, err := pinRecord(ctx, svc, auditRec("waits", "sb", "inc", auditlog.KindAuditHandoff))
		if err == nil && !ok {
			err = fmt.Errorf("not pinned: %w", shipErr)
		}
		waiter <- err
	}()
	waitForQueuedPins(t, svc, 1, waiter)
	gaveUp := make(chan error, 1)
	go func() {
		pin, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec("gives-up", "sb", "inc", auditlog.KindAuditHandoff), nil, time.Second)
		if err == nil {
			err = pin.shipErr
		}
		gaveUp <- err
	}()
	select {
	case <-writing:
	case <-time.After(5 * time.Second):
		t.Fatal("the pin that gave up never wrote its record")
	}
	during := svc.moveAuditPinsWaiting.Load()
	close(gate)
	if err := <-gaveUp; !errors.Is(err, errMoveAuditPinQueued) {
		t.Fatalf("the second pin = %v, want it to give up at once", err)
	}
	if during != 1 {
		t.Fatalf("%d pins counted in the queue while the one that gave up wrote its record; want 1 (the one waiting)", during)
	}
	svc.auditWitnessShipMu.Unlock()
	if err := <-waiter; err != nil {
		t.Fatalf("the waiting pin: %v", err)
	}
	if n := svc.moveAuditPinsWaiting.Load(); n != 0 {
		t.Fatalf("%d pins still counted in the queue after both returned", n)
	}
}

// spikyWitness is a slowWitness whose next read takes spike instead, once.
type spikyWitness struct {
	slowWitness
	spike atomic.Int64
}

func (w *spikyWitness) LastWitnessedHead(ctx context.Context, node string) (string, bool, error) {
	if d := time.Duration(w.spike.Swap(0)); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return "", false, ctx.Err()
		}
	}
	return w.slowWitness.LastWitnessedHead(ctx, node)
}

// The reviewer's healthy witness, 100 ms a call, after one slow ship, with
// the real waits. A regular ship has 10 s for its read and 10 s for its
// write, a pin 2.5 s in all, so a slow regular ship must not raise the
// estimate pins give up by. 8 moves after a regular ship that held the
// lock 1.75 s, 5.26 s or 10.2 s used to leave 2, 6 or 7 of 8 gVisor pins
// unpinned (KVM: 0, 2, 5). And a pin that used its whole budget on a
// witness that then failed says nothing once a ship works again, even a
// slow one, which lowers the budget-sized estimate too little: the latch
// clear forgets it. Now all 8 pin, for both kinds of move.
func TestHandoffPinsOnAHealthyWitnessAfterASlowShip(t *testing.T) {
	kinds := []struct {
		name string
		sb   *models.Sandbox
		wait time.Duration
	}{
		{"gvisor", &models.Sandbox{ID: "sb-g", Runtime: models.RuntimeGvisor}, moveAuditCheckpointPinLockWait},
		{"kvm", &models.Sandbox{ID: "sb-k", Runtime: models.RuntimeFirecracker}, moveAuditPinLockWait},
	}
	for _, slow := range []struct {
		name   string
		before func(t *testing.T, svc *Service, w *spikyWitness)
	}{
		{"a slow regular ship", func(t *testing.T, svc *Service, w *spikyWitness) {
			w.spike.Store(int64(3 * time.Second))
			if err := svc.shipSecretAuditHead(context.Background()); err != nil || svc.witnessShipFailing.Load() {
				t.Fatalf("the slow regular ship: %v (latch %v)", err, svc.witnessShipFailing.Load())
			}
		}},
		{"a pin that used its budget, then a slow ship that works", func(t *testing.T, svc *Service, w *spikyWitness) {
			w.spike.Store(int64(time.Minute))
			// As if the pin before it stalled too: then this one counts in
			// full, the worst case for the latch clear to undo. Alone, a
			// stalled first pin sets no estimate (smoothPinHold).
			svc.moveAuditPinStallRecent.Store(0b01)
			if _, ok, shipErr, err := pinRecord(context.Background(), svc, auditRec("hung", "sb", "inc", auditlog.KindAuditHandoff)); err != nil || ok || shipErr == nil {
				t.Fatalf("the pin on a hung witness: ok=%v ship=%v err=%v", ok, shipErr, err)
			}
			// It held the lock past its budget: the estimate keeps the budget.
			if hold := time.Duration(svc.moveAuditPinHold.Load()); !svc.witnessShipFailing.Load() || hold != moveAuditPinBudget {
				t.Fatalf("after the hung pin: latch %v, pin hold %s, want %s", svc.witnessShipFailing.Load(), hold, moveAuditPinBudget)
			}
			// A ship that works but takes 3 s: 3/2 of it is above the budget,
			// so only the latch clear brings the estimate down.
			w.spike.Store(int64(3 * time.Second))
			if err := svc.shipSecretAuditHead(context.Background()); err != nil || svc.witnessShipFailing.Load() {
				t.Fatalf("the regular ship that works: %v (latch %v)", err, svc.witnessShipFailing.Load())
			}
			if hold, recent := time.Duration(svc.moveAuditPinHold.Load()), svc.moveAuditPinStallRecent.Load(); hold != 0 || recent != 0 {
				t.Fatalf("after the latch cleared: estimate %s, stall bits %02b; want 0 (nothing known), 00", hold, recent)
			}
		}},
	} {
		for _, kind := range kinds {
			t.Run(slow.name+"/"+kind.name, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				svc := &Service{}
				svc.cfg.GvisorCheckpointMoves = true
				withAuditLog(t, svc, false, nil)
				w := &spikyWitness{slowWitness: slowWitness{per: 100 * time.Millisecond}}
				svc.SetWitness(w)
				svc.witnessBootPending.Store(false)
				if got := svc.moveAuditPinLockWaitFor(kind.sb); got != kind.wait {
					t.Fatalf("wait %s, want %s", got, kind.wait)
				}
				emitAudit(t, svc, auditRec("rec", "sb", "inc", KindGuestAttestation))
				slow.before(t, svc, w)
				var pinned atomic.Int32
				var slowest atomic.Int64
				var wg sync.WaitGroup
				for i := range 8 {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						start := time.Now()
						note := &controlplane.AuditHandoffNote{Target: "worker-b", Records: 1, Sandbox: "sha256:x", RetentionDays: 30}
						pin, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec(fmt.Sprintf("h-%d", i), "sb", "inc", auditlog.KindAuditHandoff), note, svc.moveAuditPinLockWaitFor(kind.sb))
						for took := int64(time.Since(start)); ; {
							if old := slowest.Load(); took <= old || slowest.CompareAndSwap(old, took) {
								break
							}
						}
						if err != nil || !pin.pinned || !pin.noted {
							t.Errorf("pin %d: pinned %v noted %v ship=%v err=%v", i, pin.pinned, pin.noted, pin.shipErr, err)
							return
						}
						pinned.Add(1)
					}(i)
				}
				wg.Wait()
				t.Logf("%d of 8 pinned; the slowest took %s; pin hold %s", pinned.Load(), time.Duration(slowest.Load()).Round(10*time.Millisecond), time.Duration(svc.moveAuditPinHold.Load()).Round(time.Millisecond))
				if pinned.Load() != 8 || svc.witnessShipFailing.Load() {
					t.Fatalf("%d of 8 pinned on a healthy witness; latch %v", pinned.Load(), svc.witnessShipFailing.Load())
				}
			})
		}
	}
}

// The reviewer's round-5 probe, with the real waits: a witness slow enough
// that pins hold the lock about 2 s, inside their budget, so the latch never
// trips and never clears their average. Then it is fast again and a regular
// ship lands. The average used to stay at the slow pins' (2.16 s in the
// probe): 2 of 8 gVisor moves and 46 of 64 KVM moves gave up at once on a
// healthy witness. Now that ship lowers it, whether it wrote a head or only
// read its head there (the probe's ship, and every ship of an idle node).
// No move in a burst gives up at once, nor in a second burst right after
// the first, so a pin's hold must not count its wait behind the burst: the
// last of 64 would count seconds of queue as its hold.
//
// The pins and the regular ship run on a clock that moves only with the
// witness's calls, so the estimate is exactly the witness's time. A pin's
// hold on the wall clock also counts its fsyncs under the lock (its record,
// the receipt and the tip). On a loaded runner those made the holds of a
// 20 ms witness about 0.9 s, and a 64-move burst then gave up at once, as
// it should on a disk that slow (#2599). That is not what this test holds.
func TestHandoffPinsAfterASlowWitnessRecovers(t *testing.T) {
	const slowCall, fastCall = 620 * time.Millisecond, 20 * time.Millisecond
	kinds := []struct {
		name string
		sb   *models.Sandbox
		n    int
	}{
		{"8 gvisor moves", &models.Sandbox{ID: "sb-g", Runtime: models.RuntimeGvisor}, 8},
		{"64 kvm moves", &models.Sandbox{ID: "sb-k", Runtime: models.RuntimeFirecracker}, 64},
	}
	for _, ship := range []struct {
		name  string
		write bool // a new record first, so the ship writes a head
	}{
		{"a regular ship that only reads", false},
		{"a regular ship that writes", true},
	} {
		for _, kind := range kinds {
			t.Run(ship.name+"/"+kind.name, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				svc := &Service{}
				svc.cfg.GvisorCheckpointMoves = true
				withAuditLog(t, svc, false, nil)
				clock := newFakePinClock()
				svc.testPinClock = clock
				w := &slowWitness{per: slowCall, clock: clock}
				svc.SetWitness(w)
				svc.witnessBootPending.Store(false)
				wait := svc.moveAuditPinLockWaitFor(kind.sb)
				note := &controlplane.AuditHandoffNote{Target: "worker-b", Records: 1, Sandbox: "sha256:x", RetentionDays: 30}
				// Slow but answering: two pins of three calls each, 1.86 s,
				// inside the 2.5 s budget.
				for i := range 2 {
					pin, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec(fmt.Sprintf("slow-%d", i), "sb", "inc", auditlog.KindAuditHandoff), note, wait)
					if err != nil || !pin.pinned {
						t.Fatalf("slow pin %d: pinned %v ship=%v err=%v", i, pin.pinned, pin.shipErr, err)
					}
				}
				slow := time.Duration(svc.moveAuditPinHold.Load())
				if svc.witnessShipFailing.Load() || !moveAuditPinQueueTooLong(int64(kind.n-1), slow, wait) {
					t.Fatalf("after the slow pins: latch %v, estimate %s; %d moves would not give up on it, so this test shows nothing",
						svc.witnessShipFailing.Load(), slow, kind.n)
				}
				// Fast again, and one regular ship lands. Without a new record
				// its head is there, written today, so it only reads.
				w.per = fastCall
				if ship.write {
					emitAudit(t, svc, auditRec("rec", "sb", "inc", KindGuestAttestation))
				}
				if err := svc.shipSecretAuditHead(ctx); err != nil || svc.witnessShipFailing.Load() {
					t.Fatalf("the regular ship that works: %v (latch %v)", err, svc.witnessShipFailing.Load())
				}
				// Its calls took fastCall each: the estimate is that times a
				// pin's three, whichever ship it was.
				healthy := 3 * fastCall
				if got := time.Duration(svc.moveAuditPinHold.Load()); got != healthy {
					t.Fatalf("after %s: estimate %s, want %s (from %s)", ship.name, got, healthy, slow)
				}
				// Two bursts right after each other, with no regular ship
				// between them: a ship there would hide a pin hold that counts
				// its wait behind the burst. Every pin holds the lock for its
				// own three calls, so every move pins and the estimate stays
				// where it was.
				for burst := 1; burst <= 2; burst++ {
					var pinned, quick, waitedOut atomic.Int32
					var wg sync.WaitGroup
					start := clock.Now()
					for i := range kind.n {
						wg.Add(1)
						go func(i int) {
							defer wg.Done()
							pin, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec(fmt.Sprintf("b%d-%d", burst, i), "sb", "inc", auditlog.KindAuditHandoff), note, wait)
							switch {
							case err == nil && pin.pinned:
								pinned.Add(1)
							case err == nil && errors.Is(pin.shipErr, errMoveAuditPinQueued):
								quick.Add(1)
							case err == nil && errors.Is(pin.shipErr, errMoveAuditPinBusy):
								waitedOut.Add(1)
							default:
								t.Errorf("burst %d, move %d: pinned %v ship=%v err=%v", burst, i, pin.pinned, pin.shipErr, err)
							}
						}(i)
					}
					wg.Wait()
					after := time.Duration(svc.moveAuditPinHold.Load())
					t.Logf("burst %d: %d of %d pinned in %s on the pins' clock; estimate %s after (slow pins: %s)", burst, pinned.Load(), kind.n,
						clock.Now().Sub(start), after, slow)
					if pinned.Load() != int32(kind.n) || after != healthy || svc.witnessShipFailing.Load() {
						t.Fatalf("burst %d on a healthy witness: %d of %d pinned, %d gave up at once, %d waited out the lock; estimate %s after it, want %s; latch %v",
							burst, pinned.Load(), kind.n, quick.Load(), waitedOut.Load(), after, healthy, svc.witnessShipFailing.Load())
					}
				}
			})
		}
	}
}

// The real waits, not a test's. A gVisor checkpoint move has 60 s in all
// (checkpointMoveBudget, internal/cluster/snapshot_move.go), its save and
// pull included, so its pin may take a quarter of that. 64 KVM or disk
// moves on a healthy witness at 100 ms a call (three calls a pin) must all
// fit the other wait, with a quarter more for fsyncs and jitter. And the
// give-up rule on those waits: a burst on a healthy witness waits; one whose
// pins each use their whole budget gives up.
func TestMoveAuditPinWaitsFitTheirMoves(t *testing.T) {
	// The source's pin and the target's import head come one after the
	// other, inside the move's 60 s.
	if got := 2 * (moveAuditCheckpointPinLockWait + moveAuditPinBudget); got > 30*time.Second {
		t.Fatalf("a gVisor move's pin and its import's head may take %s of its 60 s", got)
	}
	if need := 64 * 3 * 100 * time.Millisecond * 5 / 4; moveAuditPinLockWait < need {
		t.Fatalf("the wait for other moves is %s; 64 moves at 100 ms a call need %s", moveAuditPinLockWait, need)
	}
	// A pin's hold on a healthy witness at 100 ms a call: three calls and
	// its fsyncs. 409 ms was the reviewer's measured hold after a burst;
	// 480 ms is that on a busier machine.
	const healthy, busy = 400 * time.Millisecond, 480 * time.Millisecond
	for _, tc := range []struct {
		name   string
		ahead  int64
		hold   time.Duration
		wait   time.Duration
		giveUp bool
	}{
		{"64 KVM moves, healthy", 63, healthy, moveAuditPinLockWait, false},
		{"64 KVM moves, healthy, a busy machine", 63, busy, moveAuditPinLockWait, false},
		{"8 gVisor moves, healthy", 7, healthy, moveAuditCheckpointPinLockWait, false},
		{"8 gVisor moves, healthy, a busy machine", 7, busy, moveAuditCheckpointPinLockWait, false},
		{"8 gVisor moves, every pin uses its budget", 7, moveAuditPinBudget, moveAuditCheckpointPinLockWait, true},
		{"64 gVisor moves, every pin uses its budget", 63, moveAuditPinBudget, moveAuditCheckpointPinLockWait, true},
		{"64 KVM moves, every pin uses its budget", 63, moveAuditPinBudget, moveAuditPinLockWait, true},
		{"no hold known yet", 63, 0, moveAuditCheckpointPinLockWait, false},
		{"nothing ahead", 0, moveAuditPinBudget, moveAuditCheckpointPinLockWait, false},
	} {
		if got := moveAuditPinQueueTooLong(tc.ahead, tc.hold, tc.wait); got != tc.giveUp {
			t.Errorf("%s: %d ahead × %s against %s: give up %v, want %v", tc.name, tc.ahead, tc.hold, tc.wait, got, tc.giveUp)
		}
	}
}

// foldPinHolds folds holds into the estimate one after another, as
// releasePinLock does, from est and the stall bits recent.
func foldPinHolds(est time.Duration, recent uint32, holds ...time.Duration) (time.Duration, uint32) {
	for _, hold := range holds {
		var stalled bool
		est, stalled = smoothPinHold(est, hold, recent != 0)
		recent = nextPinStallRecent(recent, stalled)
	}
	return est, recent
}

// repeatHolds is holds repeated n times.
func repeatHolds(n int, holds ...time.Duration) []time.Duration {
	var out []time.Duration
	for range n {
		out = append(out, holds...)
	}
	return out
}

// The hold estimate is a running average of pins' holds, each cut at the
// pin budget: each hold moves it a quarter of the way, and jitter around a
// healthy hold keeps 64 KVM moves well inside the give-up line.
func TestMoveAuditPinHoldEstimate(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	if got, stalled := smoothPinHold(0, ms(400), false); got != ms(400) || stalled {
		t.Fatalf("first hold: estimate %s (stalled %v), want 400ms", got, stalled)
	}
	// A first hold that stalled leaves the estimate unknown; a second one
	// in a row sets it, cut at the budget.
	if got, stalled := smoothPinHold(0, 20*time.Second, false); got != 0 || !stalled {
		t.Fatalf("a 20 s first hold: estimate %s (stalled %v), want 0", got, stalled)
	}
	if got, _ := smoothPinHold(0, 20*time.Second, true); got != moveAuditPinBudget {
		t.Fatalf("a 20 s hold after a stall: estimate %s, want the budget %s", got, moveAuditPinBudget)
	}
	// One pin that used its budget after healthy ones counts as twice the
	// estimate: 8 gVisor moves still wait, and so do 64 KVM moves.
	if got, stalled := smoothPinHold(ms(400), moveAuditPinBudget, false); got != ms(500) || !stalled ||
		moveAuditPinQueueTooLong(7, got, moveAuditCheckpointPinLockWait) || moveAuditPinQueueTooLong(63, got, moveAuditPinLockWait) {
		t.Fatalf("one stalled pin after 400 ms ones: estimate %s (stalled %v)", got, stalled)
	}
	// After a stall, the next long hold counts in full.
	if got, _ := smoothPinHold(ms(400), moveAuditPinBudget, true); got != ms(925) {
		t.Fatalf("a stalled pin after a stall: estimate %s, want 925ms", got)
	}
	// A hold above twice the estimate but under moveAuditPinStallHold is cut
	// the same way, and is no stall.
	if got, stalled := smoothPinHold(ms(60), ms(500), false); got != ms(75) || stalled {
		t.Fatalf("a 500 ms hold after 60 ms ones: estimate %s (stalled %v), want 75ms", got, stalled)
	}
	if got, stalled := smoothPinHold(ms(60), ms(500), true); got != ms(170) || stalled {
		t.Fatalf("a 500 ms hold after a stall: estimate %s (stalled %v), want 170ms", got, stalled)
	}
	// 64 holds jittering ±27% around 410 ms: the estimate stays near the
	// mean, so the last of 64 KVM moves still waits. No hold there is twice
	// the estimate, so none is cut.
	var est, top time.Duration
	var recent uint32
	for i := range 64 {
		hold := ms(300)
		if i%2 == 1 {
			hold = ms(520)
		}
		est, recent = foldPinHolds(est, recent, hold)
		if recent != 0 {
			t.Fatalf("jittery healthy hold %d (%s) counted as a stall at estimate %s", i, hold, est)
		}
		if i > 8 {
			top = max(top, est)
		}
	}
	if top > ms(440) || moveAuditPinQueueTooLong(63, top, moveAuditPinLockWait) {
		t.Fatalf("jittery healthy holds: the estimate reached %s", top)
	}
	t.Logf("jittery healthy holds: the estimate peaked at %s; 63 ahead × that = %s against a give-up line of %s",
		top.Round(time.Millisecond), (63 * top).Round(100*time.Millisecond), moveAuditPinLockWait+moveAuditPinLockWait/4)
	// A regular ship that landed lowers the estimate at once, to its time
	// per witness call times a pin's three: × 3/2 when it wrote (two
	// calls), × 3 when it only read (one). It never raises it (its calls
	// have 10 s each), and nothing known stays so.
	for _, tc := range []struct {
		name            string
		est, ship, want time.Duration
		calls           int
	}{
		{"slow pins, then a fast ship that wrote", ms(2160), ms(200), ms(300), 2},
		{"slow pins, then a fast ship that only read", ms(2160), ms(100), ms(300), 1},
		{"a slow ship", ms(300), 4 * time.Second, ms(300), 2},
		{"a ship as slow as the pins", ms(300), ms(200), ms(300), 2},
		{"nothing known yet", 0, ms(200), 0, 2},
	} {
		if got := lowerPinHold(tc.est, tc.ship, tc.calls); got != tc.want {
			t.Errorf("%s: estimate %s after a %s ship of %d calls: %s, want %s", tc.name, tc.est, tc.ship, tc.calls, got, tc.want)
		}
	}
}

// #2113: one stalled pin (a slow fsync) used to count at the budget's full
// weight and lift a healthy estimate by about 600 ms, past the line where
// 64 KVM moves give up at once (595 ms with 63 ahead). On the test box a
// burst then left 658 ms after holds of about 247 ms, and 6 of the next 64
// moves gave up on a healthy witness. Now a hold above twice the estimate
// counts in full only when one of the two pins before it stalled
// (moveAuditPinStallHold or more), so that two of the last three did.
func TestMoveAuditPinOneSlowPinCannotTripABurst(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	budget := moveAuditPinBudget
	kvm := func(est time.Duration) bool { return moveAuditPinQueueTooLong(63, est, moveAuditPinLockWait) }
	gvisor := func(est time.Duration) bool { return moveAuditPinQueueTooLong(7, est, moveAuditCheckpointPinLockWait) }
	for _, tc := range []struct {
		name   string
		holds  []time.Duration
		giveUp func(time.Duration) bool
		want   bool
	}{
		{"64 KVM moves after 60 ms holds and one stalled pin", append(repeatHolds(10, ms(60)), budget), kvm, false},
		{"64 KVM moves after 300 ms holds (the healthy bound) and one stalled pin", append(repeatHolds(10, ms(300)), budget), kvm, false},
		{"64 KVM moves after the box run's 200 ms holds and one 2 s hold", append(repeatHolds(60, ms(200)), 2*time.Second), kvm, false},
		// #2113's box hold twice in a row. 2 s is under the budget, so this
		// row holds moveAuditPinStallHold down from above: each hold is a
		// stall, and the second counts in full (687.5 ms). With the line at
		// the budget, neither would be a stall; both would be cut (312.5 ms).
		{"64 KVM moves after the box run's 200 ms holds and two 2 s holds in a row", append(repeatHolds(60, ms(200)), 2*time.Second, 2*time.Second), kvm, true},
		{"8 gVisor moves after 400 ms holds and one stalled pin", append(repeatHolds(10, ms(400)), budget), gvisor, false},
		{"64 KVM moves after two stalled pins in a row", append(repeatHolds(10, ms(60)), budget, budget), kvm, true},
		{"64 KVM moves after a stalled pin every other pin", append(repeatHolds(10, ms(60)), repeatHolds(3, budget, ms(60))...), kvm, true},
		// Two of every three fast: each stalled pin is cut, so moves do not
		// give up at once. A late one waits out its 30 s lock wait at most
		// (errMoveAuditPinBusy), as it would with no estimate at all.
		{"64 KVM moves after a stalled pin every third pin", append(repeatHolds(10, ms(60)), repeatHolds(10, budget, ms(60), ms(60))...), kvm, false},
		// A long hold under moveAuditPinStallHold, as a healthy witness's
		// tail gives, is cut and is no stall, so the stall after it is cut
		// too. Marked as a stall, it would let that one count in full (812 ms).
		{"64 KVM moves after 200 ms holds, one 900 ms hold, then a stalled pin", append(repeatHolds(10, ms(200)), ms(900), budget), kvm, false},
		// A witness that turns slow, under moveAuditPinStallHold on each pin:
		// every hold is cut, yet the estimate rises a quarter per pin and
		// crosses the line on the sixth.
		{"64 KVM moves after 200 ms holds, then six of 800 ms", append(repeatHolds(10, ms(200)), repeatHolds(6, ms(800))...), kvm, true},
		// No estimate yet, after a restart or a latch clear.
		{"64 KVM moves after one stalled first pin", []time.Duration{budget}, kvm, false},
		{"64 KVM moves after a stalled first pin, then a 200 ms one", []time.Duration{budget, ms(200)}, kvm, false},
		{"64 KVM moves after two stalled first pins", []time.Duration{budget, budget}, kvm, true},
	} {
		est, _ := foldPinHolds(0, 0, tc.holds...)
		if got := tc.giveUp(est); got != tc.want {
			t.Errorf("%s: estimate %s, give up %v, want %v", tc.name, est.Round(time.Millisecond), got, tc.want)
		}
	}
}

// Normal tail latency on a healthy witness must not turn the full count
// back on: if a long healthy hold counted as a stall, a real stall within
// the next two pins would count in full and trip the burst again (#2115
// review: 5-26% of stalls with lognormal holds of shape 0.35-0.7). Holds
// here are lognormal around a median, from a fixed seed: 200 warm pins,
// then one stall. While a witness's 99th-percentile hold stays under
// moveAuditPinStallHold, at most 1% of stalls trip the next burst. The
// last row's 99th percentile is about 1.27 s, so 1% of its pins count as
// stalls and the rate rises to about 3%; it stays far under the 26% that
// marking every long hold gave.
func TestMoveAuditPinJitterDoesNotArmTheFullCount(t *testing.T) {
	const trials, warm = 2000, 200
	rng := rand.New(rand.NewPCG(2115, 1))
	kvm := func(est time.Duration) bool { return moveAuditPinQueueTooLong(63, est, moveAuditPinLockWait) }
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	for _, tc := range []struct {
		median     time.Duration
		sigma      float64
		maxTripped int
	}{
		{ms(60), 0.35, trials / 100}, {ms(60), 0.5, trials / 100}, {ms(60), 0.7, trials / 100},
		{ms(150), 0.35, trials / 100}, {ms(150), 0.5, trials / 100}, {ms(150), 0.7, trials / 100},
		{ms(250), 0.35, trials / 100}, {ms(250), 0.5, trials / 100},
		{ms(250), 0.7, trials / 20},
	} {
		var tripped, jitterTripped int
		for range trials {
			var est time.Duration
			var recent uint32
			for range warm {
				est, recent = foldPinHolds(est, recent, time.Duration(float64(tc.median)*math.Exp(tc.sigma*rng.NormFloat64())))
			}
			if kvm(est) {
				jitterTripped++
			}
			if est, _ = foldPinHolds(est, recent, moveAuditPinBudget); kvm(est) {
				tripped++
			}
		}
		t.Logf("median %s, shape %.2f: one stall trips 64 KVM moves in %d of %d; jitter alone in %d", tc.median, tc.sigma, tripped, trials, jitterTripped)
		if tripped > tc.maxTripped || jitterTripped > trials/100 {
			t.Errorf("median %s, shape %.2f: one stall tripped 64 KVM moves in %d of %d (want at most %d), jitter alone in %d",
				tc.median, tc.sigma, tripped, trials, tc.maxTripped, jitterTripped)
		}
	}
}

// The stall bits follow the estimate on every path that writes it: a pin
// letting go of the lock, a regular ship that lowers it, and a latch clear.
func TestMoveAuditPinStallBitsFollowTheEstimate(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	t.Run("a first pin that stalled", func(t *testing.T) {
		svc := &Service{}
		svc.auditWitnessShipMu.Lock()
		svc.releasePinLock(wallPinClock{}, time.Now().Add(-moveAuditPinBudget))
		if est, recent := svc.moveAuditPinHold.Load(), svc.moveAuditPinStallRecent.Load(); est != 0 || recent != 0b01 {
			t.Fatalf("a stalled first pin: estimate %d, stall bits %02b; want 0, 01", est, recent)
		}
		svc.auditWitnessShipMu.Lock()
		svc.releasePinLock(wallPinClock{}, time.Now().Add(-ms(50)))
		if est, recent := time.Duration(svc.moveAuditPinHold.Load()), svc.moveAuditPinStallRecent.Load(); est < ms(50) || est >= moveAuditPinStallHold || recent != 0b10 {
			t.Fatalf("a 50 ms pin after it: estimate %s, stall bits %02b; want its own hold, 10", est, recent)
		}
	})
	t.Run("pins letting go of the lock", func(t *testing.T) {
		svc := &Service{}
		svc.moveAuditPinHold.Store(int64(ms(60)))
		svc.auditWitnessShipMu.Lock()
		svc.releasePinLock(wallPinClock{}, time.Now().Add(-moveAuditPinBudget))
		if est, recent := time.Duration(svc.moveAuditPinHold.Load()), svc.moveAuditPinStallRecent.Load(); est != ms(75) || recent != 0b01 {
			t.Fatalf("one stalled pin: estimate %s, stall bits %02b; want 75ms, 01", est, recent)
		}
		svc.auditWitnessShipMu.Lock()
		svc.releasePinLock(wallPinClock{}, time.Now().Add(-moveAuditPinBudget))
		est, recent := time.Duration(svc.moveAuditPinHold.Load()), svc.moveAuditPinStallRecent.Load()
		if recent != 0b11 || !moveAuditPinQueueTooLong(63, est, moveAuditPinLockWait) {
			t.Fatalf("two stalled pins: estimate %s, stall bits %02b; want 64 KVM moves to give up, 11", est, recent)
		}
	})
	for _, tc := range []struct {
		name       string
		per        time.Duration
		est        time.Duration
		wantLower  bool
		wantRecent uint32
	}{
		{"a fast regular ship lowers it and forgets the stalled pins", ms(20), 2 * time.Second, true, 0},
		{"a slow regular ship lowers nothing and keeps them", ms(300), ms(60), false, 0b11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{}
			withAuditLog(t, svc, false, nil)
			svc.SetWitness(&slowWitness{per: tc.per})
			svc.witnessBootPending.Store(false)
			emitAudit(t, svc, auditRec("rec", "sb", "inc", KindGuestAttestation))
			svc.moveAuditPinHold.Store(int64(tc.est))
			svc.moveAuditPinStallRecent.Store(0b11)
			if err := svc.shipSecretAuditHead(context.Background()); err != nil || svc.witnessShipFailing.Load() {
				t.Fatalf("the regular ship: %v (latch %v)", err, svc.witnessShipFailing.Load())
			}
			est, recent := time.Duration(svc.moveAuditPinHold.Load()), svc.moveAuditPinStallRecent.Load()
			if (est < tc.est) != tc.wantLower || recent != tc.wantRecent {
				t.Fatalf("estimate %s (from %s), stall bits %02b; want lowered %v, bits %02b", est, tc.est, recent, tc.wantLower, tc.wantRecent)
			}
		})
	}
	t.Run("a latch clear", func(t *testing.T) {
		svc := &Service{}
		svc.witnessShipFailing.Store(true)
		svc.moveAuditPinHold.Store(int64(moveAuditPinBudget))
		svc.moveAuditPinStallRecent.Store(0b11)
		svc.markWitnessShip(true)
		if est, recent := svc.moveAuditPinHold.Load(), svc.moveAuditPinStallRecent.Load(); est != 0 || recent != 0 {
			t.Fatalf("after the latch cleared: estimate %d, stall bits %02b; want 0, 0", est, recent)
		}
	})
}

// stuckReadWitness never answers a read, and refuses every write at once.
type stuckReadWitness struct {
	hangingWitness
	writes error
}

func (w *stuckReadWitness) WitnessHeads(_ context.Context, heads []controlplane.AuditHead) (controlplane.WitnessReceipt, error) {
	if w.writes != nil {
		return controlplane.WitnessReceipt{}, w.writes
	}
	return controlplane.WitnessReceipt{ReceiptID: "v1", RecordedAt: time.Now().UTC()}, nil
}

// aerolvm_secret_audit_witness_failures_total counts failed sends, as the
// docs and the runbook say. A regular ship whose read times out trips the
// latch at once and logs it, so waiting pins skip; but a read is not a send.
// When its write then lands, nothing counts and the latch clears; when the
// write fails too, that counts once.
func TestWitnessFailuresCountFailedSendsOnly(t *testing.T) {
	old := secretAuditWitnessReadTimeout
	secretAuditWitnessReadTimeout = 200 * time.Millisecond
	t.Cleanup(func() { secretAuditWitnessReadTimeout = old })
	for _, tc := range []struct {
		name     string
		writes   error
		failures int64
	}{
		{"the write fails too", errors.New("witness refuses the write"), 1},
		{"the write lands", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{}
			withAuditLog(t, svc, false, nil)
			var logs bytes.Buffer
			svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
			svc.SetWitness(&stuckReadWitness{writes: tc.writes})
			svc.witnessBootPending.Store(false)
			emitAudit(t, svc, auditRec("rec", "sb", "inc", KindGuestAttestation))
			tripped := svc.witnessTrippedChan()
			before := secretAuditWitnessFailures.Value()
			err := svc.shipSecretAuditHead(context.Background())
			failing := tc.writes != nil
			if (err != nil) != failing || svc.witnessShipFailing.Load() != failing {
				t.Fatalf("ship err=%v latch %v", err, svc.witnessShipFailing.Load())
			}
			select {
			case <-tripped:
			default:
				t.Fatal("the read timed out, but the latch did not trip for the pins waiting")
			}
			if !strings.Contains(logs.String(), "did not answer a read") {
				t.Fatalf("no log line for the read that timed out:\n%s", logs.String())
			}
			if n := secretAuditWitnessFailures.Value() - before; n != tc.failures {
				t.Fatalf("counted %d witness failures, want %d (failed sends only)", n, tc.failures)
			}
		})
	}
}
