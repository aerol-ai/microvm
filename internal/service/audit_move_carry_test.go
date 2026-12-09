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
}

func (w *recordingWitness) WitnessHeads(_ context.Context, heads []controlplane.AuditHead) (controlplane.WitnessReceipt, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.shipErr != nil {
		return controlplane.WitnessReceipt{}, w.shipErr
	}
	w.shipped = append(w.shipped, heads...)
	return controlplane.WitnessReceipt{ReceiptID: fmt.Sprintf("v%d", len(w.shipped)), RecordedAt: time.Now().UTC()}, nil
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

func (p witnessesPins) Pinned(_ context.Context, node, head string, _ time.Time) (time.Time, bool, error) {
	w, ok := p[node]
	if !ok {
		return time.Time{}, false, nil
	}
	return time.Now(), slices.Contains(w.heads(), head), nil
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

			if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", ""); got != MoveReleased {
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
			if err != nil || len(from) != 1 || from[0] != (cluster.AuditCarriedSource{NodeID: "worker-a", Complete: true}) {
				t.Fatalf("carried from = %+v, %v", from, err)
			}

			rep := verifyAuditCopy(t, "worker-b", dstSink, witnessesPins{"worker-a": w})
			if rep.Result != auditlog.ResultPass || len(rep.Imports) != 1 || !rep.Imports[0].Pinned || rep.Imports[0].Records != 3 {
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
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", ""); got != MoveReleased {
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
	if err != nil || h.Gaps != 1 || h.Complete() {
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
			if got := src.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "", ""); got != MoveReleased {
				t.Fatalf("release = %q", got)
			}
			if err := dst.ImportMove(ctx, "sb-vm", "worker-a", nil); err != nil {
				t.Fatalf("import: %v", err)
			}
			handoffs := ofKind(readAuditChain(t, srcSink), auditlog.KindAuditHandoff)
			raw, _ := os.ReadFile(dstSink.path)
			if on != (len(handoffs) == 1) || on != bytes.Contains(raw, []byte(`"event_id":"open-1"`)) {
				t.Fatalf("setting %v: %d handoffs, target holds the record: %v", on, len(handoffs), bytes.Contains(raw, []byte("open-1")))
			}
		})
	}
}

// The handoff's hash is the head the witness locks, holding the ship lock
// across the write and the ship: with records arriving all the time, each
// pinned ship names its own handoff, the heads go out in chain order, and
// the regular ship after it sees no foreign head.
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
		linked, ok, shipErr, err := svc.appendPinnedSecretAuditRecord(ctx, ev)
		if err != nil || !ok || shipErr != nil {
			t.Fatalf("pin %d: ok=%v ship=%v err=%v", i, ok, shipErr, err)
		}
		heads := w.heads()
		if heads[len(heads)-1] != linked.EventHash {
			t.Fatalf("pin %d shipped %s, not its handoff %s", i, heads[len(heads)-1], linked.EventHash)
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
		linked, ok, shipErr, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec("h", "sb", "inc", auditlog.KindAuditHandoff))
		if err != nil || ok || shipErr != nil || linked.EventHash == "" {
			t.Fatalf("ok=%v ship=%v err=%v", ok, shipErr, err)
		}
	})
	t.Run("boot gate pending", func(t *testing.T) {
		svc := &Service{}
		withAuditLog(t, svc, false, nil)
		svc.SetWitness(&recordingWitness{})
		_, ok, shipErr, err := svc.appendPinnedSecretAuditRecord(ctx, auditRec("h", "sb", "inc", auditlog.KindAuditHandoff))
		if err != nil || ok || !errors.Is(shipErr, errSecretAuditWitnessBootPending) {
			t.Fatalf("ok=%v ship=%v err=%v", ok, shipErr, err)
		}
	})
	t.Run("no audit log", func(t *testing.T) {
		if _, _, _, err := (&Service{}).appendPinnedSecretAuditRecord(ctx, SecretAuditEvent{}); err == nil {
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
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", ""); got != MoveReleased {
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
			if err := dst.importMoveAudit("sb-kms", "inc-1", "team:payments", "worker-a", tc.audit); err == nil || !strings.Contains(err.Error(), tc.want) {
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
			if err := dst.importMoveAudit("sb-kms", "inc-1", "team:payments", "worker-a", a); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// Nothing at all: a bundle from a sandbox that carries nothing.
	if err := dst.importMoveAudit("sb-kms", "inc-1", "team:payments", "worker-a", moveAudit{}); err != nil {
		t.Fatalf("an empty section: %v", err)
	}
	if err := dst.importMoveAudit("sb-kms", "inc-1", "team:payments", "worker-a", good); err != nil {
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
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", ""); got != MoveReleased {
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
	if err := bare.importMoveAudit("sb-kms", "inc-1", "team:payments", "worker-a", good); err == nil || !strings.Contains(err.Error(), "no audit log") {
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
	if err := dst.importMoveAudit("sb-kms", "inc-1", "team:payments", "worker-a", a); err != nil {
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
		if err := dst.importMoveAudit("sb-kms", "inc-1", "team:payments", "worker-a", a); err != nil {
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
	if got := a.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", ""); got != MoveReleased {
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
	if got := b.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-c", "inc-1", ""); got != MoveReleased {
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
	if rep.Result != auditlog.ResultPass || len(rep.Imports) != 2 || !rep.Imports[0].Pinned || !rep.Imports[1].Pinned ||
		rep.Imports[0].Source != "worker-b" || rep.Imports[1].Source != "worker-a" {
		t.Fatalf("verify = %s %+v %q", rep.Result, rep.Imports, rep.Problems)
	}
}

// fakeCarriedFetcher is a peer that answers pages and carried lists.
type fakeCarriedFetcher struct {
	fakeAuditFetcher
	carried map[string][]cluster.AuditCarriedSource
	err     error
}

func (f *fakeCarriedFetcher) FetchSandboxAuditCarriedFromPeer(_ context.Context, nodeID, _, _ string) ([]cluster.AuditCarriedSource, error) {
	return f.carried[nodeID], f.err
}

// The rule reads the holder's answer over the network too, and a peer that
// cannot say, or a carry that left records behind, keeps the node removed.
func TestRemovedRuleAsksTheHolder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		carried     []cluster.AuditCarriedSource
		err         error
		kind        string
		wantRemoved []string
	}{
		{name: "the holder carried it in full", carried: []cluster.AuditCarriedSource{{NodeID: "node-old", Complete: true}}, kind: KindGuestAttestation},
		{name: "a read of every kind", carried: []cluster.AuditCarriedSource{{NodeID: "node-old", Complete: true}}, wantRemoved: []string{"node-old"}},
		{name: "an egress read", carried: []cluster.AuditCarriedSource{{NodeID: "node-old", Complete: true}}, kind: secretAuditKindEgress, wantRemoved: []string{"node-old"}},
		{name: "the carry left records behind", carried: []cluster.AuditCarriedSource{{NodeID: "node-old"}}, kind: KindGuestAttestation, wantRemoved: []string{"node-old"}},
		{name: "the peer cannot say", err: errors.New("old peer"), kind: KindGuestAttestation, wantRemoved: []string{"node-old"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{
				cluster: &deniedMembersCluster{
					stubMembersCluster: &stubMembersCluster{
						Noop:      cluster.NewNoop("node-self", "http://self", ""),
						members:   []cluster.Member{{NodeID: "node-self", Alive: true}, {NodeID: "node-new", InternalURL: "https://new", Alive: true}},
						placement: cluster.Placement{SandboxID: "sb-moved", OwnerNodeID: "node-new", AuditNodeIDs: []string{"node-old", "node-new"}},
					},
					denied: map[string]bool{"node-old": true},
				},
				testAuditFetcher: &fakeCarriedFetcher{
					fakeAuditFetcher: fakeAuditFetcher{pages: map[string]cluster.AuditPeerPage{"node-new": {}}},
					carried:          map[string][]cluster.AuditCarriedSource{"node-new": tc.carried},
					err:              tc.err,
				},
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
	want := []string{KindGuestAttestation, KindIdentityTokenIssued, secretAuditKindSecretOpen, auditKindFailoverRefused, KindDecommissionNotice,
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
			// hands over the other lifetime'"'"'s lists.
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
			// The last record, same length: the file'"'"'s first line, which names
			// its generation, and the index'"'"'s offsets stay as they were.
			at := bytes.LastIndex(raw, []byte(`"reason":"ok"`))
			tampered := append(append(append([]byte(nil), raw[:at]...), []byte(`"reason":"no"`)...), raw[at+len(`"reason":"ok"`):]...)
			if err := os.WriteFile(sink.path, tampered, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := svc.collectCarriedAudit(ctx, "sb-1", "inc-1"); err == nil || !strings.Contains(err.Error(), "integrity") {
				t.Fatalf("a tampered record = %v", err)
			}
			// The move'"'"'s export stops on it too, rather than carry it.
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
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1", ""); got != MoveReleased {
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
