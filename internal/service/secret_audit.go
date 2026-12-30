package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

const (
	secretAuditResultSuccess = "success"
	secretAuditResultFailure = "failure"
	secretAuditResultGap     = "gap"

	secretAuditReasonOK              = "ok"
	secretAuditReasonNotFound        = "not_found"
	secretAuditReasonRecipientDenied = "recipient_denied"
	secretAuditReasonVersionMismatch = "version_mismatch"
	secretAuditReasonDecryptFailed   = "decrypt_failed"
	secretAuditReasonError           = "error"
	secretAuditReasonOverflow        = auditlog.LossOverflow
	// secretAuditReasonSpillWriteFailed is a WASM worker's loss when its
	// spill file could not be written (auditlog.LossSpillWriteFailed).
	secretAuditReasonSpillWriteFailed = auditlog.LossSpillWriteFailed
	// secretAuditReasonWorkerStopped is a WASM worker's loss of records
	// it could not hand to its last write as it stopped
	// (auditlog.LossWorkerStopped, #2315).
	secretAuditReasonWorkerStopped = auditlog.LossWorkerStopped
	// secretAuditReasonWorkerKilledWriting is the node's mark of a WASM
	// worker it killed in its last write (auditlog.LossWorkerKilledWriting,
	// NoteWasmWorkerGap, #2057). Never a worker's own: spillLossReason
	// reads it from a spill file as overflow.
	secretAuditReasonWorkerKilledWriting = auditlog.LossWorkerKilledWriting
	// secretAuditReasonRateLimited marks the coalesced egress record that
	// stands for Dropped connections the sandbox's evidence budget refused
	// (see secret_audit_quota.go).
	secretAuditReasonRateLimited = "rate_limited"
	// secretAuditReasonTornTail marks a gap the sink chained at boot after
	// cutting an unterminated, unparseable tail that a crash left mid-append.
	secretAuditReasonTornTail = "torn_tail"
	// secretAuditReasonBindingNotChecked is the reason on an
	// egress_unverified record (unverifiedEgressMarkers).
	secretAuditReasonBindingNotChecked = "binding_not_checked"
	// secretAuditReasonSpillUnauthenticated marks the gap the drain chains for
	// a worker's spilled egress record whose capability no key this
	// sandboxd holds verifies, or that has ended (#2059): after a hard cut
	// of the ingest key, every record an old worker spilled. Not "overflow",
	// which says the node dropped records under load.
	secretAuditReasonSpillUnauthenticated = "spill_unauthenticated"
	// secretAuditReasonSpillTooLarge marks the one gap the drain chains for
	// a worker spill segment over auditlog.WorkerSpillMaxBytes, in place of
	// its records, which it does not read (chainSpillTooLarge).
	secretAuditReasonSpillTooLarge = "spill_too_large"
	// secretAuditReasonSpillUnreadable marks the one gap the drain chains
	// for a worker spill segment it may not open, in place of its records
	// (dropUnreadableSpill).
	secretAuditReasonSpillUnreadable = "spill_unreadable"

	// secretAuditKindSecretOpen is an explicit stored kind. Missing Kind is not
	// reinterpreted. secretAuditKindEgress is host-mediated destination
	// attribution (wasm NetMediator / isolate proxy) — never claim guest-side
	// secret use from these records.
	secretAuditKindSecretOpen          = "secret_open"
	secretAuditKindEgress              = "egress"
	secretAuditKindGap                 = "gap"
	secretAuditKindRetentionCheckpoint = auditlog.KindRetentionCheckpoint
	// secretAuditKindRetentionRedacted is what retention leaves of an expired
	// record it cannot cut out of the chain: its two link hashes and nothing
	// that says who opened what. See redactSecretAuditEvent.
	secretAuditKindRetentionRedacted = auditlog.KindRetentionRedacted

	// secretAuditKindEgressUnverified follows egress records the spill
	// drain wrote: their capability verified, but no binding check ran
	// (unverifiedEgressMarkers). Existing fields only, so the chain format
	// and every older reader are unchanged.
	secretAuditKindEgressUnverified = "egress_unverified"

	defaultSecretAuditBuffer = 1024
	// enterpriseSecretAuditBuffer reduces spill likelihood under burst open
	// rates; Emit stays non-blocking and overflows to secrets.spill.jsonl.
	enterpriseSecretAuditBuffer = 8192
	// Bound the power-loss window for the local audit fallback. Enterprise
	// deployments must also configure an external durable/WORM witness.
	secretAuditSyncInterval = time.Second
	// secretAuditCrashBufferDays is what the local JSONL keeps when
	// SB_SECRET_AUDIT_RETENTION_DAYS=0: enough to survive a crash before the
	// export tailer catches up, and nothing that could be read as "forever".
	secretAuditCrashBufferDays = 1
	secretAuditFileName        = "secrets.jsonl"
	secretAuditSpillName       = auditlog.SpillFileName
	secretAuditSpillWorking    = "secrets.spill.jsonl.working"
	// secretAuditLockName is a stable sidecar flock target. Retention and
	// wasm workers lock this path *before* opening secrets.jsonl so a rename
	// during prune cannot leave writers appending to an unlinked inode.
	secretAuditLockName = auditlog.LockFileName
	// secretAuditTornName is the durable intent record for a boot-time tail
	// repair. Written before the truncate and removed after the gap marker is
	// chained, so a crash between the two cannot lose the record that evidence
	// was lost.
	secretAuditTornName = "secrets.torn"
	// secretAuditVerifiedName records how far the writer has verified and
	// fsynced the chain (offset, last record, head). In checkpoint boot mode
	// the next open verifies only what follows it, synchronously, and proves
	// the prefix again in the background.
	secretAuditVerifiedName = "secrets.verified"

	// Boot verification modes (SB_SECRET_AUDIT_BOOT_VERIFY).
	secretAuditBootVerifyFull       = "full"
	secretAuditBootVerifyCheckpoint = "checkpoint"
	// secretAuditMaxLineBytes bounds one JSONL record during chain scans; audit
	// lines are metadata-only, so anything larger is corruption, not evidence.
	// The value lives in pkg/auditlog so the offline verifier reads with the
	// same bound.
	secretAuditMaxLineBytes = auditlog.MaxLineBytes
)

var (
	auditEventsDroppedTotal  = expvar.NewInt("aerolvm_audit_events_dropped_total")
	auditSpillMalformedTotal = expvar.NewInt("aerolvm_audit_spill_malformed_total")
	// auditWorkerSpillBusyTotal counts worker spill folders the drain
	// skipped because their worker held the lock (claimSpillFrom).
	auditWorkerSpillBusyTotal = expvar.NewInt("aerolvm_audit_worker_spill_busy_total")
	// auditSpillUnauthenticatedTotal counts egress spill lines whose
	// capability was missing, forged, or expired. Each becomes a gap marker;
	// a non-zero rate on a healthy node is a worker writing under a name it
	// cannot prove.
	auditSpillUnauthenticatedTotal = expvar.NewInt("aerolvm_audit_spill_unauthenticated_total")
	auditTipWriteFailTotal         = expvar.NewInt("aerolvm_audit_tip_write_fail_total")
	secretAuditSinkHealthy         = expvar.NewInt("aerolvm_secret_audit_sink_healthy")
	// Worker spill segments over the cap, and their bytes: each is one
	// spill_too_large gap in the chain and a warning in the log. The size is
	// here and in the log, not in the record (as for a torn tail).
	auditSpillTooLargeTotal      = expvar.NewInt("aerolvm_audit_spill_too_large_total")
	auditSpillTooLargeBytesTotal = expvar.NewInt("aerolvm_audit_spill_too_large_bytes_total")
	// Worker spill segments the drain may not open, each one
	// spill_unreadable gap in the chain; and worker folders whose lock it
	// may not open, once each per sandboxd, whose records wait. Both are a
	// warning in the log too (dropUnreadableSpill, claimSpillFrom).
	auditSpillUnreadableTotal = expvar.NewInt("aerolvm_audit_spill_unreadable_total")
	// Boot-time torn-tail repairs. Each one is also a gap marker in the chain
	// and a log line; the counters exist so the alert fires without log access.
	auditTornTailRepairsTotal = expvar.NewInt("aerolvm_audit_torn_tail_repairs_total")
	auditTornTailBytesTotal   = expvar.NewInt("aerolvm_audit_torn_tail_bytes_total")
	// Retention: records dropped with the prefix, and records behind a newer
	// one that were reduced to hash-only stubs instead (out-of-order arrival
	// via the spill drain or worker ingest). Both are expired records leaving
	// the log; the split says how much of the file is stubs.
	auditRetentionDroppedTotal  = expvar.NewInt("aerolvm_audit_retention_dropped_total")
	auditRetentionRedactedTotal = expvar.NewInt("aerolvm_audit_retention_redacted_total")
)

// SecretAuditEvent is one audit record (secret-open by default, or host-mediated
// egress). Never carry plaintext, credentials, PII, or wrapped error strings
// (those may embed caller input). Destination must never include credentials.
type SecretAuditEvent = auditlog.Event

// SecretAuditSink receives secret-read events. Emit must be non-blocking.
// A nil sink is a no-op and must not panic.
type SecretAuditSink interface {
	Emit(SecretAuditEvent)
}

// DurableSecretAuditSink accepts an event only after its bytes have reached
// durable storage. Security-boundary ingest endpoints use this interface so a
// 202 response never means merely "queued in process memory".
type DurableSecretAuditSink interface {
	SecretAuditSink
	EmitDurable(SecretAuditEvent) error
}

// unavailableSecretAuditSink keeps a failed writer loud after non-strict boot:
// every event that could not be persisted is counted, and the health gauge
// remains zero. This avoids the previous permanent, silent noop fallback.
type unavailableSecretAuditSink struct{}

func (unavailableSecretAuditSink) Emit(SecretAuditEvent) {
	auditEventsDroppedTotal.Add(1)
}

type auditWriteReq struct {
	ev                    SecretAuditEvent
	durable               chan error  // when non-nil, report the fsynced event result
	sync                  chan error  // when non-nil, writer fsyncs after draining prior work
	pruneCutoff           time.Time   // when non-zero, rewrite file dropping older events
	pruneExportCursorPath string      // require cursor to cover the locked file generation/size
	pruneWitnessedHead    string      // require the locked chain tip to equal this witnessed head
	pruneAnchor           pruneAnchor // cut a stub only before the witness's retention anchor (#2666)
	pruneDone             chan error
	// batch, with batchDone, is one contiguous fsynced append of records as
	// given (EmitDurableBatch).
	batch     []SecretAuditEvent
	batchDone chan auditBatchResult
	// onceKey, set with durable, is a worker egress record's key
	// (egressSeenKey): when the writer already wrote a record with that
	// key, this one is a copy, answered as written and not written (#2290).
	onceKey string
	// onceSent is when the worker sent the post (zero: not known). Its key
	// is kept once written only if the worker may have given up on it
	// (egressPostMayBeSpilled).
	onceSent time.Time
}

// auditBatchResult is an EmitDurableBatch answer: the records as linked.
type auditBatchResult struct {
	events []SecretAuditEvent
	// prevEventID is the event id of the record right before the batch,
	// or "" when the writer does not know it.
	prevEventID string
	err         error
}

var errSecretAuditPruneGuardChanged = errors.New("secret audit advanced beyond the verified retention guard")

// fileAuditSink appends JSON Lines under {DataDir}/audit/secrets.jsonl via a
// single writer goroutine. Emit is always non-blocking: a full buffer either
// drops (open-source) or enqueues onto spillCh (enterprise) for the writer to
// durable-append — Emit never fsyncs. Gap markers are recorded only when
// evidence cannot be persisted (drop path or failed spill accept). The writer
// drains one spill segment before channel work so spilled events land ahead of
// later in-memory sends without allowing a continuously replenished spill file
// to starve durable requests indefinitely.
//
// sendMu guards the channels against Close so Emit/Sync/Prune never send on a
// closed channel (check-then-send race under -race / daemon shutdown). It is
// an RWMutex held on the read side by every sender, so senders never exclude
// one another: Sync, EmitDurable and Prune legitimately wait for a slot while
// the writer is busy (retention on a large file holds it for a long time), and
// that wait must not stall Emit — a StartSandbox secret open would otherwise
// sit behind a blocked witness ship or worker ingest for the whole prune.
// Close takes the write side, which waits for in-flight sends and then closes.
type fileAuditSink struct {
	ch         chan auditWriteReq
	spillCh    chan SecretAuditEvent // enterprise overflow; drained by writer
	pendingGap atomic.Int64          // coalesced drop count awaiting a gap marker write
	closed     atomic.Bool
	// spillEnabled (enterprise): buffer-full Emit enqueues to spillCh instead
	// of dropping. Gap only if spillCh cannot accept quickly.
	spillEnabled bool
	// sendMu: read side for senders, write side for Close (see the type
	// comment). Spill file I/O runs on the writer goroutine so Emit never
	// holds it across disk waits either.
	sendMu           sync.RWMutex
	spillMu          sync.Mutex
	gapMu            sync.Mutex
	done             chan struct{}
	path             string
	lockPath         string
	gapPath          string
	tipPath          string
	spillPath        string
	spillWorkingPath string
	// workerSpillPath is the WASM workers' spill
	// (auditlog.WorkerSpillDirName), drained after the daemon's own.
	workerSpillPath string
	// workerStuck names the retired folders the drain could not remove,
	// warned about and counted once each (removeRetiredSpill).
	workerStuck map[string]struct{}
	// workerLockShut names the worker folders whose lock the drain may not
	// open, and workerFolderShut the ones it may not search, each warned
	// about and counted once (claimSpillFrom).
	workerLockShut   map[string]struct{}
	workerFolderShut map[string]struct{}
	// workerScanEvery bounds how often the drain lists the per-worker spill
	// folders (0: every drain); workerScanAt is the last listing and
	// workerPending the folders it found a segment in, not yet claimed.
	// Only drainSpill touches them, under spillMu.
	workerScanEvery time.Duration
	workerScanAt    time.Time
	workerPending   []string
	tornPath        string
	verifiedPath    string
	witnessTipPath  string // optional; prune reads WitnessedThrough from here
	file            *os.File
	// bootVerify is the boot mode; bootScan is what open verified (with the
	// witness tip probed) so boot-time witness validation needs no second
	// pass; bootTrusted is how many prefix bytes open accepted from the
	// verified checkpoint instead of re-reading (0 = the whole file was read).
	bootVerify  string
	bootScan    secretAuditChainScan
	bootTrusted int64
	// bootRepair is set when this open truncated a torn tail and chained the
	// corresponding gap marker; the Service logs it once at sink init.
	bootRepair *secretAuditTornTailRepair
	chainMu    sync.Mutex
	chainHead  string
	chainEvent string
	// lastLineOffset is where the record carrying chainHead starts; the
	// verified checkpoint pins it so boot can re-read that one record.
	lastLineOffset int64
	writePoison    error // append outcome became ambiguous; refuse later writes
	// writeHook, when set (tests), runs before each file write and may block.
	writeHook func()
	// fsyncLog is the audit log's fsync (syncLog): nil is (*os.File).Sync.
	// A test plants a slow disk here. Set before the writer starts.
	fsyncLog func(*os.File) error
	// afterPrune, when set (Service), ships a new witness tip after prune
	// inserts a retention_checkpoint (retained event bytes are unchanged).
	afterPrune func()
	// afterAppend, when set (Service), receives every appended batch with
	// its file offsets, after the flock is released, on the writer goroutine.
	// The per-sandbox read index is built from it.
	afterAppend func([]secretAuditIndexedLine)
	// onPruneShift, when set (Service), runs inside the retention flock right
	// after the rewritten file is in place, so the read index can re-base
	// before anyone can open the new file.
	onPruneShift func(secretAuditPruneShift)
	// egressQuota is the per-sandbox egress evidence budget, applied on the
	// writer goroutine at every funnel a record can take. nil = unbounded.
	egressQuota *egressAuditQuota
	// egressSeen is the keys of the worker egress records written lately,
	// so a copy that comes later is not written again (#2290). nil keeps
	// nothing: every copy is written.
	egressSeen *egressSeen
	// apiFlood merges and budgets kind "api" records (api_audit_flood.go),
	// on the writer goroutine next to egressQuota. nil = no flood control.
	apiFlood *apiFloodControl
	// spillVerify / spillActor / spillOwnerRef authenticate and stamp
	// worker-written spill lines on drain; see fileAuditSinkOptions.
	spillVerify   func(capability string, now time.Time) (sandboxID, incarnationID string, err error)
	spillActor    func() string
	spillOwnerRef func(sandboxID string) string
	// spillCap sizes the workers' folders and cuts them to the node's
	// total cap (secret_audit_spill_cap.go); nil when there is no cap.
	spillCap *spillCap
}

// fileAuditSinkOptions configures newFileAuditSinkFrom. Zero values keep the
// built-in defaults; EgressRate 0 leaves egress evidence unbudgeted.
type fileAuditSinkOptions struct {
	buffer       int
	spillEnabled bool
	bootVerify   string
	// EgressRate / EgressBurst are the per-sandbox egress token bucket
	// (records per second, burst). EgressMarkerDelay is how long a refused
	// count accumulates before its coalesced record is written.
	egressRate        float64
	egressBurst       int
	egressMarkerDelay time.Duration
	// apiFlood is the api record flood control; nil leaves api records
	// unmerged and unbudgeted.
	apiFlood *apiFloodControl
	// spillVerify authenticates an egress spill line the same way the HTTP
	// ingest authenticates a POST: it returns the sandbox and incarnation the
	// line's capability is bound to, or an error. The drain never trusts the
	// sandbox_id / incarnation_id / actor / owner_ref written on the line —
	// workers share the audit directory, so a compromised worker could spill
	// evidence under another tenant's name. nil fails closed: every egress
	// spill line drains as a gap.
	spillVerify func(capability string, now time.Time) (sandboxID, incarnationID string, err error)
	// spillActor / spillOwnerRef stamp the server-controlled identity fields
	// on an authenticated line, mirroring auditIngestServer.handleEgress.
	spillActor    func() string
	spillOwnerRef func(sandboxID string) string
	// wasmSpillMax caps all WASM worker spill folders together
	// (SB_AUDIT_WASM_SPILL_MAX_BYTES); 0 sizes and cuts nothing.
	wasmSpillMax int64
	// wasmSpillEvery is the time between size passes; 0 is
	// workerSpillCapEvery. Tests shorten it.
	wasmSpillEvery time.Duration
	// fsyncLog is the log's fsync; nil is (*os.File).Sync. Tests plant a
	// slow disk.
	fsyncLog func(*os.File) error
}

func newFileAuditSink(auditDir string, buffer int) (*fileAuditSink, error) {
	return newFileAuditSinkOpts(auditDir, buffer, false)
}

func newFileAuditSinkOpts(auditDir string, buffer int, spillEnabled bool) (*fileAuditSink, error) {
	return newFileAuditSinkWith(auditDir, buffer, spillEnabled, secretAuditBootVerifyFull)
}

// newFileAuditSinkWith opens the sink with an explicit boot verification
// mode: "full" re-verifies every record before the writer opens; "checkpoint"
// verifies from the last fsynced checkpoint and leaves the prefix to the
// Service's background pass.
func newFileAuditSinkWith(auditDir string, buffer int, spillEnabled bool, bootVerify string) (*fileAuditSink, error) {
	return newFileAuditSinkFrom(auditDir, fileAuditSinkOptions{buffer: buffer, spillEnabled: spillEnabled, bootVerify: bootVerify})
}

func newFileAuditSinkFrom(auditDir string, opts fileAuditSinkOptions) (*fileAuditSink, error) {
	buffer, spillEnabled, bootVerify := opts.buffer, opts.spillEnabled, opts.bootVerify
	if buffer <= 0 {
		buffer = defaultSecretAuditBuffer
	}
	if bootVerify != secretAuditBootVerifyCheckpoint {
		bootVerify = secretAuditBootVerifyFull
	}
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		return nil, fmt.Errorf("secret audit mkdir: %w", err)
	}
	s := &fileAuditSink{
		ch:               make(chan auditWriteReq, buffer),
		spillCh:          make(chan SecretAuditEvent, buffer),
		done:             make(chan struct{}),
		path:             filepath.Join(auditDir, secretAuditFileName),
		lockPath:         filepath.Join(auditDir, auditlog.LockFileName),
		gapPath:          filepath.Join(auditDir, "secrets.gap"),
		tipPath:          filepath.Join(auditDir, "secrets.tip"),
		spillPath:        filepath.Join(auditDir, auditlog.SpillFileName),
		spillWorkingPath: filepath.Join(auditDir, secretAuditSpillWorking),
		workerSpillPath:  filepath.Join(auditDir, auditlog.WorkerSpillDirName, auditlog.SpillFileName),
		workerScanEvery:  workerSpillScanEvery,
		tornPath:         filepath.Join(auditDir, secretAuditTornName),
		verifiedPath:     filepath.Join(auditDir, secretAuditVerifiedName),
		witnessTipPath:   filepath.Join(auditDir, secretAuditWitnessTipFile),
		spillEnabled:     spillEnabled,
		bootVerify:       bootVerify,
		egressQuota:      newEgressAuditQuota(opts.egressRate, opts.egressBurst, opts.egressMarkerDelay),
		egressSeen:       newEgressSeen(egressSeenMax, egressSeenShare, egressSeenTTL),
		apiFlood:         opts.apiFlood,
		spillVerify:      opts.spillVerify,
		spillActor:       opts.spillActor,
		spillOwnerRef:    opts.spillOwnerRef,
		fsyncLog:         opts.fsyncLog,
	}
	// Probe the sidecar lock read-write once: withAuditFileLock opens it
	// read-only (a directory or unwritable path would pass), and a lock the
	// daemon cannot own must fail here, not on the first append.
	lockProbe, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("secret audit lock open: %w", err)
	}
	_ = lockProbe.Close()
	// Hold the stable sidecar lock across verify, repair, and open so retention
	// rename cannot race a concurrent open+append onto an unlinked inode, and so
	// no reader can snapshot a tail this open is about to cut.
	if err := s.withAuditFileLock(s.openLocked); err != nil {
		return nil, err
	}
	// The writer reads spillCap on every turn of its loop: it is set
	// before the writer starts and never again.
	s.spillCap = newSpillCap(s.workerSpillPath, opts.wasmSpillMax, opts.wasmSpillEvery)
	go s.loop()
	s.startSpillCap()
	return s, nil
}

// openLocked verifies the chain, repairs what a crash mid-append can leave,
// opens the append handle, and chains the repair marker before any new event.
//
// Appends are one write per batch and fsynced on a ticker, so an unclean
// shutdown can leave a strict byte-prefix of the last batch on disk. Refusing
// to open on that tail would turn every OOM-kill or power loss into a node
// that cannot boot under strict mode, while the tail itself proves nothing was
// tampered with: every complete line before it still verifies. Cut it, keep
// the verified prefix as the chain head, and record the loss in-stream.
//
// Anything else — malformed JSON that *was* fully written, or a valid record
// whose hash does not link — is corruption or tampering and still fails closed.
func (s *fileAuditSink) openLocked() error {
	// Probe for the last witnessed head in the same pass so boot-time witness
	// validation does not read the file a second time.
	var probe []string
	if tip, err := readWitnessTip(s.witnessTipPath); err == nil && strings.TrimSpace(tip.HeadHex) != "" {
		probe = []string{strings.TrimSpace(tip.HeadHex)}
	}
	scan, trusted, err := s.bootScanLocked(probe)
	if err != nil {
		return fmt.Errorf("verify secret audit chain: %w", err)
	}
	s.bootScan = scan
	s.bootTrusted = trusted
	pendingRepair := loadTornTailRepair(s.tornPath)
	if scan.tornBytes > 0 {
		rec := secretAuditTornTailRepair{Offset: scan.validEnd, Bytes: scan.tornBytes, Dropped: 1}
		switch {
		case pendingRepair == nil:
		case pendingRepair.Offset == scan.validEnd:
			// The same tear: an earlier open recorded it but did not finish
			// (the truncate failed, or it crashed while writing the marker).
			// Keep the first accounting so one loss is never reported twice.
			rec.Dropped = pendingRepair.Dropped
			rec.Bytes = max(rec.Bytes, pendingRepair.Bytes)
		default:
			// A marker was still owed at another offset and a new tear
			// appeared after it: both losses are real.
			rec.Bytes += pendingRepair.Bytes
			rec.Dropped += pendingRepair.Dropped
		}
		// Durable intent before the destructive write: if the marker append
		// below fails, the next open still owes the stream this gap.
		if err := persistTornTailRepair(s.tornPath, rec); err != nil {
			return fmt.Errorf("record secret audit torn-tail repair: %w", err)
		}
		pendingRepair = &rec
	}
	if scan.tornBytes > 0 || scan.missingNewline {
		if err := repairSecretAuditTail(s.path, scan); err != nil {
			return fmt.Errorf("repair secret audit tail: %w", err)
		}
	}
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("secret audit open: %w", err)
	}
	s.file = f
	// Never continue from the sidecar tip: it can lag or lead the file after a
	// crash, and either forks the chain. The verified scan is authoritative.
	s.chainHead = scan.head
	s.chainEvent = scan.eventID
	s.lastLineOffset = scan.lastLineStart
	if pending := loadGapCount(s.gapPath); pending > 0 {
		s.pendingGap.Store(pending)
	}
	if pendingRepair == nil {
		// Whatever open verified is what the next boot may start from.
		s.persistVerifiedLocked()
		return nil
	}
	// Dropped is a floor: exactly one partial record was visible on disk, but
	// events still in the page cache at the crash left no trace at all.
	marker := SecretAuditEvent{
		Time:    time.Now().UTC(),
		Result:  secretAuditResultGap,
		Reason:  secretAuditReasonTornTail,
		Kind:    secretAuditKindGap,
		Dropped: pendingRepair.Dropped,
	}
	if _, err := s.appendBatchLocked([]SecretAuditEvent{marker}, true); err != nil {
		_ = f.Close()
		s.file = nil
		return fmt.Errorf("record secret audit torn-tail gap marker: %w", err)
	}
	_ = os.Remove(s.tornPath)
	s.bootScan.head, s.bootScan.eventID = s.chainHead, s.chainEvent
	s.persistVerifiedLocked()
	s.bootRepair = pendingRepair
	auditTornTailRepairsTotal.Add(1)
	auditTornTailBytesTotal.Add(pendingRepair.Bytes)
	return nil
}

// bootScanLocked verifies the file for open. In checkpoint mode a valid
// secrets.verified sidecar lets it start from the last fsynced record and
// read only what came after — O(bytes since the last sync) instead of
// O(retained volume) — returning how many prefix bytes it trusted. Anything
// wrong with the sidecar (missing, stale, pointing past EOF, or naming a
// record the file no longer holds) falls back to reading everything.
func (s *fileAuditSink) bootScanLocked(probe []string) (secretAuditChainScan, int64, error) {
	if s.bootVerify == secretAuditBootVerifyCheckpoint {
		if cp := loadVerifiedCheckpoint(s.verifiedPath); cp != nil {
			scan, ok, err := scanSecretAuditChainFromCheckpoint(s.path, cp, probe)
			if err != nil {
				return scan, 0, err
			}
			if ok {
				return scan, cp.Offset, nil
			}
		}
	}
	scan, err := scanSecretAuditChainWith(s.path, secretAuditScanOptions{probe: probe})
	return scan, 0, err
}

// secretAuditVerifiedCheckpoint is the secrets.verified sidecar: the writer
// records it after every fsync, so it always names a record that is durable
// and was appended by a chain the writer had verified.
type secretAuditVerifiedCheckpoint struct {
	Offset     int64  `json:"offset"`      // bytes verified and fsynced
	LineOffset int64  `json:"line_offset"` // start of the record carrying Head
	Head       string `json:"head"`
	EventID    string `json:"event_id"`
}

func loadVerifiedCheckpoint(path string) *secretAuditVerifiedCheckpoint {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var cp secretAuditVerifiedCheckpoint
	if json.Unmarshal(raw, &cp) != nil || cp.Offset <= 0 || cp.LineOffset < 0 || cp.LineOffset >= cp.Offset ||
		cp.Offset-cp.LineOffset > secretAuditMaxLineBytes || strings.TrimSpace(cp.Head) == "" {
		return nil
	}
	return &cp
}

// persistVerifiedLocked records the writer's current durable head. Called
// under the audit flock right after a successful fsync, and after retention
// rewrote the file. Best effort: a missing sidecar only costs the next boot
// a full read.
func (s *fileAuditSink) persistVerifiedLocked() {
	if s == nil || s.verifiedPath == "" || s.file == nil {
		return
	}
	st, err := s.file.Stat()
	if err != nil {
		return
	}
	s.chainMu.Lock()
	cp := secretAuditVerifiedCheckpoint{Offset: st.Size(), LineOffset: s.lastLineOffset, Head: s.chainHead, EventID: s.chainEvent}
	s.chainMu.Unlock()
	if cp.Offset <= 0 || cp.Head == "" || cp.Head == auditlog.GenesisPrevHash || cp.LineOffset >= cp.Offset {
		_ = os.Remove(s.verifiedPath)
		return
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return
	}
	_ = writeFileAtomicDurable(s.verifiedPath, append(raw, '\n'), 0o600)
}

// scanSecretAuditChainFromCheckpoint re-reads only the checkpoint's own
// record (it must still be there, byte-for-byte hashing to Head, and end on
// a newline) and then verifies everything after it, continuing the chain
// from that head. ok=false means the checkpoint does not describe this file
// and the caller must read it all.
func scanSecretAuditChainFromCheckpoint(path string, cp *secretAuditVerifiedCheckpoint, probe []string) (secretAuditChainScan, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return secretAuditChainScan{head: auditlog.GenesisPrevHash}, false, nil
		}
		return secretAuditChainScan{}, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return secretAuditChainScan{}, false, err
	}
	if st.Size() < cp.Offset {
		return secretAuditChainScan{}, false, nil
	}
	buf := make([]byte, cp.Offset-cp.LineOffset)
	if _, err := f.ReadAt(buf, cp.LineOffset); err != nil {
		return secretAuditChainScan{}, false, nil
	}
	if buf[len(buf)-1] != '\n' {
		return secretAuditChainScan{}, false, nil
	}
	var ev SecretAuditEvent
	if err := json.Unmarshal(bytes.TrimSpace(buf), &ev); err != nil || ev.EventHash != cp.Head || verifySecretAuditRecord(ev) != nil {
		return secretAuditChainScan{}, false, nil
	}
	verifier := auditlog.ResumeChainVerifier(cp.Head, ev.Kind == secretAuditKindRetentionCheckpoint)
	scan, err := scanSecretAuditChainReader(io.NewSectionReader(f, cp.Offset, st.Size()-cp.Offset), secretAuditScanOptions{
		base:            cp.Offset,
		verifier:        &verifier,
		startEventID:    cp.EventID,
		startLineOffset: cp.LineOffset,
		probe:           probe,
	})
	if err != nil {
		return scan, true, err
	}
	for _, h := range probe {
		if h == cp.Head {
			scan.markFound(h)
		}
	}
	if ev.Kind == secretAuditKindRetentionCheckpoint && strings.TrimSpace(ev.WitnessedThrough) != "" && scan.witnessedThrough == "" {
		scan.witnessedThrough = strings.TrimSpace(ev.WitnessedThrough)
	}
	return scan, true, nil
}

// repairSecretAuditTail makes the file end exactly on a newline-terminated,
// verified line. Caller holds the audit flock. The two cases are exclusive: a
// torn tail is cut back to validEnd; a complete final record that only lost
// its terminator gets one, or the next append would be glued onto it.
func repairSecretAuditTail(path string, scan secretAuditChainScan) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if scan.tornBytes > 0 {
		if err := f.Truncate(scan.validEnd); err != nil {
			_ = f.Close()
			return err
		}
	}
	if scan.missingNewline {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			_ = f.Close()
			return err
		}
		if _, err := f.Write([]byte{'\n'}); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// secretAuditTornTailRepair is the durable intent record behind secrets.torn.
type secretAuditTornTailRepair struct {
	Offset  int64 `json:"offset"`
	Bytes   int64 `json:"bytes"`
	Dropped int64 `json:"dropped"`
}

// loadTornTailRepair returns the pending repair, or nil when none is owed. A
// sidecar that exists but cannot be parsed still owes at least one marker —
// only this process writes it, so garbage there is not a reason to forget.
func loadTornTailRepair(path string) *secretAuditTornTailRepair {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var rec secretAuditTornTailRepair
	if json.Unmarshal(raw, &rec) != nil || rec.Dropped <= 0 {
		return &secretAuditTornTailRepair{Dropped: 1}
	}
	return &rec
}

func persistTornTailRepair(path string, rec secretAuditTornTailRepair) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return writeFileAtomicDurable(path, append(raw, '\n'), 0o600)
}

func (s *fileAuditSink) Emit(ev SecretAuditEvent) {
	if s == nil || s.closed.Load() {
		// Checked before the lock: once Close has begun it holds or awaits
		// the write side, and a request-path Emit must not queue behind it.
		return
	}
	s.sendMu.RLock()
	if s.closed.Load() {
		s.sendMu.RUnlock()
		return
	}
	req := auditWriteReq{ev: ev}
	select {
	case s.ch <- req:
		s.sendMu.RUnlock()
		return
	default:
	}
	// Never fsync on the Emit path. Prefer a non-blocking spillCh handoff;
	// the writer durable-appends. If spillCh is also full, record a gap.
	if s.spillEnabled {
		select {
		case s.spillCh <- ev:
			s.sendMu.RUnlock()
			return
		default:
		}
	}
	s.sendMu.RUnlock()
	auditEventsDroppedTotal.Add(1)
	s.pendingGap.Add(1)
}

func (s *fileAuditSink) EmitDurable(ev SecretAuditEvent) error {
	return s.emitDurable(ev, "", time.Time{})
}

// EmitDurableOnce is EmitDurable for a worker's egress record that carries
// the worker's id: when a record with the same sandbox and id was written
// lately (its spilled copy, or this post sent before), it answers nil and
// writes nothing. An id that makes no key (egressSeenKey) is written as
// EmitDurable writes it. The id is only the key: the record keeps its own
// event id. sent is when the worker sent the post (zero: not known): the
// key is kept, once written or refused by the budget, only when the worker
// may have given up on the post and spilled the record
// (egressPostMayBeSpilled).
func (s *fileAuditSink) EmitDurableOnce(ev SecretAuditEvent, id string, sent time.Time) error {
	return s.emitDurable(ev, egressSeenKey(ev.SandboxID, id), sent)
}

// errSecretAuditSinkClosed and errSecretAuditSinkUnavailable refuse a
// durable write before it reaches the writer: the sink is shut, or there
// is none. writeEventBatch, which counts a failed write as dropped, never
// sees the record, so the caller counts it if it is lost.
var (
	errSecretAuditSinkClosed      = errors.New("secret audit sink closed")
	errSecretAuditSinkUnavailable = errors.New("secret audit sink unavailable")
)

// oweRefusedRecord owes an overflow gap for a durable write this shut sink
// refused and the caller lost (a worker with no spill folder). The writer
// is gone, so the count goes to the gap file, as a failed write's does
// (writeEventBatch), and the next sink on this folder chains the gap at
// open. It waits for the writer to end first: the writer's last flush
// sets the file to what it still owes, and must not land after this one.
// The add and the write share gapMu, so two refusals at once both count.
func (s *fileAuditSink) oweRefusedRecord() {
	if s == nil || !s.closed.Load() {
		return
	}
	if s.done != nil {
		<-s.done
	}
	s.gapMu.Lock()
	defer s.gapMu.Unlock()
	persistGapCount(s.gapPath, s.pendingGap.Add(1))
}

func (s *fileAuditSink) emitDurable(ev SecretAuditEvent, onceKey string, onceSent time.Time) error {
	if s == nil {
		return errSecretAuditSinkUnavailable
	}
	done := make(chan error, 1)
	s.sendMu.RLock()
	if s.closed.Load() {
		s.sendMu.RUnlock()
		return errSecretAuditSinkClosed
	}
	// Durable means waiting for a slot when the writer is busy. The read side
	// keeps Close from closing the channel mid-send without excluding Emit.
	s.ch <- auditWriteReq{ev: ev, durable: done, onceKey: onceKey, onceSent: onceSent}
	s.sendMu.RUnlock()
	return <-done
}

// EmitDurableBatch appends events as one batch: in the given order, with no
// other record between them, under one fsync, and returns them as linked.
// A move's audit records go this way (audit_move_carry.go): the source's
// handoff, whose links it pins in the witness, and the target's import
// frame, which a verifier checks record by record and so must be unbroken.
// The egress budget and the api flood control do not apply: these are
// records a node already admitted, and a budget that dropped one would
// break the frame. Records already queued are written before it; Sync first
// to include spilled ones.
func (s *fileAuditSink) EmitDurableBatch(events []SecretAuditEvent) ([]SecretAuditEvent, error) {
	res := s.emitDurableBatch(events)
	return res.events, res.err
}

// emitDurableBatch is EmitDurableBatch, with the event id of the record
// the batch follows.
func (s *fileAuditSink) emitDurableBatch(events []SecretAuditEvent) auditBatchResult {
	if s == nil {
		return auditBatchResult{err: errSecretAuditSinkUnavailable}
	}
	if len(events) == 0 {
		return auditBatchResult{err: errors.New("secret audit batch is empty")}
	}
	done := make(chan auditBatchResult, 1)
	s.sendMu.RLock()
	if s.closed.Load() {
		s.sendMu.RUnlock()
		return auditBatchResult{err: errSecretAuditSinkClosed}
	}
	s.ch <- auditWriteReq{batch: append([]SecretAuditEvent(nil), events...), batchDone: done}
	s.sendMu.RUnlock()
	return <-done
}

// appendBatchAsGiven is EmitDurableBatch's write, on the writer goroutine.
// A failure is the caller's to handle (a move fails and retries), so it is
// not counted as dropped evidence.
func (s *fileAuditSink) appendBatchAsGiven(events []SecretAuditEvent) auditBatchResult {
	// Only this goroutine moves the tip, so the batch follows the tip as
	// it is now. The id is kept only when the links agree.
	tip, tipID := s.chainTip()
	if err := s.writeEventBatch(events, true, false); err != nil {
		return auditBatchResult{err: err}
	}
	res := auditBatchResult{events: events}
	if events[0].PrevHash == tip {
		res.prevEventID = tipID
	}
	return res
}

// Sync blocks until every previously accepted event (and any pending gap
// marker) has been written and fsynced. No-op on a nil or closed sink.
func (s *fileAuditSink) Sync() error {
	if s == nil {
		return nil
	}
	done := make(chan error, 1)
	s.sendMu.RLock()
	if s.closed.Load() {
		s.sendMu.RUnlock()
		return nil
	}
	// Sync must not drop — wait for buffer space on the read side so Close
	// cannot close(ch) mid-send and Emit is not held up meanwhile.
	s.ch <- auditWriteReq{sync: done}
	s.sendMu.RUnlock()
	return <-done
}

// Close stops the writer and closes the file. Safe to call once.
// Callers must stop retention (and await it) before Close so Prune cannot race.
//
// closed flips first so new Emits return without touching the lock; the write
// side then waits for senders already inside (a Sync or EmitDurable waiting
// for a slot completes once the writer drains, which it keeps doing until the
// channel is closed here) and only then closes the channels.
func (s *fileAuditSink) Close() {
	if s == nil || !s.closed.CompareAndSwap(false, true) {
		return
	}
	// The cap pass hands its cuts to the writer: it stops first, while
	// the writer still runs.
	s.stopSpillCap()
	s.sendMu.Lock()
	close(s.ch)
	close(s.spillCh)
	s.sendMu.Unlock()
	<-s.done
	activeAuditSink.CompareAndSwap(s, nil)
}

func (s *fileAuditSink) loop() {
	defer close(s.done)
	defer func() { _ = s.file.Close() }()
	ticker := time.NewTicker(secretAuditSyncInterval)
	defer ticker.Stop()
	flushGap := func() {
		if n := s.pendingGap.Load(); n > 0 {
			if err := s.writeEventInternal(SecretAuditEvent{
				Time:    time.Now().UTC(),
				Result:  secretAuditResultGap,
				Reason:  secretAuditReasonOverflow,
				Kind:    secretAuditKindGap,
				Dropped: n,
			}, false); err != nil {
				return
			}
			// Preserve drops added concurrently while the marker was written.
			for {
				current := s.pendingGap.Load()
				remove := n
				if current < remove {
					remove = current
				}
				if s.pendingGap.CompareAndSwap(current, current-remove) {
					remaining := current - remove
					s.persistGapState(remaining)
					break
				}
			}
		}
	}
	for {
		// Spill file first — durable overflow keeps chronological precedence.
		// Then service at least one channel/ticker operation before another
		// segment so a hot worker spill cannot starve EmitDurable or Sync.
		_ = s.drainSpill()
		select {
		case ev, ok := <-s.spillCh:
			if !ok {
				s.spillCh = nil
				continue
			}
			s.spillQueued(ev)
		case next, ok := <-s.ch:
			if !ok {
				// Drain remaining spill queue then spill file on shutdown.
				for s.spillCh != nil {
					ev, ok := <-s.spillCh
					if !ok {
						s.spillCh = nil
						break
					}
					s.spillQueued(ev)
				}
				for s.drainSpill() {
				}
				s.flushEgressQuotaMarkers(true)
				s.flushAPIFlood(true)
				flushGap()
				_ = s.syncFile()
				return
			}
			flushGap()
			if next.pruneDone != nil {
				next.pruneDone <- s.pruneLockedAnchored(next.pruneCutoff, next.pruneExportCursorPath, next.pruneWitnessedHead, next.pruneAnchor)
				continue
			}
			if next.batchDone != nil {
				next.batchDone <- s.appendBatchAsGiven(next.batch)
				continue
			}
			flushSpill := func() {
				for s.spillCh != nil {
					select {
					case ev, ok := <-s.spillCh:
						if !ok {
							s.spillCh = nil
						} else {
							s.spillQueued(ev)
						}
						continue
					default:
					}
					break
				}
				for s.drainSpill() {
				}
			}
			if next.sync != nil {
				// Sync must observe spilled events: flush spillCh → spill file → JSONL.
				flushSpill()
				s.flushEgressQuotaMarkers(false)
				s.flushAPIFlood(true)
				flushGap()
				next.sync <- s.syncFile()
				continue
			}
			// Drain the currently queued event burst and group-commit it. Control
			// requests split batches so Sync/Prune retain their ordering contract.
			queued := []auditWriteReq{next}
			for n := len(s.ch); n > 0; n-- {
				queued = append(queued, <-s.ch)
			}
			for len(queued) > 0 {
				if queued[0].sync != nil || queued[0].pruneDone != nil || queued[0].batchDone != nil {
					control := queued[0]
					queued = queued[1:]
					switch {
					case control.sync != nil:
						flushSpill()
						s.flushEgressQuotaMarkers(false)
						s.flushAPIFlood(true)
						flushGap()
						control.sync <- s.syncFile()
					case control.batchDone != nil:
						control.batchDone <- s.appendBatchAsGiven(control.batch)
					default:
						control.pruneDone <- s.pruneLockedAnchored(control.pruneCutoff, control.pruneExportCursorPath, control.pruneWitnessedHead, control.pruneAnchor)
					}
					continue
				}
				end := 0
				durable := false
				for end < len(queued) && queued[end].sync == nil && queued[end].pruneDone == nil && queued[end].batchDone == nil {
					durable = durable || queued[end].durable != nil
					end++
				}
				// The api flood control takes the calls it merges or
				// budgets first. It never takes a durable record, so every
				// durable request below is still in events, at idx.
				events := make([]SecretAuditEvent, 0, end)
				idx := make([]int, 0, end)
				// A worker egress record whose copy was written is answered
				// here, before the budget, so a copy spends no token (#2290).
				// A copy waiting in this batch with its first copy gets the
				// first one's answer.
				now := time.Now()
				var firstOf map[string]int
				var copies [][2]int // queued index of a copy, of its first
				for i := range end {
					q := queued[i]
					if q.durable == nil && s.apiFlood.absorb(q.ev) {
						continue
					}
					if q.onceKey != "" && q.durable != nil {
						if s.egressSeen.has(q.onceKey, now) {
							auditEgressDuplicateTotal.Add(1)
							q.durable <- nil
							continue
						}
						if first, ok := firstOf[q.onceKey]; ok {
							copies = append(copies, [2]int{i, first})
							continue
						}
						if firstOf == nil {
							firstOf = map[string]int{}
						}
						firstOf[q.onceKey] = i
					}
					events = append(events, q.ev)
					idx = append(idx, i)
				}
				// The budget decides here, at the funnel, so a record refused
				// on one path cannot re-enter on another; a durable caller
				// learns the refusal instead of a write result.
				kept, suppressed := s.egressQuota.admit(events)
				var err error
				if len(kept) > 0 {
					err = s.writeEventBatch(kept, durable, true)
				}
				var answers map[int]error
				if len(copies) > 0 {
					answers = make(map[int]error, len(firstOf))
				}
				for j, i := range idx {
					if queued[i].durable == nil {
						continue
					}
					answer := err
					if suppressed != nil && suppressed[j] {
						answer = errAuditRateLimited
					}
					queued[i].durable <- answer
					if key := queued[i].onceKey; key != "" {
						// Kept only once the record is accounted for:
						// written, or refused by the budget and so counted
						// in its sandbox's rate_limited record. A stopping
						// worker may have spilled a refused post too, its
						// 429 still on the way, and that copy must not be
						// counted again (#2365). A record whose write
						// failed keeps none: its worker spills it, and
						// that copy must then be written. And only when its
						// worker may have given up on it: a post answered
						// in time has no spilled copy.
						if (answer == nil || errors.Is(answer, errAuditRateLimited)) &&
							egressPostMayBeSpilled(queued[i].onceSent, egressPostWrittenAt()) {
							s.egressSeen.add(key, now)
						}
						if answers != nil {
							answers[i] = answer
						}
					}
				}
				for _, c := range copies {
					answer := answers[c[1]]
					if answer == nil {
						auditEgressDuplicateTotal.Add(1)
					}
					queued[c[0]].durable <- answer
				}
				queued = queued[end:]
				// Merges whose one-second window closed are written as soon
				// as the writer is next awake, not a ticker later.
				if merged := s.apiFlood.dueMerged(); len(merged) > 0 {
					_ = s.writeEventBatch(merged, false, true)
				}
			}
		case req := <-s.spillCapReq():
			req.done <- s.cutWorkerSpill(req.cuts)
		case <-ticker.C:
			s.flushEgressQuotaMarkers(false)
			s.flushAPIFlood(false)
			flushGap()
			_ = s.syncFile()
		}
	}
}

// flushEgressQuotaMarkers writes the coalesced records owed by sandboxes the
// budget refused (all of them when force is set, for shutdown). Writer
// goroutine only.
func (s *fileAuditSink) flushEgressQuotaMarkers(force bool) {
	markers := s.egressQuota.owedMarkers(force)
	if len(markers) == 0 {
		return
	}
	_ = s.writeEventBatch(markers, false, true)
}

// flushAPIFlood writes the api records the flood control owes: merged calls
// whose window closed and rate_limited summaries (all of them when force is
// set, for Sync and shutdown). Writer goroutine only.
func (s *fileAuditSink) flushAPIFlood(force bool) {
	records := s.apiFlood.owed(force)
	if len(records) == 0 {
		return
	}
	_ = s.writeEventBatch(records, false, true)
}

// appendSpill durable-appends a batch under the audit flock when the
// in-memory channel is full. Used by enterprise Emit so request paths never
// block and evidence is not silently discarded. One fsync per batch bounds
// the loss window without paying a disk barrier per event. The writer is
// auditlog.SpillFile, shared with the WASM worker subprocesses that spill
// into the same file.
func (s *fileAuditSink) appendSpill(events ...SecretAuditEvent) error {
	records := make([]auditlog.SpillRecord, len(events))
	for i := range events {
		records[i] = auditlog.SpillRecord{Event: events[i]}
	}
	return s.appendSpillRecords(records...)
}

// appendSpillRecords is appendSpill for lines that carry a capability, i.e.
// egress records the drain is expected to chain rather than turn into gaps.
func (s *fileAuditSink) appendSpillRecords(records ...auditlog.SpillRecord) error {
	if s == nil || s.spillPath == "" {
		return errors.New("secret audit spill path unset")
	}
	s.spillMu.Lock()
	defer s.spillMu.Unlock()
	return auditlog.SpillFile{Path: s.spillPath, LockPath: s.lockPath}.AppendRecords(records)
}

// spillBatchMax bounds one group-committed spill append so a saturated
// overflow queue cannot starve the writer's other work (durable requests,
// sync, prune) behind one huge write.
const spillBatchMax = 256

// spillQueued group-commits first plus whatever else is already queued on
// spillCh (up to spillBatchMax) into the authoritative JSONL. In-process
// overflow is trusted — the writer already holds these events — so it must
// not land in the spill file, which WASM workers can also write.
func (s *fileAuditSink) spillQueued(first SecretAuditEvent) {
	batch := append(make([]SecretAuditEvent, 0, spillBatchMax), first)
	for len(batch) < spillBatchMax {
		select {
		case ev, ok := <-s.spillCh:
			if !ok {
				s.spillCh = nil
			} else {
				batch = append(batch, ev)
				continue
			}
		default:
		}
		break
	}
	// Overflow is exactly when an api flood is happening, so the api flood
	// control sees these records too (only Emit overflows here; durable
	// requests never do).
	kept := batch[:0]
	for _, ev := range batch {
		if !s.apiFlood.absorb(ev) {
			kept = append(kept, ev)
		}
	}
	batch = kept
	if len(batch) == 0 {
		return
	}
	if err := s.writeEventBatch(batch, true, true); err != nil {
		// writeEventBatch already accounts the drop when accountFailure is set.
		return
	}
}

// claimWorkerSpill moves one WASM worker spill segment into working.
// Workers that dropped their privileges each spill into a folder of their
// own under auditlog.WorkerSpillDirName (the worker package makes it, owned
// by the worker uid, before the worker starts); a worker kept root spills
// into that folder itself. Each segment is taken under its own folder's
// lock (taken inside the audit lock; workers take only theirs), and only
// when the worker made that lock (a worker takes it before it writes).
//
// A worker's folder is its own to write, so what is there is checked as
// root would read it: a plain file with one name, before the move and again
// after, once it sits in the audit directory where no worker can reach it
// (a worker could swap the name in between). Anything else is removed.
//
// The folder a segment came from is kept beside working: a folder named for
// a sandbox ("sb-<id>") may only carry that sandbox's records, whatever
// capability a line presents (sanitizeSpillRecord).
func (s *fileAuditSink) claimWorkerSpill(working string) (bool, error) {
	if s.workerSpillPath == "" {
		return false, nil
	}
	root := filepath.Dir(s.workerSpillPath)
	if st, err := os.Lstat(root); err != nil || !st.IsDir() {
		return false, nil
	}
	if claimed, err := s.claimSpillFrom(root, "", working); claimed || err != nil {
		return claimed, err
	}
	if len(s.workerPending) == 0 {
		if s.workerScanEvery > 0 && !s.workerScanAt.IsZero() && time.Since(s.workerScanAt) < s.workerScanEvery {
			return false, nil
		}
		s.workerScanAt = time.Now()
		s.workerPending = listWorkerSpills(root)
	}
	for len(s.workerPending) > 0 {
		name := s.workerPending[0]
		s.workerPending = s.workerPending[1:]
		dir := filepath.Join(root, name)
		claimed, err := s.claimSpillFrom(dir, name, working)
		if err == nil && strings.HasPrefix(name, auditlog.WorkerSpillRetiredPrefix) {
			s.removeRetiredSpill(dir, name)
		}
		if claimed || err != nil {
			return claimed, err
		}
	}
	return false, nil
}

// auditWorkerSpillStuckTotal counts retired worker spill folders the drain
// could not remove, once each.
var auditWorkerSpillStuckTotal = expvar.NewInt("aerolvm_audit_worker_spill_stuck_total")

// removeRetiredSpill removes a retired worker's folder once its records are
// taken, with whatever else the worker left in it: a folder holding a file
// of the worker's own would otherwise never empty, and be listed on every
// scan for as long as sandboxd runs. sandboxd runs this, never the root
// helper. The worker is normally dead: the folder is renamed after
// Supervisor.Stop, which waits for the worker to exit
// (worker.RemoveSpillFolder). But the driver retires the folder whatever
// Stop returned (internal/runtime/wasm lifecycle.go), so a worker that did
// not stop may still spill into it: a segment with its lock beside it is
// left for the drain, which takes it once the lock is free. The folder was
// the worker's to write, so nothing in it is trusted: os.RemoveAll never
// follows a link inside it, and removes a link as a link. A segment with
// no lock beside it is not one a worker wrote (a worker takes the lock
// before it writes), so it goes too, counted as malformed. A folder that will not go (in
// privilege mode split sandboxd is not root, and cannot empty a folder
// inside it that the worker shut) is warned about once and tried again on
// later scans.
func (s *fileAuditSink) removeRetiredSpill(dir, name string) {
	if _, err := os.Lstat(filepath.Join(dir, auditlog.SpillFileName)); err == nil {
		if _, lerr := os.Lstat(filepath.Join(dir, auditlog.LockFileName)); !os.IsNotExist(lerr) {
			return // records still to take, under the worker's lock
		}
		auditSpillMalformedTotal.Add(1)
	} else if !os.IsNotExist(err) {
		return
	}
	if err := os.RemoveAll(dir); err != nil {
		if _, warned := s.workerStuck[name]; !warned {
			if s.workerStuck == nil {
				s.workerStuck = map[string]struct{}{}
			}
			s.workerStuck[name] = struct{}{}
			auditWorkerSpillStuckTotal.Add(1)
			slog.Warn("audit drain: a retired WASM worker spill folder cannot be removed; tried again on later scans", "folder", name, "error", err)
		}
		return
	}
	delete(s.workerStuck, name)
}

// sayWorkerShut counts and warns about a worker spill folder or lock the
// drain may not open, once per folder for as long as sandboxd runs: the
// drain lists the folders every second.
func (s *fileAuditSink) sayWorkerShut(said *map[string]struct{}, label, path string, err error, msg string) {
	if _, ok := (*said)[label]; ok {
		return
	}
	if *said == nil {
		*said = map[string]struct{}{}
	}
	(*said)[label] = struct{}{}
	auditSpillUnreadableTotal.Add(1)
	slog.Warn(msg, "folder", label, "sandbox", labelSandbox(label), "path", path, "error", err)
}

// workerSpillScanEvery is how often the drain lists the per-worker spill
// folders. drainSpill runs before every audit event and a node keeps a
// folder per WASM sandbox, so listing them each time would cost a stat per
// sandbox per event. A worker spills only while the ingest is down, and
// one listing's finds are all claimed before the next, so a second's wait
// to start draining a new one loses nothing.
const workerSpillScanEvery = time.Second

// listWorkerSpills names the worker folders under root holding a segment,
// every retired one (its worker is gone), so it is removed, and every one
// sandboxd may not search, so claimSpillFrom says so.
func listWorkerSpills(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var found []string
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if _, err := os.Lstat(filepath.Join(root, e.Name(), auditlog.SpillFileName)); err == nil ||
			errors.Is(err, os.ErrPermission) || strings.HasPrefix(e.Name(), auditlog.WorkerSpillRetiredPrefix) {
			found = append(found, e.Name())
		}
	}
	return found
}

// claimSpillFrom moves dir's spill segment into working (claimWorkerSpill).
func (s *fileAuditSink) claimSpillFrom(dir, label, working string) (bool, error) {
	spill := filepath.Join(dir, auditlog.SpillFileName)
	if _, err := os.Lstat(spill); err != nil {
		if errors.Is(err, os.ErrPermission) {
			// sandboxd may not search the folder: one privilege mode single
			// made (the worker's alone, 0700) that aerolvm-rootd
			// agent-folders has not given split's layout. That walk runs
			// before each sandboxd start and logs why it left a folder; a
			// restart after the cause is fixed lets these records drain.
			// Said here too, so the folder shows in sandboxd's own log and
			// count, not only in that start's.
			s.sayWorkerShut(&s.workerFolderShut, label, dir, err,
				"audit drain: a WASM worker's spill folder cannot be searched; its records wait")
		}
		return false, nil
	}
	claimed := false
	lock := filepath.Join(dir, auditlog.LockFileName)
	// No lock yet means no worker has spilled: a worker takes its lock
	// before it writes a record.
	locked, err := auditlog.WithExistingFileLock(lock, func() error {
		st, err := os.Lstat(spill)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !plainSpillFile(st) || st.Size() == 0 {
			_ = os.Remove(spill)
			return nil
		}
		if err := os.WriteFile(working+spillFromSuffix, []byte(label), 0o600); err != nil {
			return err
		}
		if err := os.Rename(spill, working); err != nil {
			_ = os.Remove(working + spillFromSuffix)
			return err
		}
		st, err = os.Lstat(working)
		if err != nil || !plainSpillFile(st) {
			auditSpillMalformedTotal.Add(1)
			_ = os.Remove(working)
			_ = os.Remove(working + spillFromSuffix)
			return nil
		}
		// A worker may still hold the segment open and write on (keepSpillClaim).
		if err := keepSpillClaim(working, st.Size()); err != nil {
			return err
		}
		claimed = true
		return nil
	})
	if errors.Is(err, auditlog.ErrLockBusy) {
		// The drain runs on the audit writer holding spillMu and the audit
		// lock, so it never waits for a worker's lock: a worker holds it
		// for one append, and one that escaped its engine could hold it
		// forever. The folder is tried again on the next listing.
		auditWorkerSpillBusyTotal.Add(1)
		slog.Debug("audit drain: a worker holds its spill lock; folder skipped this round", "folder", label)
		return false, nil
	}
	if !locked && errors.Is(err, os.ErrPermission) {
		// The drain may not open the worker's lock, so it never takes the
		// segment beside it: in privilege mode split sandboxd is not root,
		// and reads through the workers' group, which this lock does not
		// give it. Said once per folder, and the drain goes on to the next
		// one, rather than end this round with nothing said, as it did.
		// The records wait. A restart does not free them: the folder has
		// split's layout already (sandboxd could search it), and
		// aerolvm-rootd agent-folders leaves such a folder alone. Such a
		// lock is one a worker privilege mode single started made after
		// the walk, with single's mode (0600); root giving it group read
		// lets the drain take the records (runbook secrets-and-audit.md).
		s.sayWorkerShut(&s.workerLockShut, label, lock, err,
			"audit drain: a WASM worker's spill lock cannot be opened; its records wait")
		return false, nil
	}
	return claimed, err
}

// spillFromSuffix names the file beside a working segment that says which
// worker folder it came from.
const spillFromSuffix = ".from"

// spillSizeSuffix names the file beside a working segment that holds its
// size when it was claimed: the drain reads that much of it and no more.
// A renamed file is the same file, so a worker that kept its handle on its
// segment can write to it after the claim; without the bound the drain
// would chain what it wrote later and, on the audit writer, follow a
// writer that never stops, holding every audit write on the node. What it
// writes past the claim is never read, and goes with the segment.
const spillSizeSuffix = ".size"

// keepSpillClaim records size as working's claimed size.
func keepSpillClaim(working string, size int64) error {
	return writeFileAtomicDurable(working+spillSizeSuffix, []byte(strconv.FormatInt(size, 10)+"\n"), 0o600)
}

// spillClaim is working's claimed size (keepSpillClaim). A segment claimed
// before sizes were kept, or by a drain that crashed before it kept one,
// is claimed now at the size it has.
func spillClaim(working string) (int64, error) {
	if raw, err := os.ReadFile(working + spillSizeSuffix); err == nil {
		if n, perr := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); perr == nil && n >= 0 {
			return n, nil
		}
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	st, err := os.Lstat(working)
	if err != nil {
		return 0, err
	}
	return st.Size(), keepSpillClaim(working, st.Size())
}

// spillFromWorker is whether working came from a WASM worker's folder:
// claimSpillFrom keeps a folder note beside every segment it takes, even
// for the root folder (an empty name). The daemon's own spill has none.
func spillFromWorker(working string) bool {
	_, err := os.Lstat(working + spillFromSuffix)
	return err == nil
}

// chainSpillTooLarge stands one gap in for a worker segment over the cap
// and marks the segment read, so the drain removes it unread. A worker
// that keeps to the cap never writes one (auditlog.SpillFile.MaxBytes):
// this is a worker that does not, such as one whose guest escaped the
// engine, or one started by a release before the cap. Reading it line by
// line would hold every audit write on the node for as long as the worker
// liked. Dropped is a floor: one record at least was there. A crash after
// the gap and before the offset chains the gap again on the next drain.
// With the spill cap on, the folder's worker is quarantined too, as a pass
// would quarantine it (spillCap.drainedOverCap); only once the gap is
// written.
func (s *fileAuditSink) chainSpillTooLarge(working, offsetPath string, size int64) error {
	label, err := s.chainUnreadSpill(working, offsetPath, size, secretAuditReasonSpillTooLarge)
	if err != nil {
		return err
	}
	auditSpillTooLargeTotal.Add(1)
	auditSpillTooLargeBytesTotal.Add(size)
	slog.Warn("audit drain: a WASM worker's spill segment is over the cap; removed unread, one gap chained",
		"folder", label, "bytes", size, "max_bytes", auditlog.WorkerSpillMaxBytes)
	// The gap is chained first: the stop is what the cap adds (#2635).
	s.spillCap.drainedOverCap(label, size)
	return nil
}

// chainUnreadSpill chains one gap, for reason, in place of a worker
// segment the drain does not read, and marks it read (its offset at size),
// so the drain removes it. It returns the folder the segment came from.
func (s *fileAuditSink) chainUnreadSpill(working, offsetPath string, size int64, reason string) (string, error) {
	label, _ := os.ReadFile(working + spillFromSuffix)
	gap := SecretAuditEvent{
		Time:    time.Now().UTC(),
		Result:  secretAuditResultGap,
		Reason:  reason,
		Kind:    secretAuditKindGap,
		Dropped: 1,
	}
	if err := s.writeEventBatch([]SecretAuditEvent{gap}, true, false); err != nil {
		return "", err
	}
	if err := persistSpillOffset(offsetPath, size); err != nil {
		return "", err
	}
	return strings.TrimSpace(string(label)), nil
}

// openSpillSegment opens the working segment; a test makes it fail.
var openSpillSegment = os.Open

// dropUnreadableSpill stands one gap in for a worker segment the drain may
// not open, and removes it. In privilege mode split sandboxd is not root:
// it reads a worker's segment through the workers' group, which a worker
// gives it (0640). A segment without that, such as one made after a switch
// to split by a worker that privilege mode single started (#2274), or one
// a worker shut on purpose, this sandboxd can never read. Left as the
// working segment, it held back every later segment, the daemon's own
// included, on every drain, with nothing said. Its records are lost: the
// gap, aerolvm_audit_spill_unreadable_total and a warning say so. Dropped
// is a floor, as for a segment over the cap. A drain stopped after the gap
// and its offset removes the segment next time with no second gap.
func (s *fileAuditSink) dropUnreadableSpill(working, offsetPath string, start, claimed int64, openErr error) bool {
	if start < claimed {
		label, err := s.chainUnreadSpill(working, offsetPath, claimed, secretAuditReasonSpillUnreadable)
		if err != nil {
			return false
		}
		auditSpillUnreadableTotal.Add(1)
		slog.Warn("audit drain: a WASM worker's spill segment cannot be opened; removed unread, one gap chained",
			"folder", label, "sandbox", labelSandbox(label), "path", working, "bytes", claimed, "error", openErr)
	}
	return s.withAuditFileLock(func() error { return removeSpillSegment(working, offsetPath) }) == nil
}

// removeSpillSegment removes a drained segment and the notes beside it.
func removeSpillSegment(working, offsetPath string) error {
	_ = os.Remove(offsetPath)
	_ = os.Remove(working + spillFromSuffix)
	_ = os.Remove(working + spillSizeSuffix)
	return os.Remove(working)
}

// spillSandbox is the sandbox a segment's folder is named for ("sb-<id>"),
// "" when it is not one sandbox's.
func spillSandbox(working string) string {
	raw, err := os.ReadFile(working + spillFromSuffix)
	if err != nil {
		return ""
	}
	return labelSandbox(strings.TrimSpace(string(raw)))
}

// labelSandbox is the sandbox a worker folder's name is for ("sb-<id>" or
// a retired "gone-sb-<id>"), "" when it is not one sandbox's.
func labelSandbox(label string) string {
	id, ok := strings.CutPrefix(strings.TrimPrefix(label, auditlog.WorkerSpillRetiredPrefix), "sb-")
	if !ok {
		return ""
	}
	return id
}

// plainSpillFile is a regular file with one name.
func plainSpillFile(st os.FileInfo) bool {
	if !st.Mode().IsRegular() {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Nlink == 1
}

// drainSpill moves one immutable spill segment into the authoritative JSONL.
// The spill file is an unauthenticated write path (WASM workers write it:
// ones from before workers dropped their privileges in the audit
// directory, the rest in their own folder, claimWorkerSpill); drain
// sanitizes every line before it is chained. It streams and group-commits the segment in bounded batches,
// then removes the segment only after every batch is durable. A crash may
// replay a batch (event IDs make that detectable/idempotent downstream), but
// cannot lose evidence.
func (s *fileAuditSink) drainSpill() bool {
	if s == nil || s.spillPath == "" {
		return false
	}
	s.spillMu.Lock()
	defer s.spillMu.Unlock()

	working := s.spillWorkingPath
	if working == "" {
		working = s.spillPath + ".working"
	}
	var hasWork bool
	err := s.withAuditFileLock(func() error {
		// Resume an interrupted drain before accepting a fresh spill rename.
		if st, err := os.Stat(working); err == nil && st.Size() > 0 {
			hasWork = true
			return nil
		}
		// No segment is in progress, so a folder note beside working is
		// stale (a crash between claimSpillFrom writing it and its rename):
		// it must not bind the next segment, the daemon's own included, to
		// that worker's sandbox. Nor may an old claimed size bound it.
		for _, note := range []string{working + spillFromSuffix, working + spillSizeSuffix} {
			if err := os.Remove(note); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		st, err := os.Stat(s.spillPath)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil {
			if st.Size() == 0 {
				_ = os.Remove(s.spillPath)
			} else {
				if err := os.Rename(s.spillPath, working); err != nil {
					return err
				}
				hasWork = true
				_, err := spillClaim(working)
				return err
			}
		}
		claimed, err := s.claimWorkerSpill(working)
		hasWork = claimed
		return err
	})
	if err == nil && !hasWork && s.spillCap != nil {
		// The drain has read all it could: the cap may cut at the total.
		s.spillCap.caughtUp.Store(true)
	}
	if err != nil || !hasWork {
		return false
	}

	offsetPath := working + ".off"
	start := loadSpillOffset(offsetPath)
	folderSandbox := spillSandbox(working)
	claimed, err := spillClaim(working)
	if err != nil {
		return false
	}
	if start < claimed && claimed > auditlog.WorkerSpillMaxBytes && spillFromWorker(working) {
		if err := s.chainSpillTooLarge(working, offsetPath, claimed); err != nil {
			return false
		}
		start = claimed
	}
	f, err := openSpillSegment(working)
	if err != nil {
		// Only a worker's segment, and only a permission error, is shut for
		// good. Any other error (EMFILE, EIO, ...) may pass, and the daemon's
		// own spill is sandboxd's to read: either keeps its segment, with no
		// gap, for the next drain.
		if errors.Is(err, os.ErrPermission) && spillFromWorker(working) {
			return s.dropUnreadableSpill(working, offsetPath, start, claimed, err)
		}
		return false
	}
	defer f.Close()
	if start > 0 {
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return false
		}
	}
	br := bufio.NewReaderSize(io.LimitReader(f, max(claimed-start, 0)), 64*1024)
	var consumed int64
	batch := make([]SecretAuditEvent, 0, 256)
	// posted[i]: batch[i]'s line says its post got no answer (#2290). It
	// grows only in emit, with batch, so it stays lined up with batch.
	posted := make([]bool, 0, 256)
	// batchEnd is where the last line the batch holds ends. A flush keeps
	// that as the offset, not what has been read: lines in an open gap run
	// are read but not in the batch yet, and must be read again after a
	// crash.
	var batchEnd int64
	var run spillGapRun
	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		// A record the ingest already wrote (its post reached the ingest
		// after the worker gave up on it) is a copy: out before the budget
		// and the markers, so it spends no token and is not counted as
		// unverified (#2290).
		now := time.Now()
		fresh, keys, copies := s.dropEgressCopies(batch, posted, now)
		// Worker-spilled records take the same budget as everything else:
		// the spill file is a path into the log, not around the quota.
		kept, _ := s.egressQuota.admit(fresh)
		// After the budget: a marker counts only records that are written,
		// and is never refused itself.
		kept = append(kept, s.unverifiedEgressMarkers(kept, now.UTC())...)
		if len(kept) > 0 {
			if err := s.writeEventBatch(kept, true, false); err != nil {
				return false
			}
		}
		// Counted and kept only once written: a batch whose write failed
		// is read again, and its records must then be written.
		s.markEgressWritten(keys, now)
		auditEgressDuplicateTotal.Add(copies)
		if err := persistSpillOffset(offsetPath, start+batchEnd); err != nil {
			return false
		}
		batch = batch[:0]
		posted = posted[:0]
		return true
	}
	// emit puts ev in the batch, with its line's posted mark.
	emit := func(ev SecretAuditEvent, mark bool, end int64) bool {
		batch = append(batch, ev)
		posted = append(posted, mark)
		batchEnd = end
		return len(batch) < cap(batch) || flush()
	}
	// A run of gaps has no egress key to keep, so no posted mark.
	closeRun := func() bool {
		if ev, end, ok := run.close(); ok {
			return emit(ev, false, end)
		}
		return true
	}
	// add chains ev, or folds it into the open run of gaps of its class and
	// reason. mark is its line's posted mark.
	add := func(ev SecretAuditEvent, class spillGapClass, mark bool, end int64) bool {
		if run.extend(ev, class, end) {
			return true
		}
		if !closeRun() {
			return false
		}
		if run.open(ev, class, end) {
			return true
		}
		return emit(ev, mark, end)
	}
	now := time.Now().UTC()
	for {
		line, readConsumed, _, tooLong, readErr := readSecretAuditLineMax(br, auditIngestMaxBody)
		if readConsumed > 0 {
			consumed += readConsumed
			if tooLong {
				auditSpillMalformedTotal.Add(1)
				if !add(spillMalformedGap([]byte("too-long")), spillGapMalformed, false, consumed) {
					return false
				}
			} else {
				text := strings.TrimSpace(string(line))
				if text != "" {
					var ev SecretAuditEvent
					class := spillGapMalformed
					var rec auditlog.SpillRecord
					if json.Unmarshal([]byte(text), &rec) != nil {
						auditSpillMalformedTotal.Add(1)
						ev = spillMalformedGap([]byte(text))
					} else {
						ev, class = s.sanitizeSpillLine(rec, now, folderSandbox)
					}
					if !add(ev, class, rec.Posted, consumed) {
						return false
					}
				}
			}
		}
		if readErr == io.EOF || (readErr == nil && readConsumed == 0) {
			break
		}
		if readErr != nil {
			return false
		}
	}
	if !closeRun() || !flush() {
		return false
	}
	if err := s.withAuditFileLock(func() error { return removeSpillSegment(working, offsetPath) }); err != nil {
		return false
	}
	return true
}

const secretAuditSpillDestMax = 512

// auditSpillEgressUnverifiedTotal counts the egress records the drain wrote
// without a binding check, the sum of the markers' dropped fields.
var auditSpillEgressUnverifiedTotal = expvar.NewInt("aerolvm_audit_spill_egress_unverified_total")

// unverifiedEgressMarkers returns one egress_unverified record for each
// (sandbox, incarnation) with egress records in a drained batch, in the
// order each first appears. Its dropped field is how many of them the batch
// holds; none was dropped, the field just carries the count.
//
// Why: the drain verifies a spilled egress record's capability (this
// daemon's key, one sandbox and incarnation, not expired), but not its
// binding: whether this node still owned the sandbox under that
// incarnation. The ingest checks that, and a record reaches the spill
// exactly when the ingest could not answer (#2054: a failed placement
// read, a daemon that was down). Each record is a dial that really
// happened, under its own incarnation, so it is kept; the marker tells a
// reader which ones skipped the check. A new kind made of existing fields,
// not a new field: a field would change every record's hash (see
// auditlog.Event's Caller).
//
// The event id comes from the batch's content, so a batch written again
// after a crash mid-drain repeats the same marker id with it.
//
// A worker's loss record (Dropped set, spillLossRecord) is no dial, so it
// is not counted.
func (s *fileAuditSink) unverifiedEgressMarkers(kept []SecretAuditEvent, now time.Time) []SecretAuditEvent {
	type key struct{ sandboxID, incarnationID string }
	var order []key
	var counts map[key]int64
	var firstEvent map[key]string
	for _, ev := range kept {
		if ev.Kind != secretAuditKindEgress || ev.SandboxID == "" || ev.Dropped > 0 {
			continue
		}
		k := key{ev.SandboxID, ev.IncarnationID}
		if counts == nil {
			counts, firstEvent = map[key]int64{}, map[key]string{}
		}
		if counts[k] == 0 {
			order = append(order, k)
			firstEvent[k] = ev.EventID
		}
		counts[k]++
	}
	if len(order) == 0 {
		return nil
	}
	actor := ""
	if s.spillActor != nil {
		actor = s.spillActor()
	}
	markers := make([]SecretAuditEvent, 0, len(order))
	for _, k := range order {
		ownerRef := ""
		if s.spillOwnerRef != nil {
			ownerRef = s.spillOwnerRef(k.sandboxID)
		}
		sum := sha256.Sum256([]byte(k.sandboxID + "\x00" + k.incarnationID + "\x00" + firstEvent[k] + "\x00" + strconv.FormatInt(counts[k], 10)))
		markers = append(markers, SecretAuditEvent{
			Time:          now,
			EventID:       "ae-egress-unverified-" + hex.EncodeToString(sum[:8]),
			Actor:         actor,
			NodeID:        actor,
			SandboxID:     k.sandboxID,
			IncarnationID: k.incarnationID,
			OwnerRef:      ownerRef,
			Kind:          secretAuditKindEgressUnverified,
			Result:        secretAuditResultSuccess,
			Reason:        secretAuditReasonBindingNotChecked,
			Dropped:       counts[k],
		})
		auditSpillEgressUnverifiedTotal.Add(counts[k])
	}
	return markers
}

// spillMalformedGap is the record that stands in for a spill line the drain
// refused to chain: oversized, not JSON, or a kind workers are not allowed
// to mint. Time is now so a planted far-future timestamp cannot stall prefix
// retention. Hashes are left empty; appendBatchLocked re-links them.
func spillMalformedGap(seed []byte) SecretAuditEvent {
	if len(seed) == 0 {
		seed = []byte("spill")
	}
	sum := sha256.Sum256(seed)
	return SecretAuditEvent{
		Time:    time.Now().UTC(),
		EventID: "ae-spill-malformed-" + hex.EncodeToString(sum[:8]),
		Result:  secretAuditResultGap,
		Reason:  secretAuditReasonOverflow,
		Kind:    secretAuditKindGap,
		Dropped: 1,
	}
}

// sanitizeSpillRecord treats a decoded spill line as unauthenticated worker
// input. Gap markers are chained as gaps. An egress line is chained only when
// its capability verifies, and then with sandbox/incarnation rebound from the
// capability and actor/owner stamped by the daemon — the same contract as the
// HTTP ingest, so the spill file is a path into the log for an unreachable
// daemon, not a way around its authentication. Secret-open and anything else
// becomes a gap. Hashes are stripped so the writer re-links against the live
// tip. Future timestamps are clamped so they cannot block retention; a
// capability holder can still only backdate its own sandbox's evidence.
func (s *fileAuditSink) sanitizeSpillRecord(rec auditlog.SpillRecord, now time.Time) SecretAuditEvent {
	return s.sanitizeSpillRecordFrom(rec, now, "")
}

// sanitizeSpillRecordFrom is sanitizeSpillRecord for a segment from a worker
// folder named for folderSandbox: an egress record there is that sandbox's
// or none, so a worker cannot file records under another sandbox even with
// a capability it got hold of. A loss line (a gap marker with a capability)
// follows the same rule.
func (s *fileAuditSink) sanitizeSpillRecordFrom(rec auditlog.SpillRecord, now time.Time, folderSandbox string) SecretAuditEvent {
	ev, _ := s.sanitizeSpillLine(rec, now, folderSandbox)
	return ev
}

// sanitizeSpillLine is sanitizeSpillRecordFrom with the class of gap the
// line became, spillGapNone when it is an egress record.
func (s *fileAuditSink) sanitizeSpillLine(rec auditlog.SpillRecord, now time.Time, folderSandbox string) (SecretAuditEvent, spillGapClass) {
	ev := rec.Event
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ev.Time.IsZero() || ev.Time.After(now) {
		ev.Time = now
	}
	kind := strings.TrimSpace(ev.Kind)
	result := strings.TrimSpace(ev.Result)
	switch {
	case kind == secretAuditKindGap || result == secretAuditResultGap:
		dropped := max(ev.Dropped, 1)
		reason := spillLossReason(ev.Reason)
		if strings.TrimSpace(rec.Capability) != "" {
			// A worker's loss for one sandbox (#2290). Filed under that
			// sandbox only on the same check an egress line passes, so a
			// worker cannot put a loss on another sandbox's page.
			if sandboxID, incarnationID, ok := s.spillCapabilitySandbox(rec.Capability, now, folderSandbox); ok {
				return s.spillLossRecord(ev, sandboxID, incarnationID, reason, dropped), spillGapNone
			}
			auditSpillUnauthenticatedTotal.Add(1)
		}
		return SecretAuditEvent{
			Time:    ev.Time,
			EventID: ev.EventID,
			Result:  secretAuditResultGap,
			Reason:  reason,
			Kind:    secretAuditKindGap,
			Dropped: dropped,
		}, spillGapMarker
	case kind == secretAuditKindEgress:
		sandboxID, incarnationID, ok := s.spillCapabilitySandbox(rec.Capability, now, folderSandbox)
		if !ok {
			auditSpillUnauthenticatedTotal.Add(1)
			gap := spillMalformedGap([]byte(ev.EventID + kind + ev.SandboxID))
			gap.Reason = secretAuditReasonSpillUnauthenticated
			return gap, spillGapCapability
		}
		destination := strings.TrimSpace(ev.Destination)
		if len(destination) > secretAuditSpillDestMax {
			destination = destination[:secretAuditSpillDestMax]
		}
		// A spilled worker line may report a denial from the fixed
		// vocabulary (H5). Any other claimed outcome is ignored and the
		// server's own success/ok stands, as before denials existed.
		outResult, outReason, ok := workerEgressOutcome(ev.Result, ev.Reason)
		if !ok {
			outResult, outReason = secretAuditResultSuccess, secretAuditReasonOK
		}
		actor := ""
		if s.spillActor != nil {
			actor = s.spillActor()
		}
		ownerRef := ""
		if s.spillOwnerRef != nil {
			ownerRef = s.spillOwnerRef(sandboxID)
		}
		// Everything identity-bearing is server-controlled; from the worker
		// come the destination, network, time, event id and a validated
		// outcome.
		return SecretAuditEvent{
			Time:          ev.Time,
			EventID:       ev.EventID,
			Actor:         actor,
			NodeID:        actor,
			SandboxID:     sandboxID,
			IncarnationID: incarnationID,
			OwnerRef:      ownerRef,
			Result:        outResult,
			Reason:        outReason,
			Kind:          secretAuditKindEgress,
			Destination:   destination,
			Network:       strings.TrimSpace(ev.Network),
		}, spillGapNone
	default:
		auditSpillMalformedTotal.Add(1)
		return spillMalformedGap([]byte(ev.EventID + kind + ev.SandboxID)), spillGapMalformed
	}
}

// spillCapabilitySandbox is the sandbox and incarnation a spill line's
// capability names: when it verifies under this daemon's key and, for a
// segment from a sandbox's own folder, names that sandbox. The name the
// line itself claims is never used.
func (s *fileAuditSink) spillCapabilitySandbox(capability string, now time.Time, folderSandbox string) (sandboxID, incarnationID string, ok bool) {
	if s == nil || s.spillVerify == nil {
		return "", "", false
	}
	sandboxID, incarnationID, err := s.spillVerify(capability, now)
	if err != nil || strings.TrimSpace(sandboxID) == "" || folderSandbox != "" && sandboxID != folderSandbox {
		return "", "", false
	}
	return sandboxID, incarnationID, true
}

// spillLossReason keeps a worker's loss reason when it is one a worker
// reports; anything else reads as the old "overflow".
func spillLossReason(reason string) string {
	switch r := strings.TrimSpace(reason); r {
	case secretAuditReasonSpillWriteFailed, secretAuditReasonWorkerStopped:
		return r
	}
	return secretAuditReasonOverflow
}

// spillLossRecord is a worker's verified loss for one sandbox: an egress
// record of that sandbox, made like the budget's rate_limited record
// (Dropped is the count, no destination), so it is indexed under the
// sandbox alone. Before #2290 the loss was a node gap with no name, which
// every sandbox's page shows. Everything identity-bearing is the
// daemon's; from the worker come the time, the reason and the count.
func (s *fileAuditSink) spillLossRecord(ev SecretAuditEvent, sandboxID, incarnationID, reason string, dropped int64) SecretAuditEvent {
	actor := ""
	if s.spillActor != nil {
		actor = s.spillActor()
	}
	ownerRef := ""
	if s.spillOwnerRef != nil {
		ownerRef = s.spillOwnerRef(sandboxID)
	}
	return SecretAuditEvent{
		Time:          ev.Time,
		EventID:       ev.EventID,
		Actor:         actor,
		NodeID:        actor,
		SandboxID:     sandboxID,
		IncarnationID: incarnationID,
		OwnerRef:      ownerRef,
		Result:        secretAuditResultSuccess,
		Reason:        reason,
		Kind:          secretAuditKindEgress,
		Dropped:       dropped,
	}
}

// spillGapClass is why a spill line became a gap. Back-to-back gap lines of
// one class and one reason from one segment are chained as one gap
// (spillGapRun).
type spillGapClass uint8

const (
	spillGapNone       spillGapClass = iota // not a gap: an egress record
	spillGapMalformed                       // not a record, too long, or a kind the spill does not carry
	spillGapCapability                      // an egress record whose capability does not verify
	spillGapMarker                          // a gap marker the writer spilled (a worker's, or the daemon's own) that is not a sandbox's verified loss
)

// String names the class in the Debug line for a merged run.
func (c spillGapClass) String() string {
	switch c {
	case spillGapMalformed:
		return "malformed"
	case spillGapCapability:
		return "bad_capability"
	case spillGapMarker:
		return "gap_marker"
	}
	return "none"
}

// auditSpillGapsMergedTotal counts gap lines from worker spills chained
// into the gap before them (spillGapRun), not on a line of their own. With
// the gaps chained it is the number of gap lines the drain read. No label:
// the Debug line names the class.
var auditSpillGapsMergedTotal = expvar.NewInt("aerolvm_audit_spill_gaps_merged_total")

// spillGapRun is an open run of back-to-back gap lines of one class and
// one reason from one spill segment, to be chained as one gap. The reason
// matters for gap markers, which say why a worker lost records (overflow
// or spill_write_failed, #2290): a merge must not lose that. Each such line would
// otherwise be a record of its own, about 250 bytes in the chain for a
// line of two bytes, and gaps are outside the egress budget: a worker
// whose guest escaped the engine could grow the log a hundred times
// faster than its spill. Merged, it gets one gap for each record it can
// chain, and records are under the budget.
//
// The run's gap is its first line's (time, event id) with dropped summed,
// so a run of one is the line's own gap, unchanged. The chain does not
// carry the run's last time or how many lines it merged: a field for them
// would change the hash input of every record, which needs the cluster
// write gate. They are in auditSpillGapsMergedTotal and a Debug line.
type spillGapRun struct {
	ev    SecretAuditEvent
	class spillGapClass
	lines int64
	last  time.Time
	end   int64 // the segment offset just past the run's last line
}

// open starts a run with ev if it is a gap; false when it is not.
func (r *spillGapRun) open(ev SecretAuditEvent, class spillGapClass, end int64) bool {
	if class == spillGapNone {
		return false
	}
	*r = spillGapRun{ev: ev, class: class, lines: 1, last: ev.Time, end: end}
	return true
}

// extend folds ev into the open run when it is a gap of the run's class.
func (r *spillGapRun) extend(ev SecretAuditEvent, class spillGapClass, end int64) bool {
	if r.lines == 0 || class == spillGapNone || class != r.class || ev.Reason != r.ev.Reason {
		return false
	}
	if ev.Dropped > math.MaxInt64-r.ev.Dropped {
		r.ev.Dropped = math.MaxInt64
	} else {
		r.ev.Dropped += ev.Dropped
	}
	r.lines++
	r.last = ev.Time
	r.end = end
	return true
}

// close ends the run: its gap and where its last line ends. ok is false
// when no run is open.
func (r *spillGapRun) close() (ev SecretAuditEvent, end int64, ok bool) {
	if r.lines == 0 {
		return SecretAuditEvent{}, 0, false
	}
	if r.lines > 1 {
		auditSpillGapsMergedTotal.Add(r.lines - 1)
		slog.Debug("audit drain: back-to-back spill gap lines chained as one gap",
			"class", r.class.String(), "lines", r.lines, "dropped", r.ev.Dropped,
			"first", r.ev.Time, "last", r.last)
	}
	ev, end = r.ev, r.end
	*r = spillGapRun{}
	return ev, end, true
}

func (s *fileAuditSink) syncFile() error {
	err := s.withAuditFileLock(func() error {
		if err := s.syncLog(); err != nil {
			return err
		}
		head, eventID := s.chainTip()
		if err := persistChainTipErr(s.tipPath, head, eventID); err != nil {
			return err
		}
		s.persistVerifiedLocked()
		return nil
	})
	if err != nil {
		secretAuditSinkHealthy.Set(0)
	}
	return err
}

// Prune removes events (and gap markers) older than cutoff wherever they sit
// in the file: the expired prefix is dropped, expired records behind a fresh
// one become hash-only stubs (see pruneLocked). Serialized on the
// writer goroutine so it cannot race appends.
func (s *fileAuditSink) Prune(cutoff time.Time) error {
	return s.pruneWithGuards(cutoff, "", "")
}

// pruneWithGuards atomically rechecks off-node export and witness watermarks
// against the exact writer-serialized file that will be rewritten. The
// service performs network I/O before enqueueing this request; these guards
// close the append-between-check-and-prune window without blocking audit writes
// on an external service.
func (s *fileAuditSink) pruneWithGuards(cutoff time.Time, exportCursorPath, witnessedHead string) error {
	return s.pruneWithAnchor(cutoff, exportCursorPath, witnessedHead, pruneAnchor{})
}

// pruneWithAnchor is pruneWithGuards for a node with an external witness:
// it cuts a stub only before anchor's record (#2666).
func (s *fileAuditSink) pruneWithAnchor(cutoff time.Time, exportCursorPath, witnessedHead string, anchor pruneAnchor) error {
	if s == nil {
		return nil
	}
	done := make(chan error, 1)
	s.sendMu.RLock()
	if s.closed.Load() {
		s.sendMu.RUnlock()
		return nil
	}
	s.ch <- auditWriteReq{
		pruneCutoff:           cutoff,
		pruneExportCursorPath: strings.TrimSpace(exportCursorPath),
		pruneWitnessedHead:    strings.TrimSpace(witnessedHead),
		pruneAnchor:           anchor,
		pruneDone:             done,
	}
	s.sendMu.RUnlock()
	return <-done
}

func (s *fileAuditSink) withAuditFileLock(fn func() error) error {
	lockPath := s.lockPath
	if lockPath == "" {
		// Derive the sidecar from the log path. Never let both be empty fall
		// through to a bare relative ".lock": that silently takes the lock in
		// the process working directory, so two audit directories would
		// serialize against one unrelated file instead of their own.
		if strings.TrimSpace(s.path) == "" {
			return errors.New("audit lock path is unset")
		}
		lockPath = s.path + ".lock"
	}
	// The sidecar is only a flock target and never stores data.
	return auditlog.WithFileLock(lockPath, fn)
}

// pruneAnchor is what a prune cuts stubs before (#2666). required is false
// with no external witness: then nothing can prove a stub, and the prune
// cuts every expired record behind a newer one, as before. With one, the
// prune cuts a stub only at or before the record of head, the witness's
// retention anchor (auditlog.RetentionAnchor), so the offline verifier can
// prove it: a stub after it would stay unproven there. head is "" when the
// witness has no anchor to give, and then the prune cuts no stub; an
// expired record waits whole until a later prune can cut it, or drop it
// with the start of the log.
type pruneAnchor struct {
	required bool
	head     string
}

func (s *fileAuditSink) pruneLocked(cutoff time.Time, exportCursorPath, witnessedHead string) error {
	return s.pruneLockedAnchored(cutoff, exportCursorPath, witnessedHead, pruneAnchor{})
}

func (s *fileAuditSink) pruneLockedAnchored(cutoff time.Time, exportCursorPath, witnessedHead string, anchor pruneAnchor) error {
	if cutoff.IsZero() {
		return nil
	}
	pruned := false
	err := s.withAuditFileLock(func() error {
		// Pass 1: discover whether anything expires and the last dropped hash.
		// Retained event bytes are never rewritten (EventHash stays immutable).
		src, err := os.OpenFile(s.path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		// exportedThrough is the byte watermark the exporter has acknowledged
		// in this generation. -1 means no exporter is wired (open-source
		// prune): every expired prefix record is eligible. 0 means nothing
		// has been shipped, so retention must not drop a byte. A live node
		// always has cursor.Offset < size because events keep appending;
		// aborting the whole prune on that inequality is what filled disks.
		exportedThrough := int64(-1)
		if exportCursorPath != "" {
			generation, generationErr := auditFileGeneration(src)
			if generationErr != nil {
				_ = src.Close()
				return generationErr
			}
			cursor := loadAuditExportCursor(exportCursorPath)
			if cursor.Generation != "" && cursor.Generation != generation {
				// Export is still pinned to a previous rewrite. Wait; dropping
				// now would make that generation unrecoverable.
				_ = src.Close()
				return errSecretAuditPruneGuardChanged
			}
			if cursor.Generation == generation {
				exportedThrough = cursor.Offset
			} else {
				exportedThrough = 0
			}
		}
		var lastDroppedHash string
		witnessedThrough := ""
		witnessCandidate := ""
		if tip, tipErr := readWitnessTip(s.witnessTipPath); tipErr == nil {
			witnessCandidate = strings.TrimSpace(tip.HeadHex)
		}
		// Pass 1 decides what the rewrite will do. Retention is by time, not
		// by position: the expired head of the file is dropped (the chain can
		// lose a prefix and keep verifying from a checkpoint), and expired
		// records that sit behind a newer one — the spill drain and worker
		// ingest land older events after newer ones — cannot be cut out of
		// the chain, so pass 2 reduces them to hash-only stubs: the payload
		// goes, the link stays. Stopping at the first fresh record would keep
		// those for as long as the record in front of them lives.
		//
		// A record is only prefix-dropped or redacted once export (and, when
		// configured, the external witness) has acknowledged it. Unexported
		// expired events stay intact until the tailer catches up; a far-future
		// or freshly appended record cannot stall the exported prefix forever.
		droppedLines := 0   // lines pass 2 skips, the leading checkpoint included
		droppedRecords := 0 // expired records among them
		redactRecords := 0  // expired records behind a fresh one
		// anchorEnd is where the anchor's record ends in the file, -1 until
		// it is seen; stubs waits for it: the records pass 1 would cut
		// before it (pruneAnchor).
		anchorEnd := int64(-1)
		stubs := 0
		droppingPrefix := true
		afterWitness := false
		witnessedHeadFound := witnessedHead == ""
		var priorCheckpoint *SecretAuditEvent
		verifier := newSecretAuditChainVerifier()
		pass1 := bufio.NewReaderSize(src, 64*1024)
		var pass1Pos int64
		for {
			rawLine, consumed, _, tooLong, readErr := readSecretAuditLine(pass1)
			if readErr != nil {
				_ = src.Close()
				return readErr
			}
			if consumed == 0 {
				break
			}
			pass1Pos += consumed
			if tooLong {
				_ = src.Close()
				return fmt.Errorf("secret audit retention encountered a record over %d bytes", secretAuditMaxLineBytes)
			}
			line := strings.TrimSpace(string(rawLine))
			if line == "" {
				continue
			}
			var ev SecretAuditEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				_ = src.Close()
				return fmt.Errorf("secret audit retention encountered malformed event: %w", err)
			}
			if err := verifier.Add(ev); err != nil {
				_ = src.Close()
				return fmt.Errorf("secret audit retention encountered invalid chain: %w", err)
			}
			if anchor.head != "" && ev.EventHash == anchor.head && ev.Kind != secretAuditKindRetentionCheckpoint {
				anchorEnd = pass1Pos
			}
			if ev.Kind == secretAuditKindRetentionCheckpoint {
				// The leading checkpoint (the verifier guarantees it is first)
				// is re-minted by every rewrite — it is the file's generation
				// marker and the new one carries its ancestry — but it never
				// causes a rewrite by itself: a daily rewrite of an unchanged
				// file would restart the exporter for nothing.
				cp := ev
				priorCheckpoint = &cp
				droppedLines++
				if witnessedHead != "" && ev.EventHash == witnessedHead {
					witnessedHeadFound = true
					afterWitness = true
				}
				continue
			}
			exported := exportedThrough < 0 || pass1Pos <= exportedThrough
			if witnessedHead != "" && ev.EventHash == witnessedHead {
				witnessedHeadFound = true
			}
			expired := secretAuditExpired(ev, cutoff)
			if witnessedHead != "" && afterWitness {
				droppingPrefix = false
			}
			if droppingPrefix && expired && exported {
				droppedLines++
				droppedRecords++
				if ev.EventHash != "" {
					lastDroppedHash = ev.EventHash
					if ev.EventHash == witnessCandidate {
						witnessedThrough = witnessCandidate
					}
				}
				if witnessedHead != "" && ev.EventHash == witnessedHead {
					afterWitness = true
				}
				continue
			}
			droppingPrefix = false
			if witnessedHead != "" && ev.EventHash == witnessedHead {
				afterWitness = true
			}
			if expired && exported && ev.Kind != secretAuditKindRetentionRedacted {
				stubs++
			}
			if !anchor.required || anchorEnd >= 0 && pass1Pos <= anchorEnd {
				redactRecords += stubs
				stubs = 0
			}
		}
		if witnessedHead != "" && !witnessedHeadFound {
			_ = src.Close()
			return errSecretAuditPruneGuardChanged
		}
		if droppedRecords == 0 && redactRecords == 0 {
			_ = src.Close()
			return nil
		}
		if priorCheckpoint != nil {
			// Nothing dropped this time: the new checkpoint stands where the
			// old one did, naming the same dropped ancestor. And a witness that
			// is still parked on a head the first prune dropped must stay
			// verifiable through the second: carry WitnessedThrough forward
			// unless this prune dropped the witnessed head itself.
			if lastDroppedHash == "" {
				lastDroppedHash = strings.TrimSpace(priorCheckpoint.PrevHash)
			}
			if witnessedThrough == "" {
				witnessedThrough = strings.TrimSpace(priorCheckpoint.WitnessedThrough)
			}
		}
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			_ = src.Close()
			return err
		}

		// Carry the exact witnessed ancestor when it falls anywhere in the
		// dropped prefix. Requiring it to equal the last dropped event would make
		// a legitimately lagging witness unverifiable after retention.
		cp := SecretAuditEvent{
			// Anchor the checkpoint at the retained boundary: it records where
			// retention stands. Its time never decides anything — the leading
			// checkpoint is re-minted by every rewrite and triggers none.
			Time:             cutoff.UTC(),
			Result:           secretAuditResultSuccess,
			Reason:           "prune",
			Kind:             secretAuditKindRetentionCheckpoint,
			PrevHash:         lastDroppedHash,
			WitnessedThrough: witnessedThrough,
		}
		if cp.PrevHash == "" {
			cp.PrevHash = auditlog.GenesisPrevHash
		}
		ensureSecretAuditEventID(&cp)
		auditlog.LinkEvent(cp.PrevHash, &cp)

		tmp := s.path + ".tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			_ = src.Close()
			return err
		}
		removeTmp := true
		defer func() {
			if removeTmp {
				_ = os.Remove(tmp)
			}
		}()
		writer := bufio.NewWriterSize(f, 64*1024)
		line, err := json.Marshal(cp)
		if err != nil {
			_ = f.Close()
			_ = src.Close()
			return err
		}
		if _, err := writer.Write(append(line, '\n')); err != nil {
			_ = f.Close()
			_ = src.Close()
			return err
		}
		lastKeptHash := cp.EventHash
		lastKeptEventID := cp.EventID

		// Pass 2: stream kept lines through unchanged (no rehash), tracking
		// exact byte positions so the read index can be re-based by one
		// constant instead of rebuilt: every kept line moves by
		// checkpointLen - floor as long as it is copied byte-for-byte. An
		// expired record behind a fresh one is written as its stub instead;
		// the stub is shorter, so what follows moves by a different delta and
		// the index rebuilds (once, on a day retention actually redacted).
		shift := secretAuditPruneShift{
			generation:     auditGenerationOfLine(line),
			checkpointLen:  int64(len(line)) + 1,
			checkpointHash: cp.EventHash,
			exact:          true,
		}
		br := bufio.NewReaderSize(src, 64*1024)
		remainingDrops := droppedLines
		redacted := 0
		var srcPos int64
		dstPos := shift.checkpointLen
		lastKeptLineOffset := int64(0) // the checkpoint line, until a record is kept
		floorSet := false
		firstUnexportedDst := int64(-1)
		exportResumeHead := cp.EventHash
		for {
			rawLine, consumed, _, tooLong, err := readSecretAuditLine(br)
			if err != nil {
				_ = f.Close()
				_ = src.Close()
				return err
			}
			if consumed == 0 {
				break
			}
			lineStart := srcPos
			srcPos += consumed
			if tooLong {
				_ = f.Close()
				_ = src.Close()
				return fmt.Errorf("secret audit retention encountered a record over %d bytes", secretAuditMaxLineBytes)
			}
			raw := bytes.TrimSpace(rawLine)
			if len(raw) == 0 {
				if floorSet {
					shift.exact = false // a dropped blank line moves what follows
				}
				continue
			}
			if remainingDrops > 0 {
				remainingDrops--
				continue
			}
			if !floorSet {
				shift.floor = lineStart
				floorSet = true
			}
			if int64(len(raw))+1 != consumed {
				shift.exact = false // re-normalized whitespace changes the line's length
			}
			var ev SecretAuditEvent
			if err := json.Unmarshal(raw, &ev); err != nil {
				_ = f.Close()
				_ = src.Close()
				return fmt.Errorf("secret audit retention event changed between passes: %w", err)
			}
			exported := exportedThrough < 0 || srcPos <= exportedThrough
			if exportedThrough >= 0 && srcPos > exportedThrough && firstUnexportedDst < 0 {
				firstUnexportedDst = dstPos
				exportResumeHead = lastKeptHash
			}
			beforeAnchor := !anchor.required || anchorEnd >= 0 && srcPos <= anchorEnd
			if exported && beforeAnchor && secretAuditExpired(ev, cutoff) && ev.Kind != secretAuditKindRetentionRedacted {
				stub, err := json.Marshal(redactSecretAuditEvent(ev))
				if err != nil {
					_ = f.Close()
					_ = src.Close()
					return err
				}
				raw = stub
				redacted++
				shift.exact = false
			}
			if _, err := writer.Write(raw); err != nil {
				_ = f.Close()
				_ = src.Close()
				return err
			}
			if _, err := writer.Write([]byte{'\n'}); err != nil {
				_ = f.Close()
				_ = src.Close()
				return err
			}
			if ev.EventHash != "" {
				lastKeptHash = ev.EventHash
				lastKeptEventID = ev.EventID
				lastKeptLineOffset = dstPos
			}
			dstPos += int64(len(raw)) + 1
		}
		if !floorSet {
			shift.floor = srcPos // nothing kept: every indexed offset is below the floor
		}
		shift.delta = shift.checkpointLen - shift.floor
		_ = src.Close()

		if err := writer.Flush(); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		if err := os.Rename(tmp, s.path); err != nil {
			return err
		}
		removeTmp = false
		if dir, err := os.Open(filepath.Dir(s.path)); err == nil {
			_ = dir.Sync()
			_ = dir.Close()
		}
		_ = s.file.Close()
		nf, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		s.file = nf
		s.chainMu.Lock()
		s.chainHead = lastKeptHash
		s.chainEvent = lastKeptEventID
		s.lastLineOffset = lastKeptLineOffset
		s.chainMu.Unlock()
		persistChainTip(s.tipPath, lastKeptHash, lastKeptEventID)
		// The rewritten file is fsynced; its offsets are new, so re-pin the
		// verified checkpoint now rather than leave a stale one for boot to
		// reject.
		s.persistVerifiedLocked()
		if exportCursorPath != "" {
			// Re-pin the exporter onto the rewritten file so the next tick
			// does not treat the new generation as "start over from byte 0"
			// and re-ship the retained window. Unexported tail keeps its
			// place; a fully-exported file is marked caught up at EOF.
			newCursor := auditExportCursor{Generation: shift.generation}
			switch {
			case exportedThrough == 0:
				newCursor.Offset = 0
			case firstUnexportedDst < 0:
				newCursor.Offset = dstPos
				newCursor.Head = lastKeptHash
			default:
				newCursor.Offset = firstUnexportedDst
				newCursor.Head = exportResumeHead
			}
			if err := persistAuditExportCursor(exportCursorPath, newCursor); err != nil {
				return err
			}
		}
		if s.onPruneShift != nil {
			s.onPruneShift(shift)
		}
		auditRetentionDroppedTotal.Add(int64(droppedRecords))
		auditRetentionRedactedTotal.Add(int64(redacted))
		if anchor.required && redacted > 0 {
			// Every record up to the anchor's was written before the
			// witness stored the anchor, which is before the cutoff. So with
			// a clock that never ran ahead they are all expired, the prefix
			// drop takes them, and no stub is cut. A stub here means a
			// record before the anchor is dated after the cutoff (#2666).
			slog.Warn("audit retention cut stubs with an external witness: a record before the retention anchor is dated after the cutoff, so this node's clock ran ahead; audit verify may say INCOMPLETE until these records age out",
				"stubs", redacted, "cutoff", cutoff.UTC().Format(time.RFC3339))
		}
		pruned = true
		return nil
	})
	if err != nil {
		return err
	}
	if pruned && s.afterPrune != nil {
		// Witness I/O is external and may consume its full timeout. Retention is
		// serialized on the audit writer, so never perform that network call on
		// the writer goroutine and starve event/spill draining.
		go s.afterPrune()
	}
	return nil
}

// secretAuditExpired reports whether retention has passed a record. A record
// without a time is kept: nothing proves it is old, and since the write path
// stamps every record one can only come from a file edited by hand.
func secretAuditExpired(ev SecretAuditEvent, cutoff time.Time) bool {
	return !ev.Time.IsZero() && ev.Time.Before(cutoff)
}

// redactSecretAuditEvent is what retention leaves of an expired record that
// sits behind a newer one: see auditlog.RedactForRetention. The rule lives
// there because the chain verifier refuses any stub that differs from it,
// and the offline verifier must refuse exactly the same stubs.
func redactSecretAuditEvent(ev SecretAuditEvent) SecretAuditEvent {
	return auditlog.RedactForRetention(ev)
}

func ensureSecretAuditEventID(ev *SecretAuditEvent) {
	auditlog.EnsureEventID(ev)
}

func (s *fileAuditSink) writeEvent(ev SecretAuditEvent) error {
	return s.writeEventInternal(ev, true)
}

func (s *fileAuditSink) writeEventInternal(ev SecretAuditEvent, accountFailure bool) error {
	return s.writeEventBatch([]SecretAuditEvent{ev}, true, accountFailure)
}

// writeEventBatch links and appends a batch under one flock and, when durable,
// one fsync. This preserves the hash chain while avoiding one disk barrier per
// concurrent enterprise request.
func (s *fileAuditSink) writeEventBatch(events []SecretAuditEvent, durable, accountFailure bool) error {
	if len(events) == 0 {
		return nil
	}
	for range events {
		if s.writeHook != nil {
			s.writeHook()
		}
	}
	var lines []secretAuditIndexedLine
	start := time.Now()
	lineErr := s.withAuditFileLock(func() error {
		var err error
		lines, err = s.appendBatchLocked(events, durable)
		return err
	})
	if durable {
		auditWriteSeconds.Observe(time.Since(start))
	}
	if lineErr != nil {
		secretAuditSinkHealthy.Set(0)
		if accountFailure {
			auditEventsDroppedTotal.Add(int64(len(events)))
			n := s.pendingGap.Add(int64(len(events)))
			s.persistGapState(n)
		}
		return lineErr
	}
	secretAuditSinkHealthy.Set(1)
	if s.afterAppend != nil && len(lines) > 0 {
		s.afterAppend(lines)
	}
	return nil
}

// appendBatchLocked links, appends, and (when durable) fsyncs one batch,
// returning where each record landed. Caller holds the audit flock. Shared by
// the writer goroutine and the boot repair path, which already holds the lock
// and must not re-acquire it.
func (s *fileAuditSink) appendBatchLocked(events []SecretAuditEvent, durable bool) ([]secretAuditIndexedLine, error) {
	s.chainMu.Lock()
	poisoned := s.writePoison
	s.chainMu.Unlock()
	if poisoned != nil {
		return nil, fmt.Errorf("secret audit writer poisoned: %w", poisoned)
	}
	// Prefer the verified in-memory tip under flock. If it is ever absent,
	// recompute from authoritative evidence and propagate corruption instead
	// of silently restarting from genesis.
	prev := s.chainHead
	if prev == "" {
		var err error
		prev, _, err = RecomputeChainHead(s.path)
		if err != nil {
			return nil, fmt.Errorf("recompute secret audit chain head: %w", err)
		}
	}
	if prev == "" {
		prev = auditlog.GenesisPrevHash
	}
	var encoded []byte
	lines := make([]secretAuditIndexedLine, 0, len(events))
	for i := range events {
		ev := &events[i]
		if ev.Time.IsZero() {
			ev.Time = time.Now().UTC()
		}
		ensureSecretAuditEventID(ev)
		auditlog.LinkEvent(prev, ev)
		line, err := json.Marshal(ev)
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, line...)
		encoded = append(encoded, '\n')
		lines = append(lines, secretAuditIndexedLine{length: int64(len(line)) + 1, raw: line, ev: *ev})
		prev = ev.EventHash
	}
	before, err := s.file.Stat()
	if err != nil {
		return nil, err
	}
	rollback := func(writeErr error) error {
		if truncateErr := s.file.Truncate(before.Size()); truncateErr != nil {
			s.chainMu.Lock()
			s.writePoison = fmt.Errorf("rollback append after %v: %w", writeErr, truncateErr)
			s.chainMu.Unlock()
			return s.writePoison
		}
		if syncErr := s.file.Sync(); syncErr != nil {
			s.chainMu.Lock()
			s.writePoison = fmt.Errorf("sync rollback after %v: %w", writeErr, syncErr)
			s.chainMu.Unlock()
			return s.writePoison
		}
		return writeErr
	}
	if _, err := s.file.Write(encoded); err != nil {
		return nil, rollback(err)
	}
	if durable {
		if err := s.syncLog(); err != nil {
			return nil, rollback(err)
		}
	}
	offset := before.Size()
	for i := range lines {
		lines[i].offset = offset
		offset += lines[i].length
	}
	last := events[len(events)-1]
	s.chainMu.Lock()
	s.chainHead = last.EventHash
	s.chainEvent = last.EventID
	s.lastLineOffset = lines[len(lines)-1].offset
	s.chainMu.Unlock()
	if durable {
		if tipErr := persistChainTipErr(s.tipPath, last.EventHash, last.EventID); tipErr != nil {
			auditTipWriteFailTotal.Add(1)
		}
	}
	return lines, nil
}

// bootScanCurrent reports whether the open-time pass still describes the
// chain: nothing has been appended and retention has not rewritten it. The
// boot witness check may then reuse it instead of reading the file again.
func (s *fileAuditSink) bootScanCurrent() bool {
	if s == nil {
		return false
	}
	head, _ := s.chainTip()
	return head == s.bootScan.head
}

func (s *fileAuditSink) chainTip() (head, eventID string) {
	if s == nil {
		return "", ""
	}
	s.chainMu.Lock()
	defer s.chainMu.Unlock()
	return s.chainHead, s.chainEvent
}

// RecomputeChainHead scans secrets.jsonl and verifies every EventHash against
// HashEvent(PrevHash, ev) with PrevHash linkage. Does not trust secrets.tip.
// Returns the verified tip head and its event ID (genesis/"0" when empty).
func RecomputeChainHead(path string) (head, eventID string, err error) {
	scan, err := strictSecretAuditChainScan(path, secretAuditScanOptions{})
	if err != nil {
		return "", "", err
	}
	return scan.head, scan.eventID, nil
}

// secretAuditChainVerifier is the per-event link checker; the rules live in
// pkg/auditlog (see auditlog.ChainVerifier.Add) so the daemon and the
// offline verifier judge a chain identically.
type secretAuditChainVerifier = auditlog.ChainVerifier

func newSecretAuditChainVerifier() secretAuditChainVerifier {
	return auditlog.NewChainVerifier()
}

// recomputeChain is the full verify path with an ancestry probe: instead of
// materializing every EventHash (a multi-GB slice on a busy node), the
// caller names the hashes it needs to locate and the scan reports which of
// them it passed, plus the newest retention checkpoint's WitnessedThrough.
//
// Retention: prune drops a prefix and inserts an immutable retention_checkpoint
// whose PrevHash is the last dropped EventHash, and reduces expired records
// that sit behind a fresh one to retention_redacted stubs that keep only their
// link hashes. Witness verification uses checkpoint.WitnessedThrough (when
// set) plus the remaining chain. Kept event bytes are verified as stored (no
// rewrite); a single discontinuity is allowed immediately after a
// retention_checkpoint, and a stub is linked by its stored hashes.
func recomputeChain(path string, probe ...string) (secretAuditChainScan, error) {
	return strictSecretAuditChainScan(path, secretAuditScanOptions{probe: probe})
}

// strictSecretAuditChainScan is the read-side contract: a torn tail is an
// error here. Only the sink constructor may repair one — every other caller
// (writer tip fallback, witness verify, tests) must refuse a tail it cannot
// verify rather than quietly trim evidence.
func strictSecretAuditChainScan(path string, opts secretAuditScanOptions) (secretAuditChainScan, error) {
	scan, err := scanSecretAuditChainWith(path, opts)
	if err != nil {
		return scan, err
	}
	if scan.tornBytes > 0 {
		return scan, fmt.Errorf("secret audit chain has an unterminated %d-byte tail at offset %d that is not valid json", scan.tornBytes, scan.validEnd)
	}
	return scan, nil
}

// secretAuditScanOptions parameterize one pass. A nil verifier starts at
// genesis; a primed one continues a chain from base (checkpoint boot). It
// mirrors auditlog.ScanOptions with unexported fields so the service's call
// sites and tests read as they did before the scan moved.
type secretAuditScanOptions struct {
	base            int64
	verifier        *secretAuditChainVerifier
	startEventID    string
	startLineOffset int64
	// probe lists hashes whose presence the scan should report (witness
	// ancestry) — O(len(probe)) memory instead of O(records).
	probe []string
}

// secretAuditFullScans counts passes that start at byte zero. Boot must add
// exactly one in full mode and none in checkpoint mode (the background pass
// adds its own); tests assert that.
var secretAuditFullScans atomic.Int64

// secretAuditChainScan is one verified pass over secrets.jsonl: the
// service's view of auditlog.ChainScan, whose field comments are the
// contract. The unexported mirror keeps boot, repair, witness and query
// code (and their tests) reading as they did before the scan moved;
// secretAuditChainScanFrom copies every field, and a test pins the two
// field lists together.
type secretAuditChainScan struct {
	head             string
	eventID          string
	lastLineStart    int64
	found            map[string]bool
	witnessedThrough string
	validEnd         int64
	tornBytes        int64
	missingNewline   bool
	records          int64
	redacted         int64
}

func secretAuditChainScanFrom(scan auditlog.ChainScan) secretAuditChainScan {
	return secretAuditChainScan{
		head:             scan.Head,
		eventID:          scan.EventID,
		lastLineStart:    scan.LastLineStart,
		found:            scan.Found,
		witnessedThrough: scan.WitnessedThrough,
		validEnd:         scan.ValidEnd,
		tornBytes:        scan.TornBytes,
		missingNewline:   scan.MissingNewline,
		records:          scan.Records,
		redacted:         scan.Redacted,
	}
}

// scanSecretAuditChain walks the file once, verifying every record against
// its predecessor. Blank lines are tolerated but never alter the chain.
func scanSecretAuditChain(path string) (secretAuditChainScan, error) {
	return scanSecretAuditChainWith(path, secretAuditScanOptions{})
}

func scanSecretAuditChainWith(path string, opts secretAuditScanOptions) (secretAuditChainScan, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return secretAuditChainScan{head: auditlog.GenesisPrevHash}, nil
		}
		return secretAuditChainScan{head: auditlog.GenesisPrevHash}, err
	}
	defer f.Close()
	return scanSecretAuditChainReader(f, opts)
}

func (scan *secretAuditChainScan) markFound(hash string) {
	if scan.found == nil {
		scan.found = map[string]bool{}
	}
	scan.found[hash] = true
}

// scanSecretAuditChainReader is scanSecretAuditChain over an already-bounded
// reader (a size snapshot taken under the flock) so a verification can run
// while the writer keeps appending. Memory is O(1) in the number of records.
// The pass itself is auditlog.ScanChain; only the full-scan counter, a
// daemon boot property the shared package has no business knowing, is
// kept here.
func scanSecretAuditChainReader(r io.Reader, opts secretAuditScanOptions) (secretAuditChainScan, error) {
	if opts.base == 0 {
		secretAuditFullScans.Add(1)
	}
	scan, err := auditlog.ScanChain(r, auditlog.ScanOptions{
		Base:            opts.base,
		Verifier:        opts.verifier,
		StartEventID:    opts.startEventID,
		StartLineOffset: opts.startLineOffset,
		Probe:           opts.probe,
	})
	return secretAuditChainScanFrom(scan), err
}

// readSecretAuditLine returns one line (terminator included when present)
// and the bytes consumed. A line past secretAuditMaxLineBytes is counted but
// not retained so a NUL-filled or runaway tail cannot balloon the scan.
func readSecretAuditLine(br *bufio.Reader) (line []byte, consumed int64, terminated, tooLong bool, err error) {
	return auditlog.ReadLine(br, secretAuditMaxLineBytes)
}

// readSecretAuditLineMax is the bounded reader drainSpill uses with the ingest
// body cap, so a worker cannot plant a line that fails strict boot.
func readSecretAuditLineMax(br *bufio.Reader, max int64) (line []byte, consumed int64, terminated, tooLong bool, err error) {
	return auditlog.ReadLine(br, max)
}

func persistChainTip(path, head, eventID string) {
	_ = persistChainTipErr(path, head, eventID)
}

func persistChainTipErr(path, head, eventID string) error {
	if path == "" || head == "" {
		return nil
	}
	return writeFileAtomicDurable(path, []byte(head+"\n"+eventID+"\n"), 0o600)
}

func loadGapCount(path string) int64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func persistGapCount(path string, n int64) {
	if path == "" {
		return
	}
	_ = writeFileAtomicDurable(path, []byte(strconv.FormatInt(n, 10)+"\n"), 0o600)
}

func loadSpillOffset(path string) int64 {
	if path == "" {
		return 0
	}
	return loadGapCount(path)
}

func persistSpillOffset(path string, offset int64) error {
	if path == "" || offset < 0 {
		return errors.New("audit spill offset path or value is invalid")
	}
	return writeFileAtomicDurable(path, []byte(strconv.FormatInt(offset, 10)+"\n"), 0o600)
}

func clearGapCount(path string) {
	if path == "" {
		return
	}
	_ = os.Remove(path)
}

func (s *fileAuditSink) persistGapState(n int64) {
	if s == nil {
		return
	}
	s.gapMu.Lock()
	defer s.gapMu.Unlock()
	if n <= 0 {
		clearGapCount(s.gapPath)
		return
	}
	persistGapCount(s.gapPath, n)
}

// errRenamedNotSynced is a durable write whose rename landed but whose
// folder fsync did not: the file holds the new bytes now, and only a
// crash before the folder reaches the disk could bring the old ones back.
// A caller that answers "nothing was written" on an error tells this one
// apart (the worker's identity floor reset, #2299).
var errRenamedNotSynced = errors.New("the file was renamed into place, but its folder was not synced")

// writeFileAtomicDurable writes path whole or not at all: a temp file, its
// fsync, the rename, then an fsync of the folder so the rename survives a
// crash. An error after the rename wraps errRenamedNotSynced.
func writeFileAtomicDurable(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomicDurableSync(path, data, perm, nil, nil)
}

// writeFileAtomicDurableSync is writeFileAtomicDurable with the temp file's
// fsync (syncFile) and the folder's (syncDir) given; nil is
// (*os.File).Sync. Every caller outside tests passes nil for syncFile. A
// test fails one or the other to reach an error a real disk gives too
// rarely to test: a temp file whose fsync failed is removed, never renamed
// into place.
func writeFileAtomicDurableSync(path string, data []byte, perm os.FileMode, syncFile, syncDir func(*os.File) error) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("durable sidecar path is empty")
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	remove := true
	defer func() {
		_ = tmp.Close()
		if remove {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if syncFile == nil {
		syncFile = (*os.File).Sync
	}
	if err := timedFsync(func() error { return syncFile(tmp) }); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	remove = false
	return syncFolder(dir, syncDir)
}

// syncFolder fsyncs the folder a rename landed in; nil syncDir is
// (*os.File).Sync. Its error wraps errRenamedNotSynced.
func syncFolder(dir string, syncDir func(*os.File) error) error {
	if syncDir == nil {
		syncDir = (*os.File).Sync
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("%w: %w", errRenamedNotSynced, err)
	}
	defer d.Close()
	if err := timedFsync(func() error { return syncDir(d) }); err != nil {
		return fmt.Errorf("%w: %w", errRenamedNotSynced, err)
	}
	return nil
}

func (s *Service) ensureSecretAuditSink() {
	if s == nil {
		return
	}
	s.secretAuditOnce.Do(func() {
		if s.secretAudit != nil {
			return
		}
		dataDir := secretAuditDataDir(s.cfg.DBPath)
		if dataDir == "" {
			s.secretAuditInitErr = errors.New("secret audit requires a non-empty DBPath")
			secretAuditSinkHealthy.Set(0)
			s.secretAudit = unavailableSecretAuditSink{}
			return
		}
		buf := defaultSecretAuditBuffer
		spill := false
		if s.cfg.EnterpriseMode {
			buf = enterpriseSecretAuditBuffer
			// Enterprise Emit must never block the request path: overflow goes
			// to secrets.spill.jsonl under flock; gap only if spill write fails.
			spill = true
		}
		// Operator overrides (SB_AUDIT_QUEUE_MAX / SB_AUDIT_OVERFLOW_POLICY):
		// the buffered-backend knobs, same as kube-apiserver's audit buffer.
		if s.cfg.AuditQueueMax > 0 {
			buf = s.cfg.AuditQueueMax
		}
		switch s.cfg.AuditOverflowPolicy {
		case "gap":
			spill = false
		case "spill":
			spill = true
		}
		sink, err := newFileAuditSinkFrom(filepath.Join(dataDir, "audit"), fileAuditSinkOptions{
			buffer: buf, spillEnabled: spill, bootVerify: s.cfg.SecretAuditBootVerify,
			egressRate: s.cfg.AuditEgressSandboxRate, egressBurst: s.cfg.AuditEgressSandboxBurst,
			apiFlood: s.newAPIFloodControlFor(),
			// Worker spill lines are authenticated with the same key that
			// scopes their ingest capabilities. Resolved per drain, not at
			// construction: the sink drains at boot, before the ingest server
			// starts, and the key must be the persisted one so records spilled
			// across a restart still verify. After a rotation of the key, the
			// previous one verifies them for a day (#2059).
			spillVerify: func(capability string, now time.Time) (string, string, error) {
				key, err := s.auditIngestSigningKey()
				if err != nil {
					return "", "", err
				}
				return s.verifyEgressCapability(key, capability, now)
			},
			spillActor: s.auditActor,
			spillOwnerRef: func(sandboxID string) string {
				_, ownerRef := s.auditIdentityFor(sandboxID)
				return ownerRef
			},
			wasmSpillMax: s.cfg.AuditWasmSpillMaxBytes,
		})
		if err != nil {
			s.secretAuditInitErr = err
			secretAuditSinkHealthy.Set(0)
			if s.logger != nil {
				s.logger.Error("secret audit sink unavailable", "err", err)
			}
			s.secretAudit = unavailableSecretAuditSink{}
			return
		}
		secretAuditSinkHealthy.Set(1)
		s.secretAudit = sink
		s.secretAuditFile = sink
		activeAuditSink.Store(sink)
		s.startAPIFloodEvaluator()
		if r := sink.bootRepair; r != nil && s.logger != nil {
			s.logger.Warn("secret audit torn tail repaired at boot; gap marker chained",
				"offset", r.Offset, "bytes_cut", r.Bytes, "dropped_at_least", r.Dropped, "path", sink.path)
		}
		if sink.bootTrusted > 0 {
			// Checkpoint boot: the prefix was accepted on the writer's own
			// checkpoint. Prove it now, off the boot path.
			if s.logger != nil {
				s.logger.Info("secret audit chain verified from checkpoint; full verification continues in background",
					"trusted_bytes", sink.bootTrusted, "path", sink.path)
			}
			s.startSecretAuditBootVerify()
		}
		// Prune rotates the hash chain — ship the new tip to the external
		// witness immediately so LastWitnessedHead tracks the re-linked head.
		sink.afterPrune = func() {
			_ = s.shipSecretAuditHead(context.Background())
		}
		if s.store != nil && s.cfg.AuditIndexEnabled {
			idx := newSecretAuditIndexer(s.store, sink, s.logger)
			sink.afterAppend = idx.onAppended
			sink.onPruneShift = idx.onPruned
			s.secretAuditIndex = idx
			idx.start()
		}
		s.startSecretAuditPruneTicker()
	})
}

// ValidateSecretAuditSink applies the boot policy after New has attempted to
// open the writer. Strict mode is the production default; the explicit false
// value remains useful to tests and emergency recovery, while metrics and drop
// accounting still make the degraded state visible. When an external witness
// is already installed, also runs ValidateSecretAuditWitness.
func (s *Service) ValidateSecretAuditSink() error {
	if s == nil {
		return nil
	}
	s.ensureSecretAuditSink()
	if s.secretAuditFile != nil {
		if err := s.secretAuditFile.Sync(); err != nil {
			s.secretAuditInitErr = fmt.Errorf("sync secret audit sink: %w", err)
		}
	}
	if s.secretAuditInitErr != nil && s.cfg.SecretAuditStrictBoot {
		return fmt.Errorf("initialize secret audit sink: %w", s.secretAuditInitErr)
	}
	if err := s.ValidateSecretAuditWitness(); err != nil {
		return err
	}
	return nil
}

// startSecretAuditPruneTicker runs retention once at start and once per day.
// Stopped by CloseSecretAuditSink — which awaits this goroutine before closing
// the writer channel.
func (s *Service) startSecretAuditPruneTicker() {
	if s == nil || s.secretAuditFile == nil {
		return
	}
	if s.secretAuditPruneStop != nil {
		return
	}
	stop := make(chan struct{})
	s.secretAuditPruneStop = stop
	s.secretAuditPruneDone.Add(1)
	go func() {
		defer s.secretAuditPruneDone.Done()
		_ = s.PruneSecretAudit(context.Background())
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = s.PruneSecretAudit(context.Background())
			}
		}
	}()
}

func secretAuditDataDir(dbPath string) string {
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return ""
	}
	return filepath.Dir(dbPath)
}

// startSecretAuditBootVerify proves, off the boot path, the prefix a
// checkpoint boot accepted on the writer's word. It is the same full pass
// an operator can request (VerifySecretAuditChain); the difference is what
// a failure means here: the node is already running, so instead of refusing
// to start it withholds local audit reads, disables the index, and raises
// the critical alert. Evidence keeps being appended — the break is at a
// known offset and everything after it still links.
func (s *Service) startSecretAuditBootVerify() {
	if s == nil || s.secretAuditFile == nil {
		return
	}
	s.secretAuditBootVerify.Add(1)
	go func() {
		defer s.secretAuditBootVerify.Done()
		report, err := s.VerifySecretAuditChain(context.Background())
		switch {
		case err != nil:
			// Could not run (busy, sink gone): leave it to the operator
			// endpoint and the daily retention pass; do not claim either way.
			if s.logger != nil {
				s.logger.Warn("secret audit background verification did not run", "err", err)
			}
		case report.OK:
			if s.logger != nil {
				s.logger.Info("secret audit chain fully verified after checkpoint boot",
					"records", report.Records, "bytes", report.Bytes, "duration_ms", report.DurationMS)
			}
		default:
			s.secretAuditChainBroken.Store(true)
			if s.secretAuditIndex != nil {
				s.secretAuditIndex.markBroken(errors.New(report.Error))
			} else {
				secretAuditIndexChainBreaks.Add(1)
			}
			if s.logger != nil {
				s.logger.Error("secret audit chain failed full verification after checkpoint boot; local audit reads withheld until repaired",
					"error", report.Error, "records", report.Records, "bytes", report.Bytes)
			}
		}
	}()
}

func (s *Service) secretAuditSink() SecretAuditSink {
	if s == nil {
		return nil
	}
	s.ensureSecretAuditSink()
	return s.secretAudit
}

func (s *Service) auditActor() string {
	if s == nil {
		return ""
	}
	if c := s.Cluster(); c != nil {
		return c.SelfNodeID()
	}
	return ""
}

// BeforeAuditSinkClose has fn run once, just before the audit writer closes
// (CloseSecretAuditSink): for a part of sandboxd that holds records it
// still owes the log, such as the WASM driver's owed gap marks (#2057).
// fn may Emit; it must not wait for anything a shutdown holds.
func (s *Service) BeforeAuditSinkClose(fn func()) {
	if s == nil || fn == nil {
		return
	}
	s.auditCloseMu.Lock()
	s.auditCloseHooks = append(s.auditCloseHooks, fn)
	s.auditCloseMu.Unlock()
}

// runAuditCloseHooks runs and forgets the BeforeAuditSinkClose hooks, so a
// second close runs none.
func (s *Service) runAuditCloseHooks() {
	s.auditCloseMu.Lock()
	hooks := s.auditCloseHooks
	s.auditCloseHooks = nil
	s.auditCloseMu.Unlock()
	for _, fn := range hooks {
		fn()
	}
}

// CloseSecretAuditSink flushes and stops the file writer. Idempotent.
// Stops retention first and awaits it so Prune cannot race Close's channel close.
func (s *Service) CloseSecretAuditSink() {
	if s == nil {
		return
	}
	s.stopSecretAuditWitnessLoop()
	s.stopSecretAuditExportLoop()
	if stop := s.secretAuditPruneStop; stop != nil {
		select {
		case <-stop:
		default:
			close(stop)
		}
		s.secretAuditPruneStop = nil
		s.secretAuditPruneDone.Wait()
	}
	// Before the writer: the evaluator may still emit a mode-change record.
	s.stopAPIFloodEvaluator()
	s.runAuditCloseHooks()
	// After the hooks, which may end workers: the gap marks taken so far
	// are written before the writer closes (#2431).
	s.workerGaps.close()
	if f := s.secretAuditFile; f != nil {
		f.Close()
	}
	// After the writer, which has flushed its queue and spill: nothing can
	// append behind this last bounded export.
	s.drainSecretAuditExportAtShutdown()
	// After the writer: its final drain may still hand batches to the index.
	s.secretAuditIndex.Close()
	s.secretAuditBootVerify.Wait()
}

func emitSecretAudit(sink SecretAuditSink, sandboxID, ref, actor, correlationID, incarnationID string, err error) {
	emitSecretAuditOwned(sink, sandboxID, ref, actor, correlationID, incarnationID, "", err)
}

func emitSecretAuditOwned(sink SecretAuditSink, sandboxID, ref, actor, correlationID, incarnationID, ownerRef string, err error) {
	emitSecretOpenEvent(sink, secretOpenEvent(sandboxID, ref, actor, correlationID, incarnationID, ownerRef), err)
}

// secretOpenEvent is a secret-open record before its outcome is known.
// actor and node_id keep meaning the writing node; who asked is Caller.
func secretOpenEvent(sandboxID, ref, actor, correlationID, incarnationID, ownerRef string) SecretAuditEvent {
	return SecretAuditEvent{
		Actor:         actor,
		SandboxID:     sandboxID,
		Ref:           ref,
		CorrelationID: strings.TrimSpace(correlationID),
		NodeID:        actor,
		IncarnationID: strings.TrimSpace(incarnationID),
		OwnerRef:      strings.TrimSpace(ownerRef),
		Kind:          secretAuditKindSecretOpen,
	}
}

// emitSecretOpenEvent stamps the outcome and time on ev and hands it to sink.
func emitSecretOpenEvent(sink SecretAuditSink, ev SecretAuditEvent, err error) {
	if sink == nil {
		return
	}
	if ev.CorrelationID == "" {
		ev.CorrelationID = newSecretAuditCorrelationID()
	}
	ev.Time = time.Now().UTC()
	ev.Result, ev.Reason = secretAuditResultSuccess, secretAuditReasonOK
	if err != nil {
		ev.Result = secretAuditResultFailure
		ev.Reason = classifySecretAuditReason(err)
	}
	sink.Emit(ev)
}

// beginSecretAuditFor records decrypt latency/error metrics and emits one
// secret-open record when the returned closure runs; it never blocks on
// audit I/O. The tenant owner makes the record authorize and describe itself
// without a Raft lookup (plans/audit-export-connectors.md). The correlation
// id and the caller come from ctx (plans/identity-and-access.md §5.8), so
// every open names the request or the subsystem behind it; with no id in
// ctx a fresh one is minted. The caller is resolved when the open starts,
// through the rolling-upgrade gate.
func (s *Service) beginSecretAuditFor(ctx context.Context, sandboxID, ref, actor, incarnationID, ownerRef string) func(error) {
	ev := secretOpenEvent(sandboxID, ref, actor, correlationIDFromContext(ctx), incarnationID, ownerRef)
	ev.Caller = s.auditCaller(ctx)
	sink := s.secretAuditSink()
	metricDone := beginClusterSecretOpen()
	return func(err error) {
		metricDone(err)
		emitSecretOpenEvent(sink, ev, err)
	}
}

// emitEgressAudit records a host-mediated egress destination for sandboxID.
// Async via the sink; nil sink / disabled attribution is a no-op (no panic).
// Bytes stay on the netstats totals path — per-destination bytes are not claimed.
func (s *Service) emitEgressAudit(sandboxID, network, destination string) {
	if s == nil || !s.cfg.EgressAttributionEnabled {
		return
	}
	sandboxID = strings.TrimSpace(sandboxID)
	destination = strings.TrimSpace(destination)
	if sandboxID == "" || destination == "" {
		return
	}
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	actor := s.auditActor()
	incarnationID, ownerRef := s.auditIdentityFor(sandboxID)
	sink.Emit(SecretAuditEvent{
		Time:          time.Now().UTC(),
		Actor:         actor,
		SandboxID:     sandboxID,
		Result:        secretAuditResultSuccess,
		Reason:        secretAuditReasonOK,
		NodeID:        actor,
		Kind:          secretAuditKindEgress,
		Destination:   destination,
		Network:       strings.TrimSpace(network),
		IncarnationID: incarnationID,
		OwnerRef:      ownerRef,
	})
}

// EgressAuditObserver returns a non-blocking callback for wasm/isolate mediators.
// Safe to install when attribution is disabled (returns a no-op).
func (s *Service) EgressAuditObserver() func(sandboxID, network, destination string) {
	if s == nil || !s.cfg.EgressAttributionEnabled {
		return func(string, string, string) {}
	}
	return func(sandboxID, network, destination string) {
		s.emitEgressAudit(sandboxID, network, destination)
	}
}

func newSecretAuditCorrelationID() string {
	return auditlog.NewCorrelationID()
}

// ContextWithSecretAuditCorrelation attaches correlationID for audited loads
// (include_env, etc.). Empty id is a no-op. It is the same context key the
// API edge fills for every authenticated request and the cluster forward
// helper sends to peers, so one call's records share one id on every node.
func ContextWithSecretAuditCorrelation(ctx context.Context, correlationID string) context.Context {
	return auditlog.ContextWithCorrelationID(ctx, correlationID)
}

func correlationIDFromContext(ctx context.Context) string {
	return auditlog.CorrelationIDFromContext(ctx)
}

func classifySecretAuditReason(err error) string {
	if err == nil {
		return secretAuditReasonOK
	}
	switch {
	case errors.Is(err, secrets.ErrNotFound):
		return secretAuditReasonNotFound
	case errors.Is(err, secrets.ErrRecipientDenied):
		return secretAuditReasonRecipientDenied
	case errors.Is(err, secrets.ErrVersionMismatch):
		return secretAuditReasonVersionMismatch
	case errors.Is(err, secrets.ErrDecryptFailed):
		return secretAuditReasonDecryptFailed
	}
	// Cipher.Decrypt and local seal paths may not wrap sentinels yet.
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not found"):
		return secretAuditReasonNotFound
	case strings.Contains(msg, "not allowed to open"):
		return secretAuditReasonRecipientDenied
	case strings.Contains(msg, "version mismatch"):
		return secretAuditReasonVersionMismatch
	case strings.Contains(msg, "decrypt"), strings.Contains(msg, "sealed blob"), strings.Contains(msg, "cipher"):
		return secretAuditReasonDecryptFailed
	default:
		return secretAuditReasonError
	}
}

// sandboxIDFromSecretRef extracts the sandbox id from
// cluster-secret://sandbox/{id}/vN or .../i/{inc}/vN. Returns "" when the ref
// is not that shape.
func sandboxIDFromSecretRef(ref string) string {
	parsed, err := secrets.ParseRef(ref)
	if err != nil {
		return ""
	}
	return parsed.SandboxID
}

func registryAuditRef(sandboxID string) string {
	return "registry:" + strings.TrimSpace(sandboxID)
}

func mountsAuditRef(sandboxID string) string {
	return "mounts:" + strings.TrimSpace(sandboxID)
}

func envAuditRef(sandboxID string) string {
	return "env:" + strings.TrimSpace(sandboxID)
}

// memSecretAuditSink captures events for tests.
type memSecretAuditSink struct {
	mu     sync.Mutex
	events []SecretAuditEvent
}

func (m *memSecretAuditSink) Emit(ev SecretAuditEvent) {
	if m == nil {
		return
	}
	ensureSecretAuditEventID(&ev)
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	m.mu.Lock()
	m.events = append(m.events, ev)
	m.mu.Unlock()
}

func (m *memSecretAuditSink) Events() []SecretAuditEvent {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SecretAuditEvent, len(m.events))
	copy(out, m.events)
	return out
}
