package service

import (
	"expvar"
	"os"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/scaleobs"
)

// How slow the audit disk is, and how much waits for it (#2610). A slow
// disk fails no write, so aerolvm_secret_audit_sink_healthy stays 1, but
// every durable record waits on it. A move's handoff pin spends about
// seven fsyncs: three for its record (the log, then the tip file and its
// folder), on the one writer behind every record queued ahead of it, and
// four for the witness receipt and tip, under the ship lock. No budget
// bounds them (#2609). SandboxdAuditFsyncSlow reads the fsync histogram.

// auditFsyncBounds are the buckets of both histograms. A healthy EBS disk
// syncs in 1 to 5 ms (gp3 2-5 ms under load, io2 about 1 ms: the Raft log
// benches), so the low buckets tell those apart. SandboxdAuditFsyncSlow
// (setup/prometheus/sandboxd-alerts.yml) names the buckets at or below
// 100 ms: keep 100 ms a bound, and name a new bound under it there too.
// TestAuditFsyncBucketNames and TestAuditDiskAlertRules hold the two to
// each other.
var auditFsyncBounds = []time.Duration{
	time.Millisecond,
	5 * time.Millisecond,
	10 * time.Millisecond,
	25 * time.Millisecond,
	50 * time.Millisecond,
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
	5 * time.Second,
}

var (
	// auditFsyncSeconds times every fsync of the audit log, and of the
	// state files sandboxd writes durably beside it (writeFileAtomicDurable:
	// the log's tip and checkpoint, witness receipts, the export cursor,
	// identity files): each file's fsync and its folder's. The writer
	// syncs the log every second even when idle, so a node gives a few
	// samples a second. The prune's rewrite of the whole file and boot's
	// tail repair are left out: a rare bulk fsync says nothing about the
	// latency records see.
	auditFsyncSeconds = scaleobs.NewDurationBuckets("aerolvm_audit_fsync_seconds_bucket", auditFsyncBounds...)
	// auditWriteSeconds times each durable write on the writer: the flock,
	// the append, its fsync and the tip. It is what a durable caller
	// (EmitDurable, EmitDurableBatch, a move's pin) waits for once its
	// request is at the front of the queue. A buffered write (Emit) syncs
	// later, on the ticker, and is not counted.
	auditWriteSeconds = scaleobs.NewDurationBuckets("aerolvm_audit_write_seconds_bucket", auditFsyncBounds...)

	// activeAuditSink is the sink aerolvm_audit_queue_depth reads: the one
	// the Service wired last (one per daemon; tests wire many). Close
	// clears it.
	activeAuditSink atomic.Pointer[fileAuditSink]
)

func init() {
	// The requests waiting for the writer, read at scrape time: the writer
	// cannot update a gauge while it waits on a slow fsync, which is when
	// the queue grows. Its cap is SB_AUDIT_QUEUE_MAX. A full queue drops a
	// buffered record (a gap marker, or the enterprise spill) and holds a
	// durable caller until a slot frees.
	expvar.Publish("aerolvm_audit_queue_depth", expvar.Func(func() any {
		if s := activeAuditSink.Load(); s != nil {
			return len(s.ch)
		}
		return 0
	}))
}

// timedFsync runs sync and records how long it took in
// aerolvm_audit_fsync_seconds, failed or not.
func timedFsync(sync func() error) error {
	start := time.Now()
	err := sync()
	auditFsyncSeconds.Observe(time.Since(start))
	return err
}

// syncLog fsyncs the audit log, timed. fsyncLog is the sync itself:
// (*os.File).Sync, or a test's slow disk.
func (s *fileAuditSink) syncLog() error {
	sync := s.fsyncLog
	if sync == nil {
		sync = (*os.File).Sync
	}
	return timedFsync(func() error { return sync(s.file) })
}
