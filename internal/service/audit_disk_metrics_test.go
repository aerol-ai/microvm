package service

import (
	"expvar"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/scaleobs"
)

// auditSlowLabels are the buckets above 500 ms. A planted 600 ms fsync
// lands in one of them, and a healthy disk in none.
var auditSlowLabels = []string{"le_1s", "le_5s", "le_inf"}

func auditSlowCount(b *scaleobs.DurationBuckets) int64 {
	var n int64
	for _, label := range auditSlowLabels {
		n += b.Value(label)
	}
	return n
}

// plantedSlowDisk is an fsync that takes at least 600 ms while armed.
type plantedSlowDisk struct{ armed atomic.Bool }

const plantedFsync = 600 * time.Millisecond

func (p *plantedSlowDisk) sync(f *os.File) error {
	if p.armed.Load() {
		time.Sleep(plantedFsync)
	}
	return f.Sync()
}

// A slow disk shows in aerolvm_audit_fsync_seconds, at the log's own
// fsync and at a state file's, and a durable write that waited for it in
// aerolvm_audit_write_seconds (#2610). Nothing else measured it: the
// sink stays healthy, because no write fails.
func TestAuditFsyncHistogramRecordsAPlantedSlowFsync(t *testing.T) {
	for _, tc := range []struct {
		name string
		// write does one durable write, with the disk slow when slow is
		// set.
		write func(t *testing.T, slow bool)
		// slowWrite: the write histogram sees the planted fsync too.
		slowWrite bool
	}{
		{name: "the log's fsync, in a durable write", slowWrite: true, write: func(t *testing.T, slow bool) {
			disk := &plantedSlowDisk{}
			sink, err := newFileAuditSinkFrom(t.TempDir(), fileAuditSinkOptions{fsyncLog: disk.sync})
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			// Armed for the whole write: if the ticker's sync takes the
			// writer first, the write's own fsync is still planted.
			disk.armed.Store(slow)
			if _, err := sink.EmitDurableBatch([]SecretAuditEvent{{Result: secretAuditResultSuccess}}); err != nil {
				t.Fatal(err)
			}
			disk.armed.Store(false)
		}},
		{name: "a state file's folder fsync", write: func(t *testing.T, slow bool) {
			syncDir := func(d *os.File) error {
				if slow {
					time.Sleep(plantedFsync)
				}
				return d.Sync()
			}
			if err := writeFileAtomicDurableSync(filepath.Join(t.TempDir(), "secrets.tip"), []byte("head\n"), 0o600, nil, syncDir); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, slow := range []bool{false, true} {
				fsyncs, fsyncSlow := auditFsyncSeconds.Count(), auditSlowCount(auditFsyncSeconds)
				writes, writeSlow := auditWriteSeconds.Count(), auditSlowCount(auditWriteSeconds)
				tc.write(t, slow)
				if got := auditFsyncSeconds.Count() - fsyncs; got < 2 {
					t.Errorf("slow %v: %d fsyncs recorded, want at least 2 (the file's and its folder's)", slow, got)
				}
				// Only the slow case asks for a slow bucket: on a loaded
				// box a real fsync can pass 500 ms too, so the fast case
				// does not ask for none.
				if slow {
					if got := auditSlowCount(auditFsyncSeconds) - fsyncSlow; got < 1 {
						t.Errorf("the planted %v fsync is in no bucket above 500 ms", plantedFsync)
					}
				}
				if !tc.slowWrite {
					continue
				}
				if got := auditWriteSeconds.Count() - writes; got < 1 {
					t.Errorf("slow %v: the durable write was not recorded", slow)
				}
				if slow {
					if got := auditSlowCount(auditWriteSeconds) - writeSlow; got < 1 {
						t.Errorf("the durable write that waited for the planted %v fsync is in no bucket above 500 ms", plantedFsync)
					}
				}
			}
		})
	}
}

// Each bound gives a bucket named like the ones SandboxdAuditFsyncSlow
// names (setup/prometheus/sandboxd-alerts.yml), and 100 ms, its line, is
// one of them. TestAuditDiskAlertRules (setup/prometheus) holds the alert
// to the bounds; this holds the bounds to the names.
func TestAuditFsyncBucketNames(t *testing.T) {
	want := []string{"le_1ms", "le_5ms", "le_10ms", "le_25ms", "le_50ms", "le_100ms", "le_250ms", "le_500ms", "le_1s", "le_5s", "le_inf"}
	m, ok := expvar.Get("aerolvm_audit_fsync_seconds_bucket").(*expvar.Map)
	if !ok {
		t.Fatal("aerolvm_audit_fsync_seconds_bucket is not published")
	}
	got := map[string]bool{}
	m.Do(func(kv expvar.KeyValue) { got[kv.Key] = true })
	if len(got) != len(want) {
		t.Errorf("%d buckets, want %d: %v", len(got), len(want), got)
	}
	for _, label := range want {
		if !got[label] {
			t.Errorf("no bucket %s", label)
		}
	}
	if !got["le_100ms"] {
		t.Error("100 ms, the alert's line, is no bound")
	}
}

// aerolvm_audit_queue_depth is what waits for the writer, read at scrape
// time from the wired sink, so it shows a queue behind a write that is
// stuck on the disk. Closing that sink takes it back to 0, and closing
// another sink does not. The sink is a bare one: a Service's sink also
// gets the boot prune's request, which can join the queue at any time.
func TestAuditQueueDepthReadsTheWiredSink(t *testing.T) {
	depth := func() int {
		t.Helper()
		v, ok := expvar.Get("aerolvm_audit_queue_depth").(expvar.Func)
		if !ok {
			t.Fatal("aerolvm_audit_queue_depth is not published")
		}
		n, ok := v().(int)
		if !ok {
			t.Fatalf("aerolvm_audit_queue_depth is %T", v())
		}
		return n
	}
	prev := activeAuditSink.Load()
	t.Cleanup(func() { activeAuditSink.Store(prev) })

	sink, err := newFileAuditSinkFrom(t.TempDir(), fileAuditSinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	sink.writeHook = func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}
	activeAuditSink.Store(sink)
	sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess})
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the writer never took the first record")
	}
	const queued = 5
	for range queued {
		sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess})
	}
	if got := depth(); got != queued {
		t.Errorf("depth with the writer stuck = %d, want %d", got, queued)
	}

	other, err := newFileAuditSinkFrom(t.TempDir(), fileAuditSinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
	if activeAuditSink.Load() != sink {
		t.Error("closing another sink unwired this one")
	}

	sink.writeHook = nil
	close(release)
	if err := sink.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := depth(); got != 0 {
		t.Errorf("depth after the writer caught up = %d, want 0", got)
	}
	sink.Close()
	if activeAuditSink.Load() != nil {
		t.Error("the closed sink is still wired")
	}
	if got := depth(); got != 0 {
		t.Errorf("depth with no sink = %d, want 0", got)
	}
}

// The Service wires the sink it opens for the gauge, and closing it
// unwires it.
func TestServiceWiresItsAuditSinkForTheQueueGauge(t *testing.T) {
	prev := activeAuditSink.Load()
	t.Cleanup(func() { activeAuditSink.Store(prev) })
	svc := &Service{}
	sink := withAuditLog(t, svc, false, nil)
	if activeAuditSink.Load() != sink {
		t.Fatal("the Service did not wire its sink for the gauge")
	}
	svc.CloseSecretAuditSink()
	if activeAuditSink.Load() != nil {
		t.Error("the Service's closed sink is still wired")
	}
}
