package worker

import (
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var workerEgressIDForm = regexp.MustCompile(`^ae-[0-9a-f]{32}$`)

// TestWorkerEgressPostAndSpillShareOneID is #2290: a post can time out at
// the worker and still reach the ingest. The worker then spills the record
// too, and sandboxd sees two copies. The post's id header and the spill
// line's event id are the same id, so sandboxd keeps one.
func TestWorkerEgressPostAndSpillShareOneID(t *testing.T) {
	t.Cleanup(func() { workerEgressIngestDown.Store(nil) })
	client := workerEgressHTTP
	t.Cleanup(func() { workerEgressHTTP = client })

	for _, tc := range []struct {
		name   string
		answer func(w http.ResponseWriter, release <-chan struct{})
		// timeout: how long the worker waits for the answer. Short only
		// where the worker must give up. A case whose ingest answers had
		// the same 100 ms: on a loaded runner its answer came later, the
		// worker gave up, and the spill line said posted.
		timeout time.Duration
		spilled bool
		// posted: the spill line says its post got no answer, so it may
		// have reached the ingest.
		posted bool
	}{
		{
			name: "the ingest answers after the worker gave up",
			answer: func(w http.ResponseWriter, release <-chan struct{}) {
				<-release
				w.WriteHeader(http.StatusAccepted)
			},
			timeout: 100 * time.Millisecond,
			spilled: true,
			posted:  true,
		},
		{
			name: "the ingest answers 503",
			answer: func(w http.ResponseWriter, _ <-chan struct{}) {
				http.Error(w, "sandbox validation unavailable", http.StatusServiceUnavailable)
			},
			timeout: 10 * time.Second,
			spilled: true,
		},
		{
			// A slow answer is an answer: as a busy runner gives one.
			name: "the ingest answers 503 slowly",
			answer: func(w http.ResponseWriter, _ <-chan struct{}) {
				time.Sleep(150 * time.Millisecond)
				http.Error(w, "sandbox validation unavailable", http.StatusServiceUnavailable)
			},
			timeout: 10 * time.Second,
			spilled: true,
		},
		{
			name: "the ingest takes it",
			answer: func(w http.ResponseWriter, _ <-chan struct{}) {
				w.WriteHeader(http.StatusAccepted)
			},
			timeout: 10 * time.Second,
		},
		{
			name: "the ingest takes it slowly",
			answer: func(w http.ResponseWriter, _ <-chan struct{}) {
				time.Sleep(150 * time.Millisecond)
				w.WriteHeader(http.StatusAccepted)
			},
			timeout: 10 * time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workerEgressHTTP = &http.Client{Timeout: tc.timeout}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			release := make(chan struct{})
			t.Cleanup(func() { close(release); _ = ln.Close() })
			port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
			got := make(chan string, 1)
			sentAt := make(chan string, 1)
			mux := http.NewServeMux()
			mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
				got <- r.Header.Get(workerEgressEventIDHdr)
				sentAt <- r.Header.Get(workerEgressSentHdr)
				tc.answer(w, release)
			})
			go func() { _ = http.Serve(ln, mux) }()

			dir := t.TempDir()
			spill := newWorkerEgressSpiller(dir, "n1") // not started: drained by hand
			postOrSpillWorkerEgress(egressAuditJob{
				port: port, capability: "cap", spill: spill, node: "n1",
				sandboxID: "sb-1", network: "tcp", address: "1.1.1.1:443",
			})
			var posted string
			select {
			case posted = <-got:
			case <-time.After(2 * time.Second):
				t.Fatal("ingest not called")
			}
			if !workerEgressIDForm.MatchString(posted) {
				t.Fatalf("%s = %q, want an id like auditlog.NewEventID's", workerEgressEventIDHdr, posted)
			}
			sent := <-sentAt
			us, err := strconv.ParseInt(sent, 10, 64)
			if err != nil || time.Since(time.UnixMicro(us)).Abs() > 5*time.Second {
				t.Fatalf("%s = %q, want the time of the post in Unix microseconds", workerEgressSentHdr, sent)
			}
			if _, err := spill.drainOnce(nil); err != nil {
				t.Fatal(err)
			}
			recs := readWorkerSpillRecords(t, dir)
			if !tc.spilled {
				if len(recs) != 0 {
					t.Fatalf("a record the ingest took was spilled: %+v", recs)
				}
				return
			}
			if len(recs) != 1 || recs[0].EventID != posted {
				t.Fatalf("spilled %+v, want one record with the posted id %s", recs, posted)
			}
			if recs[0].Posted != tc.posted {
				t.Fatalf("the spill line's posted mark is %v, want %v", recs[0].Posted, tc.posted)
			}
		})
	}
}

// Each record gets its own id, and a job that already has one keeps it.
func TestWorkerEgressIDPerRecord(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	got := make(chan string, 3)
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get(workerEgressEventIDHdr)
		w.WriteHeader(http.StatusAccepted)
	})
	go func() { _ = http.Serve(ln, mux) }()
	job := egressAuditJob{port: port, capability: "cap", sandboxID: "sb-1", address: "1.1.1.1:443"}
	postOrSpillWorkerEgress(job)
	postOrSpillWorkerEgress(job)
	job.eventID = "ae-0123456789abcdef0123456789abcdef"
	postOrSpillWorkerEgress(job)
	var ids []string
	for range 3 {
		select {
		case id := <-got:
			ids = append(ids, id)
		case <-time.After(2 * time.Second):
			t.Fatal("ingest not called")
		}
	}
	if ids[0] == "" || ids[0] == ids[1] {
		t.Fatalf("two records got ids %q and %q, want two ids", ids[0], ids[1])
	}
	if ids[2] != job.eventID {
		t.Fatalf("a job's own id became %q", ids[2])
	}
}

// A record that skips the post (the ingest did not answer a moment ago)
// still gets an id on its spill line, so the drain can key it.
func TestWorkerEgressSkippedPostSpillsWithAnID(t *testing.T) {
	t.Cleanup(func() { workerEgressIngestDown.Store(nil) })
	workerEgressIngestDown.Store(&ingestDown{port: "1", until: time.Now().Add(time.Minute)})
	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n1")
	postOrSpillWorkerEgress(egressAuditJob{port: "1", capability: "cap", spill: spill, node: "n1", sandboxID: "sb-1", address: "1.1.1.1:443"})
	if _, err := spill.drainOnce(nil); err != nil {
		t.Fatal(err)
	}
	recs := readWorkerSpillRecords(t, dir)
	if len(recs) != 1 || !workerEgressIDForm.MatchString(recs[0].EventID) {
		t.Fatalf("spilled %+v, want one record with an id", recs)
	}
	// Never posted, so no posted copy can come: sandboxd keeps no key.
	if recs[0].Posted {
		t.Fatal("a record that was never posted is marked posted")
	}
}
