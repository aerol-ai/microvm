package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
)

// stopDrainState gives a test the process-wide stop state as a fresh
// worker has it, and puts it back after.
func stopDrainState(t *testing.T) {
	t.Helper()
	// stopWorker marks the stop begun for the whole process: a later
	// test's signalReady must still write its ready byte.
	readyPipeState(t)
	prev := workerEgressSpill.Load()
	t.Cleanup(func() {
		if s := workerEgressSpill.Swap(prev); s != nil && s != prev {
			s.Close()
		}
		workerEgressDraining.Store(false)
		resetHeldWorkerEgress()
	})
	workerEgressDraining.Store(false)
	resetHeldWorkerEgress()
}

func resetHeldWorkerEgress() {
	takeHeldWorkerEgress(true)
	workerEgressHeld.mu.Lock()
	workerEgressHeld.idle = nil
	workerEgressHeld.mu.Unlock()
}

// exitWaits stands in waitForWorkerExit for a test: a record made after
// the last write waits until free, and is counted. Registered after
// stopDrainState, its cleanup frees the waiters first, so they let go of
// the held-jobs lock before stopDrainState's cleanup takes it.
type exitWaits struct {
	n       atomic.Int32
	release chan struct{}
	once    sync.Once
}

func standInWorkerExit(t *testing.T) *exitWaits {
	t.Helper()
	w := &exitWaits{release: make(chan struct{})}
	prev, prevW := waitForWorkerExit, exitStandIn
	waitForWorkerExit = func() {
		w.n.Add(1)
		<-w.release
	}
	exitStandIn = w
	t.Cleanup(func() {
		w.free()
		waitForWorkerExit, exitStandIn = prev, prevW
	})
	return w
}

// exitStandIn is the running test's stand-in (standInWorkerExit).
var exitStandIn *exitWaits

func (w *exitWaits) free() { w.once.Do(func() { close(w.release) }) }

// lockSpill takes the spill file's lock, as a slow fsync holds an append:
// the last write waits in it. unlock lets it go.
func lockSpill(t *testing.T, s *workerEgressSpiller) (unlock func()) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(s.file.LockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	lf, err := os.OpenFile(s.file.LockPath, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	unlock = func() {
		once.Do(func() {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			_ = lf.Close()
		})
	}
	t.Cleanup(unlock)
	return unlock
}

// postWaitTimer times a drain from start to the end of its wait for the
// posts out (workerStopPostsAwaited): the part StopPostWait and
// workerStopSettle bound. The last write after it is bounded by the rest
// of the grace only, so a check that timed the whole drain timed the
// disk's fsync too, and failed on a busy runner (#2450).
type postWaitTimer struct {
	start  time.Time
	waited time.Duration // -1 until the hook ran
}

// timePostWait sets the timer's hook. slow > 0 stands in a busy disk: the
// last write then waits on the spill lock that long, as on a slow fsync.
func timePostWait(t *testing.T, spill *workerEgressSpiller, slow time.Duration) *postWaitTimer {
	t.Helper()
	pt := &postWaitTimer{waited: -1}
	workerStopPostsAwaited = func() {
		pt.waited = time.Since(pt.start)
		if slow > 0 {
			time.AfterFunc(slow, lockSpill(t, spill))
		}
	}
	t.Cleanup(func() { workerStopPostsAwaited = nil })
	return pt
}

func spillCut(s *workerEgressSpiller) bool {
	s.intake.RLock()
	defer s.intake.RUnlock()
	return s.cut
}

// hungIngest is an ingest that takes every connection and never answers,
// as one stuck behind a stalled sandboxd: each post waits out its timeout.
func hungIngest(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
}

// heldPosting counts the held jobs whose post is out.
func heldPosting() int {
	workerEgressHeld.mu.Lock()
	defer workerEgressHeld.mu.Unlock()
	n := 0
	for h := range workerEgressHeld.jobs {
		if h.posting {
			n++
		}
	}
	return n
}

// #2315: a stop with the ingest hung. The posters hold one post each, the
// rest wait in their queue. The stop drain writes every record, marks the
// held ones posted, and waits for a post no longer than StopPostWait.
func TestStopDrainTakesHeldAndQueuedRecords(t *testing.T) {
	stopDrainState(t)
	port := hungIngest(t)
	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n-stop")
	spill.start()
	workerEgressSpill.Store(spill)
	ensureWorkerEgressPool()
	dropped, batches := workerEgressDropped.Load(), workerEgressSpillBatches.Value()

	const n = 1000
	for i := range n {
		sendWorkerEgress(workerEgressQ, egressAuditJob{
			port: port, capability: "cap", node: "n-stop", spill: spill,
			sandboxID: "sb-1", network: "tcp", address: fmt.Sprintf("d%d.example:443", i),
		})
	}
	waitFor(t, "every poster to hold a post", func() bool { return heldPosting() == workerEgressWorkers })

	start := time.Now()
	if err := drainWorkerEgress(); err != nil {
		t.Fatalf("drain: %v", err)
	}
	// A post waits out workerEgressHTTP's 2 s timeout: a drain that waited
	// for one would take that long.
	if took := time.Since(start); took < StopPostWait || took > time.Second {
		t.Fatalf("the drain took %v: want the posts out given %v, and no more", took, StopPostWait)
	}
	got := readWorkerSpillRecords(t, dir)
	if len(got) != n {
		t.Fatalf("spilled %d records, want %d", len(got), n)
	}
	seen := map[string]bool{}
	ids := map[string]bool{}
	posted := 0
	for _, rec := range got {
		if rec.Kind != "egress" || rec.Capability != "cap" || rec.Result != "success" {
			t.Fatalf("record %+v", rec)
		}
		seen[rec.Destination], ids[rec.EventID] = true, true
		if rec.Posted {
			posted++
		}
	}
	if len(seen) != n || len(ids) != n {
		t.Fatalf("%d destinations and %d event ids, want %d each", len(seen), len(ids), n)
	}
	if posted != workerEgressWorkers {
		t.Fatalf("%d records marked posted, want the %d held in a post", posted, workerEgressWorkers)
	}
	if d := workerEgressDropped.Load() - dropped; d != 0 {
		t.Fatalf("dropped %d records, want 0", d)
	}
	if b := workerEgressSpillBatches.Value() - batches; b != 1 {
		t.Fatalf("%d appends, want the one last write", b)
	}
}

// #2315, fail closed: after the stop, a dial is refused before it opens a
// socket, and the refusal is recorded and written by the last write.
func TestStopRefusesNewEgressAndRecordsIt(t *testing.T) {
	stopDrainState(t)
	dir := filepath.Join(t.TempDir(), "audit")
	t.Setenv("SB_EGRESS_ATTRIBUTION_ENABLED", "true")
	t.Setenv("SB_AUDIT_INGEST_PORT", "")
	t.Setenv("SB_AUDIT_SPILL_DIR", dir)
	t.Setenv("SB_NODE_ID", "n-refuse")
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	var mu sync.Mutex
	accepted := 0
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted++
			mu.Unlock()
			_ = c.Close()
		}
	}()
	m := newNetMediator()
	installDefaultEgressObserver(m, func(string) (egressAuditBinding, bool) {
		return egressAuditBinding{capability: "cap-1", incarnationID: "inc-1"}, true
	})
	addr := backend.Addr().String()
	conn, err := m.DialContext(context.Background(), "sb-1", "tcp", addr)
	if err != nil {
		t.Fatalf("a dial before the stop: %v", err)
	}
	_ = conn.Close()
	waitFor(t, "the first connection", func() bool { mu.Lock(); defer mu.Unlock(); return accepted == 1 })

	m.refuseNewEgress()
	_, err = m.DialContext(context.Background(), "sb-1", "tcp", addr)
	var denied *wasmengine.EgressDeniedError
	if !errors.As(err, &denied) || denied.Reason != reasonWorkerStopping || denied.Host != "127.0.0.1" || !errors.Is(err, wasmengine.ErrNetworkEgressBlocked) {
		t.Fatalf("a dial after the stop = %v, want a worker_stopping denial", err)
	}
	if err := drainWorkerEgress(); err != nil {
		t.Fatalf("drain: %v", err)
	}
	mu.Lock()
	if accepted != 1 {
		t.Fatalf("the backend saw %d connections, want 1: the refused dial reached it", accepted)
	}
	mu.Unlock()
	var made, refused int
	for _, rec := range readWorkerSpillRecords(t, dir) {
		switch {
		case rec.Result == "success" && rec.Destination == addr:
			made++
		case rec.Result == "failure" && rec.Reason == reasonWorkerStopping && rec.Destination == addr && rec.Capability == "cap-1":
			refused++
		default:
			t.Fatalf("unexpected record %+v", rec)
		}
	}
	if made != 1 || refused != 1 {
		t.Fatalf("%d connection records and %d refusals, want 1 each", made, refused)
	}
}

// #2315 review (P3-B): a dial already under way when the worker stops is
// cut and refused, and its refusal is recorded before refuseNewEgress
// returns, so the drain after it writes it. A dial still out after
// workerStopDialWait is counted (worker_stopped) instead, and records
// nothing when it comes back. None is admitted, and a direct dial does not
// reach its destination once the stop began.
func TestStopCutsADialAlreadyUnderWay(t *testing.T) {
	for _, tc := range []struct {
		name string
		// held: where the dial waits. "check": its connect check, before
		// connect(2), which the stop's cancel does not end. "proxy": the
		// operator proxy's answer to its CONNECT, which the cancel ends.
		held string
		// back: the dial is let go while the stop waits for it; else after.
		back                  bool
		wantRecorded, counted int
	}{
		{name: "a direct dial let go while the stop waits", held: "check", back: true, wantRecorded: 1},
		{name: "a direct dial still out after the wait", held: "check", counted: 1},
		{name: "a proxied dial the stop cancels", held: "proxy", wantRecorded: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopDrainState(t)
			backend, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			var accepted atomic.Int32
			go func() {
				for {
					c, err := backend.Accept()
					if err != nil {
						return
					}
					accepted.Add(1)
					_ = c.Close()
				}
			}()
			entered, release := make(chan struct{}), make(chan struct{})
			var first sync.Once
			hold := func() {
				waits := false
				first.Do(func() { waits = true; close(entered) })
				if waits {
					<-release
				}
			}
			var released sync.Once
			let := func() { released.Do(func() { close(release) }) }
			defer let()
			m := newNetMediator()
			addr, sb := backend.Addr().String(), "sb-1"
			if tc.held == "proxy" {
				m.upstream = connectProxyHook(t, addr, hold)
				m.SetPolicy(sb, mustPolicy(t, []string{"pypi.org"}, nil))
				addr = "pypi.org:443"
			} else {
				prev := nodeCheck
				// Only the dial's own check waits: a connection that is
				// admitted is checked again (track), and that must return,
				// so a mediator that lets the dial through fails the test
				// instead of hanging it.
				nodeCheck = func(netip.AddrPort) error { hold(); return nil }
				t.Cleanup(func() { nodeCheck = prev })
			}
			var mu sync.Mutex
			var denials []string
			m.SetEgressDenialObserver(func(_, _, _, reason string) { mu.Lock(); denials = append(denials, reason); mu.Unlock() })
			var made atomic.Bool
			m.SetEgressObserver(func(string, string, string) { made.Store(true) })
			dropped := workerEgressDropped.Load()
			errc := make(chan error, 1)
			go func() {
				conn, err := m.DialContext(context.Background(), sb, "tcp", addr)
				if conn != nil {
					_ = conn.Close()
				}
				errc <- err
			}()
			<-entered
			before := accepted.Load()
			if tc.back {
				refused := make(chan struct{})
				go func() { m.refuseNewEgress(); close(refused) }()
				waitFor(t, "the stop to begin", m.stopping.Load)
				let()
				<-refused
			} else {
				m.refuseNewEgress()
			}
			// A second stop does nothing more: the dials are counted once.
			m.refuseNewEgress()
			mu.Lock()
			recorded := len(denials)
			mu.Unlock()
			let()
			err = <-errc
			var denied *wasmengine.EgressDeniedError
			if !errors.As(err, &denied) || denied.Reason != reasonWorkerStopping {
				t.Fatalf("the dial under way = %v, want a worker_stopping denial", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if recorded != tc.wantRecorded || len(denials) != tc.wantRecorded || made.Load() {
				t.Fatalf("recorded %d by the stop's end, %d in all (%v), made=%v: want %d, none made",
					recorded, len(denials), denials, made.Load(), tc.wantRecorded)
			}
			for _, r := range denials {
				if r != reasonWorkerStopping {
					t.Fatalf("recorded %v, want worker_stopping", denials)
				}
			}
			if d := workerEgressDropped.Load() - dropped; d != int64(tc.counted) {
				t.Fatalf("counted %d as lost, want %d", d, tc.counted)
			}
			if tc.held == "check" {
				// Give a connect that slipped through time to land.
				time.Sleep(20 * time.Millisecond)
				if n := accepted.Load() - before; n != 0 {
					t.Fatalf("the destination saw %d connections after the stop began, want 0", n)
				}
			}
			m.connMu.Lock()
			defer m.connMu.Unlock()
			if len(m.conns) != 0 {
				t.Fatalf("the refused connection is still tracked: %v", m.conns)
			}
		})
	}
}

// stoppedDial decides what a dial that comes back after the stop began
// records. Each way a dial can come back, on its own.
func TestStoppedDialRecords(t *testing.T) {
	failed := errors.New("connection refused")
	for _, tc := range []struct {
		name    string
		counted bool // the stop counted the dials still out
		cut     bool // the stop cancelled this one
		conn    bool // it connected
		err     error
		// want is the reason recorded, "" for none; wantErr the error
		// returned, nil for a worker_stopping denial.
		want    string
		wantErr error
	}{
		{name: "it connected", conn: true, want: reasonWorkerStopping},
		{name: "the stop cancelled it", cut: true, err: context.Canceled, want: reasonWorkerStopping},
		{name: "its connect check saw the stop", err: errDialStopping, want: reasonWorkerStopping},
		{name: "the policy refused it", err: &wasmengine.EgressDeniedError{Host: "10.0.0.1", Port: 443, Reason: reasonBlockedIP}, want: reasonBlockedIP},
		{name: "it failed on its own", err: failed, wantErr: failed},
		{name: "the stop counted it", counted: true, conn: true},
		{name: "the stop counted it, and it was cut", counted: true, cut: true, err: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newNetMediator()
			m.stopping.Store(true)
			m.dialsCounted = tc.counted
			var got []string
			m.SetEgressDenialObserver(func(_, _, _, reason string) { got = append(got, reason) })
			d := &dialUnderWay{cancel: func() {}}
			d.cut.Store(tc.cut)
			var conn, peer net.Conn
			if tc.conn {
				conn, peer = net.Pipe()
				defer peer.Close()
			}
			err := m.stoppedDial(d, conn, tc.err, "sb-1", "tcp", "10.0.0.1:443")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("returned %v, want %v", err, tc.wantErr)
				}
			} else {
				var denied *wasmengine.EgressDeniedError
				wantReason := reasonWorkerStopping
				if tc.want != "" {
					wantReason = tc.want
				}
				if !errors.As(err, &denied) || denied.Reason != wantReason {
					t.Fatalf("returned %v, want a %s denial", err, wantReason)
				}
			}
			if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0] != tc.want) {
				t.Fatalf("recorded %v, want %q", got, tc.want)
			}
			if conn != nil {
				// net.Pipe answers ErrClosedPipe once closed.
				if derr := conn.SetDeadline(time.Time{}); !errors.Is(derr, io.ErrClosedPipe) {
					t.Fatalf("the connection is still open (%v)", derr)
				}
			}
		})
	}
}

// stopControl is the last check before connect(2): once the worker is
// stopping it refuses, so a dial whose earlier checks ran across the stop
// sends no SYN. The stop's cancel cannot do that: net.Dialer does not look
// at its context between Control and the connect. A loopback test cannot
// see a SYN that was sent and then reset, so the check is tested here.
func TestStopControlRefusesOnceStopping(t *testing.T) {
	inner := errors.New("the guard's refusal")
	for _, tc := range []struct {
		name     string
		stopping bool
		guard    error
		want     error
	}{
		{name: "not stopping", want: nil},
		{name: "stopping", stopping: true, want: errDialStopping},
		{name: "the guard refuses first", stopping: true, guard: inner, want: inner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newNetMediator()
			m.stopping.Store(tc.stopping)
			err := m.stopControl(func(string, string, syscall.RawConn) error { return tc.guard })("tcp4", "127.0.0.1:1", nil)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("stopControl = %v, want %v", err, tc.want)
			}
		})
	}
}

// #2315 review (ZZ5): a dial whose connect check still runs when the last
// write is over was counted before it, and never connects: the destination
// sees nothing the audit trail does not.
func TestStopDrainADialUnderWayAtTheLastWrite(t *testing.T) {
	stopDrainState(t)
	exits := standInWorkerExit(t)
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	entered, release := make(chan struct{}), make(chan struct{})
	var released sync.Once
	let := func() { released.Do(func() { close(release) }) }
	defer let()
	prev := nodeCheck
	var first sync.Once
	nodeCheck = func(netip.AddrPort) error {
		waits := false
		first.Do(func() { waits = true; close(entered) })
		if waits {
			<-release
		}
		return nil
	}
	t.Cleanup(func() { nodeCheck = prev })
	dir := filepath.Join(t.TempDir(), "audit")
	t.Setenv("SB_EGRESS_ATTRIBUTION_ENABLED", "true")
	t.Setenv("SB_AUDIT_INGEST_PORT", "")
	t.Setenv("SB_AUDIT_SPILL_DIR", dir)
	t.Setenv("SB_NODE_ID", "n-cut")
	m := newNetMediator()
	installDefaultEgressObserver(m, func(string) (egressAuditBinding, bool) {
		return egressAuditBinding{capability: "cap-cut", incarnationID: "inc-cut"}, true
	})
	made := make(chan error, 1)
	go func() {
		conn, err := m.DialContext(context.Background(), "sb-cut", "tcp", backend.Addr().String())
		if conn != nil {
			_ = conn.Close()
		}
		made <- err
	}()
	<-entered
	m.refuseNewEgress()
	if err := drainWorkerEgress(); err != nil {
		t.Fatalf("drain: %v", err)
	}
	let()
	var dialErr error
	deadline := time.After(10 * time.Second)
	for dialErr == nil {
		select {
		case dialErr = <-made:
			if dialErr == nil {
				t.Fatal("the dial connected after the stop")
			}
		case <-deadline:
			t.Fatal("the dial never came back")
		case <-time.After(time.Millisecond):
			if exits.n.Load() != 0 {
				t.Fatal("the dial made a record after the last write: it was counted already")
			}
		}
	}
	var denied *wasmengine.EgressDeniedError
	if !errors.As(dialErr, &denied) || denied.Reason != reasonWorkerStopping {
		t.Fatalf("the dial = %v, want a worker_stopping denial", dialErr)
	}
	time.Sleep(20 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("the destination saw %d connections, want 0", n)
	}
	if n := exits.n.Load(); n != 0 {
		t.Fatalf("%d records made after the last write began, want 0: the dial was counted", n)
	}
	var stopped int64
	for _, rec := range readWorkerSpillRecords(t, dir) {
		switch {
		case rec.Reason == auditlog.LossWorkerStopped && rec.Kind == "gap":
			stopped += rec.Dropped
		default:
			t.Fatalf("unexpected record %+v", rec)
		}
	}
	if stopped != 1 {
		t.Fatalf("worker_stopped counted %d on disk, want the 1 dial", stopped)
	}
}

// refuseNewEgress waits for a dial that is being admitted (past its
// second stop check, before its record): once it returns, that
// connection's record is queued, and the drain after it takes it.
func TestStopWaitsForADialBeingAdmitted(t *testing.T) {
	stopDrainState(t)
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	entered, release := make(chan struct{}), make(chan struct{})
	prev := nodeCheck
	// The second call is track's, which runs while the dial holds the
	// stop lock for reading.
	var calls atomic.Int32
	nodeCheck = func(netip.AddrPort) error {
		if calls.Add(1) == 2 {
			close(entered)
			<-release
		}
		return nil
	}
	t.Cleanup(func() { nodeCheck = prev })
	m := newNetMediator()
	var made atomic.Bool
	m.SetEgressObserver(func(string, string, string) { made.Store(true) })
	dialed := make(chan error, 1)
	go func() {
		conn, err := m.DialContext(context.Background(), "sb-1", "tcp", backend.Addr().String())
		if conn != nil {
			_ = conn.Close()
		}
		dialed <- err
	}()
	<-entered
	refused := make(chan struct{})
	go func() {
		m.refuseNewEgress()
		close(refused)
	}()
	select {
	case <-refused:
		close(release)
		t.Fatal("refuseNewEgress returned while a dial was being admitted")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-refused
	if !made.Load() {
		t.Fatal("refuseNewEgress returned before the admitted connection's record was made")
	}
	if err := <-dialed; err != nil {
		t.Fatalf("the dial admitted before the stop: %v", err)
	}
}

// The last write on its own, one case per way it can go.
func TestStopDrainLastWrite(t *testing.T) {
	rec := func(sb, dest string) workerEgressSpillRecord {
		return workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: sb, Destination: dest}, Capability: "cap-" + sb}
	}
	for _, tc := range []struct {
		name string
		// dir is the spill folder: "" a good one, "file" a file in its place.
		dir     string
		max     int64
		setup   func(t *testing.T, s *workerEgressSpiller)
		wantErr bool
		check   func(t *testing.T, got []workerEgressSpillRecord)
	}{
		{
			name:  "nothing to write writes nothing",
			setup: func(*testing.T, *workerEgressSpiller) {},
			check: func(t *testing.T, got []workerEgressSpillRecord) {
				if got != nil {
					t.Fatalf("wrote %+v", got)
				}
			},
		},
		{
			name: "queued records and the owed loss in one append",
			setup: func(t *testing.T, s *workerEgressSpiller) {
				for i := range 3 {
					s.enqueueRecord(rec("sb-a", fmt.Sprintf("d%d:443", i)))
				}
				s.noteLoss("sb-a", "cap-sb-a", auditlog.LossOverflow, 2)
			},
			check: func(t *testing.T, got []workerEgressSpillRecord) {
				if len(got) != 4 || got[0].Kind != "gap" || got[0].Reason != auditlog.LossOverflow || got[0].Dropped != 2 || got[0].Capability != "cap-sb-a" {
					t.Fatalf("wrote %+v", got)
				}
			},
		},
		{
			// Its maker (a dial) waits for the exit: nothing to write.
			name: "a record after the queue closed waits for the exit",
			setup: func(t *testing.T, s *workerEgressSpiller) {
				s.intake.Lock()
				s.cut = true
				s.intake.Unlock()
				waitsForExit(t, s, rec("sb-a", "late:443"))
			},
			check: func(t *testing.T, got []workerEgressSpillRecord) {
				if got != nil {
					t.Fatalf("wrote %+v", got)
				}
			},
		},
		{
			// #2315 review: all or nothing, the first records lost the room
			// they fit in.
			name: "a last write past the file's cap goes in chunks",
			setup: func(t *testing.T, s *workerEgressSpiller) {
				setFinalChunk(t, 5)
				recs := make([]workerEgressSpillRecord, 20)
				for i := range recs {
					recs[i] = rec("sb-a", fmt.Sprintf("%s-%d:443", strings.Repeat("d", 100), i))
				}
				// Room for two chunks and a marker, not a third chunk.
				probe := auditlog.SpillFileIn(t.TempDir())
				if err := probe.AppendRecords(recs[:5]); err != nil {
					t.Fatal(err)
				}
				st, err := os.Stat(probe.Path)
				if err != nil {
					t.Fatal(err)
				}
				s.file.MaxBytes = 2*st.Size() + 600
				for _, r := range recs {
					s.enqueueRecord(r)
				}
			},
			check: func(t *testing.T, got []workerEgressSpillRecord) {
				if len(got) != 11 || got[10].Reason != auditlog.LossSpillWriteFailed || got[10].Dropped != 10 || got[10].SandboxID != "sb-a" {
					t.Fatalf("wrote %d lines, last %+v: want 10 records and a count of the other 10", len(got), got[len(got)-1])
				}
				for i, r := range got[:10] {
					if r.Kind != "egress" || r.Destination != fmt.Sprintf("%s-%d:443", strings.Repeat("d", 100), i) {
						t.Fatalf("line %d: %+v", i, r)
					}
				}
			},
		},
		{
			name: "a count still coming after the rounds is an error",
			setup: func(t *testing.T, s *workerEgressSpiller) {
				prev := workerStopFinalRounds
				workerStopFinalRounds = 0
				t.Cleanup(func() { workerStopFinalRounds = prev })
				s.noteLoss("sb-a", "cap-sb-a", auditlog.LossOverflow, 1)
			},
			wantErr: true,
		},
		{
			// The records do not fit under the cap; their count does.
			name: "a full file still gets the count",
			max:  2048,
			setup: func(t *testing.T, s *workerEgressSpiller) {
				for i := range 20 {
					s.enqueueRecord(rec("sb-a", fmt.Sprintf("%s-%d:443", strings.Repeat("d", 100), i)))
				}
			},
			check: func(t *testing.T, got []workerEgressSpillRecord) {
				if len(got) != 1 || got[0].Reason != auditlog.LossSpillWriteFailed || got[0].Dropped != 20 || got[0].SandboxID != "sb-a" {
					t.Fatalf("wrote %+v", got)
				}
			},
		},
		{
			name:    "nothing on disk is an error",
			dir:     "file",
			setup:   func(t *testing.T, s *workerEgressSpiller) { s.enqueueRecord(rec("sb-a", "d:443")) },
			wantErr: true,
		},
		{
			name:    "a ledger alone that does not land is an error",
			dir:     "file",
			setup:   func(t *testing.T, s *workerEgressSpiller) { s.noteLoss("sb-a", "cap-sb-a", auditlog.LossOverflow, 1) },
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			standInWorkerExit(t)
			dir := t.TempDir()
			if tc.dir == "file" {
				dir = filepath.Join(dir, "not-a-folder")
				if err := os.WriteFile(dir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s := newWorkerEgressSpiller(dir, "n-final")
			s.file.MaxBytes = tc.max
			tc.setup(t, s)
			err := s.finish()
			if (err != nil) != tc.wantErr {
				t.Fatalf("finish = %v, want an error: %v", err, tc.wantErr)
			}
			if tc.check != nil {
				tc.check(t, readWorkerSpillRecords(t, dir))
			}
			if err := s.finish(); err != nil {
				t.Fatalf("a second finish wrote again: %v", err)
			}
			// After the last write the queue stays closed: a record's
			// maker waits for the exit, and the record is neither queued
			// for a write that will not come nor counted in a ledger the
			// exit throws away.
			waitsForExit(t, s, rec("sb-a", "after:443"))
		})
	}
}

// waitsForExit hands r to s, whose queue is closed, and checks that the
// call waits for the exit (standInWorkerExit) and leaves nothing behind.
func waitsForExit(t *testing.T, s *workerEgressSpiller, r workerEgressSpillRecord) {
	t.Helper()
	w := exitStandIn
	before := w.n.Load()
	owed := s.owedTotal()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.enqueueRecord(r)
	}()
	waitFor(t, "the record's maker to wait for the exit", func() bool { return w.n.Load() > before })
	select {
	case <-done:
		t.Fatal("enqueueRecord returned before the exit")
	default:
	}
	if len(s.ch) != 0 || s.owedTotal() != owed {
		t.Fatalf("a record after the last write: %d queued, %d owed (was %d)", len(s.ch), s.owedTotal(), owed)
	}
}

func setFinalChunk(t *testing.T, n int) {
	prev := workerEgressFinalChunk
	workerEgressFinalChunk = n
	t.Cleanup(func() { workerEgressFinalChunk = prev })
}

// The writer's backoff after a failed append does not hold up the stop:
// the last write is asked at once, and answers.
func TestStopDrainDoesNotWaitOutTheBackoff(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not-a-folder")
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newWorkerEgressSpiller(dir, "n-backoff")
	s.start()
	defer s.Close()
	fails := workerEgressSpillFail.Value()
	s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: "sb-a", Destination: "d:443"}})
	waitFor(t, "the first failed append", func() bool { return workerEgressSpillFail.Value() > fails })
	start := time.Now()
	if err := s.finish(); err == nil {
		t.Fatal("finish into a file in the folder's place reported nothing")
	}
	// A quarter of the backoff: finish is a few ms when it wakes the
	// writer, and close to the whole backoff when it does not (it started
	// a little after the writer went to sleep).
	if took := time.Since(start); took >= workerEgressSpillBackoffMin/4 {
		t.Fatalf("finish took %v: it waited out the writer's backoff", took)
	}
}

// A writer parked by Close before the stop: the drain writes itself.
func TestStopDrainAfterTheWriterWasParked(t *testing.T) {
	dir := t.TempDir()
	s := newWorkerEgressSpiller(dir, "n-parked")
	s.start()
	s.Close()
	s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: "sb-a", Destination: "d:443"}})
	if err := s.finish(); err != nil {
		t.Fatal(err)
	}
	if got := readWorkerSpillRecords(t, dir); len(got) != 1 || got[0].Destination != "d:443" {
		t.Fatalf("wrote %+v", got)
	}
	var none *workerEgressSpiller
	if err := none.finish(); err != nil {
		t.Fatalf("no spill writer: %v", err)
	}
}

// A held job is the poster's or the drain's, never both: run through the
// poster (postOrSpillQueued), with the drain's take at each point it can
// come.
func TestStopDrainHeldJobHasOneOwner(t *testing.T) {
	for _, tc := range []struct {
		name string
		// take: when the drain takes the job. "before-post": after the
		// poster saw no drain, before it marks the post (the clock the
		// ingest check reads runs there). "in-post": while the post is
		// out. "": never.
		take string
		// status is the ingest's answer.
		status int
		// posts: posts the ingest saw. spilled/posted: the spill lines,
		// and how many are marked posted. ipcFail: the poster counted a
		// failed post.
		posts, spilled, posted int
		ipcFail                bool
	}{
		{name: "the drain takes it before its post", take: "before-post", status: http.StatusAccepted, spilled: 1},
		{name: "the drain takes it while its post is out, then it fails", take: "in-post", status: http.StatusInternalServerError, posts: 1, spilled: 1, posted: 1},
		{name: "the drain takes it while its post is out, then it lands", take: "in-post", status: http.StatusAccepted, posts: 1, spilled: 1, posted: 1},
		{name: "nobody takes it, it lands", status: http.StatusAccepted, posts: 1},
		{name: "nobody takes it, it fails", status: http.StatusInternalServerError, posts: 1, spilled: 1, ipcFail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopDrainState(t)
			workerEgressIngestDown.Store(nil)
			inPost, answer := make(chan struct{}), make(chan struct{})
			var posts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				posts.Add(1)
				if tc.take == "in-post" {
					close(inPost)
					<-answer
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			// Before srv.Close (deferred later, run first): a test that
			// fails with the post held must still let the handler return.
			var answered sync.Once
			answerNow := func() { answered.Do(func() { close(answer) }) }
			defer answerNow()
			if tc.take == "before-post" {
				prev := workerEgressNow
				var once sync.Once
				workerEgressNow = func() time.Time {
					once.Do(func() { spillHeldWorkerEgress(false) })
					return prev()
				}
				t.Cleanup(func() { workerEgressNow = prev })
			}
			dir := t.TempDir()
			spill := newWorkerEgressSpiller(dir, "n-owner")
			fails := workerEgressIPCFail.Value()
			done := make(chan struct{})
			go func() {
				defer close(done)
				postOrSpillWorkerEgress(egressAuditJob{
					port: strings.TrimPrefix(srv.URL, "http://127.0.0.1:"), capability: "cap", spill: spill,
					sandboxID: "sb-1", network: "tcp", address: "d:443",
				})
			}()
			if tc.take == "in-post" {
				<-inPost
				spillHeldWorkerEgress(false)
				if heldPosting() != 1 {
					t.Fatal("the take of jobs not posted took the one out")
				}
				spillHeldWorkerEgress(true)
				answerNow()
			}
			<-done
			if err := spill.finish(); err != nil {
				t.Fatal(err)
			}
			got := readWorkerSpillRecords(t, dir)
			posted := 0
			for _, r := range got {
				if r.Destination != "d:443" || r.EventID == "" {
					t.Fatalf("spilled %+v", r)
				}
				if r.Posted {
					posted++
				}
			}
			if int(posts.Load()) != tc.posts || len(got) != tc.spilled || posted != tc.posted {
				t.Fatalf("%d posts, %d spilled (%d posted): want %d, %d (%d)", posts.Load(), len(got), posted, tc.posts, tc.spilled, tc.posted)
			}
			if failed := workerEgressIPCFail.Value() > fails; failed != tc.ipcFail {
				t.Fatalf("a failed post counted: %v, want %v", failed, tc.ipcFail)
			}
			if n := len(takeHeldWorkerEgress(true)); n != 0 {
				t.Fatalf("%d jobs still held", n)
			}
		})
	}
}

// #2315 review (P2-1): the stop drain lets the posts already out finish.
// A post the ingest answers within StopPostWait is in the chain and is not
// spilled, so sandboxd gets one copy of each record: before, every post out
// was spilled marked posted, and one answered in under a second kept no key
// at sandboxd, so both copies were written.
func TestStopDrainLetsPostsOutFinish(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		// slow: the last write waits this long, as on a busy disk (#2450).
		slow time.Duration
	}{
		// The ingest wrote them: in the chain, not spilled.
		{name: "answered 2xx", status: http.StatusAccepted},
		// An answer about the record: spilled by its poster, not posted.
		{name: "answered 5xx", status: http.StatusInternalServerError},
		// StopPostWait bounds the wait for the posts, not the fsync after.
		{name: "answered 2xx, the last write slow", status: http.StatusAccepted, slow: StopPostWait},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopDrainState(t)
			workerEgressIngestDown.Store(nil)
			var mu sync.Mutex
			took := map[string]bool{}
			gate := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				<-gate
				time.Sleep(5 * time.Millisecond) // the ingest's write
				if tc.status == http.StatusAccepted {
					mu.Lock()
					took[r.Header.Get(workerEgressEventIDHdr)] = true
					mu.Unlock()
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			var opened sync.Once
			openGate := func() { opened.Do(func() { close(gate) }) }
			defer openGate() // before srv.Close, as above
			dir := t.TempDir()
			spill := newWorkerEgressSpiller(dir, "n-out")
			spill.start()
			workerEgressSpill.Store(spill)
			ensureWorkerEgressPool()
			const n = 200
			for i := range n {
				sendWorkerEgress(workerEgressQ, egressAuditJob{
					port: strings.TrimPrefix(srv.URL, "http://127.0.0.1:"), capability: "cap", node: "n-out", spill: spill,
					sandboxID: "sb-1", network: "tcp", address: fmt.Sprintf("d%d.example:443", i),
				})
			}
			waitFor(t, "every poster to hold a post", func() bool { return heldPosting() == workerEgressWorkers })
			// The posts out are answered once the drain has begun.
			workerStopDrainStep = openGate
			t.Cleanup(func() { workerStopDrainStep = nil })
			pt := timePostWait(t, spill, tc.slow)
			pt.start = time.Now()
			if err := drainWorkerEgress(); err != nil {
				t.Fatalf("drain: %v", err)
			}
			switch took := time.Since(pt.start); {
			case pt.waited < 0:
				t.Fatal("the drain never ended its wait for the posts out")
			case pt.waited >= StopPostWait:
				t.Fatalf("the wait for the posts out took %v: it waited out StopPostWait for posts answered in ms", pt.waited)
			case took < tc.slow:
				t.Fatalf("the drain took %v: its last write did not wait %v on the spill lock", took, tc.slow)
			}
			mu.Lock()
			defer mu.Unlock()
			spilled := map[string]bool{}
			for _, rec := range readWorkerSpillRecords(t, dir) {
				if rec.Posted {
					t.Fatalf("record %s spilled marked posted: its post was answered", rec.EventID)
				}
				if took[rec.EventID] {
					t.Fatalf("record %s is in the chain and spilled too", rec.EventID)
				}
				spilled[rec.EventID] = true
			}
			if len(took)+len(spilled) != n {
				t.Fatalf("%d written by the ingest and %d spilled, want %d in all", len(took), len(spilled), n)
			}
			if tc.status == http.StatusAccepted && len(took) == 0 {
				t.Fatal("no post landed during the drain")
			}
		})
	}
}

// #2315 review (P2-2): a record made while the last write is under way
// (past its ledger, here waiting on the spill lock as on a slow fsync).
// Before, it was counted in a ledger the exit threw away. Now its maker
// waits for the exit: the dial is not refused, no connection opens, and
// there is nothing to record.
func TestStopDrainARecordDuringTheLastWriteWaitsForTheExit(t *testing.T) {
	for _, tc := range []struct {
		name string
		// make makes the record: a dial, or a denial on a connection that
		// is open already (the SNI check's).
		make func(m *NetMediator) error
	}{
		{name: "a dial", make: func(m *NetMediator) error {
			_, err := m.DialContext(context.Background(), "sb-zz", "tcp", "127.0.0.1:9")
			return err
		}},
		{name: "a denial on an open connection", make: func(m *NetMediator) error {
			m.observeDenial("sb-zz", "tcp", "other.example:443", reasonSNIMismatch)
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopDrainState(t)
			exits := standInWorkerExit(t)
			dir := filepath.Join(t.TempDir(), "audit")
			t.Setenv("SB_EGRESS_ATTRIBUTION_ENABLED", "true")
			t.Setenv("SB_AUDIT_INGEST_PORT", "")
			t.Setenv("SB_AUDIT_SPILL_DIR", dir)
			t.Setenv("SB_NODE_ID", "n-zz")
			m := newNetMediator()
			installDefaultEgressObserver(m, func(string) (egressAuditBinding, bool) {
				return egressAuditBinding{capability: "cap-zz", incarnationID: "inc-zz"}, true
			})
			spill := workerEgressSpill.Load()
			if spill == nil {
				t.Fatal("no spill writer")
			}
			unlock := lockSpill(t, spill)
			// One record for the last write, so it has an append to make.
			var once sync.Once
			workerStopDrainStep = func() {
				once.Do(func() {
					spillWorkerEgressJob(egressAuditJob{
						capability: "cap-zz", node: "n-zz", spill: spill,
						sandboxID: "sb-zz", network: "tcp", address: "held.example:443",
					}, false)
				})
			}
			t.Cleanup(func() { workerStopDrainStep = nil })
			m.refuseNewEgress()
			res := make(chan error, 1)
			go func() { res <- drainWorkerEgress() }()
			waitFor(t, "the last write to close the queue", func() bool { return spillCut(spill) })
			made := make(chan error, 1)
			go func() { made <- tc.make(m) }()
			waitFor(t, "the record's maker to wait for the exit", func() bool { return exits.n.Load() == 1 })
			select {
			case err := <-made:
				t.Fatalf("the maker returned during the last write: %v", err)
			default:
			}
			if n := spill.owedTotal(); n != 0 {
				t.Fatalf("%d counted in the ledger the exit throws away", n)
			}
			unlock()
			select {
			case err := <-res:
				if err != nil {
					t.Fatalf("drain: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the drain never ended")
			}
			got := readWorkerSpillRecords(t, dir)
			if len(got) != 1 || got[0].Destination != "held.example:443" {
				t.Fatalf("wrote %+v: want the held record alone", got)
			}
		})
	}
}

// #2315 review (P2-2): a count that comes in while the last write's first
// append is under way is written in a next round, not left in memory.
func TestStopDrainLastWriteTakesACountThatCameDuringIt(t *testing.T) {
	dir := t.TempDir()
	s := newWorkerEgressSpiller(dir, "n-round")
	s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: "sb-a", Destination: "d:443"}, Capability: "cap-a"})
	s.noteLoss("sb-a", "cap-a", auditlog.LossOverflow, 1)
	unlock := lockSpill(t, s)
	res := make(chan error, 1)
	go func() { res <- s.finish() }()
	// The first append has the ledger: it waits in the lock now.
	waitFor(t, "the first append to take the ledger", func() bool { return spillCut(s) && s.owedTotal() == 0 })
	s.noteLoss("sb-a", "cap-a", auditlog.LossOverflow, 2)
	unlock()
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	var counts []int64
	for _, r := range readWorkerSpillRecords(t, dir) {
		if r.Reason == auditlog.LossOverflow {
			counts = append(counts, r.Dropped)
		}
	}
	if len(counts) != 2 || counts[0] != 1 || counts[1] != 2 || s.owedTotal() != 0 {
		t.Fatalf("overflow markers %v, %d still owed: want 1, then 2, and nothing owed", counts, s.owedTotal())
	}
}

// The stop's time budget (#2315): the grace sandboxd gives, and the parts
// of the stop that must fit in it with room for the last write.
func TestWorkerStopBudget(t *testing.T) {
	if workerStopGrace != 250*time.Millisecond {
		t.Fatalf("workerStopGrace = %v, want 250ms (the docs and runbook say so)", workerStopGrace)
	}
	if StopPostWait != 100*time.Millisecond || workerStopSettle >= StopPostWait {
		t.Fatalf("StopPostWait = %v, settle %v: want 100ms, with the settle inside it", StopPostWait, workerStopSettle)
	}
	if workerStopDialWait != 20*time.Millisecond {
		t.Fatalf("workerStopDialWait = %v, want 20ms (the runbook says so)", workerStopDialWait)
	}
	if left := workerStopGrace - workerStopDialWait - StopPostWait; left < 100*time.Millisecond {
		t.Fatalf("%v left for the last write's fsync", left)
	}
}

// #2315 review (P3-A): a post's send time is read before its poster checks
// draining, and the drain's start after it sets draining. So every post
// out was sent before the drain began, and the drain's wait is a lower
// bound on how long a post it spills was out.
func TestStopDrainStartsAfterEveryPostOut(t *testing.T) {
	t.Run("a drain that begins after the send time stops the post", func(t *testing.T) {
		stopDrainState(t)
		workerEgressIngestDown.Store(nil)
		var posts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			posts.Add(1)
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()
		dir := t.TempDir()
		spill := newWorkerEgressSpiller(dir, "n-clock")
		workerEgressSpill.Store(spill)
		prev := workerStopClock
		// The drain begins right after the poster reads the send time.
		workerStopClock = func() time.Time { workerEgressDraining.Store(true); return time.Now() }
		t.Cleanup(func() { workerStopClock = prev })
		postOrSpillWorkerEgress(egressAuditJob{port: strings.TrimPrefix(srv.URL, "http://127.0.0.1:"), capability: "cap", node: "n-clock",
			spill: spill, sandboxID: "sb-clock", network: "tcp", address: "d.example:443"})
		if n := posts.Load(); n != 0 {
			t.Fatalf("%d posts went out after the drain began", n)
		}
		if err := spill.finish(); err != nil {
			t.Fatal(err)
		}
		got := readWorkerSpillRecords(t, dir)
		if len(got) != 1 || got[0].Posted {
			t.Fatalf("spilled %+v, want the record once, not posted", got)
		}
	})
	t.Run("the drain reads its start after it sets draining", func(t *testing.T) {
		stopDrainState(t)
		workerEgressSpill.Store(newWorkerEgressSpiller(t.TempDir(), "n-clock"))
		prev := workerStopClock
		var saw []bool
		workerStopClock = func() time.Time { saw = append(saw, workerEgressDraining.Load()); return time.Now() }
		t.Cleanup(func() { workerStopClock = prev })
		if err := drainWorkerEgress(); err != nil {
			t.Fatal(err)
		}
		if len(saw) == 0 || !saw[0] {
			t.Fatalf("the drain read its start with draining %v, want set", saw)
		}
	})
	t.Run("the post carries the send time read before the check", func(t *testing.T) {
		stopDrainState(t)
		workerEgressIngestDown.Store(nil)
		got := make(chan string, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got <- r.Header.Get(workerEgressSentHdr)
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()
		spill := newWorkerEgressSpiller(t.TempDir(), "n-clock")
		workerEgressSpill.Store(spill)
		// The first read is the send time; any later read is an hour on.
		t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
		var reads atomic.Int32
		prev := workerStopClock
		workerStopClock = func() time.Time { return t0.Add(time.Duration(reads.Add(1)-1) * time.Hour) }
		t.Cleanup(func() { workerStopClock = prev })
		postOrSpillWorkerEgress(egressAuditJob{port: strings.TrimPrefix(srv.URL, "http://127.0.0.1:"), capability: "cap", node: "n-clock",
			spill: spill, sandboxID: "sb-clock", network: "tcp", address: "d.example:443"})
		select {
		case h := <-got:
			if want := strconv.FormatInt(t0.UnixMicro(), 10); h != want {
				t.Fatalf("the post's sent header is %q, want %q: the time read before the draining check", h, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no post reached the ingest")
		}
	})
}

// defaultWaitForWorkerExit is waitForWorkerExit as built, before any test
// stands it in.
var defaultWaitForWorkerExit = waitForWorkerExit

// waitForWorkerExit as built never returns: a dial or a connection write
// that makes a record after the last write began must not complete. The
// goroutine stays blocked for the rest of the test binary, as the real
// one does until the exit.
func TestWaitForWorkerExitNeverReturns(t *testing.T) {
	back := make(chan struct{})
	go func() {
		defaultWaitForWorkerExit()
		close(back)
	}()
	select {
	case <-back:
		t.Fatal("waitForWorkerExit returned: a record after the last write would complete its dial")
	case <-time.After(50 * time.Millisecond):
	}
}

// Draining, a post is not started: the record goes to the spill, unposted.
func TestPostOrSpillDoesNotPostWhileDraining(t *testing.T) {
	stopDrainState(t)
	port := hungIngest(t)
	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n-draining")
	workerEgressDraining.Store(true)
	start := time.Now()
	postOrSpillWorkerEgress(egressAuditJob{port: port, capability: "cap", spill: spill, sandboxID: "sb-1", address: "d:443"})
	if took := time.Since(start); took > time.Second {
		t.Fatalf("took %v: it posted to the hung ingest", took)
	}
	if err := spill.finish(); err != nil {
		t.Fatal(err)
	}
	if got := readWorkerSpillRecords(t, dir); len(got) != 1 || got[0].Posted {
		t.Fatalf("wrote %+v, want one record, not posted", got)
	}
}

// A job a poster has taken off the queue but not yet held is not lost: the
// drain waits for the hold, up to workerStopSettle, and then counts it.
func TestStopDrainWaitsForAJobBetweenQueueAndHold(t *testing.T) {
	for _, tc := range []struct {
		name string
		// holdAfter: when the poster holds the job; 0: never.
		holdAfter time.Duration
		// atStep: the poster holds it in the drain's first round, between
		// the pending read and the take (workerStopDrainStep). Before the
		// fix the drain took, then read: a job held there was never
		// written.
		atStep bool
		// slow: the last write waits this long, as on a busy disk (#2430,
		// #2450). The settle bounds the drain's loop, not the fsync after.
		slow time.Duration
	}{
		{name: "the poster holds it within the settle", holdAfter: 10 * time.Millisecond},
		{name: "the poster holds it between the drain's read and its take", atStep: true},
		{name: "the poster never does"},
		{name: "the poster holds it within the settle, the last write slow", holdAfter: 10 * time.Millisecond, slow: workerStopSettle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopDrainState(t)
			dir := t.TempDir()
			spill := newWorkerEgressSpiller(dir, "n-settle")
			workerEgressSpill.Store(spill)
			q := newEgressQueue(4)
			prev := workerEgressQ
			workerEgressQ = q
			t.Cleanup(func() { workerEgressQ = prev })
			job := egressAuditJob{spill: spill, sandboxID: "sb-1", capability: "cap", address: "d:443"}
			// Taken off the channel by a poster that has not run on yet.
			q.pending.Add(1)
			posterHolds := func() {
				_ = prepareWorkerEgressJob(&job)
				holdWorkerEgress(job)
				q.pending.Add(-1)
			}
			if tc.holdAfter > 0 {
				go func() {
					time.Sleep(tc.holdAfter)
					posterHolds()
				}()
			}
			if tc.atStep {
				var once sync.Once
				workerStopDrainStep = func() { once.Do(posterHolds) }
				t.Cleanup(func() { workerStopDrainStep = nil })
			}
			pt := timePostWait(t, spill, tc.slow)
			pt.start = time.Now()
			if err := drainWorkerEgress(); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(pt.start); pt.waited < 0 || took < tc.slow {
				t.Fatalf("waited %v, took %v: want the hook run, and the last write %v on the spill lock", pt.waited, took, tc.slow)
			}
			got := readWorkerSpillRecords(t, dir)
			if len(got) != 1 {
				t.Fatalf("wrote %+v, want one line", got)
			}
			if tc.holdAfter > 0 || tc.atStep {
				if got[0].Kind != "egress" || got[0].Destination != "d:443" || pt.waited >= workerStopSettle {
					t.Fatalf("waited %v, wrote %+v: want the held record, before the settle ran out", pt.waited, got[0])
				}
				return
			}
			if got[0].Kind != "gap" || got[0].Reason != auditlog.LossWorkerStopped || got[0].Dropped != 1 || got[0].SandboxID != "" || pt.waited < workerStopSettle {
				t.Fatalf("waited %v, wrote %+v: want a worker_stopped count after the settle", pt.waited, got[0])
			}
		})
	}
}

// #2315: a record sent once the drain has begun skips the posters' queue
// and goes to the spill writer, and pending is back to 0: the drain never
// waits for it.
func TestSendWorkerEgressWhileDraining(t *testing.T) {
	stopDrainState(t)
	spill := newWorkerEgressSpiller(t.TempDir(), "n-send")
	q := newEgressQueue(1)
	workerEgressDraining.Store(true)
	sendWorkerEgress(q, egressAuditJob{spill: spill, sandboxID: "sb-1", capability: "cap", address: "d:443", port: "1"})
	if len(q.ch) != 0 || q.pending.Load() != 0 || len(spill.ch) != 1 {
		t.Fatalf("queue %d, pending %d, spill queue %d: want 0, 0, 1", len(q.ch), q.pending.Load(), len(spill.ch))
	}
	if rec := <-spill.ch; rec.Posted || rec.Event.Destination != "d:443" || rec.Event.EventID == "" {
		t.Fatalf("spilled %+v: want the record, not posted, with an event id", rec)
	}
}
