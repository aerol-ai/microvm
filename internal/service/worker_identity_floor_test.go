package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"expvar"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
)

func workerFloorErrorsMetric() *expvar.Map {
	m, _ := expvar.Get("aerolvm_identity_floor_file_errors_total").(*expvar.Map)
	return m
}

// floorJSON is a floor file naming version and the SHA-256 of content.
func floorJSON(version uint64, content []byte) []byte {
	sum := sha256.Sum256(content)
	raw, _ := json.Marshal(workerFloorFile{Version: version, ContentSHA256: hex.EncodeToString(sum[:])})
	return raw
}

// withWorkerDisk gives the cell's worker a database folder, which holds
// its floor file, and returns the file's path.
func (rc *remoteCell) withWorkerDisk() string {
	rc.t.Helper()
	rc.worker.cfg.DBPath = filepath.Join(rc.t.TempDir(), "state.db")
	return filepath.Join(filepath.Dir(rc.worker.cfg.DBPath), workerIdentityFloorName)
}

// readFloorFile is the floor file's version, 0 when it is absent.
func readFloorFile(t *testing.T, path string) uint64 {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	fl, err := parseWorkerFloor(raw)
	if err != nil {
		t.Fatalf("the floor file %q: %v", raw, err)
	}
	return fl.Version
}

// #2224: a worker that used approved version 1 restarts. A gateway that
// is not honest (or one behind) answers that the cell holds no approved
// file, which is not signed: the worker keeps waiting, and never puts the
// Helm file in force. It takes version 1 again from a gateway that holds
// it.
func TestWorkerIdentityFloorSurvivesARestart(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	path := rc.withWorkerDisk()
	behind := rc.approvedGateway("gw-0")
	rc.st.setGateways(behind.svc)
	behind.pass(ctx) // the cell holds none yet: it answers "none"
	gw := rc.approvedGateway("gw-1")
	v1 := identityDoc("One")
	rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, gw.svc), approvedTestCell, 0, nil, 1, v1))
	gw.pass(ctx)
	rc.st.setGateways(gw.svc)

	wk := rc.approvedWorker()
	if !strings.Contains(wk.logs.String(), "this worker's approved identity floor") || !strings.Contains(wk.logs.String(), "version=0") {
		t.Fatalf("a new worker's start log:\n%s", wk.logs.String())
	}
	wk.pass(ctx)
	if inForce(wk) != "One" || readFloorFile(t, path) != 1 {
		t.Fatalf("before the restart: %q in force, floor file %d", inForce(wk), readFloorFile(t, path))
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the floor file: %v, %v", st, err)
	}

	// The restart: the worker reaches the gateway that answers "none".
	rc.st.setGateways(behind.svc)
	wk = rc.approvedWorker()
	if !strings.Contains(wk.logs.String(), "version=1") {
		t.Fatalf("the restarted worker's start log does not name its floor:\n%s", wk.logs.String())
	}
	for range 2 {
		wk.pass(ctx)
	}
	if !wk.w.Waiting() || inForce(wk) != "" {
		t.Fatalf("after a gateway's none: %q in force, waiting %v", inForce(wk), wk.w.Waiting())
	}
	logs := wk.logs.String()
	if strings.Count(logs, "used approved version before it restarted") != 1 || !strings.Contains(logs, "version=1") || !strings.Contains(logs, path) {
		t.Fatalf("the worker's log:\n%s", logs)
	}

	// A gateway that holds version 1 ends the wait.
	rc.st.setGateways(gw.svc)
	wk.pass(ctx)
	if inForce(wk) != "One" || readFloorFile(t, path) != 1 {
		t.Fatalf("from a gateway that knows: %q in force, floor file %d", inForce(wk), readFloorFile(t, path))
	}
}

// What a restarted worker does with the answer a gateway sends, by its
// floor file: "none" ends the wait only on a floor of 0, and a version
// below the floor, or at it with other bytes, is refused. A file it
// cannot read refuses "none" (fail closed) but takes a signed version,
// and is written again at it.
func TestWorkerIdentityFloorFile(t *testing.T) {
	ctx := context.Background()
	v1, v2 := identityDoc("One"), identityDoc("Two")
	for _, tc := range []struct {
		name string
		// file is the floor file's content at the restart; nil for none.
		file []byte
		// serve is the version the gateway the worker reaches holds; 0
		// for none (it answers that the cell holds none).
		serve uint64
		// want is the file in force: "Helm", a version's name, or ""
		// (still waiting).
		want string
		// log is a line the worker logs; refused a refusal it counts;
		// readErr says it counts a floor file it cannot read.
		log     string
		refused string
		readErr bool
		// floor is the floor file's version after the passes.
		floor uint64
	}{
		{name: "a new worker: no floor file", serve: 0, want: "Helm"},
		{name: "a floor file of version 0", file: []byte(`{"version":0}`), serve: 0, want: "Helm"},
		{name: "it used version 1 before it restarted", file: floorJSON(1, v1), serve: 0, want: "",
			log: "used approved version before it restarted", floor: 1},
		{name: "a floor file it cannot parse", file: []byte("{not json"), serve: 0, want: "",
			log: "cannot read its floor file", readErr: true},
		{name: "a floor file whose version names no hash", file: []byte(`{"version":1}`), serve: 0, want: "",
			log: "cannot read its floor file", readErr: true},
		{name: "a floor file it cannot parse, then a signed version", file: []byte("{not json"), serve: 1, want: "One",
			readErr: true, floor: 1},
		{name: "a version below the floor", file: floorJSON(2, v2), serve: 1, want: "",
			log: "this node holds as its approved floor", refused: identity.ApprovalRefusedBelowFloor, floor: 2},
		{name: "the floor's version with other bytes", file: floorJSON(1, []byte("another version 1")), serve: 1, want: "",
			log: "this node holds as its approved floor", refused: identity.ApprovalRefusedFloorHash, floor: 1},
		{name: "the floor's version, its bytes", file: floorJSON(1, v1), serve: 1, want: "One", floor: 1},
		{name: "a version above the floor", file: floorJSON(1, v1), serve: 2, want: "Two", floor: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := newRemoteCell(t)
			path := rc.withWorkerDisk()
			gw := rc.approvedGateway("gw-1")
			key := approvalKeyOf(t, gw.svc)
			if tc.serve >= 1 {
				rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 0, nil, 1, v1))
				gw.pass(ctx)
			}
			if tc.serve >= 2 {
				rc.st.setSignIn(approvedFile(t, key, approvedTestCell, 1, v1, 2, v2))
				gw.pass(ctx)
			}
			if tc.serve == 0 {
				gw.pass(ctx)
			}
			rc.st.setGateways(gw.svc)
			if tc.file != nil {
				if err := os.WriteFile(path, tc.file, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			readBefore := mapCount(workerFloorErrorsMetric(), workerFloorErrRead)
			refusedBefore := mapCount(approvalRefusedMetric(), tc.refused)
			wk := rc.approvedWorker()
			wk.pass(ctx)
			if got := inForce(wk); got != tc.want {
				t.Fatalf("%q in force, want %q; log:\n%s", got, tc.want, wk.logs.String())
			}
			if tc.log != "" && !strings.Contains(wk.logs.String(), tc.log) {
				t.Fatalf("the worker did not log %q:\n%s", tc.log, wk.logs.String())
			}
			if strings.Contains(wk.logs.String(), "Secret") {
				t.Fatalf("a worker's log names a Secret it does not have:\n%s", wk.logs.String())
			}
			if tc.refused != "" && mapCount(approvalRefusedMetric(), tc.refused) == refusedBefore {
				t.Fatalf("the %s refusal was not counted", tc.refused)
			}
			if got := mapCount(workerFloorErrorsMetric(), workerFloorErrRead) > readBefore; got != tc.readErr {
				t.Fatalf("a floor file it cannot read counted: %v, want %v", got, tc.readErr)
			}
			if tc.readErr && tc.floor == 0 {
				if raw, _ := os.ReadFile(path); !bytes.Equal(raw, tc.file) {
					t.Fatalf("the worker rewrote a file it cannot read with no version: %q", raw)
				}
			} else if got := readFloorFile(t, path); got != tc.floor {
				t.Fatalf("the floor file names version %d, want %d", got, tc.floor)
			}
		})
	}
}

// A gateway keeps its floor in the gateways' Secret: it writes no floor
// file, even with a database folder.
func TestWorkerIdentityFloorNotOnAGateway(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	gw.cfg.DBPath = filepath.Join(t.TempDir(), "state.db")
	gw.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop("gw-1", "http://gw-1", ""), st: rc.st}, cells: []string{approvedTestCell}})
	gw.gatewaySigningPass(ctx)
	n := rc.approvedNode(gw, helmPath(t))
	if n.a.workerFloor != nil {
		t.Fatal("a gateway opened a worker's floor file")
	}
	rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, gw), approvedTestCell, 0, nil, 1, identityDoc("One")))
	n.pass(ctx)
	if inForce(n) != "One" {
		t.Fatalf("the gateway: %q in force", inForce(n))
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(gw.cfg.DBPath), workerIdentityFloorName)); !os.IsNotExist(err) {
		t.Fatalf("a gateway wrote a floor file: %v", err)
	}
}

// The floor file on its own: absent is 0, raised only, never lowered; a
// file it cannot read is read again on the next ask; a write that fails
// leaves the floor and counts.
func TestWorkerIdentityFloorRaise(t *testing.T) {
	sum := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	t.Run("raised only", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), workerIdentityFloorName)
		f := openWorkerIdentityFloor(path)
		if fl, read, err := f.current(); !read || err != nil || fl.Version != 0 {
			t.Fatalf("an absent file: %+v %v %v", fl, read, err)
		}
		for _, step := range []struct {
			version uint64
			content string
			want    uint64
		}{{2, "two", 2}, {1, "one", 2}, {2, "another two", 2}, {3, "three", 3}} {
			if err := f.raise(step.version, sum(step.content)); err != nil {
				t.Fatal(err)
			}
			if got := readFloorFile(t, path); got != step.want {
				t.Fatalf("after raise(%d): the file names %d, want %d", step.version, got, step.want)
			}
		}
		fl, _, _ := openWorkerIdentityFloor(path).current()
		if want := sum("three"); fl.Version != 3 || !bytes.Equal(fl.ContentSHA256, want[:]) {
			t.Fatalf("read back: %+v", fl)
		}
		if got, _ := f.forVersions(); got.Version != 3 {
			t.Fatalf("the versions' floor: %+v", got)
		}
	})
	t.Run("a file it cannot read is read again", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), workerIdentityFloorName)
		if err := os.Mkdir(path, 0o700); err != nil { // a folder: it cannot read it
			t.Fatal(err)
		}
		before := mapCount(workerFloorErrorsMetric(), workerFloorErrRead)
		f := openWorkerIdentityFloor(path)
		if _, read, err := f.state(); read || err == nil {
			t.Fatalf("a folder read as a floor: %v %v", read, err)
		}
		if fl, ok := f.forVersions(); !ok || fl.Version != 0 {
			t.Fatalf("a file it cannot read holds versions to %+v %v, want no check", fl, ok)
		}
		if mapCount(workerFloorErrorsMetric(), workerFloorErrRead) < before+2 {
			t.Fatal("the reads that failed were not counted")
		}
		// The operator fixes it.
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, floorJSON(4, []byte("four")), 0o600); err != nil {
			t.Fatal(err)
		}
		if fl, read, err := f.current(); !read || err != nil || fl.Version != 4 {
			t.Fatalf("after the fix: %+v %v %v", fl, read, err)
		}
	})
	t.Run("a write that fails", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "gone", workerIdentityFloorName)
		f := openWorkerIdentityFloor(path)
		before := mapCount(workerFloorErrorsMetric(), workerFloorErrWrite)
		if err := f.raise(1, sum("one")); err == nil {
			t.Fatal("a write into a missing folder succeeded")
		}
		if fl, read, err := f.state(); !read || err == nil || fl.Version != 0 {
			t.Fatalf("after a failed write: %+v %v %v", fl, read, err)
		}
		if mapCount(workerFloorErrorsMetric(), workerFloorErrWrite) != before+1 {
			t.Fatal("the failed write was not counted")
		}
		var logs bytes.Buffer
		s := &Service{logger: slog.New(slog.NewTextHandler(&logs, nil))}
		s.raiseWorkerFloor(&approvedIdentity{workerFloor: f}, identity.SignInApproval{Version: 2, ContentSHA256: sum("two")})
		if !strings.Contains(logs.String(), "could not write this worker's approved identity floor file") || !strings.Contains(logs.String(), "version=2") {
			t.Fatalf("the log:\n%s", logs.String())
		}
	})
	// The rename lands and only the folder's fsync fails (#2299): the file
	// holds the new version, so the floor in memory follows it, never
	// below it. Below it, the worker would take "none" that the file, read
	// at its next start, refuses.
	t.Run("the folder fsync fails after the rename", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), workerIdentityFloorName)
		f := openWorkerIdentityFloor(path)
		f.syncDir = func(*os.File) error { return errors.New("the folder's fsync failed") }
		before := mapCount(workerFloorErrorsMetric(), workerFloorErrWrite)
		if err := f.raise(3, sum("three")); !errors.Is(err, errRenamedNotSynced) {
			t.Fatalf("raise = %v, want errRenamedNotSynced", err)
		}
		fl, read, err := f.state()
		if want := sum("three"); readFloorFile(t, path) != 3 || !read || err == nil || fl.Version != 3 || !bytes.Equal(fl.ContentSHA256, want[:]) {
			t.Fatalf("the file names %d; the floor %+v, read %v, err %v; want 3 in both", readFloorFile(t, path), fl, read, err)
		}
		if mapCount(workerFloorErrorsMetric(), workerFloorErrWrite) != before+1 {
			t.Fatal("the write that did not finish was not counted")
		}
		a := &approvedIdentity{workerFloor: f}
		if (&Service{}).workerMayUsePathFile(a) {
			t.Fatal("the worker takes \"none\" over the floor its file names")
		}
		var logs bytes.Buffer
		s := &Service{logger: slog.New(slog.NewTextHandler(&logs, nil))}
		s.raiseWorkerFloor(a, identity.SignInApproval{Version: 4, ContentSHA256: sum("four")})
		if line := logs.String(); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "could not sync its folder") || strings.Contains(line, "could not write") || !strings.Contains(line, "version=4") {
			t.Fatalf("the log:\n%s", line)
		}
		if fl, _, _ := f.state(); fl.Version != 4 || readFloorFile(t, path) != 4 {
			t.Fatalf("after the second raise: the floor %d, the file %d", fl.Version, readFloorFile(t, path))
		}
	})
	// A raise to the same version after such a write syncs the folder
	// again, and only a sync that works clears the mark.
	t.Run("a raise to the same version syncs the folder again", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), workerIdentityFloorName)
		f := openWorkerIdentityFloor(path)
		f.syncDir = func(*os.File) error { return errors.New("the folder's fsync failed") }
		if err := f.raise(3, sum("three")); !errors.Is(err, errRenamedNotSynced) {
			t.Fatalf("raise = %v, want errRenamedNotSynced", err)
		}
		var calls int
		f.syncDir = syncFailsOnce(&calls)
		before := mapCount(workerFloorErrorsMetric(), workerFloorErrWrite)
		if err := f.raise(3, sum("three")); !errors.Is(err, errRenamedNotSynced) || calls != 1 {
			t.Fatalf("raise = %v after %d syncs; want errRenamedNotSynced after 1", err, calls)
		}
		if _, _, err := f.state(); !errors.Is(err, errRenamedNotSynced) || mapCount(workerFloorErrorsMetric(), workerFloorErrWrite) != before+1 {
			t.Fatalf("after a sync that failed: err %v, counted +%d", err, mapCount(workerFloorErrorsMetric(), workerFloorErrWrite)-before)
		}
		if err := f.raise(3, sum("three")); err != nil || calls != 2 {
			t.Fatalf("raise = %v after %d syncs; want nil after 2", err, calls)
		}
		if fl, read, err := f.state(); err != nil || !read || fl.Version != 3 {
			t.Fatalf("after the sync worked: the floor %+v, read %v, err %v", fl, read, err)
		}
		for _, v := range []uint64{3, 2} {
			if err := f.raise(v, sum("three")); err != nil || calls != 2 {
				t.Fatalf("raise(%d) = %v after %d syncs; want nil and no sync once clear", v, err, calls)
			}
		}
	})
}

// #2326: a worker took version 1, and its floor file's rename landed but
// the folder fsync failed. A plain pass offers nothing (the worker holds
// version 1), so it never raises: it syncs the folder again itself. A
// sync that fails keeps the write unclear and counts key write again, and
// its line is logged at once, then at most once a minute. One that works
// clears the mark. A pass with the mark clear never syncs.
func TestWorkerIdentityFloorPassResyncs(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	path := rc.withWorkerDisk()
	gw := rc.approvedGateway("gw-1")
	rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, gw.svc), approvedTestCell, 0, nil, 1, identityDoc("One")))
	gw.pass(ctx)
	rc.st.setGateways(gw.svc)

	wk := rc.approvedWorker()
	now := time.Now()
	wk.svc.gatewayMirror().now = func() time.Time { return now }
	f := wk.a.workerFloor
	syncs, failing := 0, true
	f.syncDir = func(*os.File) error {
		syncs++
		if failing {
			return errors.New("the folder's fsync failed")
		}
		return nil
	}
	writes := func() int64 { return mapCount(workerFloorErrorsMetric(), workerFloorErrWrite) }
	unclear := func() bool {
		_, _, err := f.state()
		return errors.Is(err, errRenamedNotSynced)
	}
	lines := func() int { return strings.Count(wk.logs.String(), "still cannot sync the folder") }
	before := writes()

	wk.pass(ctx) // takes version 1; the rename lands, the fsync fails
	if inForce(wk) != "One" || readFloorFile(t, path) != 1 || syncs != 1 || writes() != before+1 || !unclear() {
		t.Fatalf("the raise: %q in force, file %d, %d syncs, +%d counted, unclear %v", inForce(wk), readFloorFile(t, path), syncs, writes()-before, unclear())
	}
	// The disk still fails: each plain pass syncs, fails and counts; the
	// line is logged once.
	for i := 2; i <= 3; i++ {
		wk.pass(ctx)
		if syncs != i || writes() != before+int64(i) || !unclear() || lines() != 1 {
			t.Fatalf("plain pass %d: %d syncs, +%d counted, unclear %v, %d lines\n%s", i, syncs, writes()-before, unclear(), lines(), wk.logs.String())
		}
	}
	now = now.Add(approvedWaitLogEvery)
	wk.pass(ctx)
	if syncs != 4 || writes() != before+4 || !unclear() || lines() != 2 {
		t.Fatalf("a minute later: %d syncs, +%d counted, unclear %v, %d lines", syncs, writes()-before, unclear(), lines())
	}
	// The disk is back: the next pass syncs and clears the mark.
	failing = false
	wk.pass(ctx)
	if syncs != 5 || writes() != before+4 || unclear() || !strings.Contains(wk.logs.String(), "the file is durable") {
		t.Fatalf("the sync that works: %d syncs, +%d counted, unclear %v\n%s", syncs, writes()-before, unclear(), wk.logs.String())
	}
	// Clean: no pass syncs again.
	for range 3 {
		wk.pass(ctx)
	}
	if syncs != 5 || inForce(wk) != "One" || readFloorFile(t, path) != 1 {
		t.Fatalf("passes after a clean write: %d syncs, %q in force, file %d", syncs, inForce(wk), readFloorFile(t, path))
	}
}

// A worker whose floor file was written cleanly never syncs on a pass,
// and a gateway, which keeps no floor file, has nothing to sync (#2326).
func TestWorkerIdentityFloorCleanPassNeverSyncs(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	rc.withWorkerDisk()
	gw := rc.approvedGateway("gw-1")
	rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, gw.svc), approvedTestCell, 0, nil, 1, identityDoc("One")))
	gw.pass(ctx)
	rc.st.setGateways(gw.svc)
	wk := rc.approvedWorker()
	wk.pass(ctx) // a clean write of version 1, with the real fsync
	var syncs int
	wk.a.workerFloor.syncDir = func(*os.File) error { syncs++; return nil }
	for range 3 {
		wk.pass(ctx)
	}
	if syncs != 0 || inForce(wk) != "One" {
		t.Fatalf("clean passes: %d syncs, %q in force", syncs, inForce(wk))
	}
	if gw.a.workerFloor != nil {
		t.Fatal("a gateway keeps a floor file")
	}
	gw.svc.settleWorkerFloor(gw.a)
	if synced, err := (&workerIdentityFloor{path: filepath.Join(t.TempDir(), workerIdentityFloorName)}).resync(); synced || err != nil {
		t.Fatalf("a floor never written: synced %v, %v", synced, err)
	}
}

// syncFailsOnce is a folder fsync that fails its first call only; calls
// counts the calls.
func syncFailsOnce(calls *int) func(*os.File) error {
	return func(*os.File) error {
		*calls++
		if *calls == 1 {
			return errors.New("the folder's fsync failed again")
		}
		return nil
	}
}

// The file sits next to the database; with no database path a worker
// keeps none, and takes "none" as before.
func TestWorkerIdentityFloorPath(t *testing.T) {
	for _, tc := range []struct{ db, want string }{
		{db: "", want: ""},
		{db: "  ", want: ""},
		{db: "/var/lib/sandboxd/state.db", want: "/var/lib/sandboxd/" + workerIdentityFloorName},
	} {
		s := &Service{}
		s.cfg.DBPath = tc.db
		if got := s.workerIdentityFloorPath(); got != tc.want {
			t.Fatalf("DBPath %q: %q, want %q", tc.db, got, tc.want)
		}
	}
	var logs bytes.Buffer
	s := &Service{logger: slog.New(slog.NewTextHandler(&logs, nil))}
	a := &approvedIdentity{}
	if !s.workerMayUsePathFile(a) {
		t.Fatal("a worker with no floor file refused none")
	}
	s.logWorkerFloor(a)
	s.raiseWorkerFloor(a, identity.SignInApproval{Version: 1})
	if logs.Len() != 0 {
		t.Fatalf("a worker with no floor file logged:\n%s", logs.String())
	}
	// A floor it cannot read at start says so.
	dir := filepath.Join(t.TempDir(), workerIdentityFloorName)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s.logWorkerFloor(&approvedIdentity{workerFloor: openWorkerIdentityFloor(dir)})
	if !strings.Contains(logs.String(), "cannot read its approved identity floor file") {
		t.Fatalf("the start log:\n%s", logs.String())
	}
}
