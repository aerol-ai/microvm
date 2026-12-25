package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// markerStores is a log and a snapshot store holding entries 1..last, with
// a snapshot at snapAt (0: none) whose configuration is snapConf, and a
// configuration entry at confAt (0: none) holding logConf.
func markerStores(t *testing.T, last, snapAt uint64, snapConf raft.Configuration, confAt uint64, logConf raft.Configuration) (raft.LogStore, raft.SnapshotStore) {
	t.Helper()
	logs := raft.NewInmemStore()
	for i := uint64(1); i <= last; i++ {
		e := raft.Log{Index: i, Term: 1, Type: raft.LogNoop}
		if i == confAt {
			e.Type, e.Data = raft.LogConfiguration, raft.EncodeConfiguration(logConf)
		}
		if err := logs.StoreLog(&e); err != nil {
			t.Fatal(err)
		}
	}
	snaps, err := raft.NewFileSnapshotStore(t.TempDir(), 3, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if snapAt > 0 {
		_, trans := raft.NewInmemTransport("127.0.0.1:1")
		defer trans.Close()
		sink, err := snaps.Create(raft.SnapshotVersionMax, snapAt, 1, snapConf, 1, trans)
		if err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return logs, snaps
}

func voters(ids ...string) raft.Configuration {
	var c raft.Configuration
	for _, id := range ids {
		c.Servers = append(c.Servers, raft.Server{ID: raft.ServerID(id), Address: raft.ServerAddress(id + ":1"), Suffrage: raft.Voter})
	}
	return c
}

// TestCellGenerationMarkerFile: a marker round-trips, a second write keeps
// the first nonce and reason and takes the smaller cut, a file this build
// did not write is refused, and a removal of a removed marker is fine.
func TestCellGenerationMarkerFile(t *testing.T) {
	dir := t.TempDir()
	if m, err := readCellGenerationMarker(dir); m != nil || err != nil {
		t.Fatalf("no marker = %v, %v", m, err)
	}
	now := time.Unix(1700000000, 0)
	first, err := writeCellGenerationMarker(dir, 40, CellGenerationRestore, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readCellGenerationMarker(dir)
	if err != nil || *got != *first || first.CutIndex != 40 || first.WrittenUnix != now.Unix() {
		t.Fatalf("read = %+v, %v; wrote %+v", got, err, first)
	}
	second, err := writeCellGenerationMarker(dir, 55, CellGenerationRecoverQuorum, now)
	if err != nil {
		t.Fatal(err)
	}
	if second.Nonce != first.Nonce || second.Reason != CellGenerationRestore || second.CutIndex != 40 {
		t.Fatalf("second write = %+v", second)
	}
	third, err := writeCellGenerationMarker(dir, 12, CellGenerationRecoverQuorum, now)
	if err != nil || third.CutIndex != 12 || third.Nonce != first.Nonce {
		t.Fatalf("a smaller cut = %+v, %v", third, err)
	}
	if err := removeCellGenerationMarker(dir); err != nil {
		t.Fatal(err)
	}
	if err := removeCellGenerationMarker(dir); err != nil {
		t.Fatalf("a second removal = %v", err)
	}
	for _, body := range []string{"{", `{"nonce":"x","reason":"restore"}`, `{"nonce":"` + genID('a') + `","reason":"bootstrap"}`} {
		if err := os.WriteFile(cellGenerationMarkerPath(dir), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readCellGenerationMarker(dir); err == nil {
			t.Fatalf("marker %s was taken", body)
		}
		if _, err := writeCellGenerationMarker(dir, 1, CellGenerationRestore, now); err == nil {
			t.Fatalf("a write over marker %s went ahead", body)
		}
	}
}

// TestPutBackCutAndConfiguration: the cut is the larger of the log's last
// index and the newest snapshot's; the configuration is the snapshot's,
// then the last configuration entry after it.
func TestPutBackCutAndConfiguration(t *testing.T) {
	logs, snaps := markerStores(t, 9, 5, voters("srv-1"), 0, raft.Configuration{})
	if cut, err := putBackCutIndex(logs, snaps); err != nil || cut != 9 {
		t.Fatalf("cut = %d, %v", cut, err)
	}
	if conf, err := putBackConfiguration(logs, snaps); err != nil || !onlyVoterIs(conf, "srv-1") {
		t.Fatalf("configuration = %+v, %v", conf, err)
	}
	// A restored log compacted to its snapshot: the snapshot's index.
	logs, snaps = markerStores(t, 0, 12, voters("srv-1"), 0, raft.Configuration{})
	if cut, err := putBackCutIndex(logs, snaps); err != nil || cut != 12 {
		t.Fatalf("cut with no log = %d, %v", cut, err)
	}
	// A configuration entry after the snapshot wins; one before it does not.
	logs, snaps = markerStores(t, 9, 5, voters("srv-1"), 7, voters("srv-1", "srv-2", "srv-3"))
	if conf, err := putBackConfiguration(logs, snaps); err != nil || len(conf.Servers) != 3 {
		t.Fatalf("configuration after an entry = %+v, %v", conf, err)
	}
	logs, snaps = markerStores(t, 9, 5, voters("srv-1"), 3, voters("srv-1", "srv-2"))
	if conf, err := putBackConfiguration(logs, snaps); err != nil || !onlyVoterIs(conf, "srv-1") {
		t.Fatalf("an entry before the snapshot = %+v, %v", conf, err)
	}
	// No snapshot: the log alone.
	logs, snaps = markerStores(t, 4, 0, raft.Configuration{}, 2, voters("srv-1"))
	if conf, err := putBackConfiguration(logs, snaps); err != nil || !onlyVoterIs(conf, "srv-1") {
		t.Fatalf("log-only configuration = %+v, %v", conf, err)
	}
}

func TestOnlyVoterIs(t *testing.T) {
	nonvoter := voters("srv-1")
	nonvoter.Servers = append(nonvoter.Servers, raft.Server{ID: "srv-2", Suffrage: raft.Nonvoter})
	cases := []struct {
		name string
		conf raft.Configuration
		want bool
	}{
		{"one voter, this node", voters("srv-1"), true},
		{"one voter, another node", voters("srv-2"), false},
		{"three voters", voters("srv-1", "srv-2", "srv-3"), false},
		{"empty", raft.Configuration{}, false},
		{"one voter and a nonvoter", nonvoter, true},
	}
	for _, tc := range cases {
		if got := onlyVoterIs(tc.conf, "srv-1"); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// TestMarkRestoredGeneration: only a restore request writes anything; one
// voter that is this node gets a marker at the cut; several voters (a
// restore into a live cell) get none and are counted; the request goes
// either way.
func TestMarkRestoredGeneration(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	request := func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, raftlogdir.RestoreRequestName), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	requestGone := func(dir string) {
		if _, err := os.Lstat(filepath.Join(dir, raftlogdir.RestoreRequestName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("request left behind: %v", err)
		}
	}

	dir := t.TempDir()
	logs, snaps := markerStores(t, 9, 5, voters("srv-1"), 0, raft.Configuration{})
	if err := markRestoredGeneration(dir, "srv-1", logs, snaps, logger); err != nil {
		t.Fatal(err)
	}
	if m, _ := readCellGenerationMarker(dir); m != nil {
		t.Fatal("a boot with no restore request wrote a marker")
	}

	request(dir)
	if err := markRestoredGeneration(dir, "srv-1", logs, snaps, logger); err != nil {
		t.Fatal(err)
	}
	m, err := readCellGenerationMarker(dir)
	if err != nil || m == nil || m.CutIndex != 9 || m.Reason != CellGenerationRestore {
		t.Fatalf("marker = %+v, %v", m, err)
	}
	requestGone(dir)

	live := t.TempDir()
	request(live)
	before := expvarMapValue(cellGenerationMarkerSkipped, "live_quorum")
	logs, snaps = markerStores(t, 9, 5, voters("srv-1", "srv-2", "srv-3"), 0, raft.Configuration{})
	if err := markRestoredGeneration(live, "srv-1", logs, snaps, logger); err != nil {
		t.Fatal(err)
	}
	if m, _ := readCellGenerationMarker(live); m != nil {
		t.Fatal("a restore into a live cell wrote a marker")
	}
	if expvarMapValue(cellGenerationMarkerSkipped, "live_quorum") != before+1 {
		t.Fatal("the skipped restore was not counted")
	}
	requestGone(live)
}

// TestMarkRecoverQuorumGeneration: a peers file with one voter, this node,
// writes a marker at the cut; several voters write none.
func TestMarkRecoverQuorumGeneration(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	logs, snaps := markerStores(t, 30, 20, voters("srv-1", "srv-2", "srv-3"), 0, raft.Configuration{})
	dir := t.TempDir()
	if err := markRecoverQuorumGeneration(dir, "srv-1", voters("srv-1"), logs, snaps, logger); err != nil {
		t.Fatal(err)
	}
	if m, err := readCellGenerationMarker(dir); err != nil || m == nil || m.CutIndex != 30 || m.Reason != CellGenerationRecoverQuorum {
		t.Fatalf("marker = %+v, %v", m, err)
	}
	multi := t.TempDir()
	before := expvarMapValue(cellGenerationMarkerSkipped, "multi_voter")
	if err := markRecoverQuorumGeneration(multi, "srv-1", voters("srv-1", "srv-2"), logs, snaps, logger); err != nil {
		t.Fatal(err)
	}
	if m, _ := readCellGenerationMarker(multi); m != nil {
		t.Fatal("a peers file with two voters wrote a marker")
	}
	if expvarMapValue(cellGenerationMarkerSkipped, "multi_voter") != before+1 {
		t.Fatal("the skipped recovery was not counted")
	}
}

var errMarkerIO = errors.New("planted I/O failure")

// failingMarkerLogs fails one LogStore call. lastOK is how many LastIndex
// calls succeed first, so the configuration read can pass and the cut
// read fail; gap answers ErrLogNotFound for that index, as a compacted
// log does.
type failingMarkerLogs struct {
	raft.LogStore
	fail   string
	lastOK int
	gap    uint64
}

func (f *failingMarkerLogs) FirstIndex() (uint64, error) {
	if f.fail == "first" {
		return 0, errMarkerIO
	}
	return f.LogStore.FirstIndex()
}

func (f *failingMarkerLogs) LastIndex() (uint64, error) {
	if f.fail == "last" {
		if f.lastOK == 0 {
			return 0, errMarkerIO
		}
		f.lastOK--
	}
	return f.LogStore.LastIndex()
}

func (f *failingMarkerLogs) GetLog(i uint64, l *raft.Log) error {
	if f.fail == "get" {
		return errMarkerIO
	}
	if i == f.gap {
		return raft.ErrLogNotFound
	}
	return f.LogStore.GetLog(i, l)
}

type failingMarkerSnaps struct{ raft.SnapshotStore }

func (failingMarkerSnaps) List() ([]*raft.SnapshotMeta, error) { return nil, errMarkerIO }

// TestMarkerWritersStopOnAnIOError: a writer that cannot read the history
// it put back, or cannot write or clear its files, fails the boot instead
// of booting with no marker. A hole in the log (a compacted entry) is not
// an error.
func TestMarkerWritersStopOnAnIOError(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stores := func(fail string, lastOK int) (raft.LogStore, raft.SnapshotStore) {
		logs, snaps := markerStores(t, 9, 0, raft.Configuration{}, 3, voters("srv-1"))
		if fail == "list" {
			return logs, failingMarkerSnaps{snaps}
		}
		return &failingMarkerLogs{LogStore: logs, fail: fail, lastOK: lastOK}, snaps
	}
	for _, fail := range []string{"last", "list"} {
		logs, snaps := stores(fail, 0)
		if _, err := putBackCutIndex(logs, snaps); !errors.Is(err, errMarkerIO) {
			t.Fatalf("cut with %s failing = %v", fail, err)
		}
		if err := markRecoverQuorumGeneration(t.TempDir(), "srv-1", voters("srv-1"), logs, snaps, logger); !errors.Is(err, errMarkerIO) {
			t.Fatalf("recover-quorum with %s failing = %v", fail, err)
		}
	}
	for _, fail := range []string{"list", "first", "last", "get"} {
		logs, snaps := stores(fail, 0)
		if _, err := putBackConfiguration(logs, snaps); !errors.Is(err, errMarkerIO) {
			t.Fatalf("configuration with %s failing = %v", fail, err)
		}
	}
	logs, snaps := markerStores(t, 9, 0, raft.Configuration{}, 3, voters("srv-1"))
	if conf, err := putBackConfiguration(&failingMarkerLogs{LogStore: logs, gap: 2}, snaps); err != nil || !onlyVoterIs(conf, "srv-1") {
		t.Fatalf("a log with a hole = %+v, %v", conf, err)
	}

	request := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, raftlogdir.RestoreRequestName), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// markerDir makes the marker's path a directory with a file in it.
	markerDir := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(cellGenerationMarkerPath(dir), "x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		run  func(t *testing.T) error
	}{
		{"restore: the request cannot be read", func(t *testing.T) error {
			logs, snaps := stores("", 0)
			return markRestoredGeneration(notADir, "srv-1", logs, snaps, logger)
		}},
		{"restore: the configuration cannot be read", func(t *testing.T) error {
			dir := t.TempDir()
			request(t, dir)
			logs, snaps := stores("list", 0)
			return markRestoredGeneration(dir, "srv-1", logs, snaps, logger)
		}},
		{"restore: the cut cannot be read", func(t *testing.T) error {
			dir := t.TempDir()
			request(t, dir)
			logs, snaps := stores("last", 1)
			return markRestoredGeneration(dir, "srv-1", logs, snaps, logger)
		}},
		{"restore: the marker cannot be written", func(t *testing.T) error {
			dir := t.TempDir()
			request(t, dir)
			markerDir(t, dir)
			logs, snaps := stores("", 0)
			return markRestoredGeneration(dir, "srv-1", logs, snaps, logger)
		}},
		{"restore: the request cannot be removed", func(t *testing.T) error {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, raftlogdir.RestoreRequestName, "x"), 0o700); err != nil {
				t.Fatal(err)
			}
			logs, snaps := markerStores(t, 9, 0, raft.Configuration{}, 3, voters("srv-1", "srv-2"))
			return markRestoredGeneration(dir, "srv-1", logs, snaps, logger)
		}},
		{"recover-quorum: the marker cannot be written", func(t *testing.T) error {
			dir := t.TempDir()
			markerDir(t, dir)
			logs, snaps := stores("", 0)
			return markRecoverQuorumGeneration(dir, "srv-1", voters("srv-1"), logs, snaps, logger)
		}},
		{"write: the folder is gone", func(t *testing.T) error {
			_, err := writeCellGenerationMarker(filepath.Join(t.TempDir(), "gone"), 1, CellGenerationRestore, time.Now())
			return err
		}},
		{"write: the rename is refused", func(t *testing.T) error {
			dir := t.TempDir()
			markerDir(t, dir)
			return writeFileDurable(cellGenerationMarkerPath(dir), []byte("{}"))
		}},
		{"remove: the marker cannot be removed", func(t *testing.T) error {
			dir := t.TempDir()
			markerDir(t, dir)
			return removeCellGenerationMarker(dir)
		}},
		{"sync: the folder is gone", func(t *testing.T) error {
			return syncDirOf(filepath.Join(t.TempDir(), "gone", "file"))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(t); err == nil {
				t.Fatal("no error")
			}
		})
	}
}

// TestRestoredServerNamesItsHistory is the restore path end to end: a
// server whose Raft files came back from a backup taken under id A starts,
// writes a marker at the backup's last index, refuses joins while it is
// pending, and then commits a restore record whose parent is A, and only
// that record: the first-id loop never runs in its place.
func TestRestoredServerNamesItsHistory(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	a := genID('a')
	dir := t.TempDir()
	raftDir := filepath.Join(dir, "raft")
	writeBootDisk(t, raftDir, bootDisk{log: []raft.Log{
		cmdEntry(t, genChangeCmd(genBoot(a))),
		filler(t),
		filler(t),
	}, snaps: []uint64{3}})
	if err := os.WriteFile(filepath.Join(raftDir, raftlogdir.RestoreRequestName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testClusterConfig(t, bootTestNode, false, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), dir)
	c, cleanup := newTestClusterFromConfig(t, cfg)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	deadline := time.Now().Add(10 * time.Second)
	for c.cellGenerationMarkerPending() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if c.cellGenerationMarkerPending() {
		t.Fatal("the marker is still pending")
	}
	hist := c.fsm.cellGenerationHistory()
	if len(hist) != 2 {
		t.Fatalf("history = %+v", hist)
	}
	r := hist[1]
	if r.From != a || r.CutIndex != 3 || r.Reason != CellGenerationRestore || r.Index <= 3 || r.Nonce == "" {
		t.Fatalf("restore record = %+v", r)
	}
	if _, err := os.Lstat(cellGenerationMarkerPath(raftDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker file left behind: %v", err)
	}
	if v := cellGenerationVerdict(hist, a, false); v.Kind != verdictReset || v.Cut.Index != 3 {
		t.Fatalf("a node on A gets %+v", v)
	}
}

// TestMarkerHoldsMembership is C3-1 (design note 1.2): while a marker is
// pending, a server that joins gossip is not added to Raft, by the join
// event or by the 5 s reconcile, and a join through the join port gets 503.
// Once the marker clears, the reconcile adds it.
func TestMarkerHoldsMembership(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires opening real raft/memberlist sockets")
	}
	leader, cleanupLeader := newTestCluster(t, "ldr-gen-hold", true, nil)
	defer cleanupLeader()
	waitForLeader(t, leader, 10*time.Second)
	waitCellGeneration(t, leader, 10*time.Second)
	// The loop's latch is closed, so it leaves a marker set here alone.
	leader.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('f'), CutIndex: 1, Reason: CellGenerationRestore})

	if _, err := leader.Join(context.Background(), JoinRequest{}, netip.MustParseAddr("127.0.0.1")); !errors.Is(err, ErrCellGenerationPending) {
		t.Fatalf("join while pending = %v", err)
	}
	if s := JoinErrorStatus(ErrCellGenerationPending); s != http.StatusServiceUnavailable {
		t.Fatalf("join status = %d", s)
	}

	_, cleanupFollower := newTestCluster(t, "fol-gen-hold", false, []string{leader.gossip.ml.LocalNode().Address()})
	defer cleanupFollower()
	// Past the join event and one full reconcile tick.
	until := time.Now().Add(6 * time.Second)
	for time.Now().Before(until) {
		if raftHasServer(t, leader, "fol-gen-hold") {
			t.Fatal("a server joined Raft while a marker was pending")
		}
		time.Sleep(100 * time.Millisecond)
	}
	leader.cellGen.marker.Store(nil)
	waitForVoter(t, leader, "fol-gen-hold", 15*time.Second)

	// The reconcile also removes servers below the active version. While a
	// marker is pending it removes none either: the follower looks obsolete
	// here, and stays.
	leader.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('f'), CutIndex: 1, Reason: CellGenerationRestore})
	active := leader.fsm.activeFVValue()
	leader.fsm.activeFV.Store(int64(fsmOpsVersion + 1))
	leader.reconcileVoters()
	held := raftHasServer(t, leader, "fol-gen-hold")
	leader.fsm.activeFV.Store(int64(active))
	leader.cellGen.marker.Store(nil)
	if !held {
		t.Fatal("the reconcile removed a server while a marker was pending")
	}
}

func raftHasServer(t *testing.T, c *Cluster, id string) bool {
	t.Helper()
	f := c.raft.raft.GetConfiguration()
	if err := f.Error(); err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Configuration().Servers {
		if string(s.ID) == id {
			return true
		}
	}
	return false
}

// TestJoinByCertRefusedWhileMarkerPending: the certificate join refuses too.
func TestJoinByCertRefusedWhileMarkerPending(t *testing.T) {
	c := &Cluster{}
	c.cfg.ClusterExternalCA = true
	c.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('f'), Reason: CellGenerationRestore})
	if _, err := c.JoinByCert(context.Background(), nil, JoinByCertRequest{}, netip.Addr{}); !errors.Is(err, ErrCellGenerationPending) {
		t.Fatalf("join by cert while pending = %v", err)
	}
	if !errors.Is(ErrCellGenerationPending, ErrNotLeader) {
		t.Fatal("the refusal is not a 503 to callers that test ErrNotLeader")
	}
}
