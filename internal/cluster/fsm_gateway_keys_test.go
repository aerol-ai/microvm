package cluster

import (
	"bytes"
	"context"

	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Regression tests for the gateways' signed key entries in the FSM
// (CLAUDE.md "Cluster mode is fragile"): opaque entries, ordered by
// generation, carried by snapshots, replayed alike, proposed only by the
// leader's route path in a cell that serves the link.

func gwKeys(gen uint64, entries ...string) *GatewayKeys {
	k := &GatewayKeys{Generation: gen}
	for _, e := range entries {
		k.Entries = append(k.Entries, []byte(e))
	}
	return k
}

func applyGatewayKeys(t *testing.T, f *placementFSM, idx uint64, k *GatewayKeys) any {
	t.Helper()
	data, err := encodeCommand(command{Op: opPutGatewayKeys, StampUnixNano: int64(idx), GatewayKeys: k})
	if err != nil {
		t.Fatal(err)
	}
	return f.Apply(&raft.Log{Index: idx, Data: data})
}

func entriesOf(k GatewayKeys) []string {
	out := make([]string, len(k.Entries))
	for i, e := range k.Entries {
		out[i] = string(e)
	}
	return out
}

// The generation orders writes: a higher one replaces, the same one with
// the same entries (in any order) changes nothing, and a lower one or the
// same one with other entries is refused. Entries are kept sorted.
func TestFSMGatewayKeysGenerations(t *testing.T) {
	f := newPlacementFSM()
	if _, ok := f.gatewayKeysRecord(); ok {
		t.Fatal("a record before any write")
	}
	steps := []struct {
		name    string
		write   *GatewayKeys
		changed bool
		err     error
		want    []string
		wantGen uint64
	}{
		{"first write", gwKeys(3, "b", "a"), true, nil, []string{"a", "b"}, 3},
		{"a retry, in another order", gwKeys(3, "a", "b"), false, nil, []string{"a", "b"}, 3},
		{"the same generation, other entries", gwKeys(3, "a", "c"), false, ErrGatewayKeysStale, []string{"a", "b"}, 3},
		{"a lower generation", gwKeys(2, "z"), false, ErrGatewayKeysStale, []string{"a", "b"}, 3},
		{"a higher generation", gwKeys(5, "c"), true, nil, []string{"c"}, 5},
		{"a gateway still on the old one", gwKeys(3, "a", "b"), false, ErrGatewayKeysStale, []string{"c"}, 5},
	}
	for i, s := range steps {
		res := applyGatewayKeys(t, f, uint64(i+1), s.write)
		if s.err != nil {
			if err, _ := res.(error); !errors.Is(err, s.err) {
				t.Fatalf("%s: %v, want %v", s.name, res, s.err)
			}
		} else if out, ok := res.(gatewayKeysApplyResult); !ok || out.Changed != s.changed || !reflect.DeepEqual(entriesOf(out.Record), s.want) {
			t.Fatalf("%s: %+v", s.name, res)
		}
		rec, ok := f.gatewayKeysRecord()
		if !ok || rec.Generation != s.wantGen || !reflect.DeepEqual(entriesOf(rec), s.want) {
			t.Fatalf("%s: record %+v", s.name, rec)
		}
	}
}

// The apply checks only the shape of what it keeps opaque.
func TestFSMGatewayKeysRefusesShapes(t *testing.T) {
	many := gwKeys(1)
	for range maxGatewayKeyEntries + 1 {
		many.Entries = append(many.Entries, []byte{byte(len(many.Entries))})
	}
	full := gwKeys(1)
	for range maxGatewayKeyEntries {
		full.Entries = append(full.Entries, []byte{byte(len(full.Entries))})
	}
	for _, tc := range []struct {
		name string
		k    *GatewayKeys
		ok   bool
	}{
		{"no record", nil, false},
		{"generation 0", gwKeys(0, "a"), false},
		{"no entries", gwKeys(1), false},
		{"too many", many, false},
		{"the most", full, true},
		{"an empty entry", gwKeys(1, "a", ""), false},
		{"an entry too long", &GatewayKeys{Generation: 1, Entries: [][]byte{make([]byte, maxGatewayKeyEntrySize+1)}}, false},
		{"the longest entry", &GatewayKeys{Generation: 1, Entries: [][]byte{make([]byte, maxGatewayKeyEntrySize)}}, true},
		{"the same entry twice", gwKeys(1, "a", "b", "a"), false},
	} {
		res := applyGatewayKeys(t, newPlacementFSM(), 1, tc.k)
		err, _ := res.(error)
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrGatewayKeysInvalid)) {
			t.Errorf("%s: %v", tc.name, res)
		}
	}
	// A refused write leaves the record alone.
	f := newPlacementFSM()
	applyGatewayKeys(t, f, 1, gwKeys(1, "a"))
	applyGatewayKeys(t, f, 2, gwKeys(9, ""))
	if rec, _ := f.gatewayKeysRecord(); rec.Generation != 1 {
		t.Fatalf("a refused write changed the record: %+v", rec)
	}
}

func gwKeysSnapshot(t *testing.T, f *placementFSM) []byte {
	t.Helper()
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	snap.Release()
	return sink.Bytes()
}

func gwKeysRestore(t *testing.T, raw []byte) *placementFSM {
	t.Helper()
	f := newPlacementFSM()
	if err := f.Restore(io.NopCloser(bytes.NewReader(raw))); err != nil {
		t.Fatal(err)
	}
	return f
}

// A snapshot carries the record. One from a build before it has none, and
// one the apply would refuse is dropped like a missing one.
func TestFSMGatewayKeysSnapshotRestore(t *testing.T) {
	f := newPlacementFSM()
	applyGatewayKeys(t, f, 1, gwKeys(4, "b", "a"))
	restored := gwKeysRestore(t, gwKeysSnapshot(t, f))
	if rec, ok := restored.gatewayKeysRecord(); !ok || rec.Generation != 4 || !reflect.DeepEqual(entriesOf(rec), []string{"a", "b"}) {
		t.Fatalf("restored = %+v %v", rec, ok)
	}
	// The restored copy is the FSM's own: a change to the snapshot's
	// record does not reach it.
	in := gwKeys(4, "a")
	restored.restoreGatewayKeysLocked(in)
	in.Entries[0][0] = 'x'
	if rec, _ := restored.gatewayKeysRecord(); string(rec.Entries[0]) != "a" {
		t.Fatalf("the restored record shares the snapshot's bytes: %+v", rec)
	}
	// So is what a reader gets: the feed's answer cannot change the record.
	out, _ := restored.gatewayKeysRecord()
	out.Entries[0][0] = 'x'
	if rec, _ := restored.gatewayKeysRecord(); string(rec.Entries[0]) != "a" {
		t.Fatalf("a reader's copy shares the record's bytes: %+v", rec)
	}
	for name, bad := range map[string]*GatewayKeys{
		"generation 0":     gwKeys(0, "a"),
		"no entries":       gwKeys(2),
		"an entry twice":   gwKeys(2, "a", "a"),
		"an entry too big": {Generation: 2, Entries: [][]byte{make([]byte, maxGatewayKeyEntrySize+1)}},
	} {
		restored.restoreGatewayKeysLocked(bad)
		if _, ok := restored.gatewayKeysRecord(); ok {
			t.Errorf("%s: a malformed record restored", name)
		}
	}
	restored.restoreGatewayKeysLocked(nil)
	if _, ok := restored.gatewayKeysRecord(); ok {
		t.Fatal("a snapshot with no record restored one")
	}
	if newPlacementFSM().gatewayKeysSnapshotLocked() != nil {
		t.Fatal("a snapshot with no record carries one")
	}

	// Restoring a snapshot with no record (one from before the field, which
	// decodes it as nil) clears what the FSM held.
	held := gwKeysRestore(t, gwKeysSnapshot(t, f))
	if err := held.Restore(io.NopCloser(bytes.NewReader(gwKeysSnapshot(t, newPlacementFSM())))); err != nil {
		t.Fatal(err)
	}
	if _, ok := held.gatewayKeysRecord(); ok {
		t.Fatal("a restore with no record kept the old one")
	}
}

// Replay safety: a log of writes, retries, stale and refused ones ends in
// the same record replayed in full, or from a snapshot at any cut with the
// rest of the log after it.
func TestFSMGatewayKeysReplay(t *testing.T) {
	log := []*GatewayKeys{
		gwKeys(1, "k1", "i1"),
		gwKeys(1, "i1", "k1"), // a retry
		gwKeys(2, "k1", "k2", "i1"),
		gwKeys(1, "k1"), // late, refused
		gwKeys(2, "k9"), // same generation, other entries: refused
		gwKeys(0, "x"),  // refused shape
		gwKeys(3, "k2", "i1"),
	}
	full := newPlacementFSM()
	for i, k := range log {
		applyGatewayKeys(t, full, uint64(i+1), k)
	}
	want, _ := full.gatewayKeysRecord()
	if want.Generation != 3 || !reflect.DeepEqual(entriesOf(want), []string{"i1", "k2"}) {
		t.Fatalf("full replay = %+v", want)
	}
	for cut := 0; cut <= len(log); cut++ {
		head := newPlacementFSM()
		for i := range cut {
			applyGatewayKeys(t, head, uint64(i+1), log[i])
		}
		resumed := gwKeysRestore(t, gwKeysSnapshot(t, head))
		for i := cut; i < len(log); i++ {
			applyGatewayKeys(t, resumed, uint64(i+1), log[i])
		}
		if got, _ := resumed.gatewayKeysRecord(); !reflect.DeepEqual(got, want) {
			t.Fatalf("cut at %d: %+v, want %+v", cut, got, want)
		}
	}
}

// Why the leader waits for every server: a build without the op fails it,
// and its copy would miss the record. The gate keeps the op out of the log
// until no such server is left (TestWriteGatewayKeys).
func TestFSMGatewayKeysOldBuildFailsTheOp(t *testing.T) {
	data, err := encodeCommand(command{Op: opCode(255), GatewayKeys: gwKeys(1, "a")})
	if err != nil {
		t.Fatal(err)
	}
	old := newPlacementFSM()
	if err, _ := old.Apply(&raft.Log{Index: 1, Data: data}).(error); err == nil || !strings.Contains(err.Error(), "unknown op") {
		t.Fatalf("an op the build does not know = %v", err)
	}
	if _, ok := old.gatewayKeysRecord(); ok {
		t.Fatal("an unknown op wrote the record")
	}
}

// gatewayKeyOpsInLog counts op 59 in c's Raft log.
func gatewayKeyOpsInLog(t *testing.T, c *Cluster) int {
	t.Helper()
	first, err := c.raft.logStore.FirstIndex()
	if err != nil {
		t.Fatal(err)
	}
	last, err := c.raft.logStore.LastIndex()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := max(first, 1); i <= last; i++ {
		var entry raft.Log
		if err := c.raft.logStore.GetLog(i, &entry); err != nil || entry.Type != raft.LogCommand {
			continue
		}
		if cmd, err := decodeCommand(entry.Data); err == nil && cmd.Op == opPutGatewayKeys {
			n++
		}
	}
	return n
}

// The write path on a leader: a cell with no link (a flat cluster) refuses
// and proposes nothing; with the link, a write lands once, a retry and a
// stale or malformed write add nothing to the log, a server on an older
// build holds every write back, and no peer can forward the op raw.
func TestWriteGatewayKeys(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	ctx := context.Background()

	// A flat cluster: refused before anything is proposed.
	flat, cleanupFlat := newTestCluster(t, "gw-keys-flat", true, nil)
	defer cleanupFlat()
	waitForLeader(t, flat, 10*time.Second)
	if _, err := flat.WriteGatewayKeys(ctx, *gwKeys(1, "a")); !errors.Is(err, ErrGatewayKeysOff) {
		t.Fatalf("a flat cluster = %v", err)
	}
	if n := gatewayKeyOpsInLog(t, flat); n != 0 {
		t.Fatalf("a flat cluster proposed op 59 %d times", n)
	}
	if _, ok := flat.GatewayKeys(); ok {
		t.Fatal("a flat cluster holds a record")
	}

	// A remote cell's server: New builds its link.
	c, cleanup := newRemoteCellTestServer(t, "gw-keys", nil, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	rec, err := c.WriteGatewayKeys(ctx, *gwKeys(1, "b", "a"))
	if err != nil || rec.Generation != 1 || !reflect.DeepEqual(entriesOf(rec), []string{"a", "b"}) {
		t.Fatalf("first write = %+v %v", rec, err)
	}
	for _, tc := range []struct {
		name string
		k    *GatewayKeys
		err  error
	}{
		{"a retry", gwKeys(1, "a", "b"), nil},
		{"the same generation, other entries", gwKeys(1, "c"), ErrGatewayKeysStale},
		{"generation 0", gwKeys(0, "a"), ErrGatewayKeysInvalid},
		{"too many", &GatewayKeys{Generation: 2, Entries: make([][]byte, maxGatewayKeyEntries+1)}, ErrGatewayKeysInvalid},
	} {
		got, err := c.WriteGatewayKeys(ctx, *tc.k)
		if !errors.Is(err, tc.err) || (tc.err == nil && got.Generation != 1) {
			t.Errorf("%s = %+v %v, want %v", tc.name, got, err, tc.err)
		}
	}
	if n := gatewayKeyOpsInLog(t, c); n != 1 {
		t.Fatalf("op 59 is in the log %d times, want 1", n)
	}
	if rec, err := c.WriteGatewayKeys(ctx, *gwKeys(2, "c")); err != nil || rec.Generation != 2 {
		t.Fatalf("next generation = %+v %v", rec, err)
	}
	if rec, err := c.WriteGatewayKeys(ctx, *gwKeys(1, "a", "b")); !errors.Is(err, ErrGatewayKeysStale) || rec.Generation != 2 {
		t.Fatalf("a late write = %+v %v, want the record at 2 and ErrGatewayKeysStale", rec, err)
	}

	// No peer, not even a server, carries the op past the route raw.
	payload, _ := encodeCommand(command{Op: opPutGatewayKeys, GatewayKeys: gwKeys(7, "x")})
	if err := c.ApplyEncoded(ctx, payload); !errors.Is(err, errGatewayKeysNotForwardable) {
		t.Fatalf("a forwarded op 59 = %v", err)
	}

	// A Raft server on an older build holds every write back.
	if err := c.raft.raft.AddNonvoter("old-server", raft.ServerAddress("127.0.0.1:1"), 0, time.Second).Error(); err != nil {
		t.Fatalf("add old server: %v", err)
	}
	c.gossip.memberIndex.upsert(Member{NodeID: "old-server", Alive: false, Role: config.NodeRoleServer, FSMOpsVersion: gatewayKeysFSMOpsVersion - 1})
	if _, err := c.WriteGatewayKeys(ctx, *gwKeys(3, "d")); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("a write with an old server = %v, want ErrClusterVersion", err)
	}
	// A retry of what stands needs no new entry, so it still answers.
	if rec, err := c.WriteGatewayKeys(ctx, *gwKeys(2, "c")); err != nil || rec.Generation != 2 {
		t.Fatalf("a retry with an old server = %+v %v", rec, err)
	}
	if n := gatewayKeyOpsInLog(t, c); n != 2 {
		t.Fatalf("op 59 is in the log %d times, want 2", n)
	}
	if rec, _ := c.GatewayKeys(); rec.Generation != 2 {
		t.Fatalf("record = %+v", rec)
	}
}

// Only the leader writes; a node with no Raft state, or none at all,
// answers as one that is not.
func TestWriteGatewayKeysOffTheLeader(t *testing.T) {
	ctx := context.Background()
	var none *Cluster
	if _, err := none.WriteGatewayKeys(ctx, *gwKeys(1, "a")); !errors.Is(err, ErrGatewayKeysOff) {
		t.Fatalf("no cluster = %v", err)
	}
	if _, ok := none.GatewayKeys(); ok {
		t.Fatal("no cluster holds a record")
	}
	noRaft := &Cluster{link: &orchestratorLink{}, fsm: newPlacementFSM()}
	if _, err := noRaft.WriteGatewayKeys(ctx, *gwKeys(1, "a")); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("no raft = %v", err)
	}

	// A follower with Raft running, whose copy holds generation 1: even a
	// write of that same record is the leader's to answer. Its own copy may
	// lag, so it never answers a write from it.
	_, lone := raft.NewInmemTransport("gw-follower")
	follower := &Cluster{nodeID: "gw-follower", link: &orchestratorLink{}, fsm: newPlacementFSM(),
		raft: &raftNode{raft: newEgressInmemRaft(t, "gw-follower", lone, nil, 30*time.Second)}}
	applyGatewayKeys(t, follower.fsm, 1, gwKeys(1, "a"))
	for _, k := range []*GatewayKeys{gwKeys(1, "a"), gwKeys(2, "a")} {
		if rec, err := follower.WriteGatewayKeys(ctx, *k); !errors.Is(err, ErrNotLeader) {
			t.Fatalf("a follower, generation %d = %+v, %v; want ErrNotLeader", k.Generation, rec, err)
		}
	}
}

// Op 59's entry bound is its own number, so replay never follows a change
// to pkg/signing. A signed object pkg/signing makes must still fit, or a
// gateway's entries would be refused: raise the bound then, never lower it.
func TestGatewayKeyEntrySize(t *testing.T) {
	if signing.MaxSignedSize > maxGatewayKeyEntrySize {
		t.Fatalf("pkg/signing makes signed objects of up to %d bytes; op 59 takes %d. Raise maxGatewayKeyEntrySize (safe for replay)", signing.MaxSignedSize, maxGatewayKeyEntrySize)
	}
}
