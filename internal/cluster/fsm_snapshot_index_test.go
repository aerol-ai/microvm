package cluster

import (
	"bytes"
	"io"
	"slices"
	"testing"

	"github.com/google/btree"
	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/pkg/docker"
)

// snapshotIndexRig applies snapshot-index commands to a fresh FSM.
type snapshotIndexRig struct {
	t     *testing.T
	fsm   *placementFSM
	index uint64
}

func newSnapshotIndexRig(t *testing.T) *snapshotIndexRig {
	return &snapshotIndexRig{t: t, fsm: newPlacementFSM()}
}

func (r *snapshotIndexRig) apply(cmd command) {
	r.t.Helper()
	r.index++
	if got := r.fsm.Apply(&raft.Log{Index: r.index, Data: mustEncode(r.t, cmd)}); got != nil {
		r.t.Fatalf("apply %v: %v", cmd.Op, got)
	}
}

func (r *snapshotIndexRig) register(key, node string) {
	r.t.Helper()
	r.apply(registerSnapCmd(key, node))
}

func (r *snapshotIndexRig) forget(key string) {
	r.t.Helper()
	r.apply(command{Op: opForgetSnapshotNode, SnapshotName: key})
}

// entryStrings renders entries as owner/name@node, in order.
func entryStrings(entries []SnapshotIndexEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Owner+"/"+e.Name+"@"+e.Node)
	}
	return out
}

func (r *snapshotIndexRig) want(owner string, all bool, after string, limit int, want ...string) {
	r.t.Helper()
	got := entryStrings(r.fsm.snapshotIndexPage(owner, all, after, limit))
	if want == nil {
		want = []string{}
	}
	if !slices.Equal(got, want) {
		r.t.Fatalf("page(owner=%q all=%v after=%q limit=%d) = %v, want %v", owner, all, after, limit, got, want)
	}
}

// rebuiltMatches checks the indexes kept by each apply against a rebuild
// from the index, the way Restore derives them: replay and restore must
// agree.
func (r *snapshotIndexRig) rebuiltMatches() {
	r.t.Helper()
	f := r.fsm
	f.mu.Lock()
	defer f.mu.Unlock()
	items := func(t *btree.BTreeG[snapshotIndexItem]) []snapshotIndexItem {
		var out []snapshotIndexItem
		t.Ascend(func(it snapshotIndexItem) bool { out = append(out, it); return true })
		return out
	}
	byOwner, byName := items(f.snapshotsByOwner), items(f.snapshotsByName)
	f.rebuildSnapshotIndexesLocked()
	if !slices.Equal(byOwner, items(f.snapshotsByOwner)) || !slices.Equal(byName, items(f.snapshotsByName)) {
		r.t.Fatalf("applied indexes %v / %v differ from a rebuild %v / %v", byOwner, byName, items(f.snapshotsByOwner), items(f.snapshotsByName))
	}
}

// A page follows the name keys: one owner's in name order, or every owner's
// by name, then owner. A snapshot's tag key and local-only key are the same
// snapshot, so they add no entry of their own.
func TestFSMSnapshotIndexFollowsNameKeys(t *testing.T) {
	r := newSnapshotIndexRig(t)
	r.register(SnapshotHomeKey("team-a", "web"), "n1")
	r.register(SnapshotHomeKey("team-a", "db"), "n2")
	r.register(SnapshotHomeKey("team-b", "web"), "n3")
	r.register(SnapshotHomeKey("", "ops-base"), "n4")
	tag := SnapshotImageHomeKey(docker.SnapshotImageTagForOwner("team-a", "web"))
	if tag == "" {
		t.Fatal("test setup: no tag key")
	}
	r.register(tag, "n5")
	r.register(SnapshotLocalOnlyKey("team-a", "web"), "n6")

	r.want("team-a", false, "", 10, "team-a/db@n2", "team-a/web@n1")
	r.want("team-b", false, "", 10, "team-b/web@n3")
	r.want("", false, "", 10, "/ops-base@n4")
	r.want("team-c", false, "", 10)
	r.want("", true, "", 10, "team-a/db@n2", "/ops-base@n4", "team-a/web@n1", "team-b/web@n3")
	r.rebuiltMatches()
}

// The cursor is exclusive and by name, like the store's (name > after), and
// limit caps the walk. For the fleet page that means every owner's snapshot
// of the cursor's name is behind it, however many share the name.
func TestFSMSnapshotIndexCursorAndLimit(t *testing.T) {
	r := newSnapshotIndexRig(t)
	for _, name := range []string{"a", "b", "b0", "c", "d"} {
		r.register(SnapshotHomeKey("team-a", name), "n-"+name)
	}
	for _, owner := range []string{"team-b", "team-c", "team-d"} {
		r.register(SnapshotHomeKey(owner, "b"), "n-"+owner)
	}
	r.register(SnapshotHomeKey("team-b", "a"), "n-x")

	r.want("team-a", false, "b", 2, "team-a/b0@n-b0", "team-a/c@n-c")
	r.want("team-a", false, "d", 2)
	r.want("team-a", false, "", 0)
	r.want("team-a", false, "aa", 1, "team-a/b@n-b")
	// The walk stops at the owner's last name, not at the next owner's.
	r.want("team-a", false, "c", 5, "team-a/d@n-d")

	r.want("", true, "", 3, "team-a/a@n-a", "team-b/a@n-x", "team-a/b@n-b")
	r.want("", true, "a", 3, "team-a/b@n-b", "team-b/b@n-team-b", "team-c/b@n-team-c")
	r.want("", true, "b", 3, "team-a/b0@n-b0", "team-a/c@n-c", "team-a/d@n-d")
}

// Re-registering a key on the node it already names changes nothing; a move
// replaces the node in place; forgetting an unknown key changes nothing.
func TestFSMSnapshotIndexIdempotentMoveAndForget(t *testing.T) {
	r := newSnapshotIndexRig(t)
	web, db := SnapshotHomeKey("team-a", "web"), SnapshotHomeKey("team-a", "db")
	r.register(web, "n1")
	r.register(web, "n1")
	r.register(db, "n2")
	r.want("team-a", false, "", 10, "team-a/db@n2", "team-a/web@n1")

	r.forget(web)
	r.want("team-a", false, "", 10, "team-a/db@n2")
	r.forget(web)
	r.forget(SnapshotHomeKey("team-a", "never"))
	r.want("team-a", false, "", 10, "team-a/db@n2")

	// A move: db is re-committed on n3.
	r.register(db, "n3")
	r.want("team-a", false, "", 10, "team-a/db@n3")
	r.want("", true, "", 10, "team-a/db@n3")
	r.rebuiltMatches()
	r.forget(db)
	r.want("team-a", false, "", 10)
	r.want("", true, "", 10)
	r.rebuiltMatches()
}

// A node that leaves the cluster takes its snapshot entries with it; other
// nodes' stay.
func TestFSMSnapshotIndexSweptWithTheNode(t *testing.T) {
	r := newSnapshotIndexRig(t)
	r.register(SnapshotHomeKey("team-a", "web"), "dead")
	r.register(SnapshotHomeKey("team-a", "db"), "dead")
	r.register(SnapshotHomeKey("team-a", "cache"), "live")
	r.register(SnapshotHomeKey("team-b", "web"), "dead")
	r.apply(command{Op: opOrphanOwner, NodeID: "dead"})

	r.want("team-a", false, "", 10, "team-a/cache@live")
	r.want("team-b", false, "", 10)
	r.want("", true, "", 10, "team-a/cache@live")
	r.rebuiltMatches()
}

// Restore derives the indexes from the restored index: they are not in the
// raft snapshot, and a replica that restores pages the same as one that
// applied every entry.
func TestFSMSnapshotIndexRebuiltOnRestore(t *testing.T) {
	src := newSnapshotIndexRig(t)
	src.register(SnapshotHomeKey("team-a", "web"), "n1")
	src.register(SnapshotHomeKey("team-a", "db"), "n2")
	src.register(SnapshotHomeKey("", "ops-base"), "n3")
	src.register(SnapshotLocalOnlyKey("team-a", "web"), "n1")

	snap, err := src.fsm.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	sink := &fakeSnapshotSink{Buffer: &bytes.Buffer{}}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("persist: %v", err)
	}
	dst := newSnapshotIndexRig(t)
	// Entries the restore must replace, not add to.
	dst.register(SnapshotHomeKey("team-z", "old"), "n9")
	if err := dst.fsm.Restore(io.NopCloser(sink.Buffer)); err != nil {
		t.Fatalf("restore: %v", err)
	}
	dst.want("team-a", false, "", 10, "team-a/db@n2", "team-a/web@n1")
	dst.want("", false, "", 10, "/ops-base@n3")
	dst.want("team-z", false, "", 10)
	dst.want("", true, "", 10, "team-a/db@n2", "/ops-base@n3", "team-a/web@n1")
	dst.rebuiltMatches()
}

// An FSM built without the derived trees (a struct literal in a test) still
// indexes: the trees are made on first use, and a read before that is empty.
func TestFSMSnapshotIndexNilTrees(t *testing.T) {
	f := &placementFSM{snapshotNodeIndex: map[string]string{}}
	if got := f.snapshotIndexPage("team-a", false, "", 10); len(got) != 0 {
		t.Fatalf("page before any write = %v, want none", got)
	}
	if got := f.snapshotIndexPage("", true, "", 10); len(got) != 0 {
		t.Fatalf("fleet page before any write = %v, want none", got)
	}
	f.mu.Lock()
	f.setSnapshotHomeLocked(SnapshotHomeKey("team-a", "web"), "n1")
	f.mu.Unlock()
	if got := entryStrings(f.snapshotIndexPage("team-a", false, "", 10)); !slices.Equal(got, []string{"team-a/web@n1"}) {
		t.Fatalf("page = %v, want [team-a/web@n1]", got)
	}
}

func TestSnapshotNameKey(t *testing.T) {
	for _, tc := range []struct {
		key         string
		owner, name string
		ok          bool
	}{
		{key: SnapshotHomeKey("team-a", "web"), owner: "team-a", name: "web", ok: true},
		{key: SnapshotHomeKey("", "ops-base"), name: "ops-base", ok: true},
		{key: "team-a\x00", ok: false},
		{key: SnapshotLocalOnlyKey("team-a", "web"), ok: false},
		{key: SnapshotLocalOnlyKey("", "ops-base"), ok: false},
		{key: SnapshotImageHomeKey(docker.SnapshotImageTagForOwner("team-a", "web")), ok: false},
		{key: "", ok: false},
	} {
		owner, name, ok := snapshotNameKey(tc.key)
		if owner != tc.owner || name != tc.name || ok != tc.ok {
			t.Errorf("snapshotNameKey(%q) = %q,%q,%v, want %q,%q,%v", tc.key, owner, name, ok, tc.owner, tc.name, tc.ok)
		}
	}
}
