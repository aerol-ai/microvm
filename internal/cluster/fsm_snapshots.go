package cluster

import (
	"strings"

	"github.com/google/btree"

	"github.com/aerol-ai/microvm/pkg/docker"
)

// Snapshot-home routing is replicated through the placement FSM so a
// snapshot-by-id GET/DELETE can reach the node that holds the image. A snapshot
// lives in per-node SQLite with no node column, so a request that lands on
// another node cannot answer it locally; this small name → node index is the
// cluster-wide lookup. The apply cases live in fsm.go's switch; the read helper
// lives here, mirroring fsm_volumes.go.

// snapshotHomeNode returns the node holding the named snapshot, or ("", false)
// when no entry is registered (single-node, pre-index snapshots, or a snapshot
// whose node has left the cluster) — in which case the caller serves locally.
func (f *placementFSM) snapshotHomeNode(name string) (string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	node, ok := f.snapshotNodeIndex[strings.TrimSpace(name)]
	return node, ok && node != ""
}

// snapshotIndexItem is one snapshot's name key in the derived ordered
// indexes: its owner and name, and the node that holds it.
type snapshotIndexItem struct {
	owner, name, node string
}

// newSnapshotsByOwner orders one owner's snapshots by name, the order the
// store pages them in, so a tenant's page is a seek and a short walk.
func newSnapshotsByOwner() *btree.BTreeG[snapshotIndexItem] {
	return btree.NewG[snapshotIndexItem](32, func(a, b snapshotIndexItem) bool {
		if a.owner != b.owner {
			return a.owner < b.owner
		}
		return a.name < b.name
	})
}

// newSnapshotsByName orders every owner's snapshots by name, then owner, for
// the fleet token's page, which pages by name across owners.
func newSnapshotsByName() *btree.BTreeG[snapshotIndexItem] {
	return btree.NewG[snapshotIndexItem](32, func(a, b snapshotIndexItem) bool {
		if a.name != b.name {
			return a.name < b.name
		}
		return a.owner < b.owner
	})
}

// snapshotIndexPage returns up to limit snapshots named after `after`, in
// name order, each with the node that holds it: owner's snapshots, or with
// all, every owner's (ordered by name, then owner). A cluster-wide snapshot
// list reads the entries of one page and asks only the nodes they name, so
// its cost follows the page size, not the size of the fleet. It is a seek
// and a walk of at most limit items under the read lock, never a scan of
// the index.
func (f *placementFSM) snapshotIndexPage(owner string, all bool, after string, limit int) []SnapshotIndexEntry {
	if limit <= 0 {
		return nil
	}
	owner = strings.TrimSpace(owner)
	after = strings.TrimSpace(after)
	// The smallest name greater than after: the store pages by name > after.
	from := after
	if from != "" {
		from += "\x00"
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	// A fixed size hint: limit comes from the request, and append grows
	// the slice when a page needs more.
	out := make([]SnapshotIndexEntry, 0, 64)
	collect := func(it snapshotIndexItem) bool {
		out = append(out, SnapshotIndexEntry{Owner: it.owner, Name: it.name, Node: it.node})
		return len(out) < limit
	}
	if all {
		if f.snapshotsByName != nil {
			f.snapshotsByName.AscendGreaterOrEqual(snapshotIndexItem{name: from}, collect)
		}
		return out
	}
	if f.snapshotsByOwner != nil {
		f.snapshotsByOwner.AscendGreaterOrEqual(snapshotIndexItem{owner: owner, name: from}, func(it snapshotIndexItem) bool {
			return it.owner == owner && collect(it)
		})
	}
	return out
}

// snapshotNameKey splits an index key that is a snapshot's name key
// (SnapshotHomeKey) into its owner and name. A snapshot can also have a tag
// key (SnapshotImageHomeKey) and a local-only key (SnapshotLocalOnlyKey) on
// the same node; those are the same snapshot, so only the name key is
// indexed and each snapshot is listed once.
func snapshotNameKey(key string) (owner, name string, ok bool) {
	if key == "" || key[0] == 0 {
		// SnapshotLocalOnlyKey starts with a NUL.
		return "", "", false
	}
	if i := strings.IndexByte(key, 0); i >= 0 {
		if key[i+1:] == "" {
			return "", "", false
		}
		return key[:i], key[i+1:], true
	}
	if docker.IsSnapshotImageRefQuick(key) {
		// The service refuses a snapshot name inside the tag namespace, so a
		// key there is a tag key. The quick check gives the parse's answer
		// with no parse for a plain name or a tag as SnapshotImageHomeKey
		// writes it: a restore sorts every key here while it holds the FSM
		// write lock, and a million parses add seconds to it (#1856).
		return "", "", false
	}
	// An owner-less name key: an operator's snapshot, or one registered
	// before keys carried the owner.
	return "", key, true
}

// setSnapshotHomeLocked records key → node and keeps the ordered indexes in
// step. Re-recording the same node changes nothing (the apply is idempotent
// under retry); a new node replaces the old one in place.
func (f *placementFSM) setSnapshotHomeLocked(key, node string) {
	if old, ok := f.snapshotNodeIndex[key]; ok && old == node {
		return
	}
	f.snapshotNodeIndex[key] = node
	f.indexSnapshotNameLocked(key, node, true)
}

// dropSnapshotHomeLocked removes key and its index items. Removing an
// unknown key changes nothing.
func (f *placementFSM) dropSnapshotHomeLocked(key string) {
	node, ok := f.snapshotNodeIndex[key]
	if !ok {
		return
	}
	delete(f.snapshotNodeIndex, key)
	f.indexSnapshotNameLocked(key, node, false)
}

// rebuildSnapshotIndexesLocked derives the ordered indexes from the index,
// for Restore. They are never in the raft snapshot: every replica derives
// them from the same index, so they cannot disagree with it.
func (f *placementFSM) rebuildSnapshotIndexesLocked() {
	f.snapshotsByOwner = newSnapshotsByOwner()
	f.snapshotsByName = newSnapshotsByName()
	for key, node := range f.snapshotNodeIndex {
		f.indexSnapshotNameLocked(key, node, true)
	}
}

func (f *placementFSM) indexSnapshotNameLocked(key, node string, add bool) {
	owner, name, ok := snapshotNameKey(key)
	if !ok {
		return
	}
	if f.snapshotsByOwner == nil {
		f.snapshotsByOwner = newSnapshotsByOwner()
	}
	if f.snapshotsByName == nil {
		f.snapshotsByName = newSnapshotsByName()
	}
	it := snapshotIndexItem{owner: owner, name: name, node: node}
	if add && node != "" {
		// The trees order by owner and name only, so this replaces a moved
		// snapshot's old node.
		f.snapshotsByOwner.ReplaceOrInsert(it)
		f.snapshotsByName.ReplaceOrInsert(it)
		return
	}
	f.snapshotsByOwner.Delete(it)
	f.snapshotsByName.Delete(it)
}
