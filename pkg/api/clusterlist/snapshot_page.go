package clusterlist

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A snapshot lives in the SQLite store of the node that made it, so a
// cluster-wide snapshot list is a merge. The cluster's snapshot-home index
// names, in name order, the node of each snapshot, so a page starts there:
// the next limit+1 index entries after the cursor say which nodes hold the
// page's snapshots and how many each. Only those nodes are asked, each for
// its own count plus one row, so a page costs at most limit+1 peer reads
// whatever the size of the fleet. The starting_after cursor is a name, so
// it means the same on every node and needs no state between pages.
//
// The merge keeps a row only where every node that could hold a row before
// it has answered past it:
//   - Boundary: the last of the limit+1 entries. A node not asked holds no
//     indexed name before it, so later rows wait for the next page. Its own
//     node was asked, so for a tenant, whose names are unique, a row of the
//     boundary's name is whole; for the fleet token more owners' rows of
//     that name may follow in the index, so the name waits.
//   - A node's frontier: a node that said has_more answered only up to its
//     last row, so rows after it wait too. For the fleet token, which sees
//     several owners' snapshots of one name, that last name waits as well:
//     the node may hold more rows of it.
//
// The index is best-effort, so an entry can be stale: its snapshot is gone.
// When stale entries leave no row ready though every node answered, the
// page reads a wider window of the index (ListSnapshotPage) rather than end
// the walk on an empty page.
//
// A page also asks at most a set number of nodes (SnapshotPageNodes on the
// first read): the boundary moves up to the entry before the first node
// past it. Peers are read MaxConcurrentPeerReads at a time inside one
// MergeTimeout, so a page of 500 entries on 500 nodes took about 16 waves,
// and the peers the budget did not reach made the page partial. A shorter
// page with has_more costs the caller one more request; a partial one tells
// it to list again.

// SnapshotPlan is what one page needs from the index.
type SnapshotPlan struct {
	// Limits is node → rows to ask that node for: its snapshots among the
	// entries plus one to see past them, at most the page size plus one.
	// The extra row puts a node's frontier past the rows the page needs:
	// for the fleet token a node's last name waits, so a node asked for
	// just its one row could never show it.
	Limits map[string]int
	// Boundary is the name of the last of limit+1 entries, "" when the index
	// has no more than a page.
	Boundary string
	// Homes is name → node for the entries, so a tenant's name that two
	// nodes return keeps the row of the node the index routes it to.
	Homes map[string]string
	// OneName says every entry has the boundary's name: for the fleet
	// token, more owners share that name than the window holds.
	OneName bool
	// NodeCut says the node cap, not the window, set the boundary: a read
	// with a larger cap gets further.
	NodeCut bool
}

// SnapshotPageNodes is the most nodes a page's first index read plans to
// ask: one wave of peer reads.
const SnapshotPageNodes = MaxConcurrentPeerReads

// PlanSnapshotPage plans a page of limit rows from the index entries after
// the cursor (cluster.Client.SnapshotIndexPage), read window at a time:
// limit+1 at first, more when stale entries leave nothing to show. maxNodes
// caps the nodes the plan asks (0: no cap). The cap moves the boundary up to
// the entry before the first node past it, but never into or onto the run
// of one name that starts the window: the walk's next page starts after a
// name the page showed, so the rest of a run cut there would be skipped,
// and a boundary on that name would show nothing but it.
func PlanSnapshotPage(entries []cluster.SnapshotIndexEntry, limit, window, maxNodes int) SnapshotPlan {
	if limit <= 0 {
		limit = DefaultPageLimit
	}
	window = max(window, limit+1)
	plan := SnapshotPlan{Limits: map[string]int{}, Homes: map[string]string{}}
	if len(entries) >= window {
		entries = entries[:window]
		plan.Boundary = entries[window-1].Name
		plan.OneName = entries[0].Name == plan.Boundary
	}
	if cut := nodeCapCut(entries, maxNodes); cut < len(entries) {
		entries = entries[:cut]
		plan.Boundary = entries[cut-1].Name
		// The cut is past the first run, so the window was not one name.
		plan.OneName = false
		plan.NodeCut = true
	}
	for _, e := range entries {
		node := strings.TrimSpace(e.Node)
		if node == "" {
			continue
		}
		plan.Limits[node]++
		if _, ok := plan.Homes[e.Name]; !ok {
			plan.Homes[e.Name] = node
		}
	}
	for node, n := range plan.Limits {
		plan.Limits[node] = min(n+1, limit+1)
	}
	return plan
}

// nodeCapCut is how many of the entries a plan keeps under a cap of maxNodes
// distinct nodes: all of them, or up to the first entry of a node past the
// cap. The cut is never before the entry that follows the first run of one
// name, so that run is whole and the boundary is a later name; the plan may
// then ask more than maxNodes nodes, the run's and the boundary's.
func nodeCapCut(entries []cluster.SnapshotIndexEntry, maxNodes int) int {
	if maxNodes <= 0 || len(entries) == 0 {
		return len(entries)
	}
	runEnd := 1
	for runEnd < len(entries) && entries[runEnd].Name == entries[0].Name {
		runEnd++
	}
	seen := make(map[string]struct{}, maxNodes)
	for i, e := range entries {
		node := strings.TrimSpace(e.Node)
		if node == "" {
			continue
		}
		if _, ok := seen[node]; ok {
			continue
		}
		if len(seen) >= maxNodes && i > runEnd {
			return i
		}
		seen[node] = struct{}{}
	}
	return len(entries)
}

// Nodes returns the nodes the plan asks, sorted.
func (p SnapshotPlan) Nodes() []string {
	out := make([]string, 0, len(p.Limits))
	for node := range p.Limits {
		out = append(out, node)
	}
	sort.Strings(out)
	return out
}

// SnapshotPageOptions configures MergeSnapshotPage.
type SnapshotPageOptions struct {
	// Path is the list route each peer answers locally (/v1/snapshots).
	Path string
	// After is the caller's exclusive name cursor; Limit its page size.
	After string
	Limit int
	// LocalHasMore says the local rows stop short of this node's next one.
	LocalHasMore bool
	// Scoped is true for a tenant caller. One owner's snapshot names are
	// unique, so a name that two nodes return is one snapshot, and the merge
	// keeps one row. An unscoped (fleet) page keeps both: two owners may
	// each have a snapshot of that name.
	Scoped bool
	// Plan is the page's plan from the index (PlanSnapshotPage).
	Plan SnapshotPlan
	// Final says no wider window will be read. When no row is ready, the
	// page then falls back to what it can show instead of reporting
	// Stalled.
	Final bool
	// AuthHeader / APIKeyHeader are the caller's credentials, sent only over
	// the peer mTLS hop so each peer scopes its page to the same caller.
	AuthHeader   string
	APIKeyHeader string
	Transport    Transport
	SelfNodeID   string
	Warn         func(msg, peer string, err error)
}

// SnapshotPage is one merged page.
type SnapshotPage struct {
	Snapshots []*models.SandboxSnapshot
	HasMore   bool
	Coverage  Coverage
	// Stalled says no row was ready though every node answered and the
	// index has more: the window's entries are stale, so a wider window
	// is needed. Set only when opts.Final is false; the page is empty.
	Stalled bool
}

// snapshotPeerPage is the body a peer's /v1/snapshots answers.
type snapshotPeerPage struct {
	Snapshots []*models.SandboxSnapshot `json:"snapshots"`
	HasMore   bool                      `json:"has_more"`
}

// snapshotRow is one row and the node it came from.
type snapshotRow struct {
	node string
	snap *models.SandboxSnapshot
}

// SnapshotPeers resolves node ids to members, without this node. A node
// that is not a live member with an internal address is missing: its
// snapshots cannot be listed, so the page is partial.
func SnapshotPeers(c cluster.Client, nodes []string) (peers []cluster.Member, missing []string) {
	if c == nil {
		return nil, nil
	}
	self := c.SelfNodeID()
	lookup := memberLookupFn(c)
	for _, id := range nodes {
		id = strings.TrimSpace(id)
		if id == "" || id == self {
			continue
		}
		m, ok := lookup(id)
		if !ok || !m.Alive || strings.TrimSpace(m.InternalURL) == "" {
			missing = append(missing, id)
			continue
		}
		peers = append(peers, m)
	}
	return peers, missing
}

// MergeSnapshotPage asks each peer for its rows after opts.After (as many as
// the plan gives it) and merges them with local, this node's own page (up to
// opts.Limit rows). A peer that does not answer makes the page partial: its
// rows are left out and the cursor still moves on, so the caller is told to
// list again rather than shown a hole as the end.
func MergeSnapshotPage(ctx context.Context, peers []cluster.Member, local []*models.SandboxSnapshot, opts SnapshotPageOptions) SnapshotPage {
	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultPageLimit
	}
	rows := make([]snapshotRow, 0, len(local))
	for _, s := range local {
		if s != nil {
			rows = append(rows, snapshotRow{node: opts.SelfNodeID, snap: s})
		}
	}
	var front frontier
	front.note(local, opts.LocalHasMore)
	hasMore := opts.LocalHasMore || opts.Plan.Boundary != ""
	cov := Coverage{Answered: []string{"local"}, PlacementViewReady: true}
	if len(peers) > 0 {
		fanOutPeers(ctx, peers, Options{
			AuthHeader:   opts.AuthHeader,
			APIKeyHeader: opts.APIKeyHeader,
			PeerQuery: func(node string) string {
				n, ok := opts.Plan.Limits[node]
				if !ok || n <= 0 || n > limit+1 {
					n = limit
				}
				q := url.Values{"limit": {strconv.Itoa(n)}}
				if opts.After != "" {
					q.Set("starting_after", opts.After)
				}
				return q.Encode()
			},
			Path:       opts.Path,
			Transport:  opts.Transport,
			SelfNodeID: opts.SelfNodeID,
			Warn:       opts.Warn,
		}, &cov, func(raw []byte) (snapshotPeerPage, error) {
			var page snapshotPeerPage
			err := json.Unmarshal(raw, &page)
			return page, err
		}, func(node string, page snapshotPeerPage) {
			// A row at or before the cursor is not this page's: a peer that
			// sent one would stall the walk on the same name.
			fresh := page.Snapshots[:0]
			for _, s := range page.Snapshots {
				if s != nil && (opts.After == "" || s.Name > opts.After) {
					fresh = append(fresh, s)
				}
			}
			hasMore = hasMore || page.HasMore
			front.note(fresh, page.HasMore)
			for _, s := range fresh {
				rows = append(rows, snapshotRow{node: node, snap: s})
			}
		})
	}
	rows = mergeSnapshotRows(rows, opts.Scoped, opts.Plan.Homes)
	kept := make([]snapshotRow, 0, min(len(rows), limit+1))
	for _, r := range rows {
		if front.ready(r.snap.Name, opts.Plan.Boundary, opts.Scoped) {
			kept = append(kept, r)
		}
	}
	if len(kept) < len(rows) {
		hasMore = true
	}
	if len(kept) == 0 && opts.Plan.Boundary != "" && !cov.Partial && !opts.Final && !opts.Plan.OneName {
		// Every node answered, yet nothing before the boundary came back:
		// the window's entries are stale. A wider window gets past them.
		return SnapshotPage{HasMore: true, Coverage: cov, Stalled: true}
	}
	if first := firstName(rows); len(kept) == 0 && first != "" && front.reached(first, opts.Plan.Boundary) {
		// No row is ready, yet the first name is no later than the boundary
		// and every frontier. For the fleet token that means more than a
		// window or a node's page of snapshots share the name (many owners'
		// "latest"), so each one waits on the boundary or a frontier of the
		// same name. (For a tenant such a row is ready.) The page is that
		// name's rows rather than nothing, so the walk moves on; the name
		// cursor then skips the rest of the name, as one node's store
		// already does. A first name past the boundary is never shown: a
		// node that was not asked may hold a name before it.
		for _, r := range rows {
			if r.snap.Name != first {
				break
			}
			kept = append(kept, r)
		}
	}
	if len(kept) > limit {
		end := limit
		// Never end a page inside a run of one name (fleet only: a tenant's
		// names are unique): the next page starts after the name, so the
		// run's other rows would be skipped. A run longer than the page has
		// to be cut.
		if run := kept[end].snap.Name; kept[end-1].snap.Name == run {
			start := end - 1
			for start > 0 && kept[start-1].snap.Name == run {
				start--
			}
			if start > 0 {
				end = start
			}
		}
		kept = kept[:end]
		hasMore = true
	}
	if len(kept) == 0 && hasMore {
		// No row to continue from: has_more would leave the caller without
		// a cursor. The index named snapshots that no node returned (their
		// nodes failed, or the widest window is all stale), so the page is
		// partial.
		cov.Partial = true
		hasMore = false
	}
	out := make([]*models.SandboxSnapshot, 0, len(kept))
	for _, r := range kept {
		out = append(out, r.snap)
	}
	return SnapshotPage{Snapshots: out, HasMore: hasMore, Coverage: cov}
}

// MaxSnapshotIndexWindow is the most index entries one page reads: four
// pages' worth at the largest page size.
const MaxSnapshotIndexWindow = 4 * (MaxPageLimit + 1)

// snapshotWidenings is how many times a page may read a wider window.
const snapshotWidenings = 2

// SnapshotListOptions configures ListSnapshotPage.
type SnapshotListOptions struct {
	SnapshotPageOptions
	// Index reads up to limit of the caller's index entries after a name
	// (cluster.Client.SnapshotIndexPage, bound to the caller's scope).
	Index func(ctx context.Context, after string, limit int) ([]cluster.SnapshotIndexEntry, bool, error)
	// Peers resolves planned nodes to members (SnapshotPeers).
	Peers func(nodes []string) (peers []cluster.Member, missing []string)
}

// ListSnapshotPage builds one cluster page: it reads limit+1 index entries
// after the cursor, merges the rows of the nodes they name (at most
// SnapshotPageNodes of them) with local, and, when stale entries leave
// nothing to show, reads a window four times as wide, at most twice. The
// node cap grows four times with the window, and the last read has none, as
// before the cap: stale entries spread over many nodes must not end the walk
// sooner than they did. The index answer may be short (an error, or a
// replica catching up), and a planned node may be missing; either makes the
// page partial.
func ListSnapshotPage(ctx context.Context, local []*models.SandboxSnapshot, opts SnapshotListOptions) SnapshotPage {
	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultPageLimit
	}
	ready := true
	window := limit + 1
	nodes := SnapshotPageNodes
	for round := 0; ; round++ {
		entries, ok, err := opts.Index(ctx, opts.After, window)
		if err != nil {
			if opts.Warn != nil {
				opts.Warn("snapshot list: cluster index read failed", "", err)
			}
			ok = false
		}
		ready = ready && ok
		next := min(window*4, MaxSnapshotIndexWindow)
		last := round == snapshotWidenings
		if last {
			nodes = 0
		}
		pageOpts := opts.SnapshotPageOptions
		pageOpts.Limit = limit
		pageOpts.Plan = PlanSnapshotPage(entries, limit, window, nodes)
		// A plan the node cap cut is not the last: a read with a larger cap
		// gets further, even when the window cannot grow.
		pageOpts.Final = last || (next <= window && !pageOpts.Plan.NodeCut)
		peers, missing := opts.Peers(pageOpts.Plan.Nodes())
		if len(missing) > 0 {
			// The page is partial anyway: no wider window.
			pageOpts.Final = true
		}
		page := MergeSnapshotPage(ctx, peers, local, pageOpts)
		if !page.Stalled {
			page.Coverage.PlacementViewReady = ready
			if len(missing) > 0 {
				page.Coverage.Missing = append(page.Coverage.Missing, missing...)
				page.Coverage.Partial = true
				WarnMissingOwners(opts.Warn, missing)
			}
			return page
		}
		window = next
		nodes *= 4
	}
}

// frontier is the smallest last name among the pages that said has_more:
// those nodes answered only up to it.
type frontier struct {
	name string
	set  bool
}

func (f *frontier) note(rows []*models.SandboxSnapshot, more bool) {
	if !more {
		return
	}
	last := ""
	for _, s := range rows {
		if s != nil && s.Name > last {
			last = s.Name
		}
	}
	if last == "" {
		// "More" with no rows says nothing about where the node stopped.
		return
	}
	if !f.set || last < f.name {
		f.name, f.set = last, true
	}
}

// ready reports whether a row of this name can be on the page: no later
// than the boundary and than every node that stopped short has answered.
// For a tenant a row of that last name is whole (one snapshot per name);
// for the fleet token it waits.
func (f *frontier) ready(name, boundary string, scoped bool) bool {
	if scoped {
		return f.reached(name, boundary)
	}
	return (boundary == "" || name < boundary) && (!f.set || name < f.name)
}

// reached reports whether name is no later than the boundary and every
// frontier, ties included.
func (f *frontier) reached(name, boundary string) bool {
	return (boundary == "" || name <= boundary) && (!f.set || name <= f.name)
}

func firstName(rows []snapshotRow) string {
	if len(rows) == 0 {
		return ""
	}
	return rows[0].snap.Name
}

// mergeSnapshotRows sorts rows by name, the order each node pages in, with
// rows of the same name in node order so a page is the same on every call.
// Scoped, it keeps one row per name: the home node's when homes names one of
// them, else the first.
func mergeSnapshotRows(rows []snapshotRow, scoped bool, homes map[string]string) []snapshotRow {
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].snap.Name != rows[j].snap.Name {
			return rows[i].snap.Name < rows[j].snap.Name
		}
		return rows[i].node < rows[j].node
	})
	if !scoped {
		return rows
	}
	out := rows[:0]
	for i := 0; i < len(rows); {
		j := i + 1
		for j < len(rows) && rows[j].snap.Name == rows[i].snap.Name {
			j++
		}
		keep := rows[i]
		if node := homes[rows[i].snap.Name]; j-i > 1 && node != "" {
			for _, r := range rows[i:j] {
				if r.node == node {
					keep = r
					break
				}
			}
		}
		out = append(out, keep)
		i = j
	}
	return out
}

// SnapshotListPath is the route a peer answers its own snapshot page on
// (v1's GET /v1/snapshots). A facade that lists snapshots across the cluster
// asks peers for the same page v1 does.
const SnapshotListPath = "/v1/snapshots"

// CallerSnapshotPage is one cluster snapshot page for the caller in ctx. A
// tenant reads its own index entries; the fleet token, which sees every
// owner's snapshots, reads every owner's. opts.Path defaults to
// SnapshotListPath; opts.Scoped, Transport and SelfNodeID come from ctx and
// c. v1's list and Daytona's (#1856) share it, so both page the same way.
func CallerSnapshotPage(ctx context.Context, c cluster.Client, local []*models.SandboxSnapshot, opts SnapshotPageOptions) SnapshotPage {
	access, ok := controlplane.AccessFromContext(ctx)
	scoped := ok && !access.Fleet
	owner := ""
	if scoped {
		owner = strings.TrimSpace(access.Identity.OwnerRef)
	}
	if opts.Path == "" {
		opts.Path = SnapshotListPath
	}
	opts.Scoped = scoped
	opts.Transport = TransportFromCluster(c)
	opts.SelfNodeID = c.SelfNodeID()
	return ListSnapshotPage(ctx, local, SnapshotListOptions{
		SnapshotPageOptions: opts,
		Index: func(ctx context.Context, after string, window int) ([]cluster.SnapshotIndexEntry, bool, error) {
			return c.SnapshotIndexPage(ctx, owner, !scoped, after, window)
		},
		Peers: func(nodes []string) ([]cluster.Member, []string) {
			return SnapshotPeers(c, nodes)
		},
	})
}
