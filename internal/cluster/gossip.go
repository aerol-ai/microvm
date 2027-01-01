package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/gossipwire"
	"github.com/hashicorp/memberlist"
)

// nodeMeta is the per-node identity broadcast through memberlist. Its
// fields, and the cut-down copies sent when it outgrows memberlist's
// 512-byte limit, live in pkg/gossipwire, so the Kubernetes operator can
// check a node's record before it names the node.
type nodeMeta = gossipwire.NodeMeta

// GossipPATScope is the value a node gossips for its SB_PAT_SCOPE: "host",
// or "" for anything else (the default "any").
func GossipPATScope(scope string) string {
	if scope == "host" {
		return "host"
	}
	return ""
}

// gossipDelegate implements memberlist.Delegate. Its job is to publish this
// node's identity metadata and accept others'.
type gossipDelegate struct {
	mu            sync.RWMutex
	selfMeta      nodeMeta
	encoded       []byte
	admitter      *capacity.Admitter
	nodeID        string
	nodeName      string
	apiURL        string
	dataPlaneHost string
	raftAddr      string
	internalURL   string
	role          string
	publicHost    string
	patScope      string
	// buildVersion is gossiped as "bv" and arch as "ar". Empty in a
	// delegate built by hand (tests), which keeps that meta byte for byte
	// what it was.
	buildVersion string
	arch         string
	// restarting is gossiped as "rs" once announceRestart runs.
	restarting bool
	// cellLinked is gossiped as "cl" while a remote-mode gateway holds its
	// cell link (setCellLinked).
	cellLinked bool
	// linkServer is gossiped as "lk": this server serves the BYOC link. Set
	// once, before the first refreshMeta peers can read.
	linkServer bool
	// caKeyHeld is gossiped as "ck" on a server that signs with the
	// cluster's own CA (setCAKeyHeld); nil everywhere else.
	caKeyHeld *bool
	// joinProxy is gossiped as "jp" on a server whose join listener runs
	// behind trusted proxies (setJoinProxy); "" everywhere else.
	joinProxy string
	// refreshMu lets one refreshMeta run at a time. It reads the fields,
	// builds the record and stores it: two at once could store the one
	// that read the older fields last, and the newer field ("ck", "jp",
	// "rs", "cl") would stay out of the record, since nothing rebuilds it
	// on a timer (#2801).
	refreshMu sync.Mutex
	// logger, when set, warns when the record outgrows memberlist's limit;
	// warnedCut is the dropped-field list it last warned about.
	logger    *slog.Logger
	warnedCut string
}

func newGossipDelegate(nodeID, nodeName, apiURL, dataPlaneHost, raftAddr, internalURL, role, publicHost string, admitter *capacity.Admitter) *gossipDelegate {
	d := &gossipDelegate{
		admitter:      admitter,
		nodeID:        nodeID,
		nodeName:      nodeName,
		apiURL:        apiURL,
		dataPlaneHost: dataPlaneHost,
		raftAddr:      raftAddr,
		internalURL:   internalURL,
		role:          role,
		publicHost:    publicHost,
		buildVersion:  version.Version,
		arch:          runtime.GOARCH,
	}
	d.refreshMeta()
	return d
}

// setPATScope sets the gossiped PAT scope (GossipPATScope) and rebuilds the
// metadata blob.
func (d *gossipDelegate) setPATScope(scope string) {
	d.mu.Lock()
	d.patScope = GossipPATScope(scope)
	d.mu.Unlock()
	d.refreshMeta()
}

// refreshMeta rebuilds the encoded metadata blob. memberlist's NodeMeta()
// must return a stable byte slice, so we double-buffer.
// refreshMetaBuilt, when set (tests only), runs in refreshMeta between
// building the record and storing it, so a test can hold one rebuild
// there while another runs (TestRefreshMetaStoresTheNewest).
var refreshMetaBuilt atomic.Pointer[func(*gossipDelegate)]

func (d *gossipDelegate) refreshMeta() {
	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()
	d.mu.RLock()
	patScope := d.patScope
	restarting := d.restarting
	cellLinked := d.cellLinked
	linkServer := d.linkServer
	caKeyHeld := d.caKeyHeld
	joinProxy := d.joinProxy
	d.mu.RUnlock()
	meta := nodeMeta{
		NodeID: d.nodeID, NodeName: d.nodeName, APIURL: d.apiURL, DataPlaneHost: d.dataPlaneHost,
		RaftAddr: d.raftAddr, InternalURL: d.internalURL, Role: d.role, PublicHost: d.publicHost,
		FSMOpsVersion: fsmOpsVersion, PATScope: patScope, BuildVersion: d.buildVersion, Arch: d.arch,
		Restarting: restarting, CellLinked: cellLinked,
		LinkServer: linkServer, CAKeyHeld: caKeyHeld, JoinProxy: joinProxy,
	}
	enc := gossipwire.Encode(meta)
	var dropped []string
	if len(enc) > gossipwire.MaxSize {
		_, dropped = gossipwire.Fit(meta, gossipwire.MaxSize)
	}
	// "ck" is left out of the key: it is display only and goes first by
	// design, so a record that fit before it still goes out whole. Losing
	// it is no warning, and setting it at start does not warn twice about
	// a cut that was already logged.
	cut := strings.Join(slices.DeleteFunc(slices.Clone(dropped), func(k string) bool { return k == "ck" }), ",")
	if hook := refreshMetaBuilt.Load(); hook != nil {
		(*hook)(d)
	}
	d.mu.Lock()
	d.selfMeta = meta
	d.encoded = enc
	logger, warn := d.logger, false
	if logger != nil {
		// Once per change: a restart notice or a new PAT scope can move
		// the record across the limit, or to another cut-down copy.
		warn = cut != "" && cut != d.warnedCut
		d.warnedCut = cut
	}
	d.mu.Unlock()
	if warn {
		// Peers see this node without these fields; without internal_url
		// they cannot forward to it. The Kubernetes operator refuses
		// gateway and worker names that lead here when a cluster is made.
		logger.Warn("cluster gossip: this node's record is over the size limit; peers get a cut-down copy",
			"full_bytes", len(enc), "limit_bytes", gossipwire.MaxSize, "dropped", dropped)
	}
}

// NodeMeta is the record as gossiped: whole, or cut down to fit limit
// (gossipwire.Fit).
func (d *gossipDelegate) NodeMeta(limit int) []byte {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if limit <= 0 {
		return nil
	}
	if len(d.encoded) <= limit {
		return d.encoded
	}
	enc, _ := gossipwire.Fit(d.selfMeta, limit)
	return enc
}

// NotifyMsg, GetBroadcasts, LocalState, MergeRemoteState are required by the
// Delegate interface but unused in Phase 1 — we rely on NodeMeta only.
func (d *gossipDelegate) NotifyMsg([]byte)                {}
func (d *gossipDelegate) GetBroadcasts(int, int) [][]byte { return nil }
func (d *gossipDelegate) LocalState(bool) []byte          { return nil }
func (d *gossipDelegate) MergeRemoteState([]byte, bool)   {}

// gossipNode wraps memberlist + the delegate so Close can stop the refresh
// loop alongside leaving the cluster.
type gossipNode struct {
	ml       *memberlist.Memberlist
	delegate *gossipDelegate
	// nodes holds copies of memberlist's nodes taken inside its event
	// callbacks. Read node fields from here, never through ml.Members() or
	// ml.LocalNode() pointers (see gossip_node_table.go).
	nodes              *gossipNodeTable
	memberIndex        *gossipMemberIndex
	memberIndexMu      sync.RWMutex
	stopRefresh        context.CancelFunc
	logger             *slog.Logger
	bootstrapPeers     []string
	joinBootstrapPeers func([]string) (int, error)
	// peerCache remembers live control-plane peers across restarts; nil when
	// no directory was configured. See gossip_peer_cache.go for why.
	peerCache *gossipPeerCache
	// memberCache remembers a few live workers or ingress nodes, for
	// syncRememberedPeers; nil when no directory was configured.
	memberCache *gossipPeerCache
	// selfGossipAddr is excluded from every rejoin list.
	selfGossipAddr string
	// rejoinInFlight keeps a slow rejoin (serial dials, TCP timeouts to a
	// vanished host) off the refresh loop and stops attempts from stacking.
	rejoinInFlight atomic.Bool
	// updateMu lets one memberlist UpdateNode run at a time (updateNode):
	// memberlist does not guard two at once, and "ck", "jp", "rs" and "cl"
	// each send one from a goroutine of their own (#2801).
	updateMu sync.Mutex
	// linkMembers is gossipSetupConfig.LinkMembers.
	linkMembers func() []Member
	// refreshDone closes once the refresh loop has returned. Cancelling
	// stopRefresh alone does not prove the loop is idle: a tick already
	// selected can still rewrite the index afterwards. Nil when no loop runs.
	refreshDone chan struct{}
}

type gossipMemberIndex struct {
	mu      sync.RWMutex
	members map[string]Member
	seen    map[string]int64
	// controlPlane is the maintained subset of members that can answer a
	// control-plane request: alive, control-plane-capable role, non-empty
	// InternalURL, not self-filtered (callers still drop themselves).
	//
	// Every Agent RPC has to pick a server, and doing that by snapshotting the
	// whole membership first allocates the entire fleet — roughly 1.16 MB per
	// discovery at 2,000 nodes — to choose from a handful of candidates. The
	// subset is small and changes only on membership churn, so it is kept
	// alongside the map instead of being re-derived per call.
	controlPlane []Member
	// owners are the IDs of the alive members that can own sandboxes, and
	// topologyErr the LargeClusterTopologyError of the whole membership,
	// both rebuilt on membership churn. Sampled placement (E6,
	// placement_sampled.go) draws its candidates from owners instead of
	// copying every member on every create.
	owners      []string
	topologyErr error
	// liveFloor is the lowest fv any alive member advertises and liveCount
	// how many members are alive, both recomputed on membership churn. The
	// audit caller gate reads them on every audit record, so they are
	// atomics: the hot read never takes the index lock or walks 2,000
	// members.
	liveFloor atomic.Int64
	liveCount atomic.Int64
	// selfPATScope is this node's gossiped PAT scope (GossipPATScope). Set
	// once before memberlist starts delivering events; the drift gauge
	// counts alive members that gossip a different one.
	selfPATScope string
	// selfID and denied keep deleted nodes out of the index (gossip_deny.go):
	// a denied member is dropped on its next upsert and on every refresh.
	// Self is never dropped. A nil denied (tests, and any index built
	// without a deny source) keeps every member.
	selfID string
	denied func(string) bool
}

func newGossipMemberIndex() *gossipMemberIndex {
	i := &gossipMemberIndex{members: make(map[string]Member), seen: make(map[string]int64)}
	i.liveFloor.Store(-1)
	return i
}

// rebuildControlPlaneLocked refreshes the server-role index. Caller holds the
// write lock.
func (i *gossipMemberIndex) rebuildControlPlaneLocked() {
	out := make([]Member, 0, len(i.controlPlane))
	for _, m := range i.members {
		if m.NodeID == "" || !m.Alive || m.InternalURL == "" {
			continue
		}
		if !CanServeControlPlaneRole(m.Role) {
			continue
		}
		out = append(out, m)
	}
	i.controlPlane = out
	i.rebuildOwnersLocked()
}

// rebuildOwnersLocked refreshes owners and topologyErr. Caller holds the
// write lock; it runs with rebuildControlPlaneLocked, on churn only.
func (i *gossipMemberIndex) rebuildOwnersLocked() {
	owners := i.owners[:0]
	all := make([]Member, 0, len(i.members))
	for id, m := range i.members {
		all = append(all, m)
		if m.Alive && CanOwnSandboxRole(m.Role) {
			owners = append(owners, id)
		}
	}
	i.owners = owners
	i.topologyErr = LargeClusterTopologyError(all)
}

// sampleOwners copies up to k distinct members drawn at random from owners,
// with the owner count and the membership's topology error. It copies k
// members, not the fleet: k is a few dozen however many workers there are.
// pick(n) returns a random int in [0, n).
func (i *gossipMemberIndex) sampleOwners(k int, pick func(int) int) (sample []Member, owners int, topologyErr error) {
	if i == nil || k <= 0 {
		return nil, 0, nil
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	owners, topologyErr = len(i.owners), i.topologyErr
	if owners == 0 || topologyErr != nil {
		return nil, owners, topologyErr
	}
	k = min(k, owners)
	sample = make([]Member, 0, k)
	seen := make(map[int]struct{}, k)
	// Rejection sampling, with a bound on the draws: k is well below owners
	// on the path that uses it (sampledPlacementMinOwners), so repeats are
	// few, and a sample cut short only sends the decision to the full scan.
	for draws := 0; len(sample) < k && draws < 8*k; draws++ {
		j := pick(owners)
		if _, dup := seen[j]; dup {
			continue
		}
		seen[j] = struct{}{}
		if m, ok := i.members[i.owners[j]]; ok {
			sample = append(sample, m)
		}
	}
	return sample, owners, nil
}

// controlPlaneSnapshot returns a copy of the maintained server subset.
func (i *gossipMemberIndex) controlPlaneSnapshot() []Member {
	if i == nil {
		return nil
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return append([]Member(nil), i.controlPlane...)
}

func (i *gossipMemberIndex) upsert(m Member) {
	i.upsertAll([]Member{m})
}

// upsertAll puts ms in the index with one rebuild. Each rebuild walks the
// whole index, so a gateway's first report of 2,000 workers took ~0.6 s
// one upsert at a time and ~2 ms in one (BYOC M1 review, core P3 1).
func (i *gossipMemberIndex) upsertAll(ms []Member) {
	if i == nil || len(ms) == 0 {
		return
	}
	now := time.Now().UnixNano()
	i.mu.Lock()
	if i.seen == nil {
		i.seen = make(map[string]int64)
	}
	put := false
	for _, m := range ms {
		if m.NodeID == "" {
			continue
		}
		put = true
		if !i.keep(m.NodeID) {
			delete(i.members, m.NodeID)
			delete(i.seen, m.NodeID)
			continue
		}
		if m.Alive {
			i.seen[m.NodeID] = now
		}
		i.members[m.NodeID] = m
	}
	if !put {
		i.mu.Unlock()
		return
	}
	i.rebuildControlPlaneLocked()
	i.recordFeatureFloorLocked()
	i.recordMetricsLocked(now)
	i.mu.Unlock()
}

// recordFeatureFloorLocked refreshes liveFloor, liveCount and the PAT-scope
// drift gauge. Caller holds the write lock. Dead members do not count: one
// that returns is alive again and lowers the floor on that same update.
func (i *gossipMemberIndex) recordFeatureFloorLocked() {
	floor, alive, drift := int64(-1), int64(0), int64(0)
	for _, m := range i.members {
		if !m.Alive {
			continue
		}
		alive++
		if v := int64(m.FSMOpsVersion); floor < 0 || v < floor {
			floor = v
		}
		if GossipPATScope(m.PATScope) != i.selfPATScope {
			drift++
		}
	}
	i.liveFloor.Store(floor)
	i.liveCount.Store(alive)
	patScopeDrift.Set(drift)
}

// featureFloor returns the lowest fv among alive members (-1 with none
// alive) and the number of alive members.
func (i *gossipMemberIndex) featureFloor() (floor int64, alive int64) {
	if i == nil {
		return -1, 0
	}
	return i.liveFloor.Load(), i.liveCount.Load()
}

func (i *gossipMemberIndex) replace(members []Member) {
	if i == nil {
		return
	}
	now := time.Now().UnixNano()
	next := make(map[string]Member, len(members))
	for _, m := range members {
		if m.NodeID == "" || !i.keep(m.NodeID) {
			continue
		}
		next[m.NodeID] = m
	}
	i.mu.Lock()
	if i.seen == nil {
		i.seen = make(map[string]int64)
	}
	for _, m := range next {
		if m.Alive {
			i.seen[m.NodeID] = now
		}
	}
	for id := range i.seen {
		if _, ok := next[id]; !ok {
			delete(i.seen, id)
		}
	}
	i.recordLeaseLossesLocked(next)
	i.members = next
	i.rebuildControlPlaneLocked()
	i.recordFeatureFloorLocked()
	i.recordMetricsLocked(now)
	i.mu.Unlock()
}

func (i *gossipMemberIndex) get(id string) (Member, bool) {
	if i == nil || id == "" {
		return Member{}, false
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	m, ok := i.members[id]
	return m, ok
}

// count is how many indexed members keep accepts, read under the read
// lock with no copy.
func (i *gossipMemberIndex) count(keep func(Member) bool) int {
	if i == nil {
		return 0
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	n := 0
	for _, m := range i.members {
		if keep(m) {
			n++
		}
	}
	return n
}

func (i *gossipMemberIndex) snapshot() []Member {
	if i == nil {
		return nil
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]Member, 0, len(i.members))
	for _, m := range i.members {
		out = append(out, m)
	}
	return out
}

func (g *gossipNode) lookupMember(id string) (Member, bool) {
	if g == nil {
		return Member{}, false
	}
	return g.currentMemberIndex().get(id)
}

func (i *gossipMemberIndex) recordLeaseLossesLocked(next map[string]Member) {
	if i == nil {
		return
	}
	for id, prev := range i.members {
		if !prev.Alive || !CanOwnSandboxRole(prev.Role) {
			continue
		}
		if curr, ok := next[id]; !ok || !curr.Alive {
			workerLeaseLostTotal.Add(1)
		}
	}
}

func (i *gossipMemberIndex) recordMetricsLocked(now int64) {
	if i == nil {
		return
	}
	total := len(i.members)
	alive := 0
	workerTotal := 0
	workerAlive := 0
	var maxAge int64
	for id, m := range i.members {
		if m.Alive {
			alive++
		}
		if !CanOwnSandboxRole(m.Role) {
			continue
		}
		workerTotal++
		if m.Alive {
			workerAlive++
		}
		if seen := i.seen[id]; seen > 0 {
			age := now - seen
			if age > maxAge {
				maxAge = age
			}
		}
	}
	gossipMembersTotal.Set(int64(total))
	gossipMembersAlive.Set(int64(alive))
	workerLeasesTotal.Set(int64(workerTotal))
	workerLeasesAlive.Set(int64(workerAlive))
	workerLeaseMaxAgeNanos.Set(maxAge)
	workerLeaseRefreshNanos.Set(now)
}

type indexedEventDelegate struct {
	index   *gossipMemberIndex
	nodes   *gossipNodeTable
	logger  *slog.Logger
	next    memberlist.EventDelegate
	onLeave func(nodeID string)
}

func (d *indexedEventDelegate) NotifyJoin(n *memberlist.Node) {
	d.nodes.put(n)
	m := memberFromMemberlistNode(n)
	if d.index != nil && n != nil {
		d.index.upsert(m)
	}
	if d.logger != nil && n != nil {
		d.logger.Info("cluster gossip member joined",
			"node_id", m.NodeID,
			"role", m.Role,
			"alive", m.Alive,
			"api_url", m.APIURL,
			"internal_url", m.InternalURL,
			"raft_addr", m.RaftAddr,
			"memberlist_name", n.Name,
			"memberlist_addr", n.Address(),
		)
	}
	if d.next != nil {
		d.next.NotifyJoin(n)
	}
}

func (d *indexedEventDelegate) NotifyLeave(n *memberlist.Node) {
	if n != nil {
		d.nodes.remove(n.Name)
	}
	m := memberFromMemberlistNode(n)
	if d.index != nil && n != nil {
		m.Alive = false
		d.index.upsert(m)
	}
	if d.logger != nil && n != nil {
		d.logger.Warn("cluster gossip member left",
			"node_id", m.NodeID,
			"role", m.Role,
			"api_url", m.APIURL,
			"internal_url", m.InternalURL,
			"raft_addr", m.RaftAddr,
			"memberlist_name", n.Name,
			"memberlist_addr", n.Address(),
		)
	}
	if d.onLeave != nil && m.NodeID != "" {
		d.onLeave(m.NodeID)
	}
	if d.next != nil {
		d.next.NotifyLeave(n)
	}
}

func (d *indexedEventDelegate) NotifyUpdate(n *memberlist.Node) {
	d.nodes.put(n)
	m := memberFromMemberlistNode(n)
	if d.index != nil && n != nil {
		d.index.upsert(m)
	}
	if d.logger != nil && n != nil {
		d.logger.Info("cluster gossip member updated",
			"node_id", m.NodeID,
			"role", m.Role,
			"alive", m.Alive,
			"api_url", m.APIURL,
			"internal_url", m.InternalURL,
			"raft_addr", m.RaftAddr,
			"memberlist_name", n.Name,
			"memberlist_addr", n.Address(),
		)
	}
	if d.next != nil {
		d.next.NotifyUpdate(n)
	}
}

type gossipSetupConfig struct {
	NodeID        string
	BindAddr      string
	AdvertiseAddr string
	APIURL        string
	DataPlaneHost string
	RaftAddr      string
	InternalURL   string
	Role          string
	// PublicHost is the operator-configured public ingress address
	// (config.EffectivePublicHost). Used by the DNS-helper API to tell
	// users what to point their custom-domain DNS records at. Empty
	// values are dropped from aggregation — they only happen in IP-mode
	// deployments where custom domains are disabled anyway.
	PublicHost string
	// NodeName is the operator-friendly display label (SB_NODE_NAME). Empty
	// is acceptable; the delegate ships an empty value and dashboard
	// consumers fall back to NodeID.
	NodeName       string
	BootstrapPeers []string
	GossipInterval time.Duration
	// SecretKey enables AES gossip encryption + authentication when non-nil.
	// Must be 16, 24, or 32 bytes. When nil, gossip is plaintext — acceptable
	// only on a fully private network the operator controls. Without it, any
	// reachable peer can join the cluster and (via voter auto-promotion) gain
	// raft voter status.
	SecretKey []byte
	// Events, if non-nil, receives memberlist join/leave/update notifications.
	// Auto-voter promotion in Phase 2 plugs in here.
	Events memberlist.EventDelegate
	// OnLeave is invoked after the local membership index marks a peer left.
	// Used to drop cached per-peer mTLS HTTP clients.
	OnLeave func(nodeID string)
	// PeerCacheDir, when set, is where live control-plane peers are
	// remembered so a restart can rejoin without SB_CLUSTER_PEERS. Empty
	// disables the cache (tests, and any caller without durable state).
	PeerCacheDir string
	// PATScope is this node's SB_PAT_SCOPE, gossiped for the drift gauge.
	PATScope string
	// Denied reports deleted node IDs (gossip_deny.go): gossip refuses their
	// alive messages and the member index drops them. nil denies nothing.
	Denied func(string) bool
	// DenyHits counts and logs those refusals.
	DenyHits *denyHitRecorder
	// LinkMembers lists the data-plane nodes an orchestrator node knows
	// only from gateway reports (link_wire.go); nil off the link. Each
	// refresh merges them into the index, and a gossip member with the
	// same id wins.
	LinkMembers func() []Member
	// JoinProxy is the "jp" a server starts with (join_proxy_gossip.go):
	// in the first record peers read, so a server just restarted never
	// reads as one that takes no PROXY header.
	JoinProxy string
}

// testTuneMemberlist is set only by this package's TestMain, to shorten
// gossip probe and failure-detection timers for in-process test clusters; it
// is nil in every binary, which keeps memberlist's LAN defaults.
var testTuneMemberlist func(*memberlist.Config)

func setupGossip(cfg gossipSetupConfig, admitter *capacity.Admitter, logger *slog.Logger) (*gossipNode, error) {
	mlCfg := memberlist.DefaultLANConfig()
	mlCfg.Name = cfg.NodeID
	host, port, err := splitHostPort(cfg.BindAddr)
	if err != nil {
		return nil, fmt.Errorf("gossip setup: parse bind addr %q: %w", cfg.BindAddr, err)
	}
	mlCfg.BindAddr = host
	mlCfg.BindPort = port
	if cfg.AdvertiseAddr != "" {
		ahost, aport, err := splitHostPort(cfg.AdvertiseAddr)
		if err != nil {
			return nil, fmt.Errorf("gossip setup: parse advertise addr %q: %w", cfg.AdvertiseAddr, err)
		}
		ip, err := gossipAdvertiseIP(ahost)
		if err != nil {
			return nil, fmt.Errorf("gossip setup: advertise addr %q: %w", cfg.AdvertiseAddr, err)
		}
		mlCfg.AdvertiseAddr = ip
		mlCfg.AdvertisePort = aport
	}

	delegate := newGossipDelegate(cfg.NodeID, cfg.NodeName, cfg.APIURL, cfg.DataPlaneHost, cfg.RaftAddr, cfg.InternalURL, cfg.Role, cfg.PublicHost, admitter)
	// Set before setPATScope, whose rebuild warns if the record is cut.
	delegate.logger = logger
	delegate.linkServer = cfg.LinkMembers != nil
	delegate.joinProxy = cfg.JoinProxy
	delegate.setPATScope(cfg.PATScope)
	memberIndex := newGossipMemberIndex()
	memberIndex.selfPATScope = GossipPATScope(cfg.PATScope)
	nodeTable := newGossipNodeTable()
	memberIndex.selfID = cfg.NodeID
	memberIndex.denied = cfg.Denied
	if cfg.Denied != nil {
		mlCfg.Alive = &gossipAliveDelegate{selfID: cfg.NodeID, denied: cfg.Denied, hits: cfg.DenyHits}
	}
	mlCfg.Delegate = delegate
	mlCfg.Events = &indexedEventDelegate{index: memberIndex, nodes: nodeTable, logger: logger, next: cfg.Events, onLeave: cfg.OnLeave}
	if len(cfg.SecretKey) > 0 {
		// memberlist accepts 16/24/32-byte keys for AES-128/192/256-GCM. Anything
		// else is rejected at construction so we surface a clear error rather
		// than silently shipping plaintext.
		switch len(cfg.SecretKey) {
		case 16, 24, 32:
		default:
			return nil, fmt.Errorf("gossip setup: SecretKey must be 16, 24, or 32 bytes (got %d)", len(cfg.SecretKey))
		}
		mlCfg.SecretKey = cfg.SecretKey
		// Force-encrypt outgoing traffic and reject unencrypted inbound packets;
		// this is what actually closes the "anyone-on-the-wire can join" gap.
		mlCfg.GossipVerifyIncoming = true
		mlCfg.GossipVerifyOutgoing = true
	}
	// memberlist defaults log to stderr at info level — silence it; we already
	// log meaningful state changes ourselves.
	mlCfg.Logger = nil

	if logger != nil {
		logger.Info("cluster gossip starting",
			"node_id", cfg.NodeID,
			"role", cfg.Role,
			"bind_addr", cfg.BindAddr,
			"advertise_addr", cfg.AdvertiseAddr,
			"api_url", cfg.APIURL,
			"data_plane_host", cfg.DataPlaneHost,
			"raft_addr", cfg.RaftAddr,
			"internal_url", cfg.InternalURL,
			"public_host", cfg.PublicHost,
			"bootstrap_peers", cfg.BootstrapPeers,
			"encrypted", len(cfg.SecretKey) > 0,
			"node_meta_bytes", len(delegate.NodeMeta(512)),
		)
	}

	if testTuneMemberlist != nil {
		testTuneMemberlist(mlCfg)
	}
	ml, err := memberlist.Create(mlCfg)
	if err != nil {
		return nil, fmt.Errorf("gossip setup: memberlist.Create: %w", err)
	}
	// Create marks this node alive before it returns, and that fires
	// NotifyJoin for self, so the table already holds our own address.
	selfGossipAddr := nodeTable.address(cfg.NodeID)
	if logger != nil {
		logger.Info("cluster gossip listening",
			"node_id", cfg.NodeID,
			"memberlist_addr", selfGossipAddr,
			"bootstrap_peers", cfg.BootstrapPeers,
		)
	}

	if len(cfg.BootstrapPeers) > 0 {
		joined, err := ml.Join(cfg.BootstrapPeers)
		if err != nil {
			if logger != nil {
				logger.Warn("cluster gossip initial bootstrap join failed; will retry in background",
					"peers", cfg.BootstrapPeers,
					"error", err,
				)
			}
		} else if logger != nil {
			logger.Info("cluster gossip joined peers", "joined", joined, "peers", cfg.BootstrapPeers)
		}
	} else if logger != nil {
		logger.Info("cluster gossip started without bootstrap peers", "node_id", cfg.NodeID)
	}

	interval := cfg.GossipInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	refreshCtx, cancel := context.WithCancel(context.Background())
	gn := &gossipNode{
		ml:                 ml,
		delegate:           delegate,
		nodes:              nodeTable,
		memberIndex:        memberIndex,
		stopRefresh:        cancel,
		refreshDone:        make(chan struct{}),
		logger:             logger,
		bootstrapPeers:     append([]string(nil), cfg.BootstrapPeers...),
		joinBootstrapPeers: ml.Join,
		peerCache:          newGossipPeerCache(cfg.PeerCacheDir),
		memberCache:        newGossipMemberCache(cfg.PeerCacheDir),
		selfGossipAddr:     selfGossipAddr,
		linkMembers:        cfg.LinkMembers,
	}
	// Loaded but deliberately not dialled here: setupGossip is on the boot
	// path, and a stale entry whose host is gone costs a full TCP timeout.
	// syncRememberedPeers dials them in the background instead.
	if cached := gn.peerCache.load(); len(cached) > 0 && logger != nil {
		logger.Info("cluster gossip remembered peers loaded", "peers", cached)
	}
	if cached := gn.memberCache.load(); len(cached) > 0 && logger != nil {
		logger.Info("cluster gossip remembered members loaded", "members", cached)
	}
	gn.refreshMemberIndex()
	if gn.rejoinInFlight.CompareAndSwap(false, true) {
		go func() {
			defer gn.rejoinInFlight.Store(false)
			gn.syncRememberedPeers()
		}()
	}
	go func() {
		defer close(gn.refreshDone)
		gn.runRefreshLoop(refreshCtx, interval)
	}()
	return gn, nil
}

// runRefreshLoop periodically rebuilds the cached member index from
// memberlist's view so reads served from the index don't go stale. Node
// metadata itself is now static (identity-only — see nodeMeta), so we no
// longer call refreshMeta()+UpdateNode() here; the original purpose of that
// pair was to disseminate live capacity, which is now fetched per-peer via
// authenticated /v1/capacity heartbeats instead.
func (g *gossipNode) runRefreshLoop(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.refreshMemberIndex()
			nodes := g.memberlistNodes()
			g.rememberLivePeers(nodes)
			if g.rejoinInFlight.CompareAndSwap(false, true) {
				go func() {
					defer g.rejoinInFlight.Store(false)
					g.maybeRejoinBootstrapPeers(nodes)
				}()
			}
		}
	}
}

// rememberLivePeers persists the currently-alive control-plane peers, and a
// few other alive members (pickMemberPeers). A write failure only costs the
// next restart its fallback, so it is logged, not fatal.
func (g *gossipNode) rememberLivePeers(nodes []*memberlist.Node) {
	if g == nil || (g.peerCache == nil && g.memberCache == nil) {
		return
	}
	selfNodeID := ""
	if g.delegate != nil {
		selfNodeID = g.delegate.nodeID
	}
	controlPlane, others := livePeerAddrsByRole(nodes, selfNodeID)
	if err := g.peerCache.remember(controlPlane); err != nil && g.logger != nil {
		g.logger.Warn("cluster gossip could not persist remembered peers", "path", g.peerCache.path, "error", err)
	}
	if err := g.memberCache.remember(pickMemberPeers(selfNodeID, others, g.memberCache.snapshot())); err != nil && g.logger != nil {
		g.logger.Warn("cluster gossip could not persist remembered members", "path", g.memberCache.path, "error", err)
	}
}

// rejoinPeers is configured peers plus remembered ones (control-plane peers
// first, then members), minus self.
func (g *gossipNode) rejoinPeers() []string {
	cached := append(g.peerCache.snapshot(), g.memberCache.snapshot()...)
	return mergeRejoinPeers(g.bootstrapPeers, cached, g.selfGossipAddr)
}

// syncRememberedPeers runs once, in the background, when gossip starts: it
// dials every remembered server this node cannot see yet, and every
// remembered member, so one push/pull with a member that did not restart
// hands over the whole membership.
//
// Why: memberlist keeps nothing across a restart, so a restarted node knows
// only what its bootstrap join returned. When every server restarts at once
// (UC-481), that is the other servers and none of the workers or ingress
// nodes. The agents call back only through maybeRejoinBootstrapPeers, once
// every server looks dead to them, and a restarted server answers their
// probes under its old name, so that took 12 to 22 s in a loopback repro.
// They call back only the servers in their own peer cache, which had already
// lost a server that looked dead before the others; that server waited for
// an agent's periodic full sync (30 s on memberlist's LAN defaults) and kept
// refusing the ingress with "not in membership": 58 s in a live run, against
// UC-481's 55 s budget. Dialling is never on the boot path: a remembered
// host that is gone costs a TCP timeout here, in the background.
//
// A remembered member is dialled even when this node can already see it
// (#2557). Seeing it says only that some node named it to this one, not
// that this node holds what it knows. When every server restarts, the
// bootstrap join reaches other restarted servers, which may be partway
// through their own sync and hand over part of the membership. An agent
// none of them knows then reaches this node only by gossip, which passes a
// new member on a few times and stops, so it could stay missing until the
// next full sync. A push/pull with the member itself hands over all it
// knows. That costs at most maxCachedMemberPeers push/pulls per start, each
// the size of the member list, like the bootstrap join.
func (g *gossipNode) syncRememberedPeers() {
	if g == nil || g.joinBootstrapPeers == nil {
		return
	}
	visible := make(map[string]bool)
	for _, n := range g.memberlistNodes() {
		if n != nil && n.State == memberlist.StateAlive && len(n.Addr) > 0 {
			visible[n.Address()] = true
		}
	}
	members := g.memberCache.snapshot()
	var peers []string
	for _, p := range mergeRejoinPeers(nil, append(g.peerCache.snapshot(), members...), g.selfGossipAddr) {
		if !visible[p] || slices.Contains(members, p) {
			peers = append(peers, p)
		}
	}
	if len(peers) == 0 {
		return
	}
	joined, err := g.joinBootstrapPeers(peers)
	if g.logger == nil {
		return
	}
	if err != nil {
		g.logger.Warn("cluster gossip could not sync with remembered peers", "peers", peers, "joined", joined, "error", err)
		return
	}
	g.logger.Info("cluster gossip synced with remembered peers", "peers", peers, "joined", joined)
}

func (g *gossipNode) memberlistNodes() []*memberlist.Node {
	if g == nil {
		return nil
	}
	return g.nodes.snapshot()
}

func (g *gossipNode) maybeRejoinBootstrapPeers(nodes []*memberlist.Node) {
	if g == nil || g.joinBootstrapPeers == nil {
		return
	}
	peers := g.rejoinPeers()
	if len(peers) == 0 {
		return
	}
	selfNodeID := ""
	if g.delegate != nil {
		selfNodeID = g.delegate.nodeID
	}
	if hasLiveControlPlaneMember(nodes, selfNodeID) {
		return
	}
	joined, err := g.joinBootstrapPeers(peers)
	if err != nil {
		if g.logger != nil {
			g.logger.Warn("cluster gossip bootstrap rejoin failed", "peers", peers, "error", err)
		}
		return
	}
	if joined > 0 && g.logger != nil {
		g.logger.Info("cluster gossip bootstrap rejoined peers", "joined", joined, "peers", peers)
	}
}

func hasLiveControlPlaneMember(nodes []*memberlist.Node, selfNodeID string) bool {
	if len(nodes) == 0 {
		return false
	}
	for _, n := range nodes {
		if n == nil || n.State != memberlist.StateAlive {
			continue
		}
		m := memberFromMemberlistNode(n)
		if selfNodeID != "" && m.NodeID == selfNodeID {
			continue
		}
		if m.NodeID != "" && CanServeControlPlaneRole(m.Role) && m.InternalURL != "" {
			return true
		}
	}
	return false
}

// members returns peer state, including self. Peers come from the node table
// (copies taken inside memberlist's callbacks; see gossip_node_table.go). Self
// is sourced from the local delegate (under its own mutex), which holds the
// newest metadata even before memberlist has re-announced it.
func (g *gossipNode) members() []Member {
	if index := g.currentMemberIndex(); index != nil {
		return index.snapshot()
	}
	return g.scanMembers()
}

func (g *gossipNode) refreshMemberIndex() {
	index := g.currentMemberIndex()
	if index == nil {
		return
	}
	members := g.scanMembers()
	if g.linkMembers != nil {
		members = mergeLinkMembers(members, g.linkMembers())
	}
	index.replace(members)
}

// mergeLinkMembers appends the link members gossip does not hold. Gossip
// wins: a gateway report must never replace an orchestrator node's entry.
func mergeLinkMembers(gossip, link []Member) []Member {
	if len(link) == 0 {
		return gossip
	}
	seen := make(map[string]struct{}, len(gossip))
	for _, m := range gossip {
		seen[m.NodeID] = struct{}{}
	}
	for _, m := range link {
		if _, ok := seen[m.NodeID]; !ok {
			gossip = append(gossip, m)
		}
	}
	return gossip
}

// upsertLinkMember puts one link member in the index at once, unless
// gossip holds that id. The next refresh settles any race with a gossip
// join.
func (g *gossipNode) upsertLinkMember(m Member) {
	g.upsertLinkMembers([]Member{m})
}

// upsertLinkMembers is upsertLinkMember for a whole report, with one
// index rebuild.
func (g *gossipNode) upsertLinkMembers(ms []Member) {
	index := g.currentMemberIndex()
	if index == nil {
		return
	}
	put := make([]Member, 0, len(ms))
	for _, m := range ms {
		if cur, ok := index.get(m.NodeID); ok && !isLinkInternalURL(cur.InternalURL) {
			continue
		}
		put = append(put, m)
	}
	index.upsertAll(put)
}

func (g *gossipNode) currentMemberIndex() *gossipMemberIndex {
	if g == nil {
		return nil
	}
	g.memberIndexMu.RLock()
	defer g.memberIndexMu.RUnlock()
	return g.memberIndex
}

func (g *gossipNode) setMemberIndex(index *gossipMemberIndex) {
	if g == nil {
		return
	}
	g.memberIndexMu.Lock()
	g.memberIndex = index
	g.memberIndexMu.Unlock()
}

func (g *gossipNode) scanMembers() []Member {
	all := g.nodes.snapshot()
	out := make([]Member, 0, len(all))
	for _, n := range all {
		if n.Name == g.delegate.nodeID {
			out = append(out, g.selfMember())
			continue
		}
		out = append(out, memberFromMemberlistNode(n))
	}
	return out
}

// memberlistMember is lookupMember without the deny filter: memberlist's own
// view, which still holds a deleted node until it stops answering probes. It
// scans every node, so only the operator's node-delete path uses it.
func (g *gossipNode) memberlistMember(id string) (Member, bool) {
	if m, ok := g.lookupMember(id); ok {
		return m, true
	}
	for _, n := range g.memberlistNodes() {
		if n != nil && n.Name == id {
			return memberFromMemberlistNode(n), true
		}
	}
	return Member{}, false
}

func memberFromMemberlistNode(n *memberlist.Node) Member {
	if n == nil {
		return Member{}
	}
	m := Member{NodeID: n.Name, Alive: n.State == memberlist.StateAlive}
	if len(n.Addr) > 0 {
		m.GossipAddr = n.Address()
	}
	if n.Meta != nil {
		var meta nodeMeta
		if err := json.Unmarshal(n.Meta, &meta); err == nil {
			if meta.NodeID != "" {
				m.NodeID = meta.NodeID
			}
			m.NodeName = meta.NodeName
			m.APIURL = meta.APIURL
			m.DataPlaneHost = meta.DataPlaneHost
			m.RaftAddr = meta.RaftAddr
			m.InternalURL = meta.InternalURL
			m.Role = meta.Role
			m.PublicHost = meta.PublicHost
			m.FSMOpsVersion = meta.FSMOpsVersion
			m.PATScope = meta.PATScope
			m.Version = meta.BuildVersion
			m.Arch = meta.Arch
			m.Restarting = meta.Restarting
			m.CellLinked = meta.CellLinked
			m.LinkServer = meta.LinkServer
			m.CAKeyHeld = meta.CAKeyHeld
			m.JoinProxy = meta.JoinProxy
			// m.Capacity stays zero here — capacity no longer travels in
			// nodeMeta (see the type comment). Cluster.Members and
			// SelectPlacement overlay fresh capacity leases later.
		}
	}
	return m
}

// selfMember snapshots the local node's advertised state from the delegate.
// Always reports Alive=true — self can't observe itself dead, and any caller
// asking "are we still in the cluster" should be using a different signal
// (raft leadership / gossip peer count).
func (g *gossipNode) selfMember() Member {
	g.delegate.mu.RLock()
	meta := g.delegate.selfMeta
	admitter := g.delegate.admitter
	g.delegate.mu.RUnlock()
	// Self can still report a live capacity snapshot — it's just no longer
	// gossiped to peers. Pull straight from the local admitter.
	var snap capacity.Snapshot
	if admitter != nil {
		snap = admitter.Snapshot()
	}
	return Member{
		NodeID:        meta.NodeID,
		NodeName:      meta.NodeName,
		APIURL:        meta.APIURL,
		DataPlaneHost: meta.DataPlaneHost,
		RaftAddr:      meta.RaftAddr,
		InternalURL:   meta.InternalURL,
		GossipAddr:    g.selfGossipAddr,
		Role:          meta.Role,
		PublicHost:    meta.PublicHost,
		FSMOpsVersion: meta.FSMOpsVersion,
		PATScope:      meta.PATScope,
		Version:       meta.BuildVersion,
		Arch:          meta.Arch,
		Restarting:    meta.Restarting,
		CellLinked:    meta.CellLinked,
		LinkServer:    meta.LinkServer,
		CAKeyHeld:     meta.CAKeyHeld,
		JoinProxy:     meta.JoinProxy,
		Alive:         true,
		Capacity:      snap,
	}
}

// memberByID is one member's record, read from the index by key. The peer
// lookups below used to scan a copy of every member: at 500 workers the
// owner lookup alone (OwnerOf, then peerInternalURL) was a tenth of the Raft
// leader's CPU, and the copies much of its garbage (C18, bench-full-4).
// Before the index exists, members() scans memberlist, and so does this.
func (g *gossipNode) memberByID(nodeID string) (Member, bool) {
	if g == nil || nodeID == "" {
		return Member{}, false
	}
	if index := g.currentMemberIndex(); index != nil {
		return index.get(nodeID)
	}
	for _, m := range g.scanMembers() {
		if m.NodeID == nodeID {
			return m, true
		}
	}
	return Member{}, false
}

// peerAPIURL looks up a member's API URL by node ID. Returns "" if unknown.
func (g *gossipNode) peerAPIURL(nodeID string) string {
	m, _ := g.memberByID(nodeID)
	return m.APIURL
}

func (g *gossipNode) peerDataPlaneHost(nodeID string) string {
	m, _ := g.memberByID(nodeID)
	return m.DataPlaneHost
}

// peerInternalURL returns the gossiped cluster-internal mTLS endpoint for
// nodeID, or "" if the peer has not advertised one. Peer RPC callers treat an
// empty value as unavailable and never downgrade to the public API.
func (g *gossipNode) peerInternalURL(nodeID string) string {
	m, _ := g.memberByID(nodeID)
	return m.InternalURL
}

// restartAnnounceTimeout bounds how long announceRestart waits for the
// "rs" update to go out before the leave follows it.
const restartAnnounceTimeout = 2 * time.Second

// announceRestart gossips "rs" (C8) and waits, at most timeout, for the
// update to be sent, so the leave that follows reaches peers with it: each
// peer's NotifyLeave carries the last meta it heard. Best effort: a peer
// that missed it sees a plain leave and fails over after the grace, as
// before. Idempotent.
func (g *gossipNode) announceRestart(timeout time.Duration) error {
	if g == nil || g.delegate == nil {
		return nil
	}
	g.delegate.mu.Lock()
	already := g.delegate.restarting
	g.delegate.restarting = true
	g.delegate.mu.Unlock()
	if already {
		return nil
	}
	g.delegate.refreshMeta()
	return g.updateNode(timeout)
}

// updateNode sends this node's record to its peers, waiting at most
// timeout, one send at a time: two UpdateNode calls at once race inside
// memberlist. A send that waits for another still reads the record when
// it runs, so it carries the newest one.
func (g *gossipNode) updateNode(timeout time.Duration) error {
	if g == nil || g.ml == nil {
		return nil
	}
	g.updateMu.Lock()
	defer g.updateMu.Unlock()
	return g.ml.UpdateNode(timeout)
}

// cellLinkedAnnounceTimeout bounds how long setCellLinked waits for the
// "cl" update to go out. A timeout loses nothing: the record is already
// changed here, and the next push-pull carries it.
const cellLinkedAnnounceTimeout = time.Second

// setCellLinked gossips "cl" while linked is true (a remote-mode gateway
// holding its cell link) and drops it while false. It sends an update
// only on a change, so the watcher may call it on every tick.
func (g *gossipNode) setCellLinked(linked bool) error {
	if g == nil || g.delegate == nil {
		return nil
	}
	g.delegate.mu.Lock()
	changed := g.delegate.cellLinked != linked
	g.delegate.cellLinked = linked
	g.delegate.mu.Unlock()
	if !changed {
		return nil
	}
	g.delegate.refreshMeta()
	return g.updateNode(cellLinkedAnnounceTimeout)
}

// linkedPeers counts the live members other than self that gossip "cl":
// the other gateways that hold their cell link. It walks the index in
// place, without a copy of the membership; it runs only while this
// gateway's own link is down.
func (g *gossipNode) linkedPeers(self string) int {
	if g == nil {
		return 0
	}
	count := func(m Member) bool { return m.NodeID != self && m.Alive && m.CellLinked }
	if index := g.currentMemberIndex(); index != nil {
		return index.count(count)
	}
	n := 0
	for _, m := range g.scanMembers() {
		if count(m) {
			n++
		}
	}
	return n
}

func (g *gossipNode) Close() error {
	if g.stopRefresh != nil {
		g.stopRefresh()
	}
	if g.ml != nil {
		// Best-effort graceful leave; bound the wait so Close doesn't hang
		// forever if peers are unreachable.
		_ = g.ml.Leave(2 * time.Second)
		return g.ml.Shutdown()
	}
	return nil
}

// lookupGossipIP resolves a gossip advertise name; tests replace it.
var lookupGossipIP = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// How long a start keeps trying to resolve its gossip advertise name, and
// how often. A new pod's DNS record appears a few seconds after the pod
// gets its IP, and a start that exits on the first miss turns that into a
// container restart.
var (
	gossipResolveWait  = time.Minute
	gossipResolveEvery = time.Second
)

// gossipAdvertiseIP is the IP memberlist advertises, which must be an IP.
// A server may advertise a DNS name (C4): Raft keeps the name and resolves
// it on every dial, but memberlist cannot, so a name is resolved here, once
// per start, through DNS. A headless Service's record follows its pod, so a
// server that moved advertises its new address after the restart that moved
// it. (The operator's server pods set SB_GOSSIP_ADVERTISE_ADDR to the pod
// IP and skip this; it serves a name given any other way.) IPv4 first, as
// memberlist's own address picking does.
func gossipAdvertiseIP(host string) (string, error) {
	if host == "" || net.ParseIP(host) != nil {
		return host, nil
	}
	deadline := time.Now().Add(gossipResolveWait)
	for {
		ip, err := resolveGossipIP(host)
		if err == nil || !time.Now().Before(deadline) {
			return ip, err
		}
		time.Sleep(gossipResolveEvery)
	}
}

func resolveGossipIP(host string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := lookupGossipIP(ctx, host)
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", host, err)
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip.String(), nil
		}
	}
	if len(ips) > 0 {
		return ips[0].String(), nil
	}
	return "", fmt.Errorf("resolve %q: no address", host)
}

func splitHostPort(addr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port %q: %w", portStr, err)
	}
	return host, port, nil
}
