package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/google/uuid"
)

const (
	PublicInternalApplyPath           = "/v1/cluster/internal/apply"
	PublicInternalPlacementPath       = "/v1/cluster/internal/placement/"
	PublicInternalPlacementByNamePath = "/v1/cluster/internal/placement-by-name/"
	PublicInternalPlacementsPath      = "/v1/cluster/internal/placements"
	PublicInternalPlacementsQueryPath = "/v1/cluster/internal/placements/query"
	PublicInternalPlacementsPagePath  = "/v1/cluster/internal/placements/page"
	PublicInternalPlacementsByIDsPath = "/v1/cluster/internal/placements-by-ids"
	// PublicInternalOwnedRecoveryPath serves a node its OWN failover-recreate
	// placements (spec + secret handle). It is how a dedicated worker — which
	// has no FSM — learns that a placement was reassigned to it.
	PublicInternalOwnedRecoveryPath = "/v1/cluster/internal/placements/owned-recovery"
	// PublicInternalReassignStuckPath lets an owner that keeps failing to
	// recreate a sandbox ask the leader to move it. Target selection stays on
	// the FSM side.
	PublicInternalReassignStuckPath   = "/v1/cluster/internal/placements/reassign-stuck"
	PublicInternalRecoveryPath        = "/v1/cluster/internal/recovery/"
	PublicInternalSelectPlacementPath = "/v1/cluster/internal/select-placement"
	PublicInternalVolumePath          = "/v1/cluster/internal/volume"
	PublicInternalSnapshotNodePath    = "/v1/cluster/internal/snapshot-node"
	PublicInternalSnapshotIndexPath   = "/v1/cluster/internal/snapshot-index"
	PublicInternalDrainStatePath      = "/v1/cluster/internal/drain/"
	PublicInternalAuditACLPath        = "/v1/cluster/internal/audit-acl/"
	PublicInternalClusterLeaderPath   = "/v1/cluster/leader"
	// PublicInternalSecretPath receives peer fan-out of sealed secret blobs
	// (POST upsert) and delete-fanout (DELETE .../{sandboxID}). Auth is PAT +
	// d.Auth like every other /v1/cluster/internal/... route.
	PublicInternalSecretPath = "/v1/cluster/internal/secrets"
	// PublicInternalSandboxAuditPath is the prefix for peer-local secret audit
	// reads. Full path: .../sandboxes/{id}/audit
	PublicInternalSandboxAuditPath = "/v1/cluster/internal/sandboxes/"
	// PublicInternalNodeStorageRetirementsPath serves the replicated operator
	// attestations that a node's storage was destroyed. Obligation owners are
	// workers, which hold no FSM, so they read the set from the server tier
	// rather than from a table on whichever node the operator called.
	PublicInternalNodeStorageRetirementsPath = "/v1/cluster/internal/node-storage-retirements"
	// PublicInternalArtifactCatalogPath serves and accepts the replicated
	// template / JS-bundle metadata catalogue.
	PublicInternalArtifactCatalogPath = "/v1/cluster/internal/artifact-catalog"
	// PublicInternalArtifactCatalogEpochPath allocates ONE publisher its
	// fencing token. It is deliberately separate from the catalogue read: a
	// publisher needs a single number, and serving it from the general page
	// would hand every publisher the fleet's whole coverage list and scan
	// every node's inventory under the FSM lock to produce it.
	PublicInternalArtifactCatalogEpochPath = "/v1/cluster/internal/artifact-catalog/epoch"
	controlPlaneRequestTimeout             = 5 * time.Second
	controlPlanePlacementRequestTimeout    = 10 * time.Second
	maxControlPlaneJSONResponseBytes       = 16 << 20
)

type PlacementLookupResponse struct {
	SandboxID string    `json:"sandbox_id"`
	Placement Placement `json:"placement"`
	Owner     OwnerInfo `json:"owner"`
	Orphaned  bool      `json:"orphaned"`
}

type SelectPlacementRequest struct {
	Request capacity.Request `json:"request"`
	// SandboxID and RecipientBackups ask the control plane to pick the seal
	// recipients itself and return only those. Without them the server falls
	// back to returning the full candidate slice, which is what an agent
	// running the previous build still expects — keep both paths until every
	// node in a rolling upgrade sends the id.
	SandboxID        string `json:"sandbox_id,omitempty"`
	RecipientBackups int    `json:"recipient_backups,omitempty"`
	// TargetOnly asks for the chosen node and nothing else. Build, template,
	// JS-bundle and local-image routing all want a single target, but the
	// only shape that existed without a SandboxID also serialized every
	// eligible worker back to the caller — O(fleet) bytes for a one-field
	// answer. An older server ignores the flag and simply returns the
	// candidates the caller then discards, so this is rolling-upgrade safe.
	TargetOnly bool `json:"target_only,omitempty"`
}

type SelectPlacementResponse struct {
	Target PlacementTarget `json:"target"`
	// Candidates is the legacy shape: every eligible worker, serialized to the
	// caller so IT could pick secret recipients. At 2,000 nodes that made each
	// create's response O(fleet) in bytes, allocations and control-plane CPU,
	// for an answer of at most a handful of node ids. Populated only when the
	// request did not carry a SandboxID.
	Candidates []Member `json:"candidates,omitempty"`
	// Recipients is the bounded answer: owner first, then the chosen backups.
	Recipients []string `json:"recipients,omitempty"`
	Error      string   `json:"error,omitempty"`
	// AtCapacity marks a placement refused because every worker that can run
	// the request is full (ErrClusterAtCapacity). Error then carries exactly
	// ErrNoPlacementTarget's text, which is all an agent on the previous
	// build matches — it keeps answering a 503 during a rolling upgrade —
	// while a current agent restores ErrClusterAtCapacity from this flag.
	AtCapacity bool `json:"at_capacity,omitempty"`
	// PlacementUnsatisfiable marks a refusal because no worker carries the
	// request's labels (ErrPlacementUnsatisfiable); Error names the rule.
	PlacementUnsatisfiable bool `json:"placement_unsatisfiable,omitempty"`
	// LabelsChecked says this control plane filtered on Request.Labels. A
	// server on an older build drops the field it cannot read and places as
	// if there were no rule; an agent that sent labels and does not get this
	// back fails closed (ErrPlacementRulesUnsupported) instead of creating
	// the sandbox wherever that server chose.
	LabelsChecked bool `json:"labels_checked,omitempty"`
	// ConfidentialUnavailable marks a refusal because no worker can take a
	// confidential create (ErrConfidentialUnavailable); Error says what is
	// missing.
	ConfidentialUnavailable bool `json:"confidential_unavailable,omitempty"`
	// ConfidentialChecked says this control plane filtered on
	// Request.NeedsConfidential. As for LabelsChecked, an agent that asked
	// and does not get it back is talking to an older build, which placed
	// the create anywhere: it fails closed
	// (ErrConfidentialPlacementUnsupported).
	ConfidentialChecked bool `json:"confidential_checked,omitempty"`
	// SealedEnvChecked says this control plane filtered on
	// Request.NeedsSealedEnv; an agent that asked and does not get it back
	// fails closed, as for ConfidentialChecked.
	SealedEnvChecked bool `json:"sealed_env_checked,omitempty"`
	// SealedEnvKeyChecked says this control plane filtered on
	// Request.SealedEnvKey too. A build that checks only NeedsSealedEnv
	// may pick a node with another env key, which refuses the box: an
	// agent that named a key and does not get this back fails closed, as
	// for SealedEnvChecked.
	SealedEnvKeyChecked bool `json:"sealed_env_key_checked,omitempty"`
	// DefaultRuntimeChecked says this control plane judged a create that
	// names no runtime by each node's own default against
	// Request.DefaultRuntimeFloor. An older build places such a create on
	// any node; an agent whose floor is not runc and does not get this back
	// fails closed (ErrDefaultRuntimePlacementUnsupported).
	DefaultRuntimeChecked bool `json:"default_runtime_checked,omitempty"`
	// DefaultRuntimeTooWeak marks a refusal of a create that names no
	// runtime and is bound to one node whose default is weaker than the
	// floor (models.ErrDefaultRuntimeTooWeak); Error names both defaults and
	// the runtime to name, never the node (tenants never see node names; the
	// placing server logs it). Only a current agent sends such a create (an
	// older one names docker), so only a current one reads the flag.
	DefaultRuntimeTooWeak bool `json:"default_runtime_too_weak,omitempty"`
}

// SelectPlacementErrorResponse renders a placement failure for an agent.
func SelectPlacementErrorResponse(err error) SelectPlacementResponse {
	if errors.Is(err, ErrClusterAtCapacity) {
		return SelectPlacementResponse{Error: ErrNoPlacementTarget.Error(), AtCapacity: true}
	}
	if errors.Is(err, ErrPlacementUnsatisfiable) {
		return SelectPlacementResponse{Error: err.Error(), PlacementUnsatisfiable: true, LabelsChecked: true}
	}
	if errors.Is(err, ErrConfidentialUnavailable) {
		return SelectPlacementResponse{Error: err.Error(), ConfidentialUnavailable: true, ConfidentialChecked: true}
	}
	if errors.Is(err, models.ErrDefaultRuntimeTooWeak) {
		return SelectPlacementResponse{Error: err.Error(), DefaultRuntimeTooWeak: true, DefaultRuntimeChecked: true}
	}
	return SelectPlacementResponse{Error: err.Error()}
}

// SelectPlacementAnswer is a placement answer for an agent that sent req:
// it says which of req's hard rules this build filtered on (all of them),
// so the agent can tell it from an older build's answer.
func SelectPlacementAnswer(req capacity.Request, resp SelectPlacementResponse) SelectPlacementResponse {
	resp.LabelsChecked = len(req.Labels) > 0
	resp.ConfidentialChecked = req.NeedsConfidential
	resp.SealedEnvChecked = req.NeedsSealedEnv
	resp.SealedEnvKeyChecked = req.NeedsSealedEnv && req.SealedEnvKey != ""
	resp.DefaultRuntimeChecked = req.Runtime == ""
	return resp
}

type DrainStateResponse struct {
	Drained bool `json:"drained"`
}

// Agent is the worker/ingress-side cluster client. It deliberately does not
// start Raft, does not create a placement FSM, and never joins the raft
// configuration as a non-voter. It gossips identity/addresses, serves local
// capacity heartbeats, and delegates every authoritative placement read/write
// to server-role nodes.
type Agent struct {
	// cellGen is the cell generation id this node confirmed and its
	// node-wide hold (cell_generation_node.go); cellGenStop stops the
	// start probe.
	cellGen     *nodeCellGeneration
	cellGenStop context.CancelFunc
	// followersStop ends the cell generation follower loop
	// (cell_generation_followers.go).
	followersStop func()
	// marksMu orders the placement high-water mark resets against reads
	// that began before one; marksEpoch counts the resets. marksEpoch is
	// written under marksMu and read without it: a placement read takes it
	// before it asks (every routed call reads a placement), and only a raise
	// takes the lock.
	marksMu    sync.Mutex
	marksEpoch atomic.Uint64
	// placementViewResets counts resets the placement view has finished
	// (PlacementViewResets).
	placementViewResets atomic.Uint64
	// drained caches the control plane's drained set (drained_nodes.go).
	drained drainedNodesCache
	// activeVersion caches the control plane's active cluster version
	// (active_version.go).
	activeVersion activeVersionCache
	// profiles caches the egress profiles this worker's sandboxes use
	// (egress_profiles.go): a worker holds no FSM.
	profiles egressProfileCache
	// createsPaused remembers a server's pause answer for a while, so a
	// local-only create is refused before it boots (creates_paused_early.go).
	createsPaused createsPausedLatch
	// teamQuotas caches team-quota reads for the start check (team_quotas.go).
	teamQuotas teamQuotaCache
	// identityRoles caches the role tags this worker's creates and token
	// refreshes ask about (identity.go).
	identityRoles identityRoleCache
	// deny is this node's copy of the deleted-node set
	// (agent_deny_mirror.go); denyMirrorStop ends its poll.
	deny           agentDenyMirror
	denyMirrorStop context.CancelFunc
	// selfDelete latches once the servers refuse this node as deleted
	// (self_deleted.go); the deny poll feeds it.
	selfDelete selfDeleteLatch
	// certRenewStop ends the node cert renewal loop (cert_renew.go).
	certRenewStop context.CancelFunc
	// caPinsStop ends the role-pins file poll (ca_pins.go), nil without it.
	caPinsStop context.CancelFunc
	// tlsReloadStop ends the TLS files' poll (tls_reload.go), nil without
	// files.
	tlsReloadStop context.CancelFunc
	denyHits      *denyHitRecorder
	// lastControlPlaneTLSLogUnix is when this agent last logged a
	// control-plane call that failed in TLS (peer_tls_error.go).
	lastControlPlaneTLSLogUnix atomic.Int64
	// secretFanoutLog spaces out the lines that name the backup node a
	// secret push failed on (logSecretFanoutFailure).
	secretFanoutLog loglimit.Limiter
	// upgrade is the node side of a rollout step (upgrade_node.go);
	// upgradePruneStop ends its file-store prune.
	upgrade          *upgradeNode
	upgradePruneStop context.CancelFunc

	// feed is the placement delta feed (agent_placement_feed.go), started
	// only with SB_INGRESS_PROXY_ROUTING. nil means the page walk.
	feed *agentPlacementFeed
	// ownerCache remembers which node owns a sandbox so routing skips the
	// control-plane lookup (owner_cache.go). nil unless SB_CLUSTER_OWNER_CACHE.
	ownerCache *OwnerCache

	cfg           config.Config
	logger        *slog.Logger
	nodeID        string
	apiURL        string
	dataPlaneHost string

	gossip *gossipNode

	// patToken is cfg.ClusterPeerPAT(): empty on a node joined without the
	// operator PAT, which then calls peers with its cert alone.
	patToken string

	internalURL    string
	tls            *ClusterTLS
	internalServer *internalServer
	internalClient *http.Client
	mtlsProxies    *proxyCache
	// link is the agent's way to a remote orchestrator (link_wire.go); nil
	// unless SB_CLUSTER_ORCHESTRATOR=remote.
	link *agentLink
	// leaderHint is the node id that last answered a leader call, tried
	// first by the next one (agent_leader.go).
	leaderHint  atomic.Value
	peerClients peerClientCache
	// serverClients are peerClients that also require the server role in
	// the peer's certificate (ServerClientForPeer): for the calls only a
	// server may answer, never one a member merely claims in gossip.
	serverClients peerClientCache
	// ingressClients are peerClients that require the ingress role in the
	// peer's certificate (IngressClientForPeer): for the calls only a
	// remote cell's gateways answer (gateway_calls.go), and, with role
	// pins, for this node's data-plane dials to gateways (dataPlane). One
	// cache for both, so a node keeps one client, one connection pool and
	// one TLS session per gateway, not two (#2102).
	ingressClients peerClientCache
	// gatewayKeyReads holds the last full answers of the gateway key feed,
	// for its conditional read (gateway_keys.go).
	gatewayKeyReads gatewayKeyReads
	// dataPlane binds a dial to a worker or a gateway to that role in the
	// peer's certificate (peer_dial.go); nil without role pins.
	dataPlane *dataPlanePeers
	// serverProven is set once a server has proven its role to this node:
	// from then on, servers whose certificates name no role never stand
	// for the whole server tier (FetchSigningKeys).
	serverProven atomic.Bool

	cacheMu        sync.RWMutex
	placementCache []Placement
	// placementWalkAnswered is when the last page walk that the control
	// plane answered began. Past OwnershipLease the cached rows are handed
	// out in flux (PlacementsForShards).
	placementWalkAnswered time.Time
	shardCache            map[string][]Placement
	// placementCacheEpoch and shardCacheEpoch hold, per cache entry, the
	// marks epoch (placementMarksEpoch) at which the walk that wrote it
	// began. A failed walk hands out the cache; one from before the last
	// cell generation reset holds the old history's versions, so it is
	// current to no version of the new one (#2097).
	placementCacheEpoch uint64
	shardCacheEpoch     map[string]uint64
	// shardCacheOrder is the insertion order of shardCache keys, oldest first,
	// so superseded ring generations can be evicted.
	shardCacheOrder []string
	// placementVersion tracks the highest placement version observed via
	// shard/page/point reads. It keeps PlacementVersion() off the full-map
	// endpoint on worker/ingress-only agents.
	placementVersion atomic.Uint64
	// walkVersion is the highest version a fresh page walk of
	// PlacementViewForShards was current to. A later walk is newer server
	// state than every walk that finished before it started, so it is
	// current to this too: a sandbox an earlier walk saw and that is gone
	// now was deleted after it, a delete the new view already holds. Point
	// reads and the cached view never move it.
	walkVersion               atomic.Uint64
	lastNoControlPlaneLogUnix atomic.Int64
	// contact is the last successful control-plane exchange, for /ready
	// (readiness.go).
	contact agentContact
	// cellDown is when this remote-mode node first saw its cell link
	// down (CellLink.DownSince).
	cellDown cellLinkDown
	// leaderProbeHook stands in for Leader in readiness tests. Always nil
	// in production.
	leaderProbeHook func() string

	// recreator is the service-layer hook the worker owner watcher calls to
	// materialize placements the FSM assigned to this node. Attached after
	// construction, exactly as *Cluster does, so the cluster->service
	// direction stays one-way.
	recreatorMu      sync.RWMutex
	recreator        SandboxRecreator
	recreateFailures *recreateFailureTracker
	ownerWatcherStop context.CancelFunc
	// pageReads coalesces concurrent identical placement-page reads
	// (PlacementPage).
	pageReads freshFlight[PlacementPageResponse]
	// ownedRecoveryCursor resumes the owner-index walk on the next tick. Only
	// the owner-watcher goroutine touches it. It exists so a page budget can
	// bound one tick's work without the walk losing its place — the reason
	// the previous "stop on an empty page" rule starved dense workers.
	ownedRecoveryCursor string
}

func NewAgent(cfg config.Config, logger *slog.Logger, admitter *capacity.Admitter, opts ...Option) (*Agent, error) {
	if !cfg.EnableCluster {
		return nil, errors.New("cluster.NewAgent: cfg.EnableCluster is false; use NewNoop")
	}
	if cfg.IsServer() {
		return nil, fmt.Errorf("cluster.NewAgent: SB_NODE_ROLE=%q includes server; use New for server nodes", cfg.NodeRole)
	}
	nodeID := cfg.NodeID
	if nodeID == "" {
		nodeID = "node-" + uuid.NewString()[:8]
	}
	if cfg.SelfAPIAdvertiseURL == "" {
		return nil, errors.New("cluster.NewAgent: SelfAPIAdvertiseURL required in cluster mode")
	}

	clusterTLS, err := loadClusterTLS(cfg.ClusterTLSDir)
	if err != nil {
		return nil, fmt.Errorf("cluster.NewAgent: load tls: %w", err)
	}
	if clusterTLS != nil && clusterTLS.NodeID() != nodeID {
		return nil, fmt.Errorf("cluster.NewAgent: node certificate identity %q does not match node id %q", clusterTLS.NodeID(), nodeID)
	}
	// Role pins before any listener or dial (ca_pins.go).
	if err := clusterTLS.usePins(cfg.ClusterCAPinsFile, logger); err != nil {
		return nil, fmt.Errorf("cluster.NewAgent: %w", err)
	}

	commitTimeout := cfg.ClusterRaftCommitTimeout
	if commitTimeout <= 0 {
		commitTimeout = 5 * time.Second
	}
	// The confirmed id before any call goes out: every call carries it.
	cellGen, err := loadNodeCellGeneration(context.Background(), buildOptions(opts).genStore)
	if err != nil {
		return nil, fmt.Errorf("cluster.NewAgent: %w", err)
	}

	a := &Agent{
		cellGen:       cellGen,
		cfg:           cfg,
		logger:        logger,
		nodeID:        nodeID,
		apiURL:        cfg.SelfAPIAdvertiseURL,
		dataPlaneHost: cfg.DataPlaneAdvertiseHost,
		patToken:      cfg.ClusterPeerPAT(),
		tls:           clusterTLS,
		denyHits:      &denyHitRecorder{logger: logger},
	}

	if clusterTLS != nil {
		// Same idle-pool sizing as Cluster.internalClient — workers are the
		// nodes that forward to the leader, so under-pooling here is what
		// produced the leader_forward p90 tail.
		tr := newInternalTransport(clusterTLS.clientConfig())
		clusterTLS.trackTransport(tr)
		a.internalClient = &http.Client{
			Timeout:   commitTimeout + 2*time.Second,
			Transport: tr,
		}
		a.mtlsProxies = newProxyCache(logger)
		if clusterTLS.pinned() {
			a.dataPlane = newDataPlanePeers(logger, &a.ingressClients)
		}
		is, err := startInternalServer(cfg.ClusterInternalListenAddr, clusterTLS, a.ApplyEncoded, logger)
		if err != nil {
			return nil, fmt.Errorf("cluster.NewAgent: internal server: %w", err)
		}
		// The data-route wall (route_wall.go), set before the peer
		// authorizer: until that comes, after gossip, every route answers
		// 503, so no peer call is served before the wall is up.
		is.SetOrchestratorWall(cfg.OrchestratorRemote())
		is.SetPeerDenyCheck(a.refuseDeniedPeer)
		is.SetPeerKeyCheck(a.CheckPeerKey)
		a.internalServer = is
		a.internalURL = deriveInternalAdvertiseURL(cfg.ClusterInternalAdvertiseURL, cfg.ClusterInternalListenAddr, is.Addr())
	}

	secretKey, err := decodeGossipSecretKey(cfg.ClusterGossipSecretKey)
	if err != nil {
		if a.internalServer != nil {
			_ = a.internalServer.Close()
		}
		return nil, fmt.Errorf("cluster.NewAgent: %w", err)
	}
	if len(secretKey) == 0 {
		logger.Warn("cluster agent: gossip is unencrypted (SB_CLUSTER_INSECURE_GOSSIP=true); keep gossip ports on a private network")
	}

	gn, err := setupGossip(gossipSetupConfig{
		NodeID:         nodeID,
		NodeName:       cfg.NodeName,
		BindAddr:       cfg.GossipBindAddr,
		AdvertiseAddr:  cfg.GossipAdvertiseAddr,
		APIURL:         cfg.SelfAPIAdvertiseURL,
		DataPlaneHost:  cfg.DataPlaneAdvertiseHost,
		RaftAddr:       "",
		InternalURL:    a.internalURL,
		Role:           cfg.NodeRole,
		PublicHost:     cfg.EffectivePublicHost(),
		BootstrapPeers: cfg.BootstrapPeers,
		GossipInterval: cfg.ClusterCapacityGossipInterval,
		SecretKey:      secretKey,
		Events:         nil,
		OnLeave:        a.invalidatePeerClient,
		PeerCacheDir:   cfg.RaftDataDir,
		PATScope:       cfg.PATScope,
		Denied:         a.deny.has,
		DenyHits:       a.denyHits,
	}, admitter, logger)
	if err != nil {
		if a.internalServer != nil {
			_ = a.internalServer.Close()
		}
		return nil, fmt.Errorf("cluster.NewAgent: gossip: %w", err)
	}
	a.gossip = gn
	a.ownerCache = newAgentOwnerCache(a)
	// Before the authorizer and the loops below: both read a.link.
	if err := a.startAgentLink(cfg, clusterTLS); err != nil {
		_ = gn.Close()
		if a.internalServer != nil {
			_ = a.internalServer.Close()
		}
		return nil, fmt.Errorf("cluster.NewAgent: link: %w", err)
	}
	if a.internalServer != nil {
		a.internalServer.SetPeerAuthorizer(a.peerAuthorizer(gn))
	}
	// Subscribed before anything can confirm an id, so no reset is missed;
	// handled once the followers below exist.
	genEvents, genUnsubscribe := a.cellGen.subscribe()
	// A node with no id asks the leader for one before its loops' first
	// calls do (design note 2.3, P3-4).
	a.startCellGenerationProbe()
	// Worker/ingress nodes own sandboxes too. Without this loop a placement
	// reassigned to a dedicated worker is never materialized by anything:
	// the only automatic recreation loop belonged to *Cluster, and pkg/daemon's
	// AttachRecreator probe silently skipped an Agent.
	a.startOwnerWatcher()
	a.startPlacementFeed()
	a.startDenyMirror(denyMirrorInterval)
	a.startCellGenerationFollowers(genEvents, genUnsubscribe)
	// In external-CA mode cert-manager renews the certificate (C23).
	if clusterTLS != nil && !cfg.ClusterExternalCA {
		a.certRenewStop = startCertRenewer(&certRenewer{tls: clusterTLS, nodeID: nodeID, logger: logger, renew: a.renewViaServers})
	}
	a.caPinsStop = clusterTLS.startPinsWatch()
	// ca.crt is read again as it moves to a renewed root (#2797); each
	// move is an audit record.
	clusterTLS.setAnchorAudit(func(ev AnchorReload) {
		if rec, ok := a.currentRecreator().(UpgradeAuditRecorder); ok {
			rec.RecordClusterUpgrade(anchorAuditEvent(nodeID, ev))
		}
	})
	a.tlsReloadStop = clusterTLS.startReloadWatch()
	a.startUpgradeNode()
	useAgentGateSource(a)
	return a, nil
}

// startUpgradeNode wires this worker's or ingress node's half of a
// rollout step and the prune of its upgrade file store.
func (a *Agent) startUpgradeNode() {
	a.upgrade = newUpgradeNode(a.cfg, a.nodeID, false, a.logger)
	a.upgrade.fence = a.agentFence
	a.upgrade.servers = func() []Member { return serversForCopy(a.controlPlaneMembers(), a.nodeID, "") }
	a.upgrade.clientFor = a.ClientForPeer
	a.upgrade.audit = a.recordUpgradeAudit
	ctx, cancel := context.WithCancel(context.Background())
	a.upgradePruneStop = cancel
	go func() {
		t := time.NewTicker(upgradePruneEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				a.upgrade.pruneKeepingRollout(ctx, now)
			}
		}
	}()
}

func (a *Agent) SelfNodeID() string { return a.nodeID }

// PeerInternalHTTPClient exposes the cert-pinned client for cluster list fan-out.
func (a *Agent) PeerInternalHTTPClient() *http.Client {
	if a == nil {
		return nil
	}
	return a.internalClient
}

// ClientForPeer returns a cached mTLS HTTP client that verifies DNS SAN
// node:<nodeID>. Legacy shared-SAN-only peer certs are rejected.
func (a *Agent) ClientForPeer(nodeID string) *http.Client {
	if a == nil {
		return nil
	}
	return a.peerClients.get(a.internalClient, nodeID)
}

// PeerDialMember selects the peer client/URL using the per-node mTLS cache.
// In remote mode m often comes from the cell (members, a move's target),
// so only a live worker in this node's own data plane is dialed, at its
// gossiped address (remote_forward.go).
func (a *Agent) PeerDialMember(m Member) (*http.Client, string, error) {
	if a == nil {
		return PeerDial(m, nil)
	}
	if a.cfg.OrchestratorRemote() {
		own, err := a.remoteTarget(m.NodeID, m.InternalURL)
		if err != nil {
			return nil, "", err
		}
		m = own
	}
	if p := a.boundPeers(m.NodeID); p != nil {
		client := p.client(a.internalClient, m.NodeID)
		if client == nil {
			return nil, "", ErrPeerInternalURLRequired
		}
		return PeerDialCached(m, a.internalClient, client)
	}
	return PeerDialCached(m, a.internalClient, a.ClientForPeer(m.NodeID))
}

// boundPeers is the role-bound set (dataPlanePeers) for a dial to nodeID:
// by the role this node's own gossip gives it, never one a caller or the
// cell names. nil without role pins, and for a member the gossip names a
// server or does not hold, which is dialed as before.
func (a *Agent) boundPeers(nodeID string) *roleBoundPeers {
	if a.dataPlane == nil || a.gossip == nil {
		return nil
	}
	m, ok := a.gossip.lookupMember(strings.TrimSpace(nodeID))
	if !ok {
		return nil
	}
	return a.dataPlane.forRole(m.Role)
}

func (a *Agent) invalidatePeerClient(nodeID string) {
	if a == nil {
		return
	}
	a.peerClients.invalidate(nodeID)
	a.serverClients.invalidate(nodeID)
	a.ingressClients.invalidate(nodeID)
	a.dataPlane.invalidate(nodeID)
	a.mtlsProxies.invalidate(nodeID)
}

func (a *Agent) SelfAPIURL() string { return a.apiURL }

func (a *Agent) OwnerOf(sandboxID string) (OwnerInfo, error) {
	lookup, ok, err := a.lookupPlacement(context.Background(), sandboxID)
	if err != nil {
		return OwnerInfo{}, err
	}
	if !ok {
		return OwnerInfo{}, ErrUnknownSandbox
	}
	return ownerFromLookup(lookup, a.nodeID)
}

// ownerFromLookup is the owner a placement lookup names, as seen from node
// self. The epoch rides the placement, which every server version returns.
func ownerFromLookup(lookup PlacementLookupResponse, self string) (OwnerInfo, error) {
	if lookup.Orphaned {
		return OwnerInfo{}, ErrOrphaned
	}
	owner := lookup.Owner
	owner.IsSelf = owner.NodeID == self
	owner.Epoch = lookup.Placement.OwnerEpoch
	return owner, nil
}

// OwnerOfName runs the per-owner name lookup (name_key.go) over the control
// plane's raw placement-by-name endpoint (ownerOfNameByKey). The endpoint's
// raw-key contract is unchanged, so a worker on this binary gets the same
// answer from a control-plane voter that hasn't upgraded yet.
func (a *Agent) OwnerOfName(ownerRef, name string) (string, OwnerInfo, error) {
	return ownerOfNameByKey(ownerRef, name, a.nodeID, a.lookupPlacementByNameKey)
}

// ownerOfNameByKey resolves name in ownerRef's namespace through byKey, which
// reads one raw nameIndex key: the owner-qualified key first, then the plain
// key, accepted only when the placement belongs to ownerRef.
func ownerOfNameByKey(ownerRef, name, self string, byKey func(key string) (PlacementLookupResponse, error)) (string, OwnerInfo, error) {
	ownerRef = strings.TrimSpace(ownerRef)
	name = strings.TrimSpace(name)
	if name == "" {
		return "", OwnerInfo{}, ErrUnknownSandbox
	}
	if key := QualifiedSandboxName(ownerRef, name); key != name {
		lookup, err := byKey(key)
		if err == nil {
			return ownerFromNameLookup(lookup, self)
		}
		if !errors.Is(err, ErrUnknownSandbox) {
			return "", OwnerInfo{}, err
		}
	}
	lookup, err := byKey(name)
	if err != nil {
		return "", OwnerInfo{}, err
	}
	if strings.TrimSpace(lookup.Placement.OwnerRef) != ownerRef {
		return "", OwnerInfo{}, ErrUnknownSandbox
	}
	return ownerFromNameLookup(lookup, self)
}

// OwnerOfNameKey resolves one raw nameIndex key through the control plane.
func (a *Agent) OwnerOfNameKey(key string) (string, OwnerInfo, error) {
	lookup, err := a.lookupPlacementByNameKey(key)
	if err != nil {
		return "", OwnerInfo{}, err
	}
	return ownerFromNameLookup(lookup, a.nodeID)
}

func (a *Agent) lookupPlacementByNameKey(key string) (PlacementLookupResponse, error) {
	return a.readPlacementByNameKey(context.Background(), placementByNamePath(key, false))
}

// readPlacementByNameKey is one placement-by-name read on path
// (placementByNamePath); a 404 is ErrUnknownSandbox.
func (a *Agent) readPlacementByNameKey(ctx context.Context, path string) (PlacementLookupResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	var lookup PlacementLookupResponse
	if err := a.doControlPlaneJSON(ctx, http.MethodGet, path, path, nil, &lookup); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return PlacementLookupResponse{}, ErrUnknownSandbox
		}
		return PlacementLookupResponse{}, err
	}
	return lookup, nil
}

func ownerFromNameLookup(lookup PlacementLookupResponse, self string) (string, OwnerInfo, error) {
	owner, err := ownerFromLookup(lookup, self)
	if err != nil {
		return lookup.SandboxID, OwnerInfo{}, err
	}
	return lookup.SandboxID, owner, nil
}

// SelectPlacement asks the control plane for a target and nothing else.
func (a *Agent) SelectPlacement(req capacity.Request) (PlacementTarget, error) {
	target, _, _, err := a.selectPlacement(SelectPlacementRequest{Request: req, TargetOnly: true})
	return target, err
}

func (a *Agent) SelectPlacementWithCandidates(req capacity.Request) (PlacementTarget, []Member, error) {
	target, _, candidates, err := a.selectPlacement(SelectPlacementRequest{Request: req})
	return target, candidates, err
}

// SelectPlacementForCreate picks a target and the sandbox's seal recipients in
// one control-plane round trip, returning the bounded recipient ids instead of
// the candidate fleet.
func (a *Agent) SelectPlacementForCreate(req capacity.Request, sandboxID string, recipientBackups int) (PlacementTarget, []string, error) {
	target, recipients, _, err := a.selectPlacement(SelectPlacementRequest{
		Request: req, SandboxID: strings.TrimSpace(sandboxID), RecipientBackups: recipientBackups,
	})
	return target, recipients, err
}

func (a *Agent) selectPlacement(body SelectPlacementRequest) (PlacementTarget, []string, []Member, error) {
	ctx, cancel := context.WithTimeout(context.Background(), controlPlanePlacementRequestTimeout)
	defer cancel()
	var resp SelectPlacementResponse
	if err := a.doControlPlaneJSON(ctx, http.MethodPost, PublicInternalSelectPlacementPath, PublicInternalSelectPlacementPath, body, &resp); err != nil {
		return PlacementTarget{}, nil, nil, err
	}
	if resp.Error != "" {
		if resp.AtCapacity {
			return PlacementTarget{}, nil, nil, ErrClusterAtCapacity
		}
		if resp.PlacementUnsatisfiable {
			return PlacementTarget{}, nil, nil, fmt.Errorf("%w: %s", ErrPlacementUnsatisfiable, strings.TrimPrefix(resp.Error, ErrPlacementUnsatisfiable.Error()+": "))
		}
		if resp.ConfidentialUnavailable {
			return PlacementTarget{}, nil, nil, fmt.Errorf("%w: %s", ErrConfidentialUnavailable, strings.TrimPrefix(resp.Error, ErrConfidentialUnavailable.Error()+": "))
		}
		if resp.DefaultRuntimeTooWeak {
			return PlacementTarget{}, nil, nil, fmt.Errorf("%w: %s", models.ErrDefaultRuntimeTooWeak, strings.TrimPrefix(resp.Error, models.ErrDefaultRuntimeTooWeak.Error()+": "))
		}
		if resp.Error == ErrNoPlacementTarget.Error() {
			return PlacementTarget{}, nil, nil, ErrNoPlacementTarget
		}
		if resp.Error == ErrNoEgressGatewayTarget.Error() {
			return PlacementTarget{}, nil, nil, ErrNoEgressGatewayTarget
		}
		// The bound node is gone: the refusal names no node, so its text is
		// exact, and the API's artifact_node_unavailable answer survives this
		// hop too. A server on an older build ends the same text with
		// ` (node "<id>")`: it maps by prefix to the bare sentinel, which
		// keeps the code and drops the node's name during an upgrade.
		if resp.Error == ErrArtifactNodeUnavailable.Error() ||
			strings.HasPrefix(resp.Error, ErrArtifactNodeUnavailable.Error()+" (node ") {
			return PlacementTarget{}, nil, nil, ErrArtifactNodeUnavailable
		}
		if err := invalidTopologyFromMessage(resp.Error); err != nil {
			return PlacementTarget{}, nil, nil, err
		}
		return PlacementTarget{}, nil, nil, errors.New(resp.Error)
	}
	if len(body.Request.Labels) > 0 && !resp.LabelsChecked {
		return PlacementTarget{}, nil, nil, ErrPlacementRulesUnsupported
	}
	if (body.Request.NeedsConfidential && !resp.ConfidentialChecked) || (body.Request.NeedsSealedEnv && !resp.SealedEnvChecked) ||
		(body.Request.NeedsSealedEnv && body.Request.SealedEnvKey != "" && !resp.SealedEnvKeyChecked) {
		return PlacementTarget{}, nil, nil, ErrConfidentialPlacementUnsupported
	}
	// Under a runc floor (docker, or none) an older server's answer is safe
	// as it is: every default meets runc.
	if floor := body.Request.DefaultRuntimeFloor; body.Request.Runtime == "" && floor != "" && floor != models.RuntimeDocker &&
		!resp.DefaultRuntimeChecked {
		return PlacementTarget{}, nil, nil, ErrDefaultRuntimePlacementUnsupported
	}
	if resp.Target.NodeID == a.nodeID {
		resp.Target.APIURL = a.apiURL
		resp.Target.DataPlaneHost = a.dataPlaneHost
		resp.Target.InternalURL = a.internalURL
		resp.Target.IsSelf = true
	}
	recipients := resp.Recipients
	if len(recipients) == 0 && body.SandboxID != "" && len(resp.Candidates) > 0 {
		// A control plane still on the previous build answered with the
		// candidate slice; select locally so a rolling upgrade keeps sealing.
		recipients = SelectSecretRecipients(body.SandboxID, resp.Candidates, resp.Target.NodeID, body.RecipientBackups)
	}
	return resp.Target, recipients, resp.Candidates, nil
}

func (a *Agent) RecordPlacement(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error {
	if secrets.hasUpdate() {
		if err := validatePlacementSecretHandle(sandboxID, secrets); err != nil {
			return err
		}
	}
	expectedIncarnationID := strings.TrimSpace(secrets.IncarnationID)
	incarnationID := expectedIncarnationID
	nameOwnerRef := secrets.OwnerRef
	if incarnationID == "" {
		lookup, ok, err := a.lookupPlacement(ctx, sandboxID)
		if err != nil {
			return err
		}
		if ok {
			incarnationID = strings.TrimSpace(lookup.Placement.IncarnationID)
			expectedIncarnationID = incarnationID
			if incarnationID == "" {
				return fmt.Errorf("%w: existing placement has no incarnation", ErrIncarnationConflict)
			}
			if strings.TrimSpace(nameOwnerRef) == "" {
				nameOwnerRef = lookup.Placement.OwnerRef
			}
		} else {
			incarnationID, err = MintIncarnationID()
			if err != nil {
				return err
			}
		}
	}
	cmd := command{
		Op:                          opPlace,
		SandboxID:                   sandboxID,
		OwnerNodeID:                 a.nodeID,
		OwnerAPIURL:                 a.apiURL,
		OwnerDataPlaneHost:          a.dataPlaneHost,
		Spec:                        QualifySpecName(spec, nameOwnerRef),
		SecretRef:                   secrets.Ref,
		SecretVersion:               secrets.Version,
		SecretRecipients:            normalizeSecretRecipientIDs(secrets.Recipients),
		SecretSealGeneration:        secrets.SealGeneration,
		IncarnationID:               incarnationID,
		ExpectedIncarnationID:       expectedIncarnationID,
		OwnerRef:                    secrets.OwnerRef,
		RefuseDeletedLifecycle:      a.deletedLifecycleFenceReplicated(),
		RefuseOtherOwnerReservation: a.reservationOwnerFenceReplicated(),
	}
	return a.applyCommand(ctx, cmd)
}

func (a *Agent) ClaimOrphan(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error {
	nameOwnerRef := secrets.OwnerRef
	if strings.TrimSpace(secrets.IncarnationID) == "" {
		lookup, ok, err := a.lookupPlacement(ctx, sandboxID)
		if err != nil {
			return err
		}
		if !ok {
			return ErrUnknownSandbox
		}
		secrets.IncarnationID = strings.TrimSpace(lookup.Placement.IncarnationID)
		if strings.TrimSpace(nameOwnerRef) == "" {
			nameOwnerRef = lookup.Placement.OwnerRef
		}
	}
	if secrets.IncarnationID == "" {
		return fmt.Errorf("%w: claim requires current incarnation", ErrIncarnationConflict)
	}
	if secrets.hasUpdate() {
		if err := validatePlacementSecretHandle(sandboxID, secrets); err != nil {
			return err
		}
	}
	cmd := command{
		Op:                   opClaimOrphan,
		SandboxID:            sandboxID,
		OwnerNodeID:          a.nodeID,
		OwnerAPIURL:          a.apiURL,
		OwnerDataPlaneHost:   a.dataPlaneHost,
		Spec:                 QualifySpecName(spec, nameOwnerRef),
		SecretRef:            secrets.Ref,
		SecretVersion:        secrets.Version,
		SecretRecipients:     normalizeSecretRecipientIDs(secrets.Recipients),
		SecretSealGeneration: secrets.SealGeneration,
		IncarnationID:        strings.TrimSpace(secrets.IncarnationID),
		OwnerRef:             secrets.OwnerRef,
	}
	return a.applyCommand(ctx, cmd)
}

func (a *Agent) UpsertSpec(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error {
	return a.upsertSpec(ctx, sandboxID, spec, secrets, 0)
}

// upsertSpec is UpsertSpec with opUpsertSpec's version check
// (spec_version_fence.go); expectedVersion 0 asks for none.
func (a *Agent) upsertSpec(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets, expectedVersion uint64) error {
	if spec == nil && !secrets.hasUpdate() {
		return nil
	}
	nameOwnerRef := secrets.OwnerRef
	if strings.TrimSpace(secrets.IncarnationID) == "" {
		lookup, ok, err := a.lookupPlacement(ctx, sandboxID)
		if err != nil {
			return err
		}
		if !ok {
			return ErrUnknownSandbox
		}
		secrets.IncarnationID = strings.TrimSpace(lookup.Placement.IncarnationID)
		if strings.TrimSpace(nameOwnerRef) == "" {
			nameOwnerRef = lookup.Placement.OwnerRef
		}
	}
	if secrets.IncarnationID == "" {
		return fmt.Errorf("%w: spec update requires current incarnation", ErrIncarnationConflict)
	}
	if secrets.hasUpdate() {
		if err := validatePlacementSecretHandle(sandboxID, secrets); err != nil {
			return err
		}
	}
	return a.applyCommand(ctx, command{
		Op:                       opUpsertSpec,
		SandboxID:                sandboxID,
		Spec:                     QualifySpecName(spec, nameOwnerRef),
		SecretRef:                secrets.Ref,
		SecretVersion:            secrets.Version,
		SecretRecipients:         normalizeSecretRecipientIDs(secrets.Recipients),
		SecretSealGeneration:     secrets.SealGeneration,
		IncarnationID:            strings.TrimSpace(secrets.IncarnationID),
		ExpectedIncarnationID:    strings.TrimSpace(secrets.IncarnationID),
		ExpectedPlacementVersion: expectedVersion,
	})
}

func (a *Agent) UpdatePlacementSecretRecipients(ctx context.Context, sandboxID string, recipients []string, secrets PlacementSecrets, expectedIncarnationID, expectedOwnerNodeID string, expectedSealGeneration int64) error {
	recipients = normalizeSecretRecipientIDs(recipients)
	if err := validateSecretRecipientUpdate(sandboxID, recipients, secrets, expectedIncarnationID, expectedSealGeneration); err != nil {
		return err
	}
	return a.applyCommand(ctx, command{
		Op:                     opUpdateSecretRecipients,
		SandboxID:              sandboxID,
		SecretRecipients:       recipients,
		SecretRef:              secrets.Ref,
		SecretVersion:          secrets.Version,
		SecretSealGeneration:   secrets.SealGeneration,
		IncarnationID:          strings.TrimSpace(secrets.IncarnationID),
		ExpectedIncarnationID:  strings.TrimSpace(expectedIncarnationID),
		ExpectedOwnerNodeID:    strings.TrimSpace(expectedOwnerNodeID),
		ExpectedOwnerNodeIDSet: true,
		ExpectedSealGeneration: expectedSealGeneration,
	})
}

func (a *Agent) SpecOf(sandboxID string) *models.CreateSandboxRequest {
	lookup, ok, err := a.lookupPlacement(context.Background(), sandboxID)
	if err != nil {
		a.logger.Warn("cluster agent: SpecOf control-plane lookup failed", "sandbox_id", sandboxID, "err", err)
		return nil
	}
	if !ok || lookup.Placement.Spec == nil {
		return nil
	}
	return cloneCreateSandboxRequest(lookup.Placement.Spec)
}

func (a *Agent) SecretsOf(sandboxID string) PlacementSecrets {
	lookup, ok, err := a.lookupPlacement(context.Background(), sandboxID)
	if err != nil {
		a.logger.Warn("cluster agent: SecretsOf control-plane lookup failed", "sandbox_id", sandboxID, "err", err)
		return PlacementSecrets{}
	}
	if !ok {
		return PlacementSecrets{}
	}
	return secretsFromPlacement(lookup.Placement)
}

func (a *Agent) AddExposedPort(ctx context.Context, sandboxID string, port int, route ExposedPortRoute) error {
	if port <= 0 {
		return nil
	}
	incarnationID, found, err := a.currentPlacementIncarnation(ctx, sandboxID)
	if err != nil || !found {
		return err
	}
	return a.addExposedPortForIncarnation(ctx, sandboxID, incarnationID, port, route)
}

func (a *Agent) addExposedPortForIncarnation(ctx context.Context, sandboxID, incarnationID string, port int, route ExposedPortRoute) error {
	cmd := command{Op: opAddExposedPort, SandboxID: sandboxID, ExpectedIncarnationID: incarnationID, Port: port, Protocol: route.Protocol, HostPort: route.HostPort, PublicURL: route.PublicURL, Visibility: route.Visibility}
	return a.applyCommand(ctx, cmd)
}

func (a *Agent) RemoveExposedPort(ctx context.Context, sandboxID string, port int) error {
	if port <= 0 {
		return nil
	}
	incarnationID, found, err := a.currentPlacementIncarnation(ctx, sandboxID)
	if err != nil || !found {
		return err
	}
	return a.applyCommand(ctx, command{Op: opRemoveExposedPort, SandboxID: sandboxID, ExpectedIncarnationID: incarnationID, Port: port})
}

func (a *Agent) ExposedPortsOf(sandboxID string) map[int]ExposedPortRoute {
	lookup, ok, err := a.lookupPlacement(context.Background(), sandboxID)
	if err != nil || !ok {
		return nil
	}
	return exposedPortRoutesForPlacement(lookup.Placement)
}

// AddCustomDomain forwards to the cluster Apply pipe. hostname is canonicalized
// here (the public Cluster wrapper does the same on the other path); the FSM
// then enforces cluster-wide uniqueness.
func (a *Agent) AddCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if sandboxID == "" || hostname == "" {
		return nil
	}
	incarnationID, found, err := a.currentPlacementIncarnation(ctx, sandboxID)
	if err != nil || !found {
		return err
	}
	return a.addCustomDomainForIncarnation(ctx, sandboxID, incarnationID, hostname)
}

func (a *Agent) addCustomDomainForIncarnation(ctx context.Context, sandboxID, incarnationID, hostname string) error {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	return a.applyCommand(ctx, command{Op: opAddCustomDomain, SandboxID: sandboxID, ExpectedIncarnationID: incarnationID, Hostname: hostname})
}

func (a *Agent) RemoveCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if sandboxID == "" || hostname == "" {
		return nil
	}
	incarnationID, found, err := a.currentPlacementIncarnation(ctx, sandboxID)
	if err != nil || !found {
		return err
	}
	return a.applyCommand(ctx, command{Op: opRemoveCustomDomain, SandboxID: sandboxID, ExpectedIncarnationID: incarnationID, Hostname: hostname})
}

func (a *Agent) currentPlacementIncarnation(ctx context.Context, sandboxID string) (string, bool, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return "", false, nil
	}
	lookup, ok, err := a.lookupPlacement(ctx, sandboxID)
	if err != nil || !ok {
		return "", ok, err
	}
	incarnationID := strings.TrimSpace(lookup.Placement.IncarnationID)
	if incarnationID == "" {
		return "", true, fmt.Errorf("%w: placement mutation requires current incarnation", ErrIncarnationConflict)
	}
	return incarnationID, true, nil
}

// CustomDomainsOf returns the hostnames bound to sandboxID. Agent doesn't run
// the placement FSM locally, so this rides the same remote placement lookup
// the existing ExposedPortsOf path uses — failure modes match: a transient
// network blip yields nil, which the ingress reconciler treats as "no custom
// matchers right now" until the placement subscription wakes a re-read.
func (a *Agent) CustomDomainsOf(sandboxID string) []string {
	lookup, ok, err := a.lookupPlacement(context.Background(), sandboxID)
	if err != nil || !ok || len(lookup.Placement.CustomHostnames) == 0 {
		return nil
	}
	out := make([]string, len(lookup.Placement.CustomHostnames))
	copy(out, lookup.Placement.CustomHostnames)
	return out
}

// ResolveCustomDomain returns ("", false) on agent nodes. A reverse-by-hostname
// lookup endpoint isn't wired through yet (the TLS-ask handler is intended to
// live alongside a node that runs raft locally — server/ingress roles).
// See task #17 for adding a remote lookup if agent-role ingress becomes a
// supported topology.
func (a *Agent) ResolveCustomDomain(hostname string) (string, bool) {
	return "", false
}

func (a *Agent) DeletePlacement(ctx context.Context, sandboxID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return nil
	}
	// Same distributable GET any control-plane member uses for port/domain
	// mutations. An authoritative leader POST here serialized every destroy
	// onto the Raft leader and 503'd ACKs across elections.
	lookup, ok, err := a.lookupPlacement(ctx, sandboxID)
	if err != nil || !ok {
		return err
	}
	return a.DeletePlacementExact(ctx, sandboxID, lookup.Placement.OwnerNodeID, lookup.Placement.IncarnationID)
}

func (a *Agent) DeletePlacementExact(ctx context.Context, sandboxID, expectedOwnerNodeID, expectedIncarnationID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	expectedOwnerNodeID = strings.TrimSpace(expectedOwnerNodeID)
	expectedIncarnationID = strings.TrimSpace(expectedIncarnationID)
	if sandboxID == "" {
		return nil
	}
	if expectedIncarnationID == "" {
		return fmt.Errorf("%w: exact placement delete requires current incarnation", ErrIncarnationConflict)
	}
	cmd := command{
		Op: opDelete, SandboxID: sandboxID,
		ExpectedOwnerNodeID: expectedOwnerNodeID, ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: expectedIncarnationID,
		ExpiresUnix: auditACLExpiryUnix(a.cfg.AuditDeletedGrace), AuditIndexMax: int64(a.cfg.AuditDeletedIndexMax),
	}
	stampVolumeReclaims(&cmd, a.VolumeReclaimsReplicated(), a.nodeID)
	return a.applyCommand(ctx, cmd)
}

func (a *Agent) BeginDeletePlacementExact(ctx context.Context, sandboxID, expectedOwnerNodeID, expectedIncarnationID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	expectedOwnerNodeID = strings.TrimSpace(expectedOwnerNodeID)
	expectedIncarnationID = strings.TrimSpace(expectedIncarnationID)
	if sandboxID == "" {
		return nil
	}
	if expectedOwnerNodeID == "" || expectedIncarnationID == "" {
		return fmt.Errorf("%w: begin placement delete requires owner and incarnation", ErrIncarnationConflict)
	}
	return a.applyCommand(ctx, command{
		Op: opBeginDelete, SandboxID: sandboxID,
		ExpectedOwnerNodeID: expectedOwnerNodeID, ExpectedOwnerNodeIDSet: true,
		ExpectedIncarnationID: expectedIncarnationID, ExpiresUnix: placementDeleteExpiryUnix(),
	})
}

func (a *Agent) AuditOwnerRef(ctx context.Context, sandboxID string) (string, bool, error) {
	acl, ok, err := a.AuditACLForSandbox(ctx, sandboxID, "")
	return acl.OwnerRef, ok, err
}

func (a *Agent) AuditACLForSandbox(ctx context.Context, sandboxID, incarnationID string) (AuditACL, bool, error) {
	return a.auditACL(ctx, sandboxID, incarnationID, "")
}

// auditACL reads one sandbox's ACL from a server; mark is a query the
// server reads (RestoreReleaseQuery), or empty.
func (a *Agent) auditACL(ctx context.Context, sandboxID, incarnationID, mark string) (AuditACL, bool, error) {
	var out AuditACLResponse
	path := PublicInternalAuditACLPath + url.PathEscape(strings.TrimSpace(sandboxID))
	var query []string
	if incarnationID = strings.TrimSpace(incarnationID); incarnationID != "" {
		query = append(query, "incarnation_id="+url.QueryEscape(incarnationID))
	}
	if mark != "" {
		query = append(query, mark)
	}
	if len(query) > 0 {
		path += "?" + strings.Join(query, "&")
	}
	if err := a.doControlPlaneJSON(ctx, http.MethodGet, path, path, nil, &out); err != nil {
		return AuditACL{}, false, err
	}
	out.ACL.OwnerRef = strings.TrimSpace(out.ACL.OwnerRef)
	return out.ACL, out.Exists, nil
}

func (a *Agent) PruneAuditACL(context.Context, time.Time) error {
	// The Raft leader owns periodic ACL retention. Worker agents observe the
	// result through control-plane reads and must not forward duplicate sweeps.
	return nil
}

func (a *Agent) ReserveOnTarget(ctx context.Context, sandboxID string, target PlacementTarget, redacted *models.CreateSandboxRequest, secrets PlacementSecrets, ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("cluster: reservation ttl must be > 0")
	}
	if secrets.hasUpdate() {
		if err := validatePlacementSecretHandle(sandboxID, secrets); err != nil {
			return err
		}
	}
	incarnationID := strings.TrimSpace(secrets.IncarnationID)
	if incarnationID == "" {
		var mintErr error
		incarnationID, mintErr = MintIncarnationID()
		if mintErr != nil {
			return mintErr
		}
	}
	return a.applyCommand(ctx, command{
		Op:                   opReserve,
		SandboxID:            sandboxID,
		OwnerNodeID:          target.NodeID,
		OwnerAPIURL:          target.APIURL,
		OwnerDataPlaneHost:   target.DataPlaneHost,
		Spec:                 QualifySpecName(redacted, secrets.OwnerRef),
		SecretRef:            secrets.Ref,
		SecretVersion:        secrets.Version,
		SecretSealGeneration: secrets.SealGeneration,
		SecretRecipients:     append([]string(nil), secrets.Recipients...),
		IncarnationID:        incarnationID,
		OwnerRef:             secrets.OwnerRef,
		ExpiresUnix:          time.Now().Add(ttl).Unix(),
	})
}

// CancelReservation releases a pending reservation, fenced by its
// incarnation. The read that decides it goes to the leader. A plain lookup
// reaches a control-plane member chosen at random, and a follower answers it
// from its own FSM, which may not have applied a reservation proposed a few
// milliseconds earlier: a worker whose forwarded create failed fast (400
// "image is required") then read "no such reservation", cancelled nothing,
// and the name stayed held for ReservationTTL, so every retry got "409
// sandbox name already in use cluster-wide". Cluster.CancelReservation fixed
// the same race for raft members; an agent has no FSM of its own, so every
// cancel takes the authoritative read. If the leader cannot be asked, the
// error is returned and the caller's retract path logs it; the expiry sweep
// remains the safety net.
func (a *Agent) CancelReservation(ctx context.Context, sandboxID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	got, err := a.AuthoritativePlacementsByIDs(ctx, []string{sandboxID})
	if err != nil {
		return fmt.Errorf("cluster agent: cancel reservation: %w", err)
	}
	placement, ok := got[sandboxID]
	if !ok || !placement.IsReserved() {
		return nil
	}
	incarnationID := strings.TrimSpace(placement.IncarnationID)
	if incarnationID == "" {
		return fmt.Errorf("%w: cancel reservation requires current incarnation", ErrIncarnationConflict)
	}
	return a.applyCommand(ctx, command{Op: opCancelReserve, SandboxID: sandboxID, ExpectedIncarnationID: incarnationID})
}

func (a *Agent) SetNodeDrainState(ctx context.Context, nodeID string, drained bool) error {
	if nodeID == "" {
		return fmt.Errorf("cluster: SetNodeDrainState requires non-empty nodeID")
	}
	return a.applyCommand(ctx, command{Op: opSetNodeDrainState, NodeID: nodeID, Drained: drained, StampUnixNano: time.Now().UnixNano()})
}

func (a *Agent) ReassignPlacement(ctx context.Context, sandboxID string, target PlacementTarget) error {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return fmt.Errorf("cluster: ReassignPlacement requires sandbox id")
	}
	if target.NodeID == "" {
		return fmt.Errorf("cluster: ReassignPlacement requires target node id")
	}
	lookup, ok, err := a.lookupPlacement(ctx, sandboxID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrUnknownSandbox
	}
	incarnationID := strings.TrimSpace(lookup.Placement.IncarnationID)
	if incarnationID == "" {
		return fmt.Errorf("%w: reassign placement requires current incarnation", ErrIncarnationConflict)
	}
	return a.applyCommand(ctx, command{
		Op:                    opReassign,
		SandboxID:             sandboxID,
		OwnerNodeID:           target.NodeID,
		OwnerAPIURL:           target.APIURL,
		OwnerDataPlaneHost:    target.DataPlaneHost,
		ExpectedIncarnationID: incarnationID,
	})
}

func (a *Agent) wasmMigratePAT() string { return a.patToken }

func (a *Agent) RemoveMember(ctx context.Context, nodeID string, force bool) error {
	if nodeID == "" {
		return fmt.Errorf("cluster: RemoveMember requires non-empty nodeID")
	}
	path := "/v1/cluster/members/" + url.PathEscape(nodeID)
	if force {
		path += "?force=true"
	}
	return a.doControlPlaneBytes(ctx, http.MethodDelete, path, path, nil, nil)
}

func (a *Agent) IsNodeDrained(nodeID string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), controlPlaneRequestTimeout)
	defer cancel()
	var resp DrainStateResponse
	if err := a.doControlPlaneJSON(ctx, http.MethodGet, PublicInternalDrainStatePath+nodeID, PublicInternalDrainStatePath+nodeID, nil, &resp); err != nil {
		a.logger.Warn("cluster agent: drain-state lookup failed", "node_id", nodeID, "err", err)
		return false
	}
	return resp.Drained
}

// ApplyEncoded sends an encoded command to the server tier. A peer's raw
// apply that reached this node's listener (ContextWithApplyPeer) is not
// sent on: a worker or gateway holds no Raft state, and relaying would
// make the peer's proposal this node's own, whose role may allow more
// (peer_proposals.go). It answers ErrNotLeader, so the peer tries the next
// server, as it does for a server that is not the leader.
func (a *Agent) ApplyEncoded(ctx context.Context, payload []byte) error {
	if _, err := decodeCommand(payload); err != nil {
		return fmt.Errorf("cluster: decode forwarded command: %w", err)
	}
	if _, fromPeer := applyPeerFromContext(ctx); fromPeer {
		return ErrNotLeader
	}
	return a.applyEncodedToControlPlane(ctx, payload)
}

func (a *Agent) AssertOwnership(ctx context.Context, local []LocalSandboxState) error {
	var firstErr error
	for _, st := range local {
		if st.ID == "" {
			continue
		}
		existing, ok, err := a.lookupPlacement(ctx, st.ID)
		if err != nil {
			a.logger.Warn("cluster agent: AssertOwnership placement lookup failed; skipping local row",
				"sandbox_id", st.ID, "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		incarnationID := strings.TrimSpace(st.Secrets.IncarnationID)
		if ok {
			incarnationID = strings.TrimSpace(existing.Placement.IncarnationID)
		}
		switch {
		case !ok:
			record := func() error { return a.RecordPlacement(ctx, st.ID, st.Spec, st.Secrets) }
			if !placeUnplacedRow(a.logger, a.nodeID, st, record, &firstErr) {
				continue
			}
			for port, route := range st.ExposedPorts {
				if err := a.addExposedPortForIncarnation(ctx, st.ID, incarnationID, port, route); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			for _, hostname := range st.CustomHostnames {
				if err := a.addCustomDomainForIncarnation(ctx, st.ID, incarnationID, hostname); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		case existing.Placement.OwnerNodeID == a.nodeID && !existing.Placement.IsOrphaned() && existing.Placement.IsReserved():
			if err := a.RecordPlacement(ctx, st.ID, st.Spec, st.Secrets); err != nil && firstErr == nil {
				firstErr = err
			}
			for port, route := range st.ExposedPorts {
				if err := a.addExposedPortForIncarnation(ctx, st.ID, incarnationID, port, route); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			for _, hostname := range st.CustomHostnames {
				if err := a.addCustomDomainForIncarnation(ctx, st.ID, incarnationID, hostname); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		case existing.Placement.OwnerNodeID == a.nodeID && !existing.Placement.IsOrphaned():
			needsSecretBackfill := existing.Placement.SecretSealGeneration <= 0 && st.Secrets.hasUpdate()
			if (existing.Placement.Spec == nil && st.Spec != nil) || needsSecretBackfill {
				var spec *models.CreateSandboxRequest
				if existing.Placement.Spec == nil {
					spec = st.Spec
				}
				replaySecrets := PlacementSecrets{IncarnationID: incarnationID, OwnerRef: st.Secrets.OwnerRef}
				if needsSecretBackfill {
					replaySecrets = st.Secrets
				}
				// A backfill records what the sandbox already is, so a
				// team over a lowered quota does not refuse it.
				if err := a.UpsertSpec(withTeamQuotaReplay(ctx), st.ID, spec, replaySecrets); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			if existing.Placement.SecretSealGeneration > 0 && st.Secrets.hasUpdate() &&
				st.Secrets.SealGeneration > existing.Placement.SecretSealGeneration && len(st.Secrets.Recipients) > 0 {
				if err := a.UpdatePlacementSecretRecipients(ctx, st.ID, st.Secrets.Recipients, st.Secrets, incarnationID, a.nodeID, existing.Placement.SecretSealGeneration); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			for port, route := range st.ExposedPorts {
				if err := a.addExposedPortForIncarnation(ctx, st.ID, incarnationID, port, route); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			for _, hostname := range st.CustomHostnames {
				if err := a.addCustomDomainForIncarnation(ctx, st.ID, incarnationID, hostname); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		case placementCanBeClaimedBy(existing.Placement, a.nodeID):
			if err := a.ClaimOrphan(ctx, st.ID, st.Spec, st.Secrets); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			for port, route := range st.ExposedPorts {
				if err := a.addExposedPortForIncarnation(ctx, st.ID, incarnationID, port, route); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			for _, hostname := range st.CustomHostnames {
				if err := a.addCustomDomainForIncarnation(ctx, st.ID, incarnationID, hostname); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		default:
			a.logger.Warn("cluster agent: local sandbox row is stale or non-claimable; leaving FSM alone",
				"sandbox_id", st.ID,
				"fsm_owner", existing.Placement.OwnerNodeID,
				"owner_state", existing.Placement.OwnerState,
				"orphaned_owner", existing.Placement.OrphanedOwnerNodeID,
				"self", a.nodeID,
				"placement_version", existing.Placement.Version,
			)
		}
	}
	return firstErr
}

// ForwardHTTP sends a user's call or create to target. In remote mode the
// cell chose target, so the call goes only to a live worker in this
// node's own data plane, at its gossiped address (remote_forward.go).
func (a *Agent) ForwardHTTP(target Endpoint, w http.ResponseWriter, r *http.Request) {
	if a.cfg.OrchestratorRemote() {
		m, err := a.remoteTarget(target.NodeID, target.InternalURL)
		if err != nil {
			writeRemoteForwardRefused(w, err)
			return
		}
		target = Endpoint{NodeID: m.NodeID, InternalURL: m.InternalURL, APIURL: m.APIURL}
	}
	SetPeerNodeIDHeader(r, a.nodeID)
	if p := a.boundPeers(target.NodeID); p != nil {
		forwardHTTPWithMetrics(p.proxies, func(id string) *http.Client { return p.client(a.internalClient, id) }, target, w, r)
		return
	}
	forwardHTTPWithMetrics(a.mtlsProxies, a.ClientForPeer, target, w, r)
}

func (a *Agent) AttachInternalHandler(h http.Handler) {
	if a.internalServer == nil {
		return
	}
	a.internalServer.SetExtraHandler(h)
}

func (a *Agent) Members() []Member {
	if a.gossip == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var resp struct {
		Members []Member `json:"members"`
	}
	if err := a.doControlPlaneJSON(ctx, http.MethodGet, "/v1/cluster/members", "/v1/cluster/members", nil, &resp); err == nil && resp.Members != nil {
		return resp.Members
	}
	return a.gossip.members()
}

// LocalMembers returns the gossip view only — never the control-plane HTTP
// members call. Used by list failover_ready so a page of sandboxes does not
// trigger N membership RPCs.
func (a *Agent) LocalMembers() []Member {
	if a == nil || a.gossip == nil {
		return nil
	}
	return a.gossip.members()
}

// LookupMember resolves one peer by ID via the local gossip index (O(1)),
// falling back to a membership scan only when the index misses. In remote
// mode an orchestrator node is in no gossip this node shares: it is found
// in the link's view of the cell, at its link address. Gossip wins on an
// id. Every peer check reads this (IsLivePeer), so the leader's calls to
// this node's peer routes, a decommission's moves among them, are taken
// as they are on the internal listener (peerAuthorizer).
func (a *Agent) LookupMember(id string) (Member, bool) {
	if a == nil || id == "" {
		return Member{}, false
	}
	if a.gossip != nil {
		if m, ok := a.gossip.lookupMember(id); ok {
			return m, true
		}
	}
	// Identity lookup only: the local gossip view answers it without a
	// control-plane round trip that would carry the whole fleet.
	for _, m := range a.LocalMembers() {
		if m.NodeID == id {
			return m, true
		}
	}
	if a.link != nil {
		if m, ok := a.link.server(id); ok {
			return m, true
		}
	}
	return Member{}, false
}

// IngressTargets aggregates live ingress-role members' PublicHost values.
// Identity and role are gossip facts, so this reads the local view and only
// falls back to the control plane when gossip has nothing yet — the aggregate
// is a handful of hostnames, not a reason to redistribute capacity snapshots
// for the whole fleet.
func (a *Agent) IngressTargets() models.IngressTarget {
	return aggregateIngressTargets(IdentityMembers(a))
}

func (a *Agent) Placements() []Placement {
	return a.PlacementsForShards(PlacementShardFilter{})
}

// PlacementsForShards reads this node's slice of the placement view, PAGED.
//
// It used to be one unbounded request. A minimal 100k-placement answer encodes
// to ~28 MB, well past the agent's 16 MB JSON response ceiling, so the read
// failed and a cold agent fell back to an empty view — and the unfiltered
// endpoint does have a production caller: an ingress tier at or below
// MaxReplicatedIngressRouteNodes reaches it through an all-shards filter.
// Paging the page endpoint keeps every response bounded by
// MaxPlacementPageLimit rows instead of raising the ceiling.
func (a *Agent) PlacementsForShards(filter PlacementShardFilter) []Placement {
	out, _ := a.PlacementViewForShards(filter)
	return out
}

// PlacementViewForShards is PlacementsForShards with the version the view
// it returns is current to (Client.PlacementViewForShards), decided by the
// path that produced it: the feed's cursor read with its rows, a fresh
// walk's highest row or the walks that finished before it started
// (walkVersion), or the cached view's own highest row when the walk failed. A point read (PlacementOf; OwnerOf on every routed API call)
// moves PlacementVersion and never this.
func (a *Agent) PlacementViewForShards(filter PlacementShardFilter) ([]Placement, uint64) {
	start := time.Now()
	filter = filter.Normalize()
	if filter.noShards() {
		// This node serves no public routes. Not a cache miss, not an empty
		// fleet — simply no work, and no control-plane read either. With
		// nothing to install, its empty view is current to everything it
		// has seen.
		return nil, a.PlacementVersion()
	}
	if out, cursor, ok := a.feedView(filter); ok {
		// The delta feed keeps the whole view current: no page walk. Its
		// cursor counts deletes too, which no row in the view carries.
		recordPlacementCacheRefresh(time.Since(start), len(out), a.shardCacheEntryCount(), nil)
		return out, cursor
	}
	// Read before the walk starts: only walks that finished by now are
	// older server state than this one. One that finishes while this walk
	// runs may have seen rows this view holds no trace of.
	epoch := a.placementMarksEpoch()
	priorWalks := a.walkVersion.Load()
	out, err := a.fetchPlacementPages(filter)
	if err != nil {
		// Age limit (plan C4 part 3, invariant I7), as the feed has. Without
		// SB_INGRESS_PROXY_ROUTING this walk is the ingress's only view, and
		// a cut-off ingress kept routing by its last rows for the whole cut:
		// to an owner the leader may have replaced, or one that has paused
		// the sandbox (C4 part 1), whose paused process takes the connection
		// and never answers. Past the lease the recreate-policy rows go out
		// in flux, which the ingress answers with 503 + Retry-After; the rest
		// keep routing (staleViewPlacement).
		cached, cachedEpoch := a.cachedPlacementsForShardsAt(filter)
		a.cacheMu.RLock()
		answered := a.placementWalkAnswered
		a.cacheMu.RUnlock()
		age := time.Since(answered)
		inFlux := !answered.IsZero() && age > OwnershipLease(a.cfg)
		if inFlux {
			for i := range cached {
				cached[i] = staleViewPlacement(cached[i])
			}
		}
		// Current only to its own rows: the cache may be far older than a
		// feed cursor or another filter's walk. A cache from before a cell
		// generation reset is current to none of the new history: its rows
		// keep routing, but its version is 0. Its own high would be the
		// old history's, and the ingress reconcile sets its installed
		// version from the first view after a reset (#2097).
		v := maxPlacementVersion(cached)
		preReset := cachedEpoch != a.placementMarksEpoch()
		if preReset {
			v = 0
		}
		a.logger.Warn("cluster agent: paged placement lookup failed; using cached placement view",
			"err", err, "shards", len(filter.Shards), "all_shards", filter.allShards(),
			"since_last_answer", age.Round(time.Millisecond), "in_flux", inFlux, "from_before_reset", preReset)
		recordPlacementCacheRefresh(time.Since(start), len(cached), a.shardCacheEntryCount(), err)
		return cached, v
	}
	a.cacheMu.Lock()
	if start.After(a.placementWalkAnswered) {
		a.placementWalkAnswered = start
	}
	if filter.allShards() {
		a.placementCache = clonePlacements(out)
		a.placementCacheEpoch = epoch
	}
	a.storeShardCacheLocked(placementShardFilterCacheKey(filter), out, epoch)
	shardEntries := len(a.shardCache)
	a.cacheMu.Unlock()
	a.observePlacementVersions(out, epoch)
	recordPlacementCacheRefresh(time.Since(start), len(out), shardEntries, nil)
	// Its own rows count no delete; the walks before it count the deletes
	// of rows they saw (walkVersion).
	v := max(priorWalks, maxPlacementVersion(out))
	a.raiseWalkVersion(v, epoch)
	return out, v
}

// maxPlacementPages bounds the page walk. At agentPlacementPageLimit rows
// per page it covers 1,024,000 rows, ten times the 100k-sandbox target; it
// exists so a control plane that keeps emitting cursors cannot spin a
// reconcile tick forever.
const maxPlacementPages = 1024

// agentPlacementPageLimit is the page size of the agent's walk. The server
// builds each page under its FSM read lock, and Raft applies wait for that
// lock: about 2.5 us a row (clone plus the byte-budget marshal), so the
// server's 5000-row maximum held it about 12 ms a page (20 ms at worst) on
// 100k wide rows, and 1000 rows about 2.6 ms. The server's work for the
// whole walk is the same at any page size (about 250 ms at 100k); the
// price is one round trip a page, 100 instead of 20 at 100k, and a full
// walk runs only at a feed's start and after a resnapshot.
const agentPlacementPageLimit = DefaultPlacementPageLimit

// fetchPlacementPages walks the paged endpoint until the cursor is exhausted.
// Every response stays inside the JSON size ceiling, which one unbounded read
// of a 100k-placement view does not.
//
// The walk refuses to trust a cursor that cannot make progress: an empty page
// that still carries a token, or a token identical to the one just sent, ends
// the walk rather than looping.
func (a *Agent) fetchPlacementPages(filter PlacementShardFilter) ([]Placement, error) {
	var out []Placement
	req := PlacementPageRequest{Limit: agentPlacementPageLimit, ShardFilter: filter}
	for page := 0; page < maxPlacementPages; page++ {
		ctx, cancel := context.WithTimeout(context.Background(), controlPlanePlacementRequestTimeout)
		var resp PlacementPageResponse
		err := a.doControlPlaneJSON(ctx, http.MethodPost, PublicInternalPlacementsPagePath, PublicInternalPlacementsPagePath, req.Normalize(), &resp)
		cancel()
		if err != nil {
			// A row count is not a size bound: route metadata (up to
			// models.MaxCustomDomainsPerSandbox custom hostnames) rides these
			// rows, so a full page of valid wide rows can exceed the response
			// ceiling. Ask for fewer rows and retry the SAME cursor —
			// repeating an identical request cannot recover a cold ingress.
			if errors.Is(err, errControlPlaneResponseTooLarge) && req.Limit > 1 {
				req.Limit = max(1, req.Limit/4)
				a.logger.Warn("cluster agent: placement page exceeded the response ceiling; retrying with a smaller page",
					"limit", req.Limit, "page_token", req.PageToken)
				continue
			}
			return nil, err
		}
		if len(resp.SkippedSandboxIDs) > 0 {
			// A row too large to deliver at all leaves a hole. Callers make
			// cleanup decisions from this view, so a hole must read as
			// "unavailable" (cached fallback), never as "these placements are
			// gone".
			return nil, fmt.Errorf("cluster: control plane could not deliver %d placement row(s): %v",
				len(resp.SkippedSandboxIDs), resp.SkippedSandboxIDs)
		}
		out = append(out, resp.Placements...)
		if resp.NextPageToken == "" || len(resp.Placements) == 0 || resp.NextPageToken == req.PageToken {
			return out, nil
		}
		req.PageToken = resp.NextPageToken
	}
	a.logger.Warn("cluster agent: placement page walk hit its page cap; view may be truncated",
		"pages", maxPlacementPages, "placements", len(out))
	return out, nil
}

// maxAgentShardCacheEntries bounds the fallback shard cache. A node's filter
// changes only when the ingress ring changes, and a fallback is only ever
// useful for the filter in force now or the one just superseded — but the map
// was keyed by filter and never evicted, so every historical ring left a full
// cloned placement slice behind forever.
const maxAgentShardCacheEntries = 2

// storeShardCacheLocked records the newest shard view, read by a walk that
// began at marks epoch, and retires superseded generations. Caller holds
// a.cacheMu.
func (a *Agent) storeShardCacheLocked(key string, placements []Placement, epoch uint64) {
	if a.shardCache == nil {
		a.shardCache = make(map[string][]Placement, maxAgentShardCacheEntries)
		a.shardCacheOrder = nil
	}
	if a.shardCacheEpoch == nil {
		a.shardCacheEpoch = make(map[string]uint64, maxAgentShardCacheEntries)
	}
	if _, exists := a.shardCache[key]; !exists {
		a.shardCacheOrder = append(a.shardCacheOrder, key)
		for len(a.shardCacheOrder) > maxAgentShardCacheEntries {
			evict := a.shardCacheOrder[0]
			a.shardCacheOrder = a.shardCacheOrder[1:]
			delete(a.shardCache, evict)
			delete(a.shardCacheEpoch, evict)
		}
	}
	a.shardCache[key] = clonePlacements(placements)
	a.shardCacheEpoch[key] = epoch
}

func (a *Agent) shardCacheEntryCount() int {
	a.cacheMu.RLock()
	defer a.cacheMu.RUnlock()
	return len(a.shardCache)
}

// PlacementPage reads one page of the placement index from the control
// plane. Concurrent identical reads share one control-plane request
// (freshFlight): every GET /v1/sandboxes on an ingress or worker makes one,
// and on the bank flagship 512 concurrent lists on one ingress made 512
// concurrent mTLS requests to the servers, whose handshakes starved the
// node. A shared answer still comes from a read that began after the
// caller's own request, so coalescing adds no staleness. Each caller gets
// its own copy of the rows slice (some redact fields in place); the rows'
// own slices are shared and must not be modified.
func (a *Agent) PlacementPage(req PlacementPageRequest) PlacementPageResponse {
	req = req.Normalize()
	// A struct of strings, ints and a slice of ints: Marshal cannot fail.
	key, _ := json.Marshal(req)
	page, _, _ := a.pageReads.do(string(key), func() (PlacementPageResponse, error) {
		return a.fetchPlacementPage(req), nil
	})
	page.Placements = slices.Clone(page.Placements)
	page.SkippedSandboxIDs = slices.Clone(page.SkippedSandboxIDs)
	return page
}

func (a *Agent) fetchPlacementPage(req PlacementPageRequest) PlacementPageResponse {
	ctx, cancel := context.WithTimeout(context.Background(), controlPlanePlacementRequestTimeout)
	defer cancel()
	var out PlacementPageResponse
	epoch := a.placementMarksEpoch()
	if err := a.doControlPlaneJSON(ctx, http.MethodPost, PublicInternalPlacementsPagePath, PublicInternalPlacementsPagePath, req, &out); err != nil {
		a.logger.Warn("cluster agent: placement page lookup failed", "err", err, "limit", req.Limit, "page_token", req.PageToken)
		// Explicit not-ready: empty + Authoritative=false so list returns 503
		// instead of treating a CP error as an empty tenant.
		return PlacementPageResponse{Authoritative: false}
	}
	out.Authoritative = true
	a.observePlacementVersions(out.Placements, epoch)
	return out
}

// PlacementOf answers a failed read with false, like a missing row. A
// caller that acts on "no placement" uses LookupPlacement instead.
func (a *Agent) PlacementOf(sandboxID string) (Placement, bool) {
	p, ok, _ := a.LookupPlacement(context.Background(), sandboxID)
	return p, ok
}

// LookupPlacement is PlacementOf with a failed read returned as an error:
// found is false with a nil error only on the control plane's 404. The
// read is the same one, with the same timeout.
func (a *Agent) LookupPlacement(ctx context.Context, sandboxID string) (Placement, bool, error) {
	lookup, ok, err := a.lookupPlacement(ctx, sandboxID)
	if err != nil || !ok {
		return Placement{}, false, err
	}
	return lookup.Placement, true, nil
}

// PlacementsByIDs batch-looks up IDs via a single control-plane POST.
// Prefer this over Placements() when only a page of IDs is needed.
func (a *Agent) PlacementsByIDs(ids []string) map[string]Placement {
	out, err := a.fetchPlacementsByIDs(context.Background(), ids, placementReadAny)
	if err != nil {
		a.logger.Warn("cluster agent: placements-by-ids lookup failed", "err", err, "n", len(ids))
		// nil is the explicit not-authoritative result. Never turn one failed
		// batch into N point reads at fleet scale.
		return nil
	}
	return out
}

func (a *Agent) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]Placement, error) {
	return a.fetchPlacementsByIDs(ctx, ids, placementReadLeader)
}

// StrictPlacementsByIDs asks the leader for a strict read (see
// strict_placement_read.go) and refuses an answer that is not one.
func (a *Agent) StrictPlacementsByIDs(ctx context.Context, ids []string) (map[string]Placement, error) {
	return a.fetchPlacementsByIDs(ctx, ids, placementReadStrict)
}

// placementRead is the copy a by-ids read asks for.
type placementRead int

const (
	placementReadAny    placementRead = iota // any server's copy
	placementReadLeader                      // the leader's copy
	placementReadStrict                      // the leader's copy, after the read's own barrier
	// The leader's copy, for a restore release pass: counted in the
	// leader's walk slots (restore_holds.go).
	placementReadRestoreRelease
)

func (a *Agent) fetchPlacementsByIDs(ctx context.Context, ids []string, read placementRead) (map[string]Placement, error) {
	cleaned := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		cleaned = append(cleaned, id)
	}
	if len(cleaned) == 0 {
		return map[string]Placement{}, nil
	}
	path := PublicInternalPlacementsByIDsPath
	switch read {
	case placementReadLeader:
		path += "?" + LeaderReadQuery
	case placementReadRestoreRelease:
		path += "?" + LeaderReadQuery + "&" + RestoreReleaseQuery
	case placementReadStrict:
		path = strictPlacementsByIDsPath
	}
	// The handler rejects a body with more than MaxPlacementPageLimit ids, and
	// a rejected batch is indistinguishable from "control plane unavailable"
	// to every caller — which turns one oversized request into a skipped pass
	// over ALL of a node's ids, not just the surplus. Callers page their own
	// work, but chunk here too so no future caller can re-open that hole.
	merged := make(map[string]Placement, len(cleaned))
	epoch := a.placementMarksEpoch()
	for chunk := range slices.Chunk(cleaned, MaxPlacementPageLimit) {
		out, err := a.fetchPlacementsChunk(ctx, path, chunk, read)
		if err != nil {
			return nil, err
		}
		maps.Copy(merged, out)
	}
	a.observePlacementVersions(placementsMapValues(merged), epoch)
	return merged, nil
}

// fetchPlacementsChunk is one by-ids call. A strict read's answer must say
// the leader ran the read's barrier.
func (a *Agent) fetchPlacementsChunk(ctx context.Context, path string, ids []string, read placementRead) (map[string]Placement, error) {
	reqCtx, cancel := context.WithTimeout(ctx, controlPlanePlacementRequestTimeout)
	defer cancel()
	if read != placementReadStrict {
		var out map[string]Placement
		err := a.doControlPlaneJSON(reqCtx, http.MethodPost, path, path, placementsByIDsRequest{IDs: ids}, &out)
		return out, err
	}
	var out StrictPlacementsResponse
	if err := a.doControlPlaneJSON(reqCtx, http.MethodPost, path, path, placementsByIDsRequest{IDs: ids}, &out); err != nil {
		return nil, err
	}
	return strictPlacements(out)
}

type placementsByIDsRequest struct {
	IDs []string `json:"ids"`
}

func placementsMapValues(m map[string]Placement) []Placement {
	if len(m) == 0 {
		return nil
	}
	out := make([]Placement, 0, len(m))
	for _, p := range m {
		out = append(out, p)
	}
	return out
}

func (a *Agent) PlacementVersion() uint64 {
	return a.placementVersion.Load()
}

// SubscribePlacement wakes the ingress reconciler on placement changes. Only
// the delta feed can provide that on an Agent; without it (flag off), this is
// nil and the reconciler runs on its timer, as before.
func (a *Agent) SubscribePlacement(ctx context.Context) <-chan struct{} {
	if a == nil || a.feed == nil {
		return nil
	}
	return a.feed.subscribe(ctx)
}

func (a *Agent) Leader() string {
	ctx, cancel := context.WithTimeout(context.Background(), controlPlaneRequestTimeout)
	defer cancel()
	var resp map[string]string
	if err := a.doControlPlaneJSON(ctx, http.MethodGet, PublicInternalClusterLeaderPath, PublicInternalClusterLeaderPath, nil, &resp); err != nil {
		return ""
	}
	return resp["leader"]
}

func (a *Agent) Close() error {
	var firstErr error
	dropAgentGateSource(a)
	if a.certRenewStop != nil {
		a.certRenewStop()
	}
	if a.caPinsStop != nil {
		a.caPinsStop()
	}
	if a.tlsReloadStop != nil {
		a.tlsReloadStop()
	}
	if a.denyMirrorStop != nil {
		a.denyMirrorStop()
	}
	if a.upgradePruneStop != nil {
		a.upgradePruneStop()
	}
	if a.cellGenStop != nil {
		a.cellGenStop()
	}
	if a.followersStop != nil {
		a.followersStop()
	}
	a.stopOwnerWatcher()
	a.stopPlacementFeed()
	a.link.close()
	if a.gossip != nil {
		if err := a.gossip.Close(); err != nil {
			firstErr = fmt.Errorf("cluster agent: gossip close: %w", err)
		}
	}
	if a.internalServer != nil {
		if err := a.internalServer.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("cluster agent: internal server close: %w", err)
		}
	}
	return firstErr
}

func (a *Agent) lookupPlacement(ctx context.Context, sandboxID string) (PlacementLookupResponse, bool, error) {
	return a.readPlacement(ctx, placementPath(sandboxID, false))
}

// readPlacement is one placement read on path (placementPath); found is false
// on a 404.
func (a *Agent) readPlacement(ctx context.Context, path string) (PlacementLookupResponse, bool, error) {
	reqCtx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	var lookup PlacementLookupResponse
	epoch := a.placementMarksEpoch()
	err := a.doControlPlaneJSON(reqCtx, http.MethodGet, path, path, nil, &lookup)
	if err != nil {
		if isStatus(err, http.StatusNotFound) {
			return PlacementLookupResponse{}, false, nil
		}
		return PlacementLookupResponse{}, false, err
	}
	a.observePlacementVersion(lookup.Placement.Version, epoch)
	return lookup, true, nil
}

func (a *Agent) observePlacementVersions(placements []Placement, epoch uint64) {
	a.observePlacementVersion(maxPlacementVersion(placements), epoch)
}

// observePlacementVersion raises placementVersion to version unless a cell
// generation reset came since the read began at epoch
// (placementMarksEpoch): that read was of the history the reset left, and
// raising the mark to it would show the route lag as the old high (review
// P3-1 on #2094). The usual call raises nothing and takes no lock.
func (a *Agent) observePlacementVersion(version, epoch uint64) {
	if version <= a.placementVersion.Load() {
		return
	}
	a.marksMu.Lock()
	defer a.marksMu.Unlock()
	if epoch == a.marksEpoch.Load() {
		raiseVersion(&a.placementVersion, version)
	}
}

func maxPlacementVersion(placements []Placement) uint64 {
	var top uint64
	for _, p := range placements {
		top = max(top, p.Version)
	}
	return top
}

// raiseVersion moves v up to version, never down.
func raiseVersion(v *atomic.Uint64, version uint64) {
	if version == 0 {
		return
	}
	for {
		cur := v.Load()
		if version <= cur {
			return
		}
		if v.CompareAndSwap(cur, version) {
			return
		}
	}
}

func (a *Agent) applyCommand(ctx context.Context, cmd command) error {
	if err := validateCommandRecoverySize(cmd); err != nil {
		return err
	}
	if err := validateCommandLifecycle(cmd); err != nil {
		return err
	}
	cmd = markQuotaAdmit(ctx, cmd)
	payload, err := encodeCommand(cmd)
	if err != nil {
		return fmt.Errorf("cluster: encode command: %w", err)
	}
	return a.applyEncodedToControlPlane(ctx, payload)
}

func (a *Agent) applyEncodedToControlPlane(ctx context.Context, payload []byte) error {
	return a.doControlPlaneBytes(ctx, http.MethodPost, PublicInternalApplyPath, InternalAPIPath, payload, nil)
}

func (a *Agent) doControlPlaneJSON(ctx context.Context, method, publicPath, internalPath string, in any, out any) error {
	var body []byte
	if in != nil {
		var err error
		body, err = json.Marshal(in)
		if err != nil {
			return err
		}
	}
	return a.doControlPlaneBytes(ctx, method, publicPath, internalPath, body, out)
}

func (a *Agent) doControlPlaneBytes(ctx context.Context, method, publicPath, internalPath string, body []byte, out any) error {
	err := a.doControlPlaneBytesOnce(ctx, method, publicPath, internalPath, body, out)
	var mm *cellGenerationMismatchError
	if a.cellGen == nil || !errors.As(err, &mm) {
		return err
	}
	// A server answered a stamped 503 with another cell generation id: no
	// handler ran there (design note 2.2 rule 5), so the call may go again.
	// Ask the leader once. After an adopt (only a first id between) or a
	// mismatch already resolved, the call goes again, once; after a reset
	// the node's copies must reload first, so the caller retries later.
	kind, perr := a.cellGen.resolve(ctx, mm.got, a.askCellGenerationProbe)
	if perr != nil || kind == verdictReset {
		return ErrCellGenerationUnconfirmed
	}
	err = a.doControlPlaneBytesOnce(ctx, method, publicPath, internalPath, body, out)
	if errors.As(err, &mm) {
		return ErrCellGenerationUnconfirmed
	}
	return err
}

func (a *Agent) doControlPlaneBytesOnce(ctx context.Context, method, publicPath, internalPath string, body []byte, out any) error {
	members := a.controlPlaneMembers()
	if len(members) == 0 {
		a.logNoControlPlaneMembers(method, publicPath, internalPath)
		if a.link != nil {
			// A gateway drops a cell node from its view when its last
			// session to it ends, so an empty view is a cut link.
			return fmt.Errorf("%w: no cell node in view", ErrOrchestratorUnreachable)
		}
		return errors.New("cluster agent: no live server-role control-plane members")
	}
	leaderCall := isLeaderCall(internalPath)
	if leaderCall {
		members = a.leaderFirst(members)
	}
	var firstErr error
	// reached turns true for good once a try may have got to a cell node.
	// Only a remote-mode call that reached none is ErrOrchestratorUnreachable
	// ("nothing ran"); one that may have run keeps its own error, so the
	// answer never claims less than may have happened (see
	// ErrOrchestratorUnreachable for what makes a retried create safe).
	reached := false
	for _, m := range members {
		err := a.tryControlPlaneMember(ctx, m, method, publicPath, internalPath, body, out)
		// A gateway that holds no session to m refused before any byte
		// left it. The entry dialer now puts that gateway last for m, so
		// the same call goes to m through another gateway
		// (link_entry.go). Without this a worker stuck to a gateway that
		// lost its uplink would walk every node through that gateway.
		for try := 1; err != nil && gatewayRefusal(err) && try < linkEntryTries; try++ {
			err = a.tryControlPlaneMember(ctx, m, method, publicPath, internalPath, body, out)
		}
		if err == nil {
			a.contact.record(time.Now())
			if leaderCall {
				a.leaderHint.Store(m.NodeID)
			}
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
		var mm *cellGenerationMismatchError
		if errors.As(err, &mm) {
			// The id is the cell's, so every other server would answer the
			// same: the caller asks the probe now (doControlPlaneBytes).
			return err
		}
		if leaderCall && errors.Is(err, ErrNotLeader) {
			agentNotLeaderTotal.Add(1)
		}
		if !neverReachedPeer(err) {
			reached = true
		}
		if isStatus(err, http.StatusServiceUnavailable) || errors.Is(err, ErrNotLeader) || neverReachedPeer(err) {
			continue
		}
		return err
	}
	if firstErr != nil {
		if a.link != nil && !reached {
			return fmt.Errorf("%w: %w", ErrOrchestratorUnreachable, firstErr)
		}
		return firstErr
	}
	return ErrNotLeader
}

// neverReachedPeer reports an error from opening the connection: the call
// never left this node, so the next server can take it whatever it does,
// writes included. Gossip takes seconds to see a server in a lost zone go;
// until then it stays in the list, and before this one such server failed
// every call that tried it first (Phase 3 zone-loss drill). An error after
// the request went out stays final: the server may have applied it.
//
// A link refusal counts too, and so does a link stream closed before its
// status line came: the status line is the first thing read on a link
// stream, before the TLS handshake ends, so no request byte has gone
// (link_entry.go, linkStatusError).
func neverReachedPeer(err error) bool {
	var op *net.OpError
	var refused *LinkRefusedError
	var status *linkStatusError
	return (errors.As(err, &op) && op.Op == "dial") || errors.As(err, &refused) || errors.As(err, &status)
}

func (a *Agent) tryControlPlaneMember(ctx context.Context, m Member, method, publicPath, internalPath string, body []byte, out any) error {
	if a.internalClient == nil || strings.TrimSpace(m.InternalURL) == "" {
		return ErrPeerInternalURLRequired
	}
	return a.doHTTPRequest(ctx, a.ClientForPeer(m.NodeID), strings.TrimRight(m.InternalURL, "/")+internalPath, method, body, out)
}

func (a *Agent) logNoControlPlaneMembers(method, publicPath, internalPath string) {
	if a == nil || a.logger == nil {
		return
	}
	now := time.Now().Unix()
	last := a.lastNoControlPlaneLogUnix.Load()
	if last > 0 && now-last < 15 {
		return
	}
	if !a.lastNoControlPlaneLogUnix.CompareAndSwap(last, now) {
		return
	}
	total, alive, serverRole, self, dead, nonControlPlaneRole, missingEndpoint, candidates, visible := a.controlPlaneDiagnosticSnapshot()
	a.logger.Warn("cluster agent: no usable server-role control-plane members in gossip view",
		"method", method,
		"public_path", publicPath,
		"internal_path", internalPath,
		"total_members", total,
		"alive_members", alive,
		"server_role_members", serverRole,
		"self_members", self,
		"dead_members", dead,
		"non_control_plane_role_members", nonControlPlaneRole,
		"missing_endpoint_members", missingEndpoint,
		"usable_candidates", candidates,
		"visible_members", visible,
	)
}

func (a *Agent) controlPlaneDiagnosticSnapshot() (total, alive, serverRole, self, dead, nonControlPlaneRole, missingEndpoint, candidates int, visible []string) {
	if a == nil || a.gossip == nil {
		return
	}
	for _, m := range a.gossip.members() {
		total++
		if len(visible) < 16 {
			visible = append(visible, controlPlaneMemberDiagnostic(m, a.nodeID))
		}
		if m.Alive {
			alive++
		} else {
			dead++
		}
		if CanServeControlPlaneRole(m.Role) {
			serverRole++
		} else {
			nonControlPlaneRole++
		}
		if m.NodeID == a.nodeID {
			self++
		}
		if m.InternalURL == "" {
			missingEndpoint++
		}
		if m.NodeID != "" && m.NodeID != a.nodeID && m.Alive && CanServeControlPlaneRole(m.Role) && m.InternalURL != "" {
			candidates++
		}
	}
	return
}

func controlPlaneMemberDiagnostic(m Member, selfID string) string {
	flags := make([]string, 0, 5)
	if m.NodeID == selfID {
		flags = append(flags, "self")
	}
	if !m.Alive {
		flags = append(flags, "dead")
	}
	if !CanServeControlPlaneRole(m.Role) {
		flags = append(flags, "role-not-control-plane")
	}
	if m.InternalURL == "" {
		flags = append(flags, "missing-endpoint")
	}
	if len(flags) == 0 {
		flags = append(flags, "candidate")
	}
	return fmt.Sprintf("%s(role=%q,api=%t,internal=%t,raft=%t,%s)",
		m.NodeID,
		m.Role,
		m.APIURL != "",
		m.InternalURL != "",
		m.RaftAddr != "",
		strings.Join(flags, "|"),
	)
}

// peerAnswerRule is how a peer call judges the cell generation id its
// answer carries (cell_generation_node.go).
type peerAnswerRule int

const (
	// serverAnswers is the node rule: the call names the id this node
	// confirmed (Seen), and an answer from another history is never taken.
	// Every call to a server takes it: a server stamps each answer with the
	// id it read, so a restored cell is told from the one the node saw.
	serverAnswers peerAnswerRule = iota
	// gatewayAnswers is no rule, for the gateway calls alone
	// (doGatewayJSON). A gateway holds no Raft state and stamps no id: it
	// answers from its signer Secret, whose state has its own generation
	// and its own reset check, and its revoked list carries its own version
	// and the gateways' root's signature, which the reader checks. Under the
	// node rule a node that had confirmed an id refused every gateway
	// answer, so its sandboxes got no token signed and, if it had read no
	// revoked list before, it refused every API token for good.
	gatewayAnswers
)

func (a *Agent) doHTTPRequest(ctx context.Context, client *http.Client, endpoint, method string, body []byte, out any) error {
	return a.doPeerHTTP(ctx, client, endpoint, method, body, out, serverAnswers)
}

// doPeerHTTP is doHTTPRequest under rule. The caller picks the rule by
// the peer it called, never by what came back: an answer with no id is
// refused on every call to a server.
func (a *Agent) doPeerHTTP(ctx context.Context, client *http.Client, endpoint, method string, body []byte, out any, rule peerAnswerRule) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	SetPeerNodeIDHeader(req, a.nodeID)
	if a.patToken != "" {
		setPeerPAT(req, a.patToken)
	}
	nodeRule := a.cellGen != nil && rule == serverAnswers
	var sent string
	if nodeRule {
		sent = a.cellGen.current().ID
		req.Header.Set(HeaderCellGenerationSeen, cellGenerationSeenValue(sent))
	}
	resp, err := DoPeer(client, req)
	if err == nil && nodeRule {
		// The node rule (cell_generation_node.go) before anything reads
		// the answer, against the id this request carried.
		got := resp.Header.Get(HeaderCellGeneration)
		stale, gerr := a.cellGen.checkAnswer(resp.StatusCode, sent, got)
		if stale {
			a.cellGen.kickStale(a.askCellGenerationProbe)
		}
		if gerr != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			a.cellGen.kick(got, a.askCellGenerationProbe)
			return gerr
		}
	}
	if err != nil {
		// DoPeer named the failure without the server's URL: ErrClusterTLS
		// (logged here with the endpoint, so a create entering on a worker
		// or an ingress node gets the API's fixed 500, as on a server),
		// ErrPeerUnavailable (never reached the server: a retryable 503) or
		// ErrPeerReplyLost (the server may have run it: a 502 or a 504).
		// The transport error stays inside it, so the control-plane loops
		// read it as before: a dial that never left this node tries the
		// next server, and any other failure ends the loop.
		if errors.Is(err, ErrClusterTLS) {
			a.logControlPlaneTLSFailure(endpoint, err)
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		message := strings.TrimSpace(string(msg))
		// Refusals name their sentinel once after this hop too
		// (afterSentinel): the server's text already starts with it.
		if resp.StatusCode == http.StatusTooManyRequests && strings.Contains(message, ErrCreateBackpressure.Error()) {
			return fmt.Errorf("%w: %s", ErrCreateBackpressure, afterSentinel(message, ErrCreateBackpressure))
		}
		if resp.StatusCode == http.StatusServiceUnavailable && (strings.Contains(message, ErrNotLeader.Error()) || strings.Contains(message, "not leader")) {
			return ErrNotLeader
		}
		if resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(message, ErrCapacityExceeded.Error()) {
			return fmt.Errorf("%w: %s", ErrCapacityExceeded, afterSentinel(message, ErrCapacityExceeded))
		}
		if resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(message, ErrCreatesPaused.Error()) {
			// An admin's pause, for a create entering on a worker or a
			// gateway: the create path answers it, not a reserve failure.
			// The worker remembers it for a while (CreatesPausedHint).
			a.createsPaused.note(time.Now())
			return ErrCreatesPaused
		}
		if resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(message, ErrNoPlacementTarget.Error()) {
			return fmt.Errorf("%w: %s", ErrNoPlacementTarget, afterSentinel(message, ErrNoPlacementTarget))
		}
		if resp.StatusCode == http.StatusNotFound && strings.Contains(message, ErrUnknownMember.Error()) {
			return ErrUnknownMember
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrArtifactCatalogSuperseded.Error()) {
			// A publisher has to be able to tell "your token is stale" from
			// a transient apply failure: one re-seeds, the other retries
			// unchanged. See ApplyErrorStatus in apply_verdict.go.
			return fmt.Errorf("%w: %s", ErrArtifactCatalogSuperseded, message)
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrReservationConflict.Error()) {
			// Carry the reservation conflict across the control-plane hop (the
			// non-voter-ingress twin of the leader-forward hop in
			// forwardApplyStatus). The create path's idempotent-replay branch
			// keys off errors.Is(err, ErrReservationConflict) to route an
			// Idempotency-Key retry to the existing placement; without this a
			// retry from a non-voter ingress 503s on a multi-node cluster
			// (seen on cluster-hetero, where the ingress is not a raft voter).
			return fmt.Errorf("%w: %s", ErrReservationConflict, message)
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrNameConflict.Error()) {
			return fmt.Errorf("%w: %s", ErrNameConflict, message)
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrIncarnationConflict.Error()) {
			// The same hop for the incarnation fence (ApplyErrorStatus): an
			// Idempotency-Key retry's re-reserve that hits it is routed to
			// the reservation's owner, which keys off errors.Is.
			return fmt.Errorf("%w: %s", ErrIncarnationConflict, message)
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrSpecVersionConflict.Error()) {
			// The spec version check across the same hop: the writer keys
			// off errors.Is to read the spec again and redo its change.
			return fmt.Errorf("%w: %s", ErrSpecVersionConflict, message)
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrPlacementDeleted.Error()) {
			// The deleted-lifecycle fence across the same hop: a worker's
			// ownership replay keys off errors.Is to stop replaying the row.
			return fmt.Errorf("%w: %s", ErrPlacementDeleted, message)
		}
		if resp.StatusCode == http.StatusTooManyRequests && strings.Contains(message, ErrTeamQuotaExceeded.Error()) {
			// A team at its quota is a verdict, not backpressure: the create
			// path answers it as team_quota_exceeded.
			return fmt.Errorf("%w: %s", ErrTeamQuotaExceeded, afterSentinel(message, ErrTeamQuotaExceeded))
		}
		if resp.StatusCode == http.StatusTooManyRequests && strings.Contains(message, ErrCellSandboxLimit.Error()) {
			// The cell's sandbox cap, the same verdict over the same hop.
			return fmt.Errorf("%w: %s", ErrCellSandboxLimit, afterSentinel(message, ErrCellSandboxLimit))
		}
		if resp.StatusCode == http.StatusBadRequest && strings.Contains(message, ErrTrialRecreateUnavailable.Error()) {
			// A trial cell's refusal of a recreate create: the create path
			// answers it as failover_recreate_unavailable.
			return fmt.Errorf("%w: %s", ErrTrialRecreateUnavailable, afterSentinel(message, ErrTrialRecreateUnavailable))
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrPlacementUnsatisfiable.Error()) {
			// The leader refused a reservation outside the sandbox's
			// placement rule (admitReservationCommands): a 409 the create
			// path answers as placement_unsatisfiable, not a reserve failure.
			return fmt.Errorf("%w: %s", ErrPlacementUnsatisfiable, afterSentinel(message, ErrPlacementUnsatisfiable))
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrRestoredRowFrozen.Error()) {
			// A move of a row a restore froze (restored_frozen.go): the
			// API answers it 409, not as a fault to retry.
			return fmt.Errorf("%w: %s", ErrRestoredRowFrozen, message)
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrReservationRenewUnavailable.Error()) {
			// The leader held this worker's renew back: a server it sees
			// does not apply renews yet (gateFenceFields). The renew loop
			// keys off errors.Is to keep the create running as before
			// renews; as a plain failure it would retry, then stop the
			// create once the row could have expired.
			return fmt.Errorf("%w: %s", ErrReservationRenewUnavailable, message)
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrMemberStillAlive.Error()) {
			return ErrMemberStillAlive
		}
		if resp.StatusCode == http.StatusConflict && strings.Contains(message, ErrLastVoter.Error()) {
			return ErrLastVoter
		}
		return statusError{status: resp.StatusCode, message: message, deletedCert: resp.Header.Get(HeaderPeerDeletedCert) != ""}
	}
	if out == nil {
		io.Copy(io.Discard, resp.Body)
		return nil
	}
	return decodeControlPlaneJSON(resp.Body, out)
}

func decodeControlPlaneJSON(r io.Reader, out any) error {
	payload, err := io.ReadAll(io.LimitReader(r, maxControlPlaneJSONResponseBytes+1))
	if err != nil {
		return err
	}
	if len(payload) > maxControlPlaneJSONResponseBytes {
		return fmt.Errorf("%w: %d bytes", errControlPlaneResponseTooLarge, maxControlPlaneJSONResponseBytes)
	}
	return json.Unmarshal(payload, out)
}

// errControlPlaneResponseTooLarge is recognizable so a paged caller can ask
// for a smaller page instead of giving up. A control plane running the
// previous build pages by row count only, and row width is not bounded by the
// row count, so the client has to be able to shrink its own request.
var errControlPlaneResponseTooLarge = errors.New("cluster control-plane JSON response exceeds the size ceiling")

// controlPlaneMembers returns the server-role peers this agent may send a
// control-plane request to, in random order.
//
// It reads the maintained server index rather than snapshotting the fleet and
// filtering: every RPC went through the second shape, which allocates all
// 2,000 members (~1.16 MB) to choose among a handful of candidates.
func (a *Agent) controlPlaneMembers() []Member {
	if a == nil || a.gossip == nil {
		return nil
	}
	if a.link != nil {
		// Remote mode: no orchestrator node is in this cell's gossip.
		return a.link.servers()
	}
	index := a.gossip.currentMemberIndex()
	var candidates []Member
	if index != nil {
		candidates = index.controlPlaneSnapshot()
	} else {
		// No index yet (very early boot): fall back to the scan.
		for _, m := range a.gossip.members() {
			if m.NodeID == "" || !m.Alive || m.InternalURL == "" || !CanServeControlPlaneRole(m.Role) {
				continue
			}
			candidates = append(candidates, m)
		}
	}
	out := candidates[:0]
	for _, m := range candidates {
		if m.NodeID == a.nodeID {
			continue
		}
		out = append(out, m)
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func (a *Agent) cachedPlacements() []Placement {
	return a.cachedPlacementsForShards(PlacementShardFilter{})
}

func (a *Agent) cachedPlacementsForShards(filter PlacementShardFilter) []Placement {
	cached, _ := a.cachedPlacementsForShardsAt(filter)
	return cached
}

// cachedPlacementsForShardsAt is cachedPlacementsForShards with the marks
// epoch at which the walk that wrote the returned entry began.
func (a *Agent) cachedPlacementsForShardsAt(filter PlacementShardFilter) ([]Placement, uint64) {
	filter = filter.Normalize()
	a.cacheMu.RLock()
	defer a.cacheMu.RUnlock()
	if !filter.allShards() {
		key := placementShardFilterCacheKey(filter)
		if cached, ok := a.shardCache[key]; ok {
			return clonePlacements(cached), a.shardCacheEpoch[key]
		}
	}
	return clonePlacements(a.placementCache), a.placementCacheEpoch
}

func placementShardFilterCacheKey(filter PlacementShardFilter) string {
	filter = filter.Normalize()
	var b strings.Builder
	b.WriteString(strconv.Itoa(filter.ShardCount))
	b.WriteByte(':')
	for i, shard := range filter.Shards {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(shard))
	}
	return b.String()
}

type statusError struct {
	status  int
	message string
	// deletedCert is HeaderPeerDeletedCert on the answer: the server's
	// deny record covers this process's own cert (self_deleted.go).
	deletedCert bool
}

func (e statusError) Error() string {
	if e.message == "" {
		return fmt.Sprintf("cluster control-plane request failed with status %d", e.status)
	}
	return fmt.Sprintf("cluster control-plane request failed with status %d: %s", e.status, e.message)
}

// Is lets errors.Is match ErrPeerProposalRefused against the leader's 403
// for a proposal this node's role may not make, ErrAbandonedDeleteNotTaken
// against its 403 for an abandoned delete the state said no to, and ErrMembershipPending
// against the two refusals the internal server's peer check issues for a
// node it does not currently see: 403 "cluster peer not in membership" and
// the pre-gossip 503. Matching on the server's own wording keeps every
// other 403 (a bad PAT, a revoked certificate's handshake never gets this
// far) out of the retryable class.
func (e statusError) Is(target error) bool {
	if target == ErrPeerProposalRefused || target == ErrAbandonedDeleteNotTaken {
		// The leader's role check, or its answer to a gateway's abandoned
		// delete (peer_proposals.go), relayed by a server.
		return e.status == http.StatusForbidden && strings.Contains(e.message, target.Error())
	}
	if target != ErrMembershipPending {
		return false
	}
	switch e.status {
	case http.StatusForbidden:
		return strings.Contains(e.message, PeerNotInMembershipMessage)
	case http.StatusServiceUnavailable:
		return strings.Contains(e.message, "peer membership not yet available")
	}
	return false
}

// ForwardedStatus returns the 4xx a server answered a forwarded call with
// when that refusal is about the request itself, so the caller gets the
// server's status and not a 500; 0 otherwise. Any error in err's chain
// with a ForwardedStatus method answers it (statusError does).
func ForwardedStatus(err error) int {
	var f interface{ ForwardedStatus() int }
	if errors.As(err, &f) {
		return f.ForwardedStatus()
	}
	return 0
}

// ForwardedStatus is e's status when it refuses the request itself (400,
// 404, 409, 412, 422, 429). A refusal between nodes is left out: a 401 or
// 403 on the peer's own credentials, or "peer not in membership"
// (ErrMembershipPending), is not the caller's to fix.
func (e statusError) ForwardedStatus() int {
	if e.Is(ErrMembershipPending) {
		return 0
	}
	switch e.status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusConflict, http.StatusPreconditionFailed,
		http.StatusUnprocessableEntity, http.StatusTooManyRequests:
		return e.status
	}
	return 0
}

func isStatus(err error, status int) bool {
	var se statusError
	return errors.As(err, &se) && se.status == status
}

func clonePlacements(in []Placement) []Placement {
	if len(in) == 0 {
		return nil
	}
	out := make([]Placement, len(in))
	for i := range in {
		out[i] = clonePlacement(in[i])
	}
	return out
}
