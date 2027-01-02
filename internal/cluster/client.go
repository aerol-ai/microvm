package cluster

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/google/uuid"
	"github.com/hashicorp/raft"
)

// Cluster is the multi-node Client implementation. Construct with New.
type Cluster struct {
	cfg           config.Config
	logger        *slog.Logger
	nodeID        string
	apiURL        string
	dataPlaneHost string

	fsm    *placementFSM
	raft   *raftNode
	gossip *gossipNode

	// backupMu lets one online backup run at a time, from BeginBackup to
	// its End: the Raft copy and all the caller adds to it.
	backupMu sync.Mutex
	// backupAfterSnapshotHook runs between an online backup's snapshot and
	// its copy of the recovery files, so a test can land snapshots and a
	// delete in that gap (backup_raft.go). Always nil in production.
	backupAfterSnapshotHook func()
	// backupSummaryMaxForTest lowers maxOnlineSummaryStateBytes in tests.
	// Always 0 in production.
	backupSummaryMaxForTest int64

	// reserveSlots bounds the reservations this leader applies at once
	// (cfg.ClusterReserveApplyLimit, F28); made on first use.
	reserveSlotsOnce sync.Once
	reserveSlots     chan struct{}
	// tokenPageReads counts the token page reads this server serves now
	// (BeginAPITokenPageRead).
	tokenPageReads atomic.Int64

	// gone is the leader's "machine is gone" state (C19, node_gone.go).
	gone goneTracker
	// edge is the leader's last edge state report (edge_state.go).
	edge edgeStateBox
	// nextLogin is the leader's new acme-dns login for the data plane,
	// in memory only (next_login.go).
	nextLogin nextLoginBox
	// nextLoginClock is next_login.go's clock when set (tests).
	nextLoginClock func() time.Time
	// edgeRules are what a gateway's report is checked against
	// (edge_state_link.go): the SB_CLUSTER_EDGE_* settings, set by New.
	edgeRules edgedns.Rules
	// edgeLog spaces out the refusals and flips of gateways' reports.
	edgeLog loglimit.Limiter
	// moves is the decommission's worker-side hook and notice memory (C9,
	// decommission.go).
	moves moveHandlerHolder

	// authoritativePlacementsHook stands in for AuthoritativePlacementsByIDs
	// in tests that need a lagging local replica next to a live leader.
	// Always nil in production.
	authoritativePlacementsHook func(context.Context, []string) (map[string]Placement, error)
	// leaderContactHook stands in for raft's state and last-leader-contact
	// time in tests (stale_read.go). Always nil in production.
	leaderContactHook func() (raft.RaftState, time.Time)
	// raftMemberHook stands in for the raft configuration lookup in
	// readiness tests (readiness.go). Always nil in production.
	raftMemberHook func() bool
	// reservationSweepBeforeReadHook runs between the reservation sweep's
	// list of expired rows and its read of one, so a test can land a renew
	// in that gap (reconcileReservations). Always nil in production.
	reservationSweepBeforeReadHook func(sandboxID string)
	// reservationSweepNowHook stands in for the clock the reservation sweep
	// reads its now from, so a test can put a row's expiry exactly on that
	// second (reconcileReservations, #2435). Always nil in production.
	reservationSweepNowHook func() int64
	// reservationSweepReadHook runs between the reservation sweep's read of
	// an expired row and its cancel, so a test can land a renew in that
	// gap (reconcileReservations). Always nil in production.
	reservationSweepReadHook func(sandboxID string)

	// patToken is the bearer this node's own peer calls carry:
	// cfg.ClusterPeerPAT(), the operator PAT when the node holds it. A node
	// joined without it sends none and peers know it by its cert alone
	// (peer_cert_auth.go). The TLS handshake proves membership either way;
	// a node with the PAT keeps sending it so older peers still accept it.
	// A selected mTLS request never downgrades to the public endpoint after
	// a TLS error. The join service also hands it to the servers it joins.
	patToken string
	// internalURL is this node's cluster-internal mTLS advertise URL.
	internalURL string
	// tls holds the loaded cluster CA + node keypair used by both the raft
	// transport (via raftSetupConfig.TLS) and the internal HTTPS listener.
	// Configuration validation requires TLS in cluster mode.
	tls *ClusterTLS
	// selfCertRole replaces tls.SelfRole in tests; nil in production.
	selfCertRole func() string
	// subCATrustHook replaces what a sub-CA renewal is checked against
	// (subca_renewal.go) in tests; nil in production.
	subCATrustHook func() subCATrust
	// subCABeforeSignHook runs just before SignSubCARenewal proposes its
	// step, so a test can put a second post in between; nil in production.
	subCABeforeSignHook func()
	// peerCertRoleHook replaces the handshake that reads a Raft server's
	// certificate role in tests; nil in production.
	peerCertRoleHook func(Member) (string, error)
	// serverCertCheck holds the last reading of the servers' certificate
	// roles (serverCertsNameRole).
	serverCertCheck struct {
		mu  sync.Mutex
		at  time.Time
		ok  bool
		why string
	}
	// internalServer is the mTLS HTTPS listener that accepts leader-forwarded
	// raft applies from peers. nil when tls is nil. Owned by Close.
	internalServer *internalServer
	// internalClient is an HTTPS client preconfigured with the cluster CA +
	// our node cert. Used to dial peers' InternalURL when both sides have
	// TLS material. nil when tls is nil.
	internalClient   *http.Client
	internalClientMu sync.RWMutex
	// mtlsProxies caches reverse proxies by peer identity and InternalURL.
	mtlsProxies *proxyCache
	// link is the BYOC link's orchestrator end (link_wire.go); nil unless
	// SB_CLUSTER_LINK_LISTEN is set.
	link *orchestratorLink
	// cutoffLink is the leader's cut-off share driver
	// (cutoff_link_leader.go); nil without the link.
	cutoffLink *cutoffLinkLeader
	// peerClients caches per-node mTLS HTTP clients (VerifyPeerCertificate
	// bound to node:<id>). Invalidated on gossip leave.
	peerClients peerClientCache

	commitTimeout time.Duration

	// voterReconcileStop cancels the auto-voter reconcile goroutine on Close.
	voterReconcileStop context.CancelFunc

	// cellGen is the generation loop and this server's pending marker
	// (cell_generation.go).
	cellGen cellGenerationLoop
	// cellNode is the id this server's database holds, kept by the
	// self-confirm, and cellGenSelfStop stops that loop.
	cellNode        *nodeCellGeneration
	cellGenSelfStop context.CancelFunc

	// deadOwners tracks per-node "first observed dead" timestamps for the
	// dead-owner reconciler. Lives on the cluster (not in dead_owner.go) so
	// Close can stop its loop. See dead_owner.go for the reconciler logic.
	deadOwners        *deadOwnerTracker
	deadOwnerLoopStop context.CancelFunc
	// brake is the leader's mass-death brake (brake.go); nil holds nothing.
	brake *massDeathBrake
	// orphanRetryLoopStop ends startOrphanRetryLoop.
	orphanRetryLoopStop context.CancelFunc
	// orphanRetry is the leader's place in the orphaned-recovery backlog
	// (orphan_recovery.go).
	orphanRetry orphanRetryCursor
	// frozenSkips spaces out the log of rows the leader's passes leave in
	// place after a restore (restored_frozen.go).
	frozenSkips frozenSkipLog
	// orphanRetryBeforeApply, when set (tests only), runs just before a
	// retry's move is applied: the window another write can race it in.
	orphanRetryBeforeApply func(sandboxID string)

	// reservationGCStop cancels the leader-only sweep that cancels expired
	// opReserve rows. Followers run no loop because every CancelReservation
	// has to land via raft anyway. See dead_owner.go for the loop body.
	reservationGCStop context.CancelFunc
	// selfDelete latches once this server's own FSM says the cell deleted
	// this lifetime of its node; selfDeleteStop ends the check's loop
	// (self_deleted.go).
	selfDelete     selfDeleteLatch
	selfDeleteStop context.CancelFunc
	// obligations batches owner storage-obligation reports on the leader;
	// obligationBatcherStop ends its loop (storage_obligations.go).
	obligations           obligationBatcher
	obligationBatcherStop context.CancelFunc
	// restoredFrozenGaugeStop ends the frozen-row count (restore_hold_reports.go).
	restoredFrozenGaugeStop context.CancelFunc
	// restoredFrozenSeen is when this server first counted frozen rows
	// under the current cell id, for the age gauge.
	restoredFrozenSeen restoredFrozenSeen
	// restoreHolds is the holder side of the admin's keep and delete
	// (unplaced_decide.go), for the rows this server holds itself.
	restoreHolds atomic.Pointer[RestoreHoldHandler]
	// unplacedBusy is the sandboxes a keep or delete is deciding on this
	// leader now. A keep and a delete of one sandbox at once could
	// otherwise both act: the cell placing a copy its holder destroys.
	unplacedBusy sync.Map
	// capacityLeases holds authenticated worker capacity heartbeats used by
	// SelectPlacement. Gossip carries identity only; placement requires a
	// fresh lease before a worker can receive new sandboxes.
	capacityLeases    *capacityLeaseCache
	capacityLeaseStop context.CancelFunc
	// raftMembershipMu serializes every leader-side raft membership mutation
	// with the replica-budget count that gates it. NotifyJoin starts a
	// goroutine per join, so an unsynchronized check-then-add lets N
	// concurrent joins all observe a configuration below the budget and all
	// be admitted. Nothing repairs that afterwards: an already-configured
	// server skips the admission check on every later reconcile.
	raftMembershipMu sync.Mutex
	// reservationAdmissionMu serializes leader-side admission checks (the
	// capacity and pending-create cap of opReserve/opReserveBatch, and team
	// quotas) and guards the admission ledger. Capacity leases are outside
	// the Raft FSM, so two routers checking the same pending snapshot at once
	// could both fill a worker's last slot. It is held for the check only,
	// never across the Raft commit: what is admitted but not yet applied is
	// counted from the ledger instead (admission_ledger.go).
	reservationAdmissionMu sync.Mutex
	// admission is the leader's ledger of in-flight admissions for its
	// current term, guarded by reservationAdmissionMu.
	admission admissionLedger
	// admissionEnqueue is held for reading from a passed admission check
	// until raft has taken the entry, and for writing by a term change before
	// its barrier, so every entry admitted in an earlier term is in the log
	// ahead of that barrier (admission_ledger.go).
	admissionEnqueue sync.RWMutex
	// workerAdmitMu is held from a worker admit's check against the worker
	// cap until the admit commits (cell_limits.go). Only with the cap set;
	// joins are rare, so the commit under it costs little.
	workerAdmitMu sync.Mutex
	// cellFileCaps are the caps read from SB_CLUSTER_LIMITS_FILE, nil while
	// the settings' are in force (cell_limits_file.go).
	cellFileCaps atomic.Pointer[fileCaps]
	// cellLimitsFileStop ends the file's poll.
	cellLimitsFileStop context.CancelFunc
	// leaderTermHook and admissionBarrierHook stand in for raft's state, term
	// and barrier in admission tests. Always nil in production.
	leaderTermHook       func() (bool, uint64)
	admissionBarrierHook func() error
	// applyWaitBoundsHook shortens awaitApply's leader-loss grace and poll
	// interval in tests. Always nil in production.
	applyWaitBoundsHook func() (grace, interval time.Duration)
	// barrierMu guards barrierNext and barrierRunning. ONE goroutine runs
	// the fsm barriers, one at a time: a raft barrier cannot be cancelled,
	// so a goroutine waiting on one outlives an abandoned read, and one
	// runner keeps that at one goroutine rather than one per caller. The
	// callers that arrive while a barrier runs share the next one
	// (barrierNext). See awaitAuthoritativeFSM.
	barrierMu      sync.Mutex
	barrierRunning bool
	barrierNext    *barrierRound
	// barrierHook stands in for verifyLeaderAndBarrier in tests. Always nil
	// in production.
	barrierHook func(timeout time.Duration) error
	// transferRaftHook and transferGraceHook stand in for raft and
	// leaderTransferGrace in leadership transfer tests (TransferLeadership).
	// Always nil and 0 in production.
	transferRaftHook  transferRaft
	transferGraceHook time.Duration
	// leaderReadTerm is the leader term whose barrier has returned, so this
	// server's copy may answer leader reads in it (LeaderReadReady).
	leaderReadTerm atomic.Uint64

	// recreator is the service-layer hook the owner watcher uses to bring up
	// a sandbox the FSM says we own but the local store doesn't have. Set via
	// AttachRecreator after construction (avoids a cluster→service import
	// cycle). nil disables the watcher's effect — the loop still runs.
	recreator        SandboxRecreator
	recreatorMu      sync.Mutex
	ownerWatcherStop context.CancelFunc
	// replicaBudgetLogUnix throttles the raft replica-admission refusal log;
	// reconcileVoters re-offers every gossip member every 5s.
	replicaBudgetLogUnix atomic.Int64
	// recreateFailures counts consecutive recreate failures per sandbox so
	// the watcher can escalate to "ask for reassignment" instead of looping
	// forever on a permanent local failure (image gone, runtime missing,
	// disk full). Initialized in startOwnerWatcher.
	recreateFailures *recreateFailureTracker

	// catchingUp is true from New until this process's FSM has applied the
	// leader's read index (catch_up.go). While it is set, a placement missing
	// from the FSM is not evidence of absence. Zero value = caught up.
	catchingUp  atomic.Bool
	catchUpStop context.CancelFunc
	// readIndexHook stands in for the leader read-index round trip in tests.
	// Always nil in production.
	readIndexHook func(context.Context) (uint64, error)
	// catchUpLogEvery overrides catchUpStillWaitingLogEvery in tests.
	catchUpLogEvery time.Duration
	// evictDeadOwnerStepHook runs just before each write evictDeadOwner
	// makes, so tests can move a placement or revive the node between the
	// read and the write. Always nil in production.
	evictDeadOwnerStepHook func(step evictDeadOwnerStep, sandboxID string)
	// evacuateViewHook runs right after a decommission pass reads its view
	// of the fleet, before its first pick (pickMoves), so tests can change
	// a heartbeat between the two. Set only before a pass starts; always
	// nil in production.
	evacuateViewHook func()
	// evacuateViewReadHook runs between newEvacuateView's reads: after the
	// unreported load is copied, before the members are read. Always nil in
	// production.
	evacuateViewReadHook func()
	// denyHits counts and logs refusals of deleted nodes (gossip_deny.go).
	denyHits *denyHitRecorder
	// lastLeaderTLSLogUnix is when this node last logged a leader forward
	// that failed in TLS (peer_tls_error.go): those lines are spaced out.
	lastLeaderTLSLogUnix atomic.Int64
	// secretFanoutLog spaces out the lines that name the backup node a
	// secret push failed on (logSecretFanoutFailure).
	secretFanoutLog loglimit.Limiter
	// lastPendingCapLogUnix is when this leader last logged a pending-cap
	// refusal (reservation_refusal.go): a create storm refuses many in a
	// row, so those lines are spaced out; the counter still counts each.
	lastPendingCapLogUnix atomic.Int64
	// runcDefaults remembers, briefly, that no worker gives runc by default
	// (placement.go runcDefaultMemo), so a create that names no runtime
	// under a runc floor does not pay a full scan to find none each time.
	runcDefaults runcDefaultMemo

	// Join service (join.go): the CA signer from the CA store, the join
	// listener and the port it advertises, the dial-back dialer (tests swap
	// it; nil is net.Dialer) and the cert renewal loop.
	ca                caSigner
	joinServer        *joinServer
	joinAdvertisePort int
	joinDial          dialFunc
	certRenewStop     context.CancelFunc
	// caKeyMu orders publishCAKeyHeld's reads of ca with the "ck" it
	// gossips (ca_key_held.go).
	caKeyMu sync.Mutex
	// caKeyReady latches once this server holds the CA key; caKeyFetchMu
	// lets one fetch or install of it run at a time; caKeyFetchStop ends
	// the background fetch, nil when none runs (ca_key_fetch.go).
	caKeyReady     atomic.Bool
	caKeyFetchMu   sync.Mutex
	caKeyFetchStop context.CancelFunc
	// caKeyFetchAfter paces the fetch: time.After, or a test's clock
	// (withCAKeyFetchAfter).
	caKeyFetchAfter func(time.Duration) <-chan time.Time
	// caPinsStop ends the role-pins file poll (ca_pins.go), nil without it.
	caPinsStop context.CancelFunc
	// tlsReloadStop ends the TLS files' poll (tls_reload.go), nil without
	// files.
	tlsReloadStop context.CancelFunc

	// Rollouts (rollout*.go, upgrade_*.go): the node side of an upgrade
	// step, the release-file server, the leader's driver and its loop.
	upgrade     *upgradeNode
	files       *upgradeFileServer
	driver      *rolloutDriver
	rolloutStop context.CancelFunc
	rolloutWake chan struct{}
	// activeHold is the last reason the leader logged for not moving the
	// active cluster version (active_version.go).
	activeHold activeVersionHold
}

// New constructs the server-role Cluster for cfg.EnableCluster=true. Caller
// takes ownership of Close. For worker/ingress-only roles call NewAgent; for
// cfg.EnableCluster=false call NewNoop.
func New(cfg config.Config, logger *slog.Logger, admitter *capacity.Admitter, opts ...Option) (*Cluster, error) {
	if !cfg.EnableCluster {
		return nil, errors.New("cluster.New: cfg.EnableCluster is false; use NewNoop")
	}
	if !cfg.IsServer() {
		return nil, fmt.Errorf("cluster.New: SB_NODE_ROLE=%q is not a server role; use NewAgent for worker/ingress nodes", cfg.NodeRole)
	}

	nodeID := cfg.NodeID
	if nodeID == "" {
		// Stable-per-boot ID. Persisting nodeID across restarts is a Phase 2
		// concern — for Phase 1 we require operators to set SB_NODE_ID to a
		// stable value (the validator nudges them). A random ID still works
		// but will accumulate ghost members in raft config until pruned.
		nodeID = "node-" + uuid.NewString()[:8]
	}

	if cfg.SelfAPIAdvertiseURL == "" {
		return nil, errors.New("cluster.New: SelfAPIAdvertiseURL required in cluster mode")
	}

	fsm, err := newPlacementFSMWithFileRecovery(cfg.RaftDataDir)
	if err != nil {
		return nil, fmt.Errorf("cluster.New: recovery store: %w", err)
	}
	// Installed before raft starts so every entry this server applies is
	// recorded. The capacity lease cache built below shares it and clears
	// what each heartbeat covers (capacity_unreported.go).
	unreported := newUnreportedLoad()
	fsm.unreported.Store(unreported)
	// Only this FSM, the one Raft applies to, publishes the owed-no-job
	// and orphaned-copies gauges (storage_obligations.go,
	// storage_cover_index.go). Set before Raft starts, so every apply and
	// restore sees them.
	fsm.owedNoJobGauge = storageOwedNoJob
	fsm.orphanedCopiesGauge = storageOrphanedCopies

	// Load cluster TLS material first — both raft transport and the internal
	// HTTPS listener need it. Cluster configuration rejects an empty TLS dir.
	clusterTLS, err := loadClusterTLS(cfg.ClusterTLSDir)
	if err != nil {
		return nil, fmt.Errorf("cluster.New: load tls: %w", err)
	}
	if clusterTLS != nil && clusterTLS.NodeID() != nodeID {
		return nil, fmt.Errorf("cluster.New: node certificate identity %q does not match node id %q", clusterTLS.NodeID(), nodeID)
	}
	// Role pins before any listener or dial: every TLS config built from
	// here on checks them (ca_pins.go).
	if err := clusterTLS.usePins(cfg.ClusterCAPinsFile, logger); err != nil {
		return nil, fmt.Errorf("cluster.New: %w", err)
	}

	rn, err := setupRaft(raftSetupConfig{
		NodeID:            nodeID,
		BindAddr:          cfg.RaftBindAddr,
		AdvertiseAddr:     cfg.RaftAdvertiseAddr,
		DataDir:           cfg.RaftDataDir,
		WALDir:            cfg.RaftWALDir,
		BootstrapCluster:  cfg.ClusterBootstrap,
		TLS:               clusterTLS,
		RequireServerRole: cfg.ClusterRaftRequireRole,
	}, fsm, logger)
	if err != nil {
		return nil, fmt.Errorf("cluster.New: raft: %w", err)
	}

	commitTimeout := cfg.ClusterRaftCommitTimeout
	if commitTimeout <= 0 {
		commitTimeout = 5 * time.Second
	}

	c := &Cluster{
		cfg:           cfg,
		logger:        logger,
		nodeID:        nodeID,
		apiURL:        cfg.SelfAPIAdvertiseURL,
		dataPlaneHost: cfg.DataPlaneAdvertiseHost,
		fsm:           fsm,
		raft:          rn,
		patToken:      cfg.ClusterPeerPAT(),
		commitTimeout: commitTimeout,
		deadOwners:    newDeadOwnerTracker(),
		brake:         newMassDeathBrake(cfg),
		tls:           clusterTLS,
		denyHits:      &denyHitRecorder{logger: logger},
	}
	// Not caught up from the first instant anything can read the FSM; the
	// loop that clears it starts at the end of New (startCatchUpWatch).
	c.catchingUp.Store(true)
	// The cell limits file, read once before any listener: the first
	// admission already has its caps (cell_limits_file.go).
	limitsFile := c.readCellLimitsFileFirst()
	// The marker setupRaft may have written, before any listener or
	// gossip: from the first request this server refuses agents and joins
	// until the put-back history has its new id.
	if err := c.loadCellGenerationMarker(); err != nil {
		_ = rn.Close()
		return nil, fmt.Errorf("cluster.New: %w", err)
	}
	c.caKeyFetchAfter = buildOptions(opts).caKeyFetchAfter
	if c.cellNode, err = loadNodeCellGeneration(context.Background(), buildOptions(opts).genStore); err != nil {
		_ = rn.Close()
		return nil, fmt.Errorf("cluster.New: %w", err)
	}
	fsm.recoveryResolver = c.fetchRecoveryBlob

	// Build the cluster-internal HTTPS client + listener when TLS is loaded.
	// Both ride on the same CA + node keypair as raft, so a peer's cert can
	// fail handshake in exactly one way (chain mismatch) regardless of which
	// channel they hit.
	if clusterTLS != nil {
		tr := newInternalTransport(clusterTLS.clientConfig())
		clusterTLS.trackTransport(tr)
		c.internalClient = &http.Client{
			Timeout:   commitTimeout + 2*time.Second,
			Transport: tr,
		}
		c.mtlsProxies = newProxyCache(logger)
		is, err := startInternalServer(cfg.ClusterInternalListenAddr, clusterTLS, c.ApplyEncoded, logger)
		if err != nil {
			_ = rn.Close()
			return nil, fmt.Errorf("cluster.New: internal server: %w", err)
		}
		is.SetReadIndexHandler(c.LeaderReadIndex)
		is.SetCellGenerationGate(c)
		// The FSM exists before the listener, so a deleted node is refused
		// from the first request, boot window included.
		is.SetPeerDenyCheck(c.refuseDeniedPeer)
		is.SetPeerDeleteMark(c.DenyCoversPeerCert)
		is.SetPeerKeyCheck(c.CheckPeerKey)
		c.internalServer = is
		c.internalURL = deriveInternalAdvertiseURL(cfg.ClusterInternalAdvertiseURL, cfg.ClusterInternalListenAddr, is.Addr())
	}
	link, err := c.newOrchestratorLink(cfg, clusterTLS, logger, buildOptions(opts).linkWitness)
	if err != nil {
		if c.internalServer != nil {
			_ = c.internalServer.Close()
		}
		_ = rn.Close()
		return nil, fmt.Errorf("cluster.New: link: %w", err)
	}
	c.link = link
	var linkMembers func() []Member
	if link != nil {
		linkMembers = link.members
	}

	// Carry the raft transport's *advertise* address (post-resolution) so peers
	// can reach us. Falls back to the configured bind address if advertise
	// wasn't set explicitly.
	raftAdvertise := cfg.RaftAdvertiseAddr
	if raftAdvertise == "" {
		raftAdvertise = cfg.RaftBindAddr
	}
	if rn.transport != nil {
		raftAdvertise = string(rn.transport.LocalAddr())
	}

	secretKey, err := decodeGossipSecretKey(cfg.ClusterGossipSecretKey)
	if err != nil {
		_ = rn.Close()
		return nil, fmt.Errorf("cluster.New: %w", err)
	}
	if len(secretKey) == 0 {
		// Plaintext gossip is allowed only via the explicit SB_CLUSTER_INSECURE_GOSSIP
		// escape hatch (config.Load enforces this). Still loud-warn here so the
		// boot log shows the deviation from the secure default.
		logger.Warn("cluster: gossip is unencrypted (SB_CLUSTER_INSECURE_GOSSIP=true); voter auto-promotion will admit any reachable peer — keep raft+gossip ports on a private network")
	}

	gn, err := setupGossip(gossipSetupConfig{
		NodeID:         nodeID,
		NodeName:       cfg.NodeName,
		BindAddr:       cfg.GossipBindAddr,
		AdvertiseAddr:  cfg.GossipAdvertiseAddr,
		APIURL:         cfg.SelfAPIAdvertiseURL,
		DataPlaneHost:  cfg.DataPlaneAdvertiseHost,
		RaftAddr:       raftAdvertise,
		InternalURL:    c.internalURL,
		Role:           cfg.NodeRole,
		PublicHost:     cfg.EffectivePublicHost(),
		BootstrapPeers: cfg.BootstrapPeers,
		GossipInterval: cfg.ClusterCapacityGossipInterval,
		SecretKey:      secretKey,
		Events:         &voterAutoJoinDelegate{c: c},
		OnLeave:        c.invalidatePeerClient,
		PeerCacheDir:   cfg.RaftDataDir,
		PATScope:       cfg.PATScope,
		Denied:         fsm.isNodeDenied,
		DenyHits:       c.denyHits,
		LinkMembers:    linkMembers,
		JoinProxy:      joinProxyToken(cfg),
	}, admitter, logger)
	if err != nil {
		if c.internalServer != nil {
			_ = c.internalServer.Close()
		}
		_ = rn.Close()
		return nil, fmt.Errorf("cluster.New: gossip: %w", err)
	}
	c.gossip = gn
	if c.internalServer != nil {
		c.internalServer.SetPeerAuthorizer(c.peerAuthorizer(gn))
	}
	leases := newCapacityLeaseCache(c.nodeID, admitter, cfg.ClusterCapacityGossipInterval, logger)
	leases.unreported = unreported
	c.capacityLeases = leases
	c.startCapacityLeaseLoop(cfg.ClusterCapacityGossipInterval)
	// Nodes behind the link push their capacity (capacity_push.go). Set
	// before listenLink, which is the only way such a node reaches here.
	if c.link != nil && c.internalServer != nil {
		c.internalServer.SetCapacityPushHandler(c.takeCapacityPush)
		// A gateway's edge state report (edge_state_link.go), on the same
		// condition: only a cell with the link takes one.
		c.edgeRules = edgedns.Rules{Domain: cfg.ClusterEdgeDomain, Denied: cfg.ClusterEdgeDenied, HostZones: cfg.ClusterEdgeHostZones}
		c.internalServer.SetEdgeReportHandler(c.takeEdgeReport)
	}

	// Slow reconcile loop: catches the "joined too fast" race where the
	// memberlist event fires before the joiner's nodeMeta has propagated. The
	// loop is no-op when self isn't leader.
	c.startVoterReconcileLoop()

	// Dead-owner reconciler: the leader periodically checks for nodes whose
	// gossip-leave grace period has expired and orphans their placements +
	// removes them from the raft configuration. Followers maintain the
	// in-memory tracker (cheap) but never act.
	c.startDeadOwnerLoop()

	// Orphaned recreate-policy sandboxes no node had room for: the leader
	// moves them, oldest first, as room comes back (R14, orphan_recovery.go).
	c.startOrphanRetryLoop()

	// Reservation GC: leader-only sweep that cancels opReserve rows whose
	// 120s TTL has elapsed (target node never promoted via opPlace, e.g.
	// crashed mid-create or the forward never landed). Without this, dead
	// reservations leak headroom from SelectPlacement scoring forever.
	c.startReservationGCLoop()

	// The cell limits file, read again as kubelet changes it.
	c.startCellLimitsFilePoll(limitsFile, cellLimitsFilePoll)

	// A server or mixed node the cell deleted stops its sandboxes: this
	// loop reads its own deny record (self_deleted.go, #2010).
	c.startSelfDeleteWatch()

	// Storage-obligation batcher: folds owner reports into one raft entry per
	// window on the leader (UC-160). Followers drop what they queue.
	c.startObligationBatcher()

	// Frozen rows after a restore, by reason, for the admin's alert
	// (restore_hold_reports.go). Every server counts from its own FSM.
	c.startRestoredFrozenGauge()

	// Owner watcher: every node polls the FSM for placements pointing to self
	// that have no local sandbox row, and re-materializes them via the
	// service recreate hook. This is the consume side of the spec-replication
	// pipeline written by RecordPlacement / UpsertSpec.
	c.startOwnerWatcher()

	// Restart catch-up: until the FSM has applied the leader's read index,
	// a placement missing from it may still exist (catch_up.go). Armed last
	// so the loop's first read index finds gossip and the internal client.
	c.startCatchUpWatch()

	c.startJoinService()
	c.startRollouts()
	c.startCellGenerationLoop()
	c.startCellGenerationSelfConfirm()

	// Last: a gateway's first sync reads gossip, Raft and the witness.
	if err := c.listenLink(cfg.ClusterLinkListenAddr); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("cluster.New: link: %w", err)
	}

	return c, nil
}

// startRollouts wires the upgrade node, the release-file server and the
// rollout driver, and starts their loop. Nothing here is on the sandbox
// boot path: the loop's first tick is rolloutTickEvery after start.
func (c *Cluster) startRollouts() {
	c.upgrade = newUpgradeNode(c.cfg, c.nodeID, true, c.logger)
	c.upgrade.fence = func(ctx context.Context, rolloutID string) (UpgradeFence, error) {
		return c.serverFence(ctx, rolloutID, c.nodeID)
	}
	c.upgrade.servers = func() []Member { return serversForCopy(c.LocalMembers(), c.nodeID, c.Leader()) }
	c.upgrade.clientFor = c.ClientForPeer
	c.upgrade.appliedIndex = c.fsm.currentVersion
	c.upgrade.audit = c.recordUpgradeAudit
	c.files = newUpgradeFileServer(c.cfg.UpgradeServeMBPS, func() (nodeupgrade.Paths, error) { return c.upgrade.paths() }, c.leaderRefusesCopy)
	c.driver = newRolloutDriver(clusterRolloutHost{c: c}, clusterNodeClient{c: c}, c.logger)
	c.rolloutWake = make(chan struct{}, 1)
	rolloutMetricsSource.Store(c.fsm)
	activeVersionSource.Store(c)
	// The cap gauge is this server's setting (delete_proof_await.go).
	deleteProofAwaitCap.Store(c.awaitMax())
	c.startRolloutLoop()
}

// recordUpgradeAudit hands an upgrade record to the service's audit
// writer, when one is attached (AttachRecreator).
func (c *Cluster) recordUpgradeAudit(ev UpgradeAuditEvent) {
	if rec, ok := c.currentRecreator().(UpgradeAuditRecorder); ok {
		rec.RecordClusterUpgrade(ev)
	}
}

// startJoinService loads the CA store, opens the join listener (servers
// only, when SB_CLUSTER_JOIN_LISTEN_ADDR resolved to an address) and starts
// cert renewal. None of it is on the sandbox boot path, and none of it can
// fail the daemon's start: a cluster that can't join new nodes still serves
// the ones it has, so problems are logged loudly instead.
func (c *Cluster) startJoinService() {
	joinTokenSource.Store(c.fsm)
	noKey := false
	if ca, err := LoadClusterCA(c.cfg.ClusterCADir); err != nil {
		c.logger.Error("cluster: CA store unreadable; joins and renewals signed here are off until it is fixed", "dir", c.cfg.ClusterCADir, "err", err)
	} else if ca != nil {
		if id := c.clusterID(); id != "" && CACertHash(ca.Certificate()) != id {
			c.logger.Error("cluster: the CA store holds another cluster's CA; not signing with it", "dir", c.cfg.ClusterCADir)
		} else {
			c.ca.set(ca)
			c.caKeyReady.Store(true)
		}
	} else {
		noKey = strings.TrimSpace(c.cfg.ClusterCADir) != ""
	}
	// Held or not, every server says so (#2473): the alert counts holders.
	c.publishCAKeyHeld()
	if c.tls == nil {
		// No listener: the record must not say it takes a header.
		c.publishJoinProxy("")
		return
	}
	if addr := c.cfg.ClusterJoinListenAddr; addr != "" {
		js, err := startJoinServerWith(addr, c.tls, c, c.recordJoinAudit, c.logger,
			joinServerOptions{externalCA: c.cfg.ClusterExternalCA, trustedProxies: c.cfg.ClusterJoinTrustedProxies,
				proxyHeaderOptional: c.cfg.ClusterJoinProxyHeader == config.JoinProxyHeaderOptional})
		if err != nil {
			c.logger.Error("cluster: join listener did not start; one-line joins land on other servers only", "addr", addr, "err", err)
			// The record said so from the start (joinProxyToken); a
			// server whose listener did not start takes no header.
			c.publishJoinProxy("")
		} else {
			c.joinServer = js
			if tcp, ok := js.listener.Addr().(*net.TCPAddr); ok {
				c.joinAdvertisePort = tcp.Port
			}
		}
	}
	// In external-CA mode cert-manager renews the certificate and no server
	// can sign one; tls.go reloads the renewed file per handshake.
	if !c.cfg.ClusterExternalCA {
		c.certRenewStop = startCertRenewer(&certRenewer{tls: c.tls, nodeID: c.nodeID, logger: c.logger, renew: c.renewViaServers})
		// #2473: a server that joined the old CSR way has no key; it
		// fetches one in the background (ca_key_fetch.go).
		if noKey {
			c.caKeyFetchStop = c.startCAKeyFetch()
		}
	}
	c.caPinsStop = c.tls.startPinsWatch()
	// ca.crt is read again as it moves to a renewed root (#2797); each
	// move is an audit record.
	c.tls.setAnchorAudit(func(ev AnchorReload) { c.recordUpgradeAudit(anchorAuditEvent(c.nodeID, ev)) })
	c.tlsReloadStop = c.tls.startReloadWatch()
}

func (c *Cluster) SelfNodeID() string { return c.nodeID }
func (c *Cluster) SelfAPIURL() string { return c.apiURL }

// PeerInternalHTTPClient exposes the cert-pinned client for cluster list
// fan-out. End-user Authorization must only ride this internal client.
func (c *Cluster) PeerInternalHTTPClient() *http.Client {
	if c == nil {
		return nil
	}
	return c.currentInternalClient()
}

// ClientForPeer returns a cached mTLS HTTP client that verifies DNS SAN
// node:<nodeID>. Legacy shared-SAN-only peer certs are rejected.
func (c *Cluster) ClientForPeer(nodeID string) *http.Client {
	if c == nil {
		return nil
	}
	return c.peerClients.get(c.currentInternalClient(), nodeID)
}

// PeerDialMember selects the peer client/URL using the per-node mTLS cache.
func (c *Cluster) PeerDialMember(m Member) (*http.Client, string, error) {
	if c == nil {
		return PeerDial(m, nil)
	}
	return PeerDialCached(m, c.currentInternalClient(), c.ClientForPeer(m.NodeID))
}

// invalidatePeerClient drops a cached mTLS client after gossip leave.
func (c *Cluster) invalidatePeerClient(nodeID string) {
	if c == nil {
		return
	}
	c.peerClients.invalidate(nodeID)
	c.mtlsProxies.invalidate(nodeID)
}

func (c *Cluster) currentInternalClient() *http.Client {
	if c == nil {
		return nil
	}
	c.internalClientMu.RLock()
	defer c.internalClientMu.RUnlock()
	return c.internalClient
}

// setInternalClient is used by transport tests that replace the immutable
// production client while background capacity refreshes are running.
func (c *Cluster) setInternalClient(client *http.Client) {
	if c == nil {
		return
	}
	c.internalClientMu.Lock()
	c.internalClient = client
	c.internalClientMu.Unlock()
}

// AttachRecreator wires the service-layer recreate hook used by the owner
// watcher. Called once from cmd/sandboxd/main after both service.New and
// cluster.New have returned. Safe to call concurrently with the watcher loop.
func (c *Cluster) AttachRecreator(r SandboxRecreator) {
	c.recreatorMu.Lock()
	defer c.recreatorMu.Unlock()
	c.recreator = r
}

func (c *Cluster) currentRecreator() SandboxRecreator {
	c.recreatorMu.Lock()
	defer c.recreatorMu.Unlock()
	return c.recreator
}

// OwnerOf reads the placement map from the local FSM (no network round-trip).
// Returns ErrUnknownSandbox if no row exists, or ErrOrphaned if the placement
// exists but has no active owner (auto-orphaned after the owning node died —
// see voter_autojoin / dead-owner reconciler).
func (c *Cluster) OwnerOf(sandboxID string) (OwnerInfo, error) {
	// The owner is on the hot row; the spec is not needed (F30).
	p, ok := c.fsm.getHot(sandboxID)
	if !ok {
		return OwnerInfo{}, ErrUnknownSandbox
	}
	return c.ownerOfPlacement(p)
}

// ownerOfPlacement is OwnerOf for a row already read.
func (c *Cluster) ownerOfPlacement(p Placement) (OwnerInfo, error) {
	if p.IsOrphaned() {
		return OwnerInfo{}, ErrOrphaned
	}
	apiURL := p.OwnerAPIURL
	if apiURL == "" {
		// Fall back to gossip in case the placement was written before the
		// owner advertised its URL.
		apiURL = c.gossip.peerAPIURL(p.OwnerNodeID)
	}
	// InternalURL is only on gossip (it isn't in the persisted Placement
	// record). An empty value makes peer operations fail closed.
	internalURL := c.gossip.peerInternalURL(p.OwnerNodeID)
	return OwnerInfo{
		NodeID:      p.OwnerNodeID,
		APIURL:      apiURL,
		InternalURL: internalURL,
		IsSelf:      p.OwnerNodeID == c.nodeID,
		Epoch:       p.OwnerEpoch,
	}, nil
}

// OwnerOfName resolves a sandbox name within ownerRef's namespace to its
// placement owner (see name_key.go). This is intentionally a local FSM read
// just like OwnerOf; the name index is maintained inside the FSM apply path so
// it tracks the authoritative placement map exactly.
func (c *Cluster) OwnerOfName(ownerRef, name string) (string, OwnerInfo, error) {
	sandboxID, ok := c.fsm.sandboxIDByOwnerName(ownerRef, name)
	if !ok {
		return "", OwnerInfo{}, ErrUnknownSandbox
	}
	return c.ownerOfResolvedName(sandboxID)
}

// OwnerOfNameKey resolves one raw nameIndex key, with no owner filtering. It
// backs the cluster-internal placement-by-name endpoint, which worker agents
// call once per key (see Agent.OwnerOfName).
func (c *Cluster) OwnerOfNameKey(key string) (string, OwnerInfo, error) {
	sandboxID, ok := c.fsm.sandboxIDByName(key)
	if !ok {
		return "", OwnerInfo{}, ErrUnknownSandbox
	}
	return c.ownerOfResolvedName(sandboxID)
}

func (c *Cluster) ownerOfResolvedName(sandboxID string) (string, OwnerInfo, error) {
	owner, err := c.OwnerOf(sandboxID)
	if err != nil {
		return sandboxID, OwnerInfo{}, err
	}
	return sandboxID, owner, nil
}

// AttachInternalHandler wires the public API mux into the cluster-internal
// mTLS listener so peers can reverse-proxy owner API calls over the
// cert-pinned channel. No-op only for the single-node/noop construction path
// where there is no listener to attach to. Called once
// from cmd/sandboxd after the API server is constructed; the order avoids a
// service→cluster→api construction cycle.
func (c *Cluster) AttachInternalHandler(h http.Handler) {
	if c.internalServer == nil {
		return
	}
	c.internalServer.SetExtraHandler(h)
}

// RecordPlacement commits sandboxID -> self into the FSM via raft along with
// the (optional) creation spec. Idempotent. Safe to call from any node:
// applyCommand transparently forwards to the current leader if we're a
// follower. Passing spec=nil preserves a previously-recorded spec — see
// fsm.go opPlace handling.
//
// spec MUST be redacted before being passed in; secrets is the provider
// handle the caller produces via service.SealAndDistribute.
// Passing an empty handle preserves a previously-recorded handle.
func (c *Cluster) RecordPlacement(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error {
	if secrets.hasUpdate() {
		if err := validatePlacementSecretHandle(sandboxID, secrets); err != nil {
			return err
		}
	}
	expectedIncarnationID := strings.TrimSpace(secrets.IncarnationID)
	incarnationID := expectedIncarnationID
	if incarnationID == "" {
		if placement, ok := c.fsm.get(sandboxID); ok {
			incarnationID = strings.TrimSpace(placement.IncarnationID)
			expectedIncarnationID = incarnationID
			if incarnationID == "" {
				return fmt.Errorf("%w: existing placement has no incarnation", ErrIncarnationConflict)
			}
		} else {
			var err error
			incarnationID, err = MintIncarnationID()
			if err != nil {
				return err
			}
		}
	}
	cmd := command{
		Op:                    opPlace,
		SandboxID:             sandboxID,
		OwnerNodeID:           c.nodeID,
		OwnerAPIURL:           c.apiURL,
		OwnerDataPlaneHost:    c.dataPlaneHost,
		Spec:                  c.qualifySpecForCommand(sandboxID, spec, secrets.OwnerRef),
		SecretRef:             secrets.Ref,
		SecretVersion:         secrets.Version,
		SecretRecipients:      normalizeSecretRecipientIDs(secrets.Recipients),
		SecretSealGeneration:  secrets.SealGeneration,
		IncarnationID:         incarnationID,
		ExpectedIncarnationID: expectedIncarnationID,
		OwnerRef:              secrets.OwnerRef,
		// No caller may place a lifetime the cluster deleted; see
		// deleted_lifecycle.go for why this is gated on server versions.
		RefuseDeletedLifecycle: c.deletedLifecycleFenceReplicated(),
		// Nor take back a reservation a reassign moved to another node
		// (reservation_owner_fence.go).
		RefuseOtherOwnerReservation: c.reservationOwnerFenceReplicated(),
	}
	return c.applyCommand(ctx, cmd)
}

// qualifySpecForCommand writes the owner-qualified name key into spec before
// it enters a Raft command (name_key.go). ownerRef is what the caller passed.
// When it is empty and the spec carries a plain name, the replicated OwnerRef
// of an existing placement is used instead (a reservation being promoted, an
// orphan being claimed), because the FSM keeps that OwnerRef and the key has
// to match it. The lookup reads only the hot placement row; operator creates
// of a new name pay one map miss.
func (c *Cluster) qualifySpecForCommand(sandboxID string, spec *models.CreateSandboxRequest, ownerRef string) *models.CreateSandboxRequest {
	if strings.TrimSpace(ownerRef) == "" && specNeedsOwnerForName(spec) {
		if ref, ok := c.fsm.ownerRefOf(sandboxID); ok {
			ownerRef = ref
		}
	}
	return QualifySpecName(spec, ownerRef)
}

// ClaimOrphan commits sandboxID -> self only if the existing placement is
// currently orphaned and was orphaned from this node (or predates the
// previous-owner metadata). This is the false-positive recovery path for a
// node that was marked dead by gossip but never actually lost its local
// sandbox.
func (c *Cluster) ClaimOrphan(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error {
	if strings.TrimSpace(secrets.IncarnationID) == "" {
		placement, ok := c.fsm.get(sandboxID)
		if !ok {
			return ErrUnknownSandbox
		}
		secrets.IncarnationID = strings.TrimSpace(placement.IncarnationID)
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
		OwnerNodeID:          c.nodeID,
		OwnerAPIURL:          c.apiURL,
		OwnerDataPlaneHost:   c.dataPlaneHost,
		Spec:                 c.qualifySpecForCommand(sandboxID, spec, secrets.OwnerRef),
		SecretRef:            secrets.Ref,
		SecretVersion:        secrets.Version,
		SecretRecipients:     normalizeSecretRecipientIDs(secrets.Recipients),
		SecretSealGeneration: secrets.SealGeneration,
		IncarnationID:        strings.TrimSpace(secrets.IncarnationID),
		OwnerRef:             secrets.OwnerRef,
	}
	return c.applyCommand(ctx, cmd)
}

// UpsertSpec replicates a sandbox spec mutation (resize, lifecycle change)
// without changing ownership. Idempotent; nil spec + empty secrets is a
// no-op. Safe to call from any node — applyCommand forwards to the leader as
// needed.
//
// spec MUST be redacted; empty secrets preserves the previously replicated
// handle (resize/lifecycle never change credentials).
func (c *Cluster) UpsertSpec(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error {
	return c.upsertSpec(ctx, sandboxID, spec, secrets, 0)
}

// upsertSpec is UpsertSpec with opUpsertSpec's version check
// (spec_version_fence.go); expectedVersion 0 asks for none.
func (c *Cluster) upsertSpec(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets, expectedVersion uint64) error {
	if spec == nil && !secrets.hasUpdate() {
		return nil
	}
	if strings.TrimSpace(secrets.IncarnationID) == "" {
		placement, ok := c.fsm.get(sandboxID)
		if !ok {
			return ErrUnknownSandbox
		}
		secrets.IncarnationID = strings.TrimSpace(placement.IncarnationID)
	}
	if secrets.IncarnationID == "" {
		return fmt.Errorf("%w: spec update requires current incarnation", ErrIncarnationConflict)
	}
	if secrets.hasUpdate() {
		if err := validatePlacementSecretHandle(sandboxID, secrets); err != nil {
			return err
		}
	}
	cmd := command{
		Op:                       opUpsertSpec,
		SandboxID:                sandboxID,
		Spec:                     c.qualifySpecForCommand(sandboxID, spec, secrets.OwnerRef),
		SecretRef:                secrets.Ref,
		SecretVersion:            secrets.Version,
		SecretRecipients:         normalizeSecretRecipientIDs(secrets.Recipients),
		SecretSealGeneration:     secrets.SealGeneration,
		IncarnationID:            strings.TrimSpace(secrets.IncarnationID),
		ExpectedIncarnationID:    strings.TrimSpace(secrets.IncarnationID),
		ExpectedPlacementVersion: expectedVersion,
	}
	return c.applyCommand(ctx, cmd)
}

// UpdatePlacementSecretRecipients commits a replacement seal recipient set
// (and optional new provider handle after reseal). Preserves IncarnationID.
// expectedIncarnationID / expectedSealGeneration CAS against the live placement.
func (c *Cluster) UpdatePlacementSecretRecipients(ctx context.Context, sandboxID string, recipients []string, secrets PlacementSecrets, expectedIncarnationID, expectedOwnerNodeID string, expectedSealGeneration int64) error {
	recipients = normalizeSecretRecipientIDs(recipients)
	if err := validateSecretRecipientUpdate(sandboxID, recipients, secrets, expectedIncarnationID, expectedSealGeneration); err != nil {
		return err
	}
	return c.applyCommand(ctx, command{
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

// SelectPlacementForCreate is SelectPlacement plus the bounded seal recipient
// set for sandboxID. The server-side member of the pair: no candidate slice
// crosses a process boundary here, because there is no boundary to cross.
func (c *Cluster) SelectPlacementForCreate(req capacity.Request, sandboxID string, recipientBackups int) (PlacementTarget, []string, error) {
	target, candidates, err := c.SelectPlacementWithCandidates(req)
	if err != nil {
		return PlacementTarget{}, nil, err
	}
	if recipientBackups <= 0 {
		return target, nil, nil
	}
	return target, SelectSecretRecipients(sandboxID, candidates, target.NodeID, recipientBackups), nil
}

// SecretsOf returns a copy of the provider handle paired with SpecOf's spec.
func (c *Cluster) SecretsOf(sandboxID string) PlacementSecrets {
	p, ok := c.fsm.get(sandboxID)
	if !ok {
		return PlacementSecrets{}
	}
	return secretsFromPlacement(p)
}

// SpecOf returns a deep-copy of the replicated spec for sandboxID, or nil if
// none is recorded. The returned spec is REDACTED — registry passwords and
// mount credentials are stripped at write time. Use SecretsOf to retrieve the
// matching secret ref and service.OpenClusterSecretsForNode to merge
// credentials back in. Callers may safely mutate the returned struct (it
// shares no memory with the FSM).
func (c *Cluster) SpecOf(sandboxID string) *models.CreateSandboxRequest {
	p, ok := c.fsm.get(sandboxID)
	if !ok || p.Spec == nil {
		return nil
	}
	cp := *p.Spec
	// Copy the maps and slices we touch in the patch helpers so callers can
	// freely mutate them. Other reference fields (Registry, GPUs, Lifecycle)
	// are pointers to immutable-by-convention payloads — patch helpers replace
	// the whole pointer rather than mutating in place.
	if cp.Env != nil {
		envCopy := make(map[string]string, len(cp.Env))
		for k, v := range cp.Env {
			envCopy[k] = v
		}
		cp.Env = envCopy
	}
	if cp.Mounts != nil {
		ms := make([]models.MountSpec, len(cp.Mounts))
		copy(ms, cp.Mounts)
		cp.Mounts = ms
	}
	if cp.PlatformVolumes != nil {
		pv := make([]models.PlatformVolumeMount, len(cp.PlatformVolumes))
		copy(pv, cp.PlatformVolumes)
		cp.PlatformVolumes = pv
	}
	if cp.ContainerCommand != nil {
		cmd := make([]string, len(cp.ContainerCommand))
		copy(cmd, cp.ContainerCommand)
		cp.ContainerCommand = cmd
	}
	return &cp
}

// AddExposedPort replicates a port-exposure intent. Idempotent when the route
// metadata is unchanged. Safe to call from any node.
func (c *Cluster) AddExposedPort(ctx context.Context, sandboxID string, port int, route ExposedPortRoute) error {
	if port <= 0 {
		return nil
	}
	incarnationID, found, err := c.currentPlacementIncarnation(sandboxID)
	if err != nil || !found {
		return err
	}
	return c.addExposedPortForIncarnation(ctx, sandboxID, incarnationID, port, route)
}

func (c *Cluster) addExposedPortForIncarnation(ctx context.Context, sandboxID, incarnationID string, port int, route ExposedPortRoute) error {
	cmd := command{
		Op:                    opAddExposedPort,
		SandboxID:             sandboxID,
		ExpectedIncarnationID: incarnationID,
		Port:                  port,
		Protocol:              route.Protocol,
		HostPort:              route.HostPort,
		PublicURL:             route.PublicURL,
		Visibility:            route.Visibility,
	}
	return c.applyCommand(ctx, cmd)
}

// RemoveExposedPort drops a replicated port-exposure intent. Idempotent.
func (c *Cluster) RemoveExposedPort(ctx context.Context, sandboxID string, port int) error {
	if port <= 0 {
		return nil
	}
	incarnationID, found, err := c.currentPlacementIncarnation(sandboxID)
	if err != nil || !found {
		return err
	}
	cmd := command{Op: opRemoveExposedPort, SandboxID: sandboxID, ExpectedIncarnationID: incarnationID, Port: port}
	return c.applyCommand(ctx, cmd)
}

// ExposedPortsOf returns a copy of the replicated port route map. Returns nil
// if no placement exists or no ports are recorded.
func (c *Cluster) ExposedPortsOf(sandboxID string) map[int]ExposedPortRoute {
	p, ok := c.fsm.get(sandboxID)
	if !ok {
		return nil
	}
	return exposedPortRoutesForPlacement(p)
}

// AddCustomDomain replicates a sandbox→hostname binding through raft so every
// node can answer the TLS-ask probe and install the matching Caddy matcher.
// hostname is canonicalized (trim + lower) here so callers don't have to
// remember to do it themselves — the local SQLite layer already trims.
// Idempotent for the same (sandbox, hostname) pair; returns
// ErrCustomHostnameConflict when the hostname is held by a different sandbox.
func (c *Cluster) AddCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if sandboxID == "" || hostname == "" {
		return nil
	}
	incarnationID, found, err := c.currentPlacementIncarnation(sandboxID)
	if err != nil || !found {
		return err
	}
	return c.addCustomDomainForIncarnation(ctx, sandboxID, incarnationID, hostname)
}

// AddCustomDomainForIncarnation binds hostname to sandboxID's placement at
// incarnationID. A server's bind for a caller uses it (service
// BindCustomDomain): the incarnation comes from the placement the server
// read, or from the reservation a create just wrote, which this node's FSM
// copy may not show yet.
func (c *Cluster) AddCustomDomainForIncarnation(ctx context.Context, sandboxID, incarnationID, hostname string) error {
	if strings.TrimSpace(sandboxID) == "" || strings.TrimSpace(incarnationID) == "" || strings.TrimSpace(hostname) == "" {
		return fmt.Errorf("%w: a custom domain bind names the sandbox, its incarnation and the hostname", ErrIncarnationConflict)
	}
	return c.addCustomDomainForIncarnation(ctx, sandboxID, incarnationID, hostname)
}

func (c *Cluster) addCustomDomainForIncarnation(ctx context.Context, sandboxID, incarnationID, hostname string) error {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	cmd := command{Op: opAddCustomDomain, SandboxID: sandboxID, ExpectedIncarnationID: incarnationID, Hostname: hostname}
	return c.applyCommand(ctx, cmd)
}

// RemoveCustomDomain releases the binding. Idempotent — a stale call after a
// successful DeletePlacement is a no-op.
func (c *Cluster) RemoveCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if sandboxID == "" || hostname == "" {
		return nil
	}
	incarnationID, found, err := c.currentPlacementIncarnation(sandboxID)
	if err != nil || !found {
		return err
	}
	cmd := command{Op: opRemoveCustomDomain, SandboxID: sandboxID, ExpectedIncarnationID: incarnationID, Hostname: hostname}
	return c.applyCommand(ctx, cmd)
}

func (c *Cluster) currentPlacementIncarnation(sandboxID string) (string, bool, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if c == nil || c.fsm == nil || sandboxID == "" {
		return "", false, nil
	}
	placement, ok := c.fsm.getHot(sandboxID)
	if !ok {
		return "", false, nil
	}
	incarnationID := strings.TrimSpace(placement.IncarnationID)
	if incarnationID == "" {
		return "", true, fmt.Errorf("%w: placement mutation requires current incarnation", ErrIncarnationConflict)
	}
	return incarnationID, true, nil
}

// CustomDomainsOf returns a sorted copy of the hostnames bound to sandboxID,
// or nil when none. Used by the ingress reconciler so a peer-owned sandbox
// still gets its TLS matchers installed in the local Caddy.
func (c *Cluster) CustomDomainsOf(sandboxID string) []string {
	return c.fsm.customHostnamesForSandbox(sandboxID)
}

// ResolveCustomDomain answers the TLS-ask probe from the local FSM index in
// O(1). Returns sandboxID, true when the hostname is bound somewhere in the
// cluster; false otherwise. hostname is canonicalized inside the FSM.
func (c *Cluster) ResolveCustomDomain(hostname string) (string, bool) {
	return c.fsm.sandboxIDByCustomHostname(hostname)
}

// DeletePlacement removes sandboxID from the placement map. Idempotent.
// The expected owner/incarnation come from the local FSM — the same source
// RemoveCustomDomain uses — so a follower destroy does not POST to the Raft
// leader before the write. applyCommand still commits on the leader; a stale
// local row fails the exact CAS instead of 503ing every delete during an
// election.
func (c *Cluster) DeletePlacement(ctx context.Context, sandboxID string) error {
	if c == nil {
		return nil
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return nil
	}
	placement, ok := c.PlacementOf(sandboxID)
	if !ok {
		return nil
	}
	return c.DeletePlacementExact(ctx, sandboxID, placement.OwnerNodeID, placement.IncarnationID)
}

func (c *Cluster) DeletePlacementExact(ctx context.Context, sandboxID, expectedOwnerNodeID, expectedIncarnationID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	expectedOwnerNodeID = strings.TrimSpace(expectedOwnerNodeID)
	expectedIncarnationID = strings.TrimSpace(expectedIncarnationID)
	if c == nil || c.fsm == nil || sandboxID == "" {
		return nil
	}
	if expectedIncarnationID == "" {
		return fmt.Errorf("%w: exact placement delete requires current incarnation", ErrIncarnationConflict)
	}
	cmd := command{
		Op: opDelete, SandboxID: sandboxID,
		ExpectedOwnerNodeID: expectedOwnerNodeID, ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: expectedIncarnationID,
		ExpiresUnix: auditACLExpiryUnix(c.cfg.AuditDeletedGrace), AuditIndexMax: int64(c.cfg.AuditDeletedIndexMax),
	}
	// Every path that deletes a placement (a destroy, the leader expiring an
	// abandoned delete, an operator's orphan delete) goes through here, so
	// the volumes it leaves owed are recorded on all of them.
	stampVolumeReclaims(&cmd, c.VolumeReclaimsReplicated(), c.nodeID)
	return c.applyCommand(ctx, cmd)
}

func (c *Cluster) BeginDeletePlacementExact(ctx context.Context, sandboxID, expectedOwnerNodeID, expectedIncarnationID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	expectedOwnerNodeID = strings.TrimSpace(expectedOwnerNodeID)
	expectedIncarnationID = strings.TrimSpace(expectedIncarnationID)
	if c == nil || c.fsm == nil || sandboxID == "" {
		return nil
	}
	if expectedOwnerNodeID == "" || expectedIncarnationID == "" {
		return fmt.Errorf("%w: begin placement delete requires owner and incarnation", ErrIncarnationConflict)
	}
	return c.applyCommand(ctx, command{
		Op: opBeginDelete, SandboxID: sandboxID,
		ExpectedOwnerNodeID: expectedOwnerNodeID, ExpectedOwnerNodeIDSet: true,
		ExpectedIncarnationID: expectedIncarnationID, ExpiresUnix: placementDeleteExpiryUnix(),
	})
}

const placementDeleteFinalizeTTL = 10 * time.Minute

func placementDeleteExpiryUnix() int64 {
	return time.Now().UTC().Add(placementDeleteFinalizeTTL).Unix()
}

// auditACLExpiryUnix bounds the post-delete routing stub by the configured
// grace. Zero disables retention outright — it never means forever.
func auditACLExpiryUnix(grace time.Duration) int64 {
	if grace <= 0 {
		return 0
	}
	return time.Now().UTC().Add(grace).Unix()
}

func (c *Cluster) AuditOwnerRef(ctx context.Context, sandboxID string) (string, bool, error) {
	acl, ok, err := c.AuditACLForSandbox(ctx, sandboxID, "")
	return acl.OwnerRef, ok, err
}

func (c *Cluster) AuditACLForSandbox(_ context.Context, sandboxID, incarnationID string) (AuditACL, bool, error) {
	if c == nil || c.fsm == nil {
		return AuditACL{}, false, nil
	}
	acl, ok := c.fsm.auditACLForSandbox(sandboxID, incarnationID, time.Now().Unix())
	return acl, ok, nil
}

func (c *Cluster) PruneAuditACL(ctx context.Context, cutoff time.Time) error {
	// This is periodic replicated maintenance, so only the leader submits it.
	// Followers observe the committed command through Raft; forwarding the same
	// sweep from every service node would create an O(fleet-size) write burst.
	if c == nil || cutoff.IsZero() || c.raft == nil || c.raft.raft == nil || c.raft.raft.State() != raft.Leader {
		return nil
	}
	return c.applyCommand(ctx, command{Op: opPruneAuditACL, ExpiresUnix: cutoff.Unix()})
}

// ReserveOnTarget commits a capacity-and-name reservation for sandboxID
// owned by target before any docker side effect runs. The router calls this
// after SelectPlacement so the cluster has intent recorded the instant the
// router forwards the body to target. ttl bounds how long the reservation
// holds the slot before the leader GC sweep cancels it; pick large enough
// to cover the slowest expected image pull on the target.
//
// redacted MUST be stripped of plaintext credentials (call
// service.RedactClusterSecrets); secrets is the secret provider handle. Both
// ride the reservation so a successful promote via opPlace can inherit them
// without re-shipping the payload — see fsm.go opPlace preserve-on-empty
// rules.
//
// Returns ErrReservationConflict when the slot is already placed or held
// by a different owner; ErrNameConflict when redacted.Name is held
// cluster-wide. Either should map to 4xx at the API surface; transport
// errors stay 5xx (caller may retry).
func (c *Cluster) ReserveOnTarget(ctx context.Context, sandboxID string, target PlacementTarget, redacted *models.CreateSandboxRequest, secrets PlacementSecrets, ttl time.Duration) error {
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
	cmd := command{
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
	}
	rec, err := c.confidentialRecord(target.NodeID, redacted)
	if err != nil {
		return err
	}
	cmd.Confidential, cmd.ConfidentialImage, cmd.ConfidentialCommand, cmd.ConfidentialEnv = rec.ok, rec.image, rec.command, rec.env
	return c.applyCommand(ctx, cmd)
}

// confidentialRecord is the record this node stamps on a reservation of
// spec on nodeID (fsm_confidential.go): only a server stamps one, only
// once every server keeps it (the active cluster version; the command and
// the env from later versions than the rest), and only for a Firecracker
// create on a node whose lease says it runs confidential guests. Boot
// path: one map read under a read lock for every create; the role check
// (the Raft configuration, held in memory), one SHA-256 of the command and
// one of the sealed env only for a confidential one.
//
// A create with a sealed env that this node would reserve without the
// env's digest in the record is refused (ErrConfidentialUnavailable): its
// guest measures the digest, and a release reads it from the record only,
// so such a sandbox could never boot.
func (c *Cluster) confidentialRecord(nodeID string, spec *models.CreateSandboxRequest) (confidentialRecordFields, error) {
	if c == nil || c.fsm == nil {
		return confidentialRecordFields{}, nil
	}
	rec := confidentialRecordFor(c.capacityLeases.confidentialGuests(nodeID), spec)
	fv := c.fsm.activeFVValue()
	// A node the leader would not take for a server would see its whole
	// reservation refused (peerMayPropose), so it stamps nothing.
	if !rec.ok || fv < confidentialRecordFSMOpsVersion || c.PeerRoleFor(c.nodeID, "") != JoinRoleServer {
		rec = confidentialRecordFields{}
	}
	if fv < confidentialCommandFSMOpsVersion {
		rec.command = ""
	}
	if hasSealedEnv(spec) {
		switch {
		case !rec.ok:
			return confidentialRecordFields{}, fmt.Errorf("%w: a sealed env needs a server to record the sandbox as confidential at create, on a node that runs confidential guests; this create is not one a server records",
				ErrConfidentialUnavailable)
		case fv < confidentialEnvFSMOpsVersion:
			return confidentialRecordFields{}, fmt.Errorf("%w: a sealed env needs cluster version %d on every server; this cluster runs %d (finish the upgrade first)",
				ErrConfidentialUnavailable, confidentialEnvFSMOpsVersion, fv)
		}
	}
	// Below confidentialEnvFSMOpsVersion rec.env is already "": a create
	// with a sealed env was refused above, and one without has no digest.
	return rec, nil
}

// ReserveBatchOnTargets commits multiple reservation intents in one Raft entry.
// It is intended for create-burst frontends that have already selected targets
// and want the leader to admit the whole chunk against the same capacity view.
// The public one-create API still uses ReserveOnTarget, but scale harnesses and
// bulk create callers use this to avoid one Raft log entry per sandbox.
func (c *Cluster) ReserveBatchOnTargets(ctx context.Context, reservations []PlacementReservation) error {
	if len(reservations) == 0 {
		return nil
	}
	cmd := command{Op: opReserveBatch, Reservations: make([]reservationCommand, 0, len(reservations))}
	now := time.Now()
	for _, r := range reservations {
		if r.TTL <= 0 {
			return fmt.Errorf("cluster: reservation ttl must be > 0")
		}
		if r.Secrets.hasUpdate() {
			if err := validatePlacementSecretHandle(r.SandboxID, r.Secrets); err != nil {
				return err
			}
		}
		incarnationID := strings.TrimSpace(r.Secrets.IncarnationID)
		if incarnationID == "" {
			var mintErr error
			incarnationID, mintErr = MintIncarnationID()
			if mintErr != nil {
				return mintErr
			}
		}
		cmd.Reservations = append(cmd.Reservations, reservationCommand{
			SandboxID:            r.SandboxID,
			OwnerNodeID:          r.Target.NodeID,
			OwnerAPIURL:          r.Target.APIURL,
			OwnerDataPlaneHost:   r.Target.DataPlaneHost,
			Spec:                 QualifySpecName(r.Redacted, r.Secrets.OwnerRef),
			SecretRef:            r.Secrets.Ref,
			SecretVersion:        r.Secrets.Version,
			SecretSealGeneration: r.Secrets.SealGeneration,
			SecretRecipients:     append([]string(nil), r.Secrets.Recipients...),
			IncarnationID:        incarnationID,
			OwnerRef:             r.Secrets.OwnerRef,
			ExpiresUnix:          now.Add(r.TTL).Unix(),
		})
		rec, err := c.confidentialRecord(r.Target.NodeID, r.Redacted)
		if err != nil {
			return err
		}
		last := &cmd.Reservations[len(cmd.Reservations)-1]
		last.Confidential, last.ConfidentialImage, last.ConfidentialCommand, last.ConfidentialEnv = rec.ok, rec.image, rec.command, rec.env
	}
	return c.applyCommand(ctx, cmd)
}

// CancelReservation deletes a pending reservation for sandboxID. Safe to
// call at any rollback point: opCancelReserve only fires when the row is
// State == Reserved, so a stale cancel after a successful promote is a
// no-op. Idempotent; calling on a never-reserved id is also a no-op.
func (c *Cluster) CancelReservation(ctx context.Context, sandboxID string) error {
	if c == nil || c.fsm == nil {
		return nil
	}
	placement, ok := c.fsm.get(strings.TrimSpace(sandboxID))
	if !ok {
		// A local miss does not prove the reservation is gone. The proposer
		// reserves through raft and forwards the create here; a create that
		// fails within milliseconds cancels before this follower has applied
		// the reservation, and returning nil then leaked the name until the
		// reservation expired (every retry 409'd for two minutes in a live
		// cluster run). Ask the leader. A row that IS present locally is
		// conclusive either way: a replica can only lag the leader.
		var err error
		placement, ok, err = c.authoritativePlacement(ctx, strings.TrimSpace(sandboxID))
		if err != nil {
			return fmt.Errorf("cluster: cancel reservation: %w", err)
		}
	}
	if !ok || !placement.IsReserved() {
		return nil
	}
	incarnationID := strings.TrimSpace(placement.IncarnationID)
	if incarnationID == "" {
		return fmt.Errorf("%w: cancel reservation requires current incarnation", ErrIncarnationConflict)
	}
	cmd := command{Op: opCancelReserve, SandboxID: sandboxID, ExpectedIncarnationID: incarnationID}
	return c.applyCommand(ctx, cmd)
}

// SetNodeDrainState marks nodeID as drained (drained=true) or restores it to
// the SelectPlacement candidate pool (drained=false). Goes through raft so
// every node — including the drained node itself — sees the new state on its
// next placement decision. Idempotent.
//
// Drain is a no-op on existing placements: a drained node continues serving
// the sandboxes it already owns. Combine with the dead-owner reconciler (kill
// the process) to force ownership transfer, or use a separate evacuate command
// (not implemented) to move work proactively.
func (c *Cluster) SetNodeDrainState(ctx context.Context, nodeID string, drained bool) error {
	if nodeID == "" {
		return fmt.Errorf("cluster: SetNodeDrainState requires non-empty nodeID")
	}
	cmd := command{Op: opSetNodeDrainState, NodeID: nodeID, Drained: drained, StampUnixNano: time.Now().UnixNano()}
	return c.applyCommand(ctx, cmd)
}

// ReassignPlacement moves sandboxID to target via opReassign.
func (c *Cluster) ReassignPlacement(ctx context.Context, sandboxID string, target PlacementTarget) error {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return fmt.Errorf("cluster: ReassignPlacement requires sandbox id")
	}
	if target.NodeID == "" {
		return fmt.Errorf("cluster: ReassignPlacement requires target node id")
	}
	placement, ok := c.fsm.get(sandboxID)
	if !ok {
		return ErrUnknownSandbox
	}
	// A user move of a row from before the restore waits for its owner's
	// confirm or the admin (409, restored_frozen.go).
	if c.restoredFrozenNow(placement) {
		return fmt.Errorf("%w: %s", ErrRestoredRowFrozen, sandboxID)
	}
	incarnationID := strings.TrimSpace(placement.IncarnationID)
	if incarnationID == "" {
		return fmt.Errorf("%w: reassign placement requires current incarnation", ErrIncarnationConflict)
	}
	cmd := command{
		Op:                    opReassign,
		SandboxID:             sandboxID,
		OwnerNodeID:           target.NodeID,
		OwnerAPIURL:           target.APIURL,
		OwnerDataPlaneHost:    target.DataPlaneHost,
		ExpectedIncarnationID: incarnationID,
	}
	return c.applyCommand(ctx, cmd)
}

func (c *Cluster) wasmMigratePAT() string { return c.patToken }

// RemoveMember explicitly retires nodeID from the raft configuration. It is an
// operator lifecycle command, not gossip failure detection: the caller should
// drain the node first, then stop/terminate it, then remove it from raft.
//
// Before RemoveServer, we persist a drain mark and orphan any placements owned
// by the retiring node so surviving nodes stop routing new work there and
// clients get a clear 410 for lost sandboxes under the current non-HA policy.
func (c *Cluster) RemoveMember(ctx context.Context, nodeID string, force bool) error {
	if nodeID == "" {
		return fmt.Errorf("cluster: RemoveMember requires non-empty nodeID")
	}
	if c.raft == nil || c.raft.raft == nil {
		return ErrUnknownMember
	}
	if c.raft.raft.State() != raft.Leader {
		return c.forwardRemoveMemberToLeader(ctx, nodeID, force)
	}
	return c.removeMemberLocal(ctx, nodeID, force)
}

func (c *Cluster) removeMemberLocal(ctx context.Context, nodeID string, force bool) error {
	srv, ok := c.configuredServer(nodeID)
	if !ok {
		return ErrUnknownMember
	}
	if srv.Suffrage == raft.Voter {
		voters, ok := c.currentVoterCount()
		if !ok {
			return fmt.Errorf("cluster: read raft configuration")
		}
		if voters <= 1 {
			return ErrLastVoter
		}
	}
	if !force && c.memberAlive(nodeID) {
		return ErrMemberStillAlive
	}
	if err := c.SetNodeDrainState(ctx, nodeID, true); err != nil {
		return err
	}
	if err := c.orphanOwner(ctx, nodeID); err != nil {
		return err
	}
	timeout := c.commitTimeout
	if dl, ok := ctx.Deadline(); ok {
		if remaining := time.Until(dl); remaining > 0 && remaining < timeout {
			timeout = remaining
		}
	}
	c.raftMembershipMu.Lock()
	f := c.raft.raft.RemoveServer(raft.ServerID(nodeID), 0, timeout)
	c.raftMembershipMu.Unlock()
	if err := f.Error(); err != nil {
		if errors.Is(err, raft.ErrNotLeader) || errors.Is(err, raft.ErrLeadershipLost) {
			return ErrNotLeader
		}
		return fmt.Errorf("cluster: remove raft member: %w", err)
	}
	c.deadOwners.clear(nodeID)
	c.logger.Info("cluster: removed raft member", "node_id", nodeID, "force", force)
	return nil
}

func (c *Cluster) memberAlive(nodeID string) bool {
	m, ok := c.gossip.memberByID(nodeID)
	return ok && m.Alive
}

func (c *Cluster) forwardRemoveMemberToLeader(ctx context.Context, nodeID string, force bool) error {
	leader := c.Leader()
	if leader == "" {
		return ErrNotLeader
	}
	path := "/v1/cluster/members/" + url.PathEscape(nodeID)
	if force {
		path += "?force=true"
	}
	if c.currentInternalClient() == nil || c.gossip == nil {
		return ErrPeerInternalURLRequired
	}
	peerInternal := c.gossip.peerInternalURL(leader)
	if peerInternal == "" {
		return ErrPeerInternalURLRequired
	}
	return c.doLeaderLifecycle(ctx, c.ClientForPeer(leader), strings.TrimRight(peerInternal, "/")+path, http.MethodDelete, nil)
}

func (c *Cluster) doLeaderLifecycle(ctx context.Context, client *http.Client, endpoint, method string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("cluster: build lifecycle request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.patToken != "" {
		setPeerPAT(req, c.patToken)
	}
	resp, err := DoPeer(client, req)
	if err != nil {
		return fmt.Errorf("cluster: lifecycle request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		io.Copy(io.Discard, resp.Body)
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	message := strings.TrimSpace(string(msg))
	switch resp.StatusCode {
	case http.StatusServiceUnavailable:
		if strings.Contains(message, ErrNotLeader.Error()) || strings.Contains(message, "not leader") {
			return ErrNotLeader
		}
	case http.StatusNotFound:
		if strings.Contains(message, ErrUnknownMember.Error()) {
			return ErrUnknownMember
		}
	case http.StatusConflict:
		if strings.Contains(message, ErrMemberStillAlive.Error()) {
			return ErrMemberStillAlive
		}
		if strings.Contains(message, ErrLastVoter.Error()) {
			return ErrLastVoter
		}
	}
	return fmt.Errorf("cluster: lifecycle request: status %d: %s", resp.StatusCode, message)
}

// IsNodeDrained reports the FSM's view of nodeID's drain state. Read from the
// local FSM with no network hop.
func (c *Cluster) IsNodeDrained(nodeID string) bool {
	if c.fsm == nil {
		return false
	}
	return c.fsm.isNodeDrained(nodeID)
}

// AssertOwnership reconciles local sandbox state against the cluster FSM at
// boot. Used at boot. Idempotent. Best-effort callers should log errors and
// retry later.
//
// Three-way decision per local row, with the FSM as the source of truth for
// ownership (never overwrite an existing non-self owner):
//
//   - **No FSM placement.** Write opPlace claiming self as owner, with spec +
//     secret ref so the new placement is born recoverable. The service only
//     hands over such a row when it is provably not a deleted sandbox
//     (service.settleUnplacedRow destroys the others), and the FSM refuses
//     one whose lifecycle has a post-delete record (ErrPlacementDeleted).
//     This is the case for sandboxes created before AssertOwnership last
//     ran, e.g. on a single node turned into a cluster.
//
//   - **FSM owner == self.** No ownership change. Backfill missing Spec /
//     secret ref via opUpsertSpec (closes the pre-spec-replication gap)
//     and replay ExposedPort intents via opAddExposedPort (no-ops when
//     already recorded).
//
//   - **FSM orphaned from self.** Reclaim via opClaimOrphan, then replay the
//     same spec/port backfill. This is the false-positive dead-owner recovery
//     path: gossip/Raft marked us dead, but the local sandbox never left.
//
//   - **FSM owner != self, or orphaned from another owner.** **Do NOT reclaim.**
//     This is the failover-recovery/stale-local-row case. Calling
//     RecordPlacement here would overwrite another owner or steal a different
//     dead node's orphan. Instead: log loudly and leave the FSM alone.
//     service.reconcileStaleOwnership handles destroying stale local copies on
//     its next pass when the placement has an active different owner.
//
// Edge cases:
//   - Owner unknown to gossip yet (fresh boot, gossip not converged): we still
//     defer. Treating "presumed alive" as the safe default keeps us from racing
//     a peer whose announce just hasn't reached us. The next reconcile pass
//     reclassifies.
//   - Owner is dead in gossip: still defer until the leader has committed the
//     orphan transition. Claiming before the FSM records which previous owner
//     lost the row would recreate the overwrite hazard.
func (c *Cluster) AssertOwnership(ctx context.Context, local []LocalSandboxState) error {
	if len(local) == 0 {
		return nil
	}
	// Wait briefly for a leader to exist so we can apply. If no leader emerges
	// (e.g. fresh non-bootstrap node still joining), report the failure so the
	// caller can retry instead of permanently leaving local rows out of the
	// placement index.
	if err := c.waitForLeader(ctx, 10*time.Second); err != nil {
		c.logger.Warn("cluster: AssertOwnership skipped, no leader yet", "err", err)
		return err
	}
	var firstErr error
	for _, st := range local {
		if st.ID == "" {
			continue
		}
		existing, ok := c.fsm.get(st.ID)
		incarnationID := strings.TrimSpace(st.Secrets.IncarnationID)
		if ok {
			incarnationID = strings.TrimSpace(existing.IncarnationID)
		}

		switch {
		case !ok:
			// No placement exists — claim ownership. Pass spec + secret
			// handle so the placement is born recoverable.
			record := func() error { return c.RecordPlacement(ctx, st.ID, st.Spec, st.Secrets) }
			if !placeUnplacedRow(c.logger, c.nodeID, st, record, &firstErr) {
				continue
			}
			// Replay port intents so the FSM matches local truth.
			for port, route := range st.ExposedPorts {
				if err := c.addExposedPortForIncarnation(ctx, st.ID, incarnationID, port, route); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			for _, hostname := range st.CustomHostnames {
				if err := c.addCustomDomainForIncarnation(ctx, st.ID, incarnationID, hostname); err != nil && firstErr == nil {
					firstErr = err
				}
			}

		case existing.OwnerNodeID == c.nodeID && !existing.IsOrphaned() && existing.IsReserved():
			if err := c.RecordPlacement(ctx, st.ID, st.Spec, st.Secrets); err != nil && firstErr == nil {
				firstErr = err
			}
			for port, route := range st.ExposedPorts {
				if err := c.addExposedPortForIncarnation(ctx, st.ID, incarnationID, port, route); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			for _, hostname := range st.CustomHostnames {
				if err := c.addCustomDomainForIncarnation(ctx, st.ID, incarnationID, hostname); err != nil && firstErr == nil {
					firstErr = err
				}
			}

		case existing.OwnerNodeID == c.nodeID && !existing.IsOrphaned():
			// We legitimately own it. Backfill any missing spec/secrets so
			// future failover-recreate has everything it needs (closes the
			// pre-cluster-sandbox limitation), then replay port + hostname
			// intents. The FSM treats already-bound (sandbox, hostname) pairs
			// as idempotent no-ops, so re-replaying every boot is cheap.
			needsSecretBackfill := existing.SecretSealGeneration <= 0 && st.Secrets.hasUpdate()
			if (existing.Spec == nil && st.Spec != nil) || needsSecretBackfill {
				var spec *models.CreateSandboxRequest
				if existing.Spec == nil {
					spec = st.Spec
				}
				replaySecrets := PlacementSecrets{IncarnationID: incarnationID, OwnerRef: st.Secrets.OwnerRef}
				if needsSecretBackfill {
					replaySecrets = st.Secrets
				}
				// A backfill records what the sandbox already is, so a
				// team over a lowered quota does not refuse it.
				if err := c.UpsertSpec(withTeamQuotaReplay(ctx), st.ID, spec, replaySecrets); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			if existing.SecretSealGeneration > 0 && st.Secrets.hasUpdate() &&
				st.Secrets.SealGeneration > existing.SecretSealGeneration && len(st.Secrets.Recipients) > 0 {
				if err := c.UpdatePlacementSecretRecipients(ctx, st.ID, st.Secrets.Recipients, st.Secrets, incarnationID, c.nodeID, existing.SecretSealGeneration); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			for port, route := range st.ExposedPorts {
				if err := c.addExposedPortForIncarnation(ctx, st.ID, incarnationID, port, route); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			for _, hostname := range st.CustomHostnames {
				if err := c.addCustomDomainForIncarnation(ctx, st.ID, incarnationID, hostname); err != nil && firstErr == nil {
					firstErr = err
				}
			}

		case placementCanBeClaimedBy(existing, c.nodeID):
			if err := c.ClaimOrphan(ctx, st.ID, st.Spec, st.Secrets); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			for port, route := range st.ExposedPorts {
				if err := c.addExposedPortForIncarnation(ctx, st.ID, incarnationID, port, route); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			// Failover claim: the new owner replays hostnames from local
			// truth. AddCustomDomain at the FSM is the uniqueness gate, so
			// a hostname still claimed by a dead prior owner stays with the
			// stale row until that row is reaped; the next AssertOwnership
			// pass after reap succeeds.
			for _, hostname := range st.CustomHostnames {
				if err := c.addCustomDomainForIncarnation(ctx, st.ID, incarnationID, hostname); err != nil && firstErr == nil {
					firstErr = err
				}
			}

		default:
			// existing.OwnerNodeID != self, or the row is orphaned from some
			// other previous owner. MUST NOT call RecordPlacement here; see
			// comment above.
			c.logger.Warn("cluster: local sandbox row is stale or non-claimable; leaving FSM alone",
				"sandbox_id", st.ID,
				"fsm_owner", existing.OwnerNodeID,
				"owner_state", existing.OwnerState,
				"orphaned_owner", existing.OrphanedOwnerNodeID,
				"self", c.nodeID,
				"placement_version", existing.Version,
			)
		}
	}
	return firstErr
}

func placementCanBeClaimedBy(p Placement, nodeID string) bool {
	if nodeID == "" || !p.IsOrphaned() {
		return false
	}
	return p.OrphanedOwnerNodeID == "" || p.OrphanedOwnerNodeID == nodeID
}

// applyCommand encodes and submits a raft log entry. On a follower the
// command is forwarded over HTTP to the current leader's API; the leader
// applies it on behalf of the caller. This makes mutating raft writes
// (RecordPlacement, UpsertSpec, AddExposedPort, RemoveExposedPort,
// DeletePlacement) safe to call from any node — without it, every owner-side
// caller would have to know whether it's the leader and forward by hand.
func (c *Cluster) applyCommand(ctx context.Context, cmd command) error {
	if err := validateCommandRecoverySize(cmd); err != nil {
		return err
	}
	if err := validateCommandLifecycle(cmd); err != nil {
		return err
	}
	cmd, _, err := c.gateFenceFields(cmd)
	if err != nil {
		return err
	}
	cmd = markQuotaAdmit(ctx, cmd)
	cmd = c.outgoingActionLogStamp(ctx, cmd)
	payload, err := encodeCommand(cmd)
	if err != nil {
		return fmt.Errorf("cluster: encode command: %w", err)
	}
	if c.raft.raft.State() == raft.Leader {
		if err := c.awaitRetirementView(ctx, cmd); err != nil {
			return err
		}
		if payload, cmd, err = c.stampProposal(payload, cmd, c.nodeID, true); err != nil {
			return err
		}
		if payload, cmd, err = c.admitActionLog(payload, cmd, true); err != nil {
			return err
		}
		c.forgetUncordoned(cmd)
		if isRawObligationReport(cmd) {
			// Queued, not applied: the batcher folds every owner's report
			// into one entry per window.
			c.obligations.add(cmd.ObligationReports)
			return nil
		}
		if payload, cmd, err = c.admitSpecVersion(payload, cmd); err != nil {
			return err
		}
		if payload, cmd, err = c.admitMoveHandoff(payload, cmd); err != nil {
			return err
		}
		if err := c.admitMoveAudit(cmd); err != nil {
			return err
		}
		if err := c.refuseUnreservedPromoteWhilePaused(cmd); err != nil {
			return err
		}
		if err := c.admitRestoredConfirm(cmd); err != nil {
			return err
		}
		if err := c.admitRestoreHoldReport(cmd); err != nil {
			return err
		}
		if err := c.admitDestroyedConfirm(cmd); err != nil {
			return err
		}
		if takesReservationAdmission(cmd) {
			return c.applyReservationEncodedLocal(ctx, payload, cmd)
		}
		if c.takesTeamQuotaAdmission(cmd) || c.takesCellLimitAdmission(cmd) {
			return c.applyQuotaAdmittedEncodedLocal(ctx, payload, cmd)
		}
		return c.applyEncodedLocal(ctx, payload)
	}
	return c.forwardApplyToLeader(ctx, payload)
}

// ApplyEncoded is the receiving side of leader-forwarded raft writes. It
// decodes-validates the payload (so a malformed body never reaches the FSM)
// and applies it locally. Returns ErrNotLeader if leadership has changed
// since the forwarder picked us — the caller is expected to retry.
func (c *Cluster) ApplyEncoded(ctx context.Context, payload []byte) error {
	cmd, err := decodeCommand(payload)
	if err != nil {
		return fmt.Errorf("cluster: decode forwarded command: %w", err)
	}
	if c.raft.raft.State() != raft.Leader {
		return ErrNotLeader
	}
	if err := validateCommandRecoverySize(cmd); err != nil {
		return err
	}
	if err := validateCommandLifecycle(cmd); err != nil {
		return err
	}
	// The sender judged the fence fields from its own view of the servers;
	// this leader's Raft configuration decides (gateFenceFields).
	gated, changed, err := c.gateFenceFields(cmd)
	if err != nil {
		return err
	}
	if changed {
		if payload, err = encodeCommand(gated); err != nil {
			return fmt.Errorf("cluster: encode gated command: %w", err)
		}
		cmd = gated
	}
	if cmd.Op == opDenyNode {
		// Only this leader's node-delete path writes a deny record, after
		// its upgrade gate (writeNodeDeny). A peer's raw forward could carry
		// the op past that gate, or deny another node outright.
		return errDenyNodeNotForwardable
	}
	if isJoinOp(cmd.Op) {
		// Join state is proposed only by a server's join path (join.go),
		// after its token, role and upgrade checks; a raw forward from any
		// peer could admit a key as a server, or skip the gate.
		return errJoinOpNotForwardable
	}
	if isRolloutOp(cmd.Op) {
		// The active version and the rollout are proposed only by this
		// leader's rollout code, after its upgrade gate and the transition
		// tables; a raw forward could move a rollout past both.
		return errRolloutOpNotForwardable
	}
	if isBrakeOp(cmd.Op) {
		// Only the leader's brake code writes the brake, and a release only
		// after the admin route's checks (brake.go); a raw forward could
		// free it with no reason, or as a node.
		return errBrakeOpNotForwardable
	}
	if cmd.Op == opSetCreateControl {
		// Only the leader's SetCreateControl proposes it, after the admin
		// route's person check and the link rule; a raw forward could pause
		// a cell's creates, or grant cut-off budget, as a node.
		return errCreateControlOpNotForwardable
	}
	if cmd.Op == opAdminEndFreeze {
		// Only the leader's unplaced admin route proposes it, after its
		// person and version checks (unplaced_decide.go); a raw forward
		// could end the freeze of, or delete, any restored row.
		return errAdminEndFreezeNotForwardable
	}
	if isCutoffShareOp(cmd.Op) {
		// Only the leader's share code proposes these, after its own
		// checks (the grant, the version floor, the holder's session); a
		// raw forward could hand budget to any holder key.
		return errCutoffShareOpNotForwardable
	}
	if cmd.Op == opSubCARenewal {
		// Only the leader's renewal code proposes it, after it checks each
		// certificate against the root and the pins (subca_renewal.go); a
		// raw forward would skip those checks.
		return errSubCARenewalNotForwardable
	}
	if cmd.Op == opSetCellGeneration {
		// Only a server's own generation loop proposes a new id, on its own
		// Raft (cell_generation.go); a forwarded one could force every node
		// in the cell into a reset.
		return errCellGenerationOpNotForwardable
	}
	if cmd.Op == opPutGatewayKeys {
		// Proposed only by this leader's gateway-keys route, after it
		// checked the caller is a gateway and the cell serves the link; a
		// raw forward, even a server's, would skip both.
		return errGatewayKeysNotForwardable
	}
	if cmd.Op == opSignInProposal || cmd.Op == opApproveSignIn {
		// Proposed only by this leader's sign-in routes, after they
		// checked the caller and the link; a raw forward would skip both.
		return errSignInNotForwardable
	}
	if cmd.Op == opMarkAPITokenFirstUse {
		// Only the token write path proposes it, after its upgrade gate
		// (Cluster.WriteAPIToken); a raw forward could skip the gate.
		return errAPITokenFirstUseNotForwardable
	}
	if cmd.Op == opDeleteAPIToken && cmd.APITokenExpired {
		// Only the leader's own expiry sweep marks a delete expired
		// (SweepExpiredAPITokens); a forwarded one could revoke a token
		// and leave its pending renewal working.
		return errAPITokenExpiredNotForwardable
	}
	if cmd.Op == opUncarryAPITokens {
		// Only the leader's uncarry path proposes it, after its upgrade
		// gate and with the current generation (writeTokenUncarry); a raw
		// forward could skip the gate.
		return errTokenUncarryOpNotForwardable
	}
	// What no peer may forward is refused above; what only a server may
	// propose is refused here, by the sender's admitted role.
	sender, role, err := c.checkPeerProposal(ctx, cmd)
	if err != nil {
		return err
	}
	if err := c.awaitRetirementView(ctx, cmd); err != nil {
		return err
	}
	if payload, cmd, err = c.stampProposal(payload, cmd, sender, role == JoinRoleServer); err != nil {
		return err
	}
	if payload, cmd, err = c.admitActionLog(payload, cmd, role == JoinRoleServer); err != nil {
		return err
	}
	c.forgetUncordoned(cmd)
	if isRawObligationReport(cmd) {
		c.obligations.add(cmd.ObligationReports)
		return nil
	}
	if payload, cmd, err = c.admitSpecVersion(payload, cmd); err != nil {
		return err
	}
	if payload, cmd, err = c.admitMoveHandoff(payload, cmd); err != nil {
		return err
	}
	if err := c.admitMoveAudit(cmd); err != nil {
		return err
	}
	if err := c.refuseUnreservedPromoteWhilePaused(cmd); err != nil {
		return err
	}
	if err := c.admitRestoredConfirm(cmd); err != nil {
		return err
	}
	if err := c.admitRestoreHoldReport(cmd); err != nil {
		return err
	}
	if err := c.admitDestroyedConfirm(cmd); err != nil {
		return err
	}
	if takesReservationAdmission(cmd) {
		return c.applyReservationEncodedLocal(ctx, payload, cmd)
	}
	if c.takesTeamQuotaAdmission(cmd) || c.takesCellLimitAdmission(cmd) {
		return c.applyQuotaAdmittedEncodedLocal(ctx, payload, cmd)
	}
	return c.applyEncodedLocal(ctx, payload)
}

// applyReservationEncodedLocal admits a reservation (cell limits, capacity,
// pending cap, team quota) against committed state plus the leader's
// in-flight holds, then proposes it without holding the admission lock
// across the commit (admission_ledger.go).
func (c *Cluster) applyReservationEncodedLocal(ctx context.Context, payload []byte, cmd command) error {
	release, err := c.acquireReserveSlot()
	if err != nil {
		return err
	}
	defer release()
	// Outside the admission lock: a lease this leader lacks is fetched from
	// the owner first (capacity_lease_ondemand.go).
	c.ensureOwnerLeases(ctx, cmd)
	return c.applyAdmittedEncodedLocal(ctx, payload, cmd, func() error {
		return c.admitReservation(cmd)
	})
}

// admitReservation is a reservation's whole admission check, run under the
// admission lock: the cell limits first, whose refusals are final, then
// capacity and the pending cap, then team quotas.
func (c *Cluster) admitReservation(cmd command) error {
	if err := c.admitCellLimits(cmd); err != nil {
		return err
	}
	if err := c.admitReservationCommand(cmd); err != nil {
		return err
	}
	return c.admitTeamQuotaCommand(cmd)
}

// reserveAppliesRefused counts creates the leader turned away because it was
// applying its limit of reservations already (F28).
var reserveAppliesRefused = expvar.NewInt("aerolvm_cluster_reserve_applies_refused_total")

// acquireReserveSlot takes one of the leader's reservation slots, or answers
// at once with create backpressure when they are all in use. Before, a
// create past the cell's ceiling queued behind Raft until its caller's
// deadline ran out (F28: at 512 at once, 122 failed after waiting); a quick
// 429 with Retry-After sends it to another try instead. The bound is on the
// leader, where every reservation is applied, and only on reservations:
// heartbeats, deletes and repairs are never turned away.
func (c *Cluster) acquireReserveSlot() (func(), error) {
	c.reserveSlotsOnce.Do(func() {
		if n := c.cfg.ClusterReserveApplyLimit; n > 0 {
			c.reserveSlots = make(chan struct{}, n)
		}
	})
	if c.reserveSlots == nil {
		return func() {}, nil
	}
	select {
	case c.reserveSlots <- struct{}{}:
		return func() { <-c.reserveSlots }, nil
	default:
		reserveAppliesRefused.Add(1)
		return nil, fmt.Errorf("%w: the leader is applying %d reservations already", ErrCreateBackpressure, cap(c.reserveSlots))
	}
}

// applyEncodedLocal submits an already-encoded command to the local raft.
// Caller is responsible for verifying we're the leader before this point —
// raft itself returns ErrNotLeader if we lost leadership between the check
// and the Apply call, which is mapped back to cluster.ErrNotLeader.
func (c *Cluster) applyEncodedLocal(ctx context.Context, payload []byte) error {
	_, err := c.applyEncodedLocalResult(ctx, payload)
	return err
}

// applyEncodedLocalResult is applyEncodedLocal for the ops whose FSM answer
// the caller needs (an allocated token, say). Everything else discards it.
func (c *Cluster) applyEncodedLocalResult(ctx context.Context, payload []byte) (any, error) {
	result, _, err := c.applyEncodedLocalOutcome(ctx, payload, nil, nil)
	return result, err
}

// applyEncodedLocalOutcome is applyEncodedLocalResult plus whether the entry
// can still commit after an error (raftApplyOutcome), which the admission
// ledger needs to know when to let go of a hold. enqueued, when not nil, is
// called as soon as raft has taken the entry (or refused to), before the
// wait for its commit. settle, when not nil, gets the outcome once raft
// answers, even if the wait gave up first (awaitApply).
func (c *Cluster) applyEncodedLocalOutcome(ctx context.Context, payload []byte, enqueued func(), settle func(admissionOutcome)) (result any, outcome admissionOutcome, err error) {
	payload = c.stampActionLogCall(ctx, payload)
	done := beginRaftApply()
	defer func() { done(err) }()
	timeout := c.commitTimeout
	if dl, ok := ctx.Deadline(); ok {
		if remaining := time.Until(dl); remaining > 0 && remaining < timeout {
			timeout = remaining
		}
	}
	_, term := c.leaderTerm()
	f := c.raft.raft.Apply(payload, timeout)
	if enqueued != nil {
		enqueued()
	}
	return c.awaitApply(ctx, f, term, settle)
}

const (
	// applyLeaderLossGrace is how long a write still waits for raft's own
	// answer after this server stopped leading the term it was proposed in.
	// raft answers in-flight entries as it steps down, and the FSM keeps
	// applying the ones it already committed, so a real answer comes within
	// milliseconds; the grace only covers a slow FSM batch.
	applyLeaderLossGrace = 2 * time.Second
	// applyLeaderPollInterval is how often a waiting write checks that this
	// server still leads. A healthy commit answers well before the first check.
	applyLeaderPollInterval = 100 * time.Millisecond
)

// applyAnswer is raft's answer to one proposed entry.
type applyAnswer struct {
	result  any
	outcome admissionOutcome
	err     error
}

// awaitApply waits for raft's answer to f, proposed while this server led
// term. raft does not always answer: when it shuts down, a batch the leader
// has committed and queued for the FSM (raft's fsmMutateCh is buffered) is
// dropped if runFSM picks shutdownCh first, and the batch's futures have
// already left the leader's in-flight list, which is the only one the
// step-down answers. A bare f.Error() then blocks forever (the hang that
// TestClusterFaultLeaderChangeDuringConcurrentReserves/kill hit about 1 run
// in 12).
//
// So the caller is let go when its ctx ends, or when this server has stopped
// leading term and raft has still not answered after applyLeaderLossGrace.
// Both give outcomeUnknown, the same as raft's own ErrLeadershipLost: the
// entry may still commit, and every caller already treats ErrNotLeader as
// "retry the idempotent command". settle still gets the real outcome if raft
// answers later, so an admission hold whose caller went away is released by
// the commit, not kept for the rest of the term.
func (c *Cluster) awaitApply(ctx context.Context, f raft.ApplyFuture, term uint64, settle func(admissionOutcome)) (any, admissionOutcome, error) {
	answered := make(chan applyAnswer, 1)
	go func() {
		a := applyAnswerOf(f)
		if settle != nil {
			settle(a.outcome)
		}
		answered <- a
	}()
	grace, interval := c.applyWaitBounds()
	poll := time.NewTicker(interval)
	defer poll.Stop()
	var giveUp <-chan time.Time
	for {
		select {
		case a := <-answered:
			return a.result, a.outcome, a.err
		case <-ctx.Done():
			return nil, outcomeUnknown, fmt.Errorf("cluster: raft apply: %w", ctx.Err())
		case <-giveUp:
			return nil, outcomeUnknown, ErrNotLeader
		case <-poll.C:
			if giveUp != nil {
				continue
			}
			if leading, now := c.leaderTerm(); !leading || now != term {
				giveUp = time.After(grace)
			}
		}
	}
}

// applyWaitBounds returns awaitApply's grace and poll interval; tests shorten
// them.
func (c *Cluster) applyWaitBounds() (grace, interval time.Duration) {
	grace, interval = applyLeaderLossGrace, applyLeaderPollInterval
	if c.applyWaitBoundsHook != nil {
		grace, interval = c.applyWaitBoundsHook()
	}
	return grace, interval
}

// applyAnswerOf blocks until raft answers f and maps the answer to the
// cluster's errors. Every error the FSM returns gets the "cluster: fsm
// apply:" prefix. The leader's product refusals (team quota, placement
// rule, capacity) never come here: the leader decides them before it
// proposes the entry (admitHold), so they carry the check's own text, on
// the leader and after a hop (TestQuotaRefusalReadsTheSameOnEveryPath).
func applyAnswerOf(f raft.ApplyFuture) applyAnswer {
	if applyErr := f.Error(); applyErr != nil {
		outcome := raftApplyOutcome(applyErr)
		if errors.Is(applyErr, raft.ErrNotLeader) || errors.Is(applyErr, raft.ErrLeadershipLost) {
			return applyAnswer{outcome: outcome, err: ErrNotLeader}
		}
		return applyAnswer{outcome: outcome, err: fmt.Errorf("cluster: raft apply: %w", applyErr)}
	}
	response := f.Response()
	if appErr, ok := response.(error); ok && appErr != nil {
		return applyAnswer{outcome: outcomeSettled, err: fmt.Errorf("cluster: fsm apply: %w", appErr)}
	}
	if reassigned, ok := response.(reassignApplyResult); ok && reassigned.Changed {
		// This runs once on the leader after its FSM confirms the ownership
		// transition. Followers apply the same log entry but never execute this
		// wrapper, and a lost HTTP acknowledgement cannot erase the count. It
		// runs even when the caller stopped waiting: the transition happened.
		recordFailoverReassign()
	}
	return applyAnswer{result: response, outcome: outcomeSettled}
}

// forwardApplyToLeader posts an encoded raft command to the current leader's
// internal apply endpoint. Returns ErrNotLeader if no leader is known (so the
// caller can surface the same retry semantics as a stale local leader-check).
//
// The leader's InternalURL and a node-pinned mTLS client are required.
func (c *Cluster) forwardApplyToLeader(ctx context.Context, payload []byte) error {
	leader := c.Leader()
	if leader == "" {
		return ErrNotLeader
	}

	if c.currentInternalClient() == nil || c.gossip == nil {
		return ErrPeerInternalURLRequired
	}
	peerInternal := c.gossip.peerInternalURL(leader)
	if peerInternal == "" {
		return ErrPeerInternalURLRequired
	}
	endpoint := strings.TrimRight(peerInternal, "/") + InternalAPIPath
	return c.doLeaderApply(ctx, c.ClientForPeer(leader), endpoint, payload)
}

// doLeaderApply executes a node-pinned mTLS leader apply.
func (c *Cluster) doLeaderApply(ctx context.Context, client *http.Client, endpoint string, payload []byte) (err error) {
	done := beginLeaderForwardApply()
	defer func() { done(err) }()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("cluster: build leader-forward request: %w", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	SetPeerNodeIDHeader(req, c.nodeID)
	if c.patToken != "" {
		setPeerPAT(req, c.patToken)
	}
	resp, err := DoPeer(client, req)
	if err != nil {
		// A TLS failure (the leader's certificate does not verify, or it
		// refused this node's) is not a leader change: every retry fails
		// the same way until an operator fixes the certificates. It is
		// ErrClusterTLS (DoPeer), answered at once, and logged here with
		// the endpoint; the error carries the TLS reason, not the address.
		if errors.Is(err, ErrClusterTLS) {
			c.logLeaderTLSFailure(endpoint, err)
			return fmt.Errorf("cluster: leader-forward apply: %w", err)
		}
		// The node this one took for the leader did not answer: it stopped,
		// or lost the leadership along with its listener. That is a leader
		// change in progress, which callers retry (IsLeaderUnavailable). It
		// used to surface as an unclassified error, a 400 on the public API,
		// so an SDK gave up on a write a retry seconds later would have
		// committed. The caller's own cancellation stays what it is.
		if ctx.Err() == nil {
			return fmt.Errorf("%w: leader-forward apply: %v", ErrNotLeader, err)
		}
		// The caller's deadline ended during the forward (a slow leader):
		// DoPeer's error around the context error, without the URL, which
		// names the leader's internal address. Before a connection it is
		// ErrPeerUnavailable (a 503: nothing was sent); after one it is
		// ErrPeerReplyLost (a 504: the leader may have applied it).
		return fmt.Errorf("cluster: leader-forward apply: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return forwardApplyStatus(resp.StatusCode, strings.TrimSpace(string(body)))
}

// waitForLeader blocks until raft reports a leader or the deadline passes.
// A cancelled ctx wins over a leader that is already known: the caller has
// given up, so it gets ctx.Err() and does not go on to apply. Checking the
// leader first made the answer depend on whether an election had finished.
func (c *Cluster) waitForLeader(ctx context.Context, max time.Duration) error {
	deadline := time.Now().Add(max)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if leader, _ := c.raft.raft.LeaderWithID(); leader != "" {
			return nil
		}
		if time.Now().After(deadline) {
			return ErrNoLeader
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Members returns gossip-known members (self included), enriched with fresh
// capacity heartbeats where available.
func (c *Cluster) Members() []Member {
	if c.gossip == nil {
		return nil
	}
	return c.membersWithCapacity()
}

// LocalMembers returns the gossip membership view without capacity enrichment.
// Hot paths (list failover_ready) use this to avoid per-row Members() work.
func (c *Cluster) LocalMembers() []Member {
	if c == nil || c.gossip == nil {
		return nil
	}
	return c.gossip.members()
}

// LookupMember returns one gossip member by node ID without scanning the full
// membership list. Used by placement-page list hydration (O(owners)).
func (c *Cluster) LookupMember(id string) (Member, bool) {
	if c == nil || c.gossip == nil || id == "" {
		return Member{}, false
	}
	return c.gossip.lookupMember(id)
}

// IngressTargets aggregates live ingress-role members' gossiped PublicHost
// values. See aggregateIngressTargets for the partition / dedup / ordering
// rules — those are pinned by ingress_targets_test.go.
func (c *Cluster) IngressTargets() models.IngressTarget {
	if c.gossip == nil {
		return models.IngressTarget{Source: models.IngressTargetSourceUnknown}
	}
	return aggregateIngressTargets(c.gossip.members())
}

// SetLocalTemplateIDsProvider registers the Phase 6 PR-D callback used
// by the capacity lease cache to overlay Firecracker template inventory
// onto local heartbeats. Idempotent; passing nil unregisters. Wired by
// main.go after the service is attached. Single-node deployments and
// nodes without Firecracker enabled never call this and degrade to
// nil-provider behaviour (no LocalTemplateIDs on the snapshot, peers
// see the legacy "unknown, allow" placement).
func (c *Cluster) SetLocalTemplateIDsProvider(fn func() ([]string, bool)) {
	if c == nil || c.capacityLeases == nil {
		return
	}
	c.capacityLeases.SetLocalTemplateIDsProvider(fn)
}

// SetLocalTemplateCatalogProvider registers the all-lifecycle template
// catalogue callback used by administrative item routing.
func (c *Cluster) SetLocalTemplateCatalogProvider(fn func() ([]string, bool)) {
	if c == nil || c.capacityLeases == nil {
		return
	}
	c.capacityLeases.SetLocalTemplateCatalogProvider(fn)
}

// SetLocalWasmModuleIDsProvider registers the WASM module inventory callback.
func (c *Cluster) SetLocalWasmModuleIDsProvider(fn func() ([]string, bool)) {
	if c == nil || c.capacityLeases == nil {
		return
	}
	c.capacityLeases.SetLocalWasmModuleIDsProvider(fn)
}

// SetEgressGatewayReadyProvider registers the egress gateway readiness
// callback so this node's own lease advertises EgressGatewayReady
// (plans/egress-domain-filtering.md CEO D20). Peers read the same flag from
// this node's /v1/capacity.
func (c *Cluster) SetEgressGatewayReadyProvider(fn func() bool) {
	if c == nil || c.capacityLeases == nil {
		return
	}
	c.capacityLeases.SetEgressGatewayReadyProvider(fn)
}

// SetLocalSlotPoolsProvider registers the network-slot pool callback whose
// answer is overlaid onto this node's own capacity lease, matching what peers
// read from its /v1/capacity.
func (c *Cluster) SetLocalSlotPoolsProvider(fn func() []capacity.SlotPool) {
	if c == nil || c.capacityLeases == nil {
		return
	}
	c.capacityLeases.SetLocalSlotPoolsProvider(fn)
}

// SetLocalSnapshotFormatProvider registers the callback whose answer, the
// snapshot format this node's Firecracker writes, is overlaid onto this
// node's own capacity lease, matching what peers read from its
// /v1/capacity (plans/firecracker-v1.18-kvm.md §4.5).
func (c *Cluster) SetLocalSnapshotFormatProvider(fn func() string) {
	if c == nil || c.capacityLeases == nil {
		return
	}
	c.capacityLeases.SetLocalSnapshotFormatProvider(fn)
}

func (c *Cluster) membersWithCapacity() []Member {
	members := c.gossip.members()
	if c.capacityLeases == nil {
		return members
	}
	return c.capacityLeases.apply(members, time.Now())
}

// membersWithCapacityFor is membersWithCapacity for the named members only.
// The leader's reservation check needs each reservation's owner, not the
// fleet: the full copy and its lease overlay were a tenth of the leader's
// CPU at 500 workers (C18, bench-full-4). A name the index does not hold is
// left out, as the full list leaves out a member gossip no longer has.
func (c *Cluster) membersWithCapacityFor(nodeIDs []string) []Member {
	out := make([]Member, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if slices.ContainsFunc(out, func(m Member) bool { return m.NodeID == id }) {
			continue
		}
		if m, ok := c.gossip.memberByID(id); ok {
			out = append(out, m)
		}
	}
	if c.capacityLeases != nil {
		c.capacityLeases.applyInPlace(out, time.Now())
	}
	return out
}

// pendingLoadByNode is the load placement adds to each node's last capacity
// heartbeat: reservations still in flight (the FSM) plus load the FSM stopped
// counting at a promote or failover reassign that the heartbeat does not show
// yet (capacity_unreported.go). Without the second part a promoted sandbox
// counted nowhere until the next heartbeat (plan item C7).
//
// Look nodes up with of only AFTER reading the members the load is added to.
// That read re-reads this server's own admitter, which clears the entries the
// admitter now shows; looked up first, this server's last promote would count
// twice on the next create here. The cost of this order is a peer heartbeat
// stored between the two reads: its entries are gone while the copied member
// still has the older snapshot, so that one decision misses them, as every
// decision did before this change.
func (c *Cluster) pendingLoadByNode(now int64) pendingLoad {
	reserved, runtimes := c.fsm.pendingReservationLoadByNode(now)
	load := pendingLoad{reserved: reserved, runtimes: runtimes}
	if c.capacityLeases != nil {
		load.unreported = c.capacityLeases.unreported
	}
	return load
}

func (c *Cluster) Placements() []Placement {
	return c.PlacementsForShards(PlacementShardFilter{})
}

func (c *Cluster) PlacementsForShards(filter PlacementShardFilter) []Placement {
	if c.fsm == nil {
		return nil
	}
	return c.fsm.placementsForShards(filter)
}

func (c *Cluster) PlacementPage(req PlacementPageRequest) PlacementPageResponse {
	if c.fsm == nil {
		return PlacementPageResponse{}
	}
	if !c.PlacementViewCaughtUp() {
		// A page of a view that is still catching up is short of rows the
		// cluster holds. Non-authoritative is the existing "do not read
		// absence into this" answer: list fans out or 503s, reconcile skips.
		return PlacementPageResponse{}
	}
	return c.fsm.placementPage(req)
}

// PlacementOf returns the FSM record for sandboxID. Goes through f.get so the
// returned Placement is deep-cloned and safe to mutate without aliasing live
// FSM state (same guarantee as Placements).
func (c *Cluster) PlacementOf(sandboxID string) (Placement, bool) {
	if c.fsm == nil {
		return Placement{}, false
	}
	return c.fsm.get(sandboxID)
}

// authoritativePlacement reads one placement from the leader. Without raft
// (a single-process FSM) the local FSM is already the whole truth, so a miss
// there stands.
func (c *Cluster) authoritativePlacement(ctx context.Context, sandboxID string) (Placement, bool, error) {
	lookup := c.authoritativePlacementsHook
	if lookup == nil {
		if c.raft == nil || c.raft.raft == nil {
			return Placement{}, false, nil
		}
		lookup = c.AuthoritativePlacementsByIDs
	}
	got, err := lookup(ctx, []string{sandboxID})
	if err != nil {
		return Placement{}, false, err
	}
	placement, ok := got[sandboxID]
	return placement, ok, nil
}

// PlacementsByIDs returns hot placement rows for the given IDs (point lookups).
func (c *Cluster) PlacementsByIDs(ids []string) map[string]Placement {
	if c == nil || c.fsm == nil {
		return map[string]Placement{}
	}
	return c.fsm.placementsByIDs(ids)
}

// AuthoritativePlacementsByIDs serves destructive reconciliation from the
// current leader. Followers fetch the bounded result over the same node-pinned
// mTLS channel used for forwarded Raft operations; they never substitute a
// potentially stale local FSM read.
func (c *Cluster) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]Placement, error) {
	if c == nil || c.fsm == nil || (c.leaderTermHook == nil && (c.raft == nil || c.raft.raft == nil)) {
		return nil, errors.New("cluster: authoritative placement read unavailable")
	}
	if leading, _ := c.leaderTerm(); leading {
		// A new leader's copy can still name the owner from before a
		// failover, and the reconciler destroys a local copy on that answer.
		if err := c.LeaderReadReady(ctx); err != nil {
			return nil, err
		}
		return c.fsm.placementsByIDs(ids), nil
	}
	var out map[string]Placement
	if err := c.askLeaderPlacementsByIDs(ctx, ids, PublicInternalPlacementsByIDsPath+"?"+LeaderReadQuery, "authoritative placement read", &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]Placement{}
	}
	return out, nil
}

// askLeaderPlacementsByIDs posts ids to path, the leader's by-ids route
// with its query, over the node-pinned mTLS channel, and decodes a 200 into
// out. A 503 (the server asked no longer leads, or refused the read) is
// ErrNotLeader. what names the read in errors.
func (c *Cluster) askLeaderPlacementsByIDs(ctx context.Context, ids []string, path, what string, out any) error {
	if c.raft == nil || c.raft.raft == nil {
		return ErrNotLeader
	}
	ctx, cancel := context.WithTimeout(ctx, controlPlanePlacementRequestTimeout)
	defer cancel()
	leader := c.Leader()
	if leader == "" {
		return ErrNotLeader
	}
	if c.currentInternalClient() == nil || c.gossip == nil {
		return ErrPeerInternalURLRequired
	}
	peerInternal := c.gossip.peerInternalURL(leader)
	if peerInternal == "" {
		return ErrPeerInternalURLRequired
	}
	payload, err := json.Marshal(placementsByIDsRequest{IDs: ids})
	if err != nil {
		return fmt.Errorf("cluster: encode %s: %w", what, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(peerInternal, "/")+path, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("cluster: build %s: %w", what, err)
	}
	req.Header.Set("Content-Type", "application/json")
	SetPeerNodeIDHeader(req, c.nodeID)
	if c.patToken != "" {
		setPeerPAT(req, c.patToken)
	}
	resp, err := DoPeer(c.ClientForPeer(leader), req)
	if err != nil {
		return fmt.Errorf("cluster: %s: %w", what, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if resp.StatusCode == http.StatusServiceUnavailable {
			return ErrNotLeader
		}
		return fmt.Errorf("cluster: %s: status %d: %s", what, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if err := decodeControlPlaneJSON(resp.Body, out); err != nil {
		return fmt.Errorf("cluster: decode %s: %w", what, err)
	}
	return nil
}

// PlacementVersion returns the FSM's monotonic apply counter — bumps on
// every committed raft log entry. Exposed for metrics and as a tie-breaker
// for tests; the ingress reconciler uses SubscribePlacement to wake on
// apply rather than polling this counter.
func (c *Cluster) PlacementVersion() uint64 {
	if c.fsm == nil {
		return 0
	}
	return c.fsm.currentVersion()
}

// PlacementViewForShards on a Raft node: the view is the local FSM. The
// applied index is read first, so the view is current to at least it.
func (c *Cluster) PlacementViewForShards(filter PlacementShardFilter) ([]Placement, uint64) {
	v := c.PlacementVersion()
	return c.PlacementsForShards(filter), v
}

// SubscribePlacement returns a buffered (cap=1) wake channel that fires after
// every FSM apply on this node. Cancelling ctx removes the subscriber. See the
// Client.SubscribePlacement contract for semantics.
func (c *Cluster) SubscribePlacement(ctx context.Context) <-chan struct{} {
	if c.fsm == nil {
		return nil
	}
	ch := make(chan struct{}, 1)
	cancel := c.fsm.subscribe(ch)
	// Tie cleanup to the caller's context — when ctx fires, drop the
	// subscriber so the FSM doesn't keep handing it signals forever.
	go func() {
		<-ctx.Done()
		cancel()
	}()
	return ch
}

// Leader returns the node ID of the current raft leader. Empty if no leader.
func (c *Cluster) Leader() string {
	_, id := c.raft.raft.LeaderWithID()
	return string(id)
}

// LeaderAPIURL returns the API URL of the current leader, or empty if unknown.
// Used by the API wrapper to forward mutating raft writes to the leader.
func (c *Cluster) LeaderAPIURL() string {
	leader := c.Leader()
	if leader == "" {
		return ""
	}
	if leader == c.nodeID {
		return c.apiURL
	}
	return c.gossip.peerAPIURL(leader)
}

// ForwardHTTP is implemented in forward.go.

// Close shuts down gossip + raft. Idempotent.
func (c *Cluster) Close() error {
	var firstErr error
	c.unpublishCAKeyHeld()
	c.cutoffLink.close()
	if c.certRenewStop != nil {
		c.certRenewStop()
	}
	if c.caKeyFetchStop != nil {
		c.caKeyFetchStop()
	}
	if c.caPinsStop != nil {
		c.caPinsStop()
	}
	if c.tlsReloadStop != nil {
		c.tlsReloadStop()
	}
	if c.rolloutStop != nil {
		c.rolloutStop()
	}
	if c.joinServer != nil {
		if err := c.joinServer.Close(); err != nil {
			firstErr = fmt.Errorf("cluster: join server close: %w", err)
		}
	}
	if c.voterReconcileStop != nil {
		c.voterReconcileStop()
	}
	if c.cellGen.stop != nil {
		c.cellGen.stop()
	}
	if c.cellGenSelfStop != nil {
		c.cellGenSelfStop()
	}
	if c.deadOwnerLoopStop != nil {
		c.deadOwnerLoopStop()
	}
	if c.orphanRetryLoopStop != nil {
		c.orphanRetryLoopStop()
	}
	if c.obligationBatcherStop != nil {
		c.obligationBatcherStop()
	}
	if c.restoredFrozenGaugeStop != nil {
		c.restoredFrozenGaugeStop()
	}
	if c.reservationGCStop != nil {
		c.reservationGCStop()
	}
	if c.cellLimitsFileStop != nil {
		c.cellLimitsFileStop()
	}
	if c.selfDeleteStop != nil {
		c.selfDeleteStop()
	}
	if c.capacityLeaseStop != nil {
		c.capacityLeaseStop()
	}
	if c.ownerWatcherStop != nil {
		c.ownerWatcherStop()
	}
	if c.catchUpStop != nil {
		c.catchUpStop()
	}
	if c.gossip != nil {
		if err := c.gossip.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("cluster: gossip close: %w", err)
		}
	}
	// Gateways' sessions carry calls into the internal server: end them
	// first, with the same reason.
	if c.link != nil {
		if err := c.link.server.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("cluster: link close: %w", err)
		}
	}
	// Stop the internal HTTPS listener before closing raft so a peer that just
	// started a forward can see a clean shutdown rather than a mid-apply error.
	if c.internalServer != nil {
		if err := c.internalServer.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("cluster: internal server close: %w", err)
		}
	}
	if c.raft != nil {
		if err := c.raft.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("cluster: raft close: %w", err)
		}
	}
	return firstErr
}

// decodeGossipSecretKey parses the operator-provided gossip key. Empty input
// returns (nil, nil) — that's the plaintext path. Non-empty input must be
// base64-encoded and decode to 16, 24, or 32 bytes (AES-128/192/256-GCM).
// Anything else is rejected at boot rather than silently shipping plaintext.
func decodeGossipSecretKey(raw string) ([]byte, error) {
	if raw == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("SB_GOSSIP_SECRET_KEY must be base64-encoded: %w", err)
	}
	switch len(key) {
	case 16, 24, 32:
		return key, nil
	default:
		return nil, fmt.Errorf("SB_GOSSIP_SECRET_KEY must decode to 16, 24, or 32 bytes (got %d)", len(key))
	}
}

// deriveInternalAdvertiseURL computes the URL peers should use to dial this
// node's cluster-internal mTLS listener. Operator-provided
// SB_CLUSTER_INTERNAL_ADVERTISE wins; otherwise we synthesize from the bound
// listener's address. The synthesis path tries to keep the host portion
// non-bogus: if the listener bound 0.0.0.0/:: we'd otherwise advertise an
// unroutable address, so we fall back to the listen-config host (which the
// operator may have set sensibly) or finally to "127.0.0.1" so single-node /
// loopback test setups still work.
func deriveInternalAdvertiseURL(operator string, listenAddr string, boundAddr string) string {
	if operator != "" {
		return strings.TrimRight(operator, "/")
	}
	host, port := splitHostForAdvertise(boundAddr)
	if isUnspecifiedHost(host) {
		// Listener bound a wildcard. Prefer the configured listen host (if
		// operator set one explicitly), otherwise loopback.
		lhost, _ := splitHostForAdvertise(listenAddr)
		if !isUnspecifiedHost(lhost) && lhost != "" {
			host = lhost
		} else {
			host = "127.0.0.1"
		}
	}
	if host == "" {
		host = "127.0.0.1"
	}
	// An IPv6 host needs its brackets back: "https://::1:7002" is no URL,
	// and every peer would refuse it (validatePeerInternalURL).
	host = strings.Trim(host, "[]")
	if port == "" {
		if strings.Contains(host, ":") {
			return "https://[" + host + "]"
		}
		return "https://" + host
	}
	return "https://" + net.JoinHostPort(host, port)
}

// splitHostForAdvertise splits "host:port" tolerantly. Returns ("", "") on
// parse error so callers fall back to defaults.
func splitHostForAdvertise(addr string) (string, string) {
	if addr == "" {
		return "", ""
	}
	// net.SplitHostPort handles IPv6 brackets correctly; fall back to a manual
	// split if it fails (e.g. caller passed bare "host").
	h, p, err := splitHostPort(addr)
	if err != nil {
		return addr, ""
	}
	if p == 0 {
		return h, ""
	}
	return h, fmt.Sprintf("%d", p)
}

func isUnspecifiedHost(host string) bool {
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		return true
	}
	return false
}

// HealthyForReads is true once a leader is known. It does NOT mean the FSM
// has caught up with the leader; PlacementViewCaughtUp is that property.
func (c *Cluster) HealthyForReads() bool {
	if c.raft == nil {
		return false
	}
	last, _ := c.raft.raft.LeaderWithID()
	return last != ""
}
