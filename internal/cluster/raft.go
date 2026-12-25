package cluster

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"
	raftwal "github.com/hashicorp/raft-wal"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// raftTransportTimeout bounds each raft RPC's write and read, on both the
// TLS and the plain TCP transport. The pipeline stall guard derives its
// limit from it (raftPipelineStallFactor), so they move together.
const raftTransportTimeout = 10 * time.Second

const (
	raftLogBoltFilename = "raft-log.bolt"
	raftLogWALDirname   = raftlogdir.DefaultName
	raftStableFilename  = "raft-stable.bolt"
)

// closableLogStore is raft.LogStore plus Close. raft.LogStore itself has no
// Close, but both BoltStore and raft-wal.WAL do — raftNode and recovery need
// a single type that covers both formats.
type closableLogStore interface {
	raft.LogStore
	io.Closer
}

// raftNode wraps the raft instance plus its on-disk stores so Close can shut
// them down in the right order.
type raftNode struct {
	raft      *raft.Raft
	transport *raft.NetworkTransport
	// pipelines is transport plus the stall guard on replication pipelines
	// (raft_pipeline_guard.go).
	pipelines *pipelineGuardTransport
	// heartbeats is the transport raft was given: pipelines plus the gate
	// Close shuts before it closes the stores (raft_heartbeat_gate.go).
	heartbeats *heartbeatGateTransport
	// peers is the Raft peer rule on the TLS transport (raft_peer.go); nil
	// on the plain TCP transport.
	peers     *raftPeerPolicy
	logStore  closableLogStore
	stableStr *raftboltdb.BoltStore
	snaps     raft.SnapshotStore
	logger    *slog.Logger
}

// raftSetupConfig captures the inputs setupRaft needs.
type raftSetupConfig struct {
	NodeID        string
	BindAddr      string // listen address for raft TCP transport
	AdvertiseAddr string // address peers should reach us at
	DataDir       string // directory for log/stable/snapshot stores
	// WALDir is SB_RAFT_WAL_DIR: the raft-wal log on a disk of its own. ""
	// keeps it in DataDir. internal/raftlogdir decides, and keeps it where
	// the node first put it.
	WALDir           string
	BootstrapCluster bool // single-node bootstrap flag
	// TLS, when non-nil, switches the transport from plaintext TCP to mTLS via
	// a custom StreamLayer. Both peer connect AND peer accept require a cert
	// chained to the cluster CA — the same property the cluster-internal HTTP
	// listener uses. nil is reserved for isolated unit tests; cluster
	// configuration requires TLS.
	TLS *ClusterTLS
	// RequireServerRole is SB_CLUSTER_RAFT_REQUIRE_ROLE: the Raft transport
	// refuses a certificate that names no role, and setup refuses this
	// node unless its own certificate names server (raft_peer.go).
	RequireServerRole bool
}

// testTuneRaft is set only by this package's TestMain, to shorten Raft's
// timers for in-process test clusters; it is nil in every binary. With raft's
// default 1 s heartbeat and election timeouts, each test cluster waited 1-2 s
// to elect a leader before its test could start: 133 tests took 1-2.5 s
// each, 254 s of the package's 623 s.
var testTuneRaft func(*raft.Config)

// Snapshot cadence. A snapshot copies every placement while Apply waits
// (raft calls Snapshot and Apply from one goroutine): 8.7 ms and 1.9 MiB at
// 10k placements, 100 ms and 19 MiB at 100k (BenchmarkFSMSnapshot, M1 Max,
// minimal specs; real specs are bigger). The cadence used to be 30 s / 1,024 entries "to keep the log
// small", but raft keeps TrailingLogs (10,240) entries after every snapshot
// anyway, so the log was never smaller: the stalls just came 4 to 8 times
// as often. These are the library's defaults, set here so a raft upgrade
// cannot move them unseen. A restart replays up to ~8k entries since the
// newest snapshot; an apply costs a few µs (BenchmarkFSMValidateHostPortAt10K:
// 2.9 µs), so that is tens of ms. recovery_store.go sizes the snapshot's blob
// fsyncs for SnapshotThreshold.
const (
	raftSnapshotInterval  = 120 * time.Second
	raftSnapshotThreshold = 8192
)

// newRaftConfig is the production raft config for nodeID.
func newRaftConfig(nodeID string, logger *slog.Logger) *raft.Config {
	rcfg := raft.DefaultConfig()
	rcfg.LocalID = raft.ServerID(nodeID)
	// Bridge raft's hclog to our slog. We accept some log-level lossiness in
	// exchange for not running two log destinations.
	rcfg.Logger = hclogAdapter(logger)
	rcfg.SnapshotInterval = raftSnapshotInterval
	rcfg.SnapshotThreshold = raftSnapshotThreshold
	return rcfg
}

// setupRaft starts a raft node with the placement FSM. On success the caller
// owns shutdown via raftNode.Close.
func setupRaft(cfg raftSetupConfig, fsm *placementFSM, logger *slog.Logger) (*raftNode, error) {
	if cfg.NodeID == "" {
		return nil, fmt.Errorf("raft setup: NodeID required")
	}
	if cfg.AdvertiseAddr == "" {
		cfg.AdvertiseAddr = cfg.BindAddr
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("raft setup: mkdir %s: %w", cfg.DataDir, err)
	}

	rcfg := newRaftConfig(cfg.NodeID, logger)
	if testTuneRaft != nil {
		testTuneRaft(rcfg)
	}

	// Format detection BEFORE recovery: if raft-log.bolt is present keep Bolt
	// (existing nodes); otherwise open raft-wal. Detection keys off the bolt
	// file existing — a bolt file is never byte-empty — not a fuzzy
	// "non-empty dir". Mixed-format clusters are safe (store is node-local).
	logStore, err := openRaftLogStore(cfg.DataDir, cfg.WALDir, logger)
	if err != nil {
		return nil, err
	}
	stableStore, err := raftboltdb.NewBoltStore(filepath.Join(cfg.DataDir, raftStableFilename))
	if err != nil {
		_ = logStore.Close()
		return nil, fmt.Errorf("raft setup: bolt stable store: %w", err)
	}
	snaps, err := raft.NewFileSnapshotStoreWithLogger(cfg.DataDir, 3, hclogAdapter(logger))
	if err != nil {
		_ = logStore.Close()
		_ = stableStore.Close()
		return nil, fmt.Errorf("raft setup: snapshot store: %w", err)
	}

	// A server whose build is below the cluster's active version refuses to
	// start before Raft can vote, apply or serve (boot_version_guard.go).
	// With no snapshot it reads the log here, before the Raft port opens;
	// otherwise Restore asks the guard, in recovery and in NewRaft below.
	guard := newBootVersionGuard(cfg.NodeID, fsmOpsVersion, logStore)
	if err := guard.checkWithoutSnapshot(snaps); err != nil {
		_ = logStore.Close()
		_ = stableStore.Close()
		return nil, guard.refusedOr(fmt.Errorf("raft setup: %w", err), logger)
	}
	fsm.bootGuard.Store(guard)
	defer fsm.bootGuard.Store(nil)

	advertise, err := raftAdvertiseAddr(cfg.AdvertiseAddr)
	if err != nil {
		_ = logStore.Close()
		_ = stableStore.Close()
		return nil, fmt.Errorf("raft setup: resolve advertise addr %q: %w", cfg.AdvertiseAddr, err)
	}
	var transport *raft.NetworkTransport
	var peers *raftPeerPolicy
	if cfg.TLS != nil {
		if err := checkOwnRaftCertificate(cfg.TLS, cfg.RequireServerRole, logger); err != nil {
			_ = logStore.Close()
			_ = stableStore.Close()
			return nil, err
		}
		// mTLS path: build a TLS StreamLayer ourselves and hand it to
		// NewNetworkTransport. raft.NewTCPTransport doesn't expose this seam,
		// which is why we duplicate the binding logic. Every Raft peer must
		// show a server's certificate (raft_peer.go), and cfg.TLS tracks the
		// connections for the role pins (ca_pins.go).
		peers = newRaftPeerPolicy(cfg.RequireServerRole, fsm.peerTrustSnapshot, logger)
		stream, terr := newRaftStreamLayer(cfg.TLS, cfg.BindAddr, advertise, cfg.TLS.serverConfig(), cfg.TLS.clientConfig(), peers)
		if terr != nil {
			_ = logStore.Close()
			_ = stableStore.Close()
			return nil, fmt.Errorf("raft setup: tls transport on %q: %w", cfg.BindAddr, terr)
		}
		transport = raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{
			Stream:                stream,
			MaxPool:               3,
			Timeout:               raftTransportTimeout,
			Logger:                hclogAdapter(logger),
			ServerAddressProvider: nil,
		})
	} else if name, ok := advertise.(nameAddr); ok {
		stream, serr := newTCPStreamLayer(cfg.BindAddr, name)
		if serr != nil {
			_ = logStore.Close()
			_ = stableStore.Close()
			return nil, fmt.Errorf("raft setup: tcp transport on %q: %w", cfg.BindAddr, serr)
		}
		transport = raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{
			Stream:  stream,
			MaxPool: 3,
			Timeout: raftTransportTimeout,
			Logger:  hclogAdapter(logger),
		})
	} else {
		transport, err = raft.NewTCPTransportWithLogger(cfg.BindAddr, advertise, 3, raftTransportTimeout, hclogAdapter(logger))
		if err != nil {
			_ = logStore.Close()
			_ = stableStore.Close()
			return nil, fmt.Errorf("raft setup: tcp transport on %q: %w", cfg.BindAddr, err)
		}
	}

	// A restore's request (cell_generation_marker.go) is read before
	// recovery: both write the same marker, and a marker already written
	// keeps its nonce and the smaller cut.
	if err := markRestoredGeneration(cfg.DataDir, cfg.NodeID, logStore, snaps, logger); err != nil {
		_ = transport.Close()
		_ = logStore.Close()
		_ = stableStore.Close()
		return nil, fmt.Errorf("raft setup: %w", err)
	}
	if err := maybeRecoverRaftClusterFromPeersFile(cfg, rcfg, fsm, logStore, stableStore, snaps, transport, logger); err != nil {
		_ = transport.Close()
		_ = logStore.Close()
		_ = stableStore.Close()
		return nil, guard.refusedOr(err, logger)
	}

	pipelines := newPipelineGuardTransport(transport, raftPipelineStallFactor*raftTransportTimeout, logger)
	heartbeats := newHeartbeatGateTransport(pipelines)
	installRaftStepMetrics()
	r, err := raft.NewRaft(rcfg, fsm, logStore, stableStore, snaps, heartbeats)
	// Raft's goroutines run from here: a snapshot the leader sends later is
	// not this check's business.
	fsm.bootGuard.Store(nil)
	if err != nil {
		_ = transport.Close()
		_ = logStore.Close()
		_ = stableStore.Close()
		return nil, guard.refusedOr(fmt.Errorf("raft setup: NewRaft: %w", err), logger)
	}
	peers.setServers(raftServersOf(r))

	if cfg.BootstrapCluster {
		bootstrap := raft.Configuration{
			Servers: []raft.Server{{
				ID:      raft.ServerID(cfg.NodeID),
				Address: transport.LocalAddr(),
			}},
		}
		// BootstrapCluster errors when state already exists — that's fine on
		// restart of a previously-bootstrapped node, ignore via type-check.
		f := r.BootstrapCluster(bootstrap)
		if err := f.Error(); err != nil && err != raft.ErrCantBootstrap {
			logger.Warn("raft bootstrap returned non-fatal error", "err", err)
		}
	}

	return &raftNode{
		raft:       r,
		transport:  transport,
		pipelines:  pipelines,
		heartbeats: heartbeats,
		peers:      peers,
		logStore:   logStore,
		stableStr:  stableStore,
		snaps:      snaps,
		logger:     logger,
	}, nil
}

// openRaftLogStore picks Bolt or WAL by on-disk format. Existing
// raft-log.bolt → Bolt (no conversion). Absent → WAL, in the directory
// raftlogdir.Resolve picks: raft-wal/ under dataDir, or walDir
// (SB_RAFT_WAL_DIR) on a node that started with it.
// Reverting a WAL node is NOT in-place: drain → rejoin with bolt build +
// fresh DataDir (see setup/runbooks/lost-quorum-recovery.md).
func openRaftLogStore(dataDir, walDir string, logger *slog.Logger) (closableLogStore, error) {
	boltPath := filepath.Join(dataDir, raftLogBoltFilename)
	if st, err := os.Stat(boltPath); err == nil {
		if st.IsDir() {
			// A directory named raft-log.bolt is a corrupt layout, not a
			// signal to open WAL — BoltStore would also refuse it.
			return nil, fmt.Errorf("raft setup: bolt log store: %s is a directory", boltPath)
		}
		store, err := raftboltdb.NewBoltStore(boltPath)
		if err != nil {
			return nil, fmt.Errorf("raft setup: bolt log store: %w", err)
		}
		if logger != nil {
			logger.Info("raft log store: boltdb (existing raft-log.bolt)")
			if walDir != "" {
				logger.Warn("SB_RAFT_WAL_DIR is ignored: this node keeps its Raft log in raft-log.bolt", "dir", walDir)
			}
		}
		return store, nil
	} else if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("raft setup: stat log store: %w", err)
	}

	walDir, err := raftlogdir.Resolve(dataDir, walDir)
	if err != nil {
		return nil, fmt.Errorf("raft setup: %w", err)
	}
	if err := os.MkdirAll(walDir, 0o700); err != nil {
		return nil, fmt.Errorf("raft setup: mkdir wal dir: %w", err)
	}
	store, err := raftwal.Open(walDir, raftwal.WithLogger(hclogAdapter(logger)))
	if err != nil {
		return nil, fmt.Errorf("raft setup: wal log store: %w", err)
	}
	if logger != nil {
		logger.Info("raft log store: raft-wal", "dir", walDir)
	}
	return store, nil
}

// detectRaftLogStoreFormat is the unit-test seam for format detection.
// Returns "bolt", "wal", or "" when dataDir is unusable.
func detectRaftLogStoreFormat(dataDir string) string {
	boltPath := filepath.Join(dataDir, raftLogBoltFilename)
	if st, err := os.Stat(boltPath); err == nil && !st.IsDir() {
		return "bolt"
	}
	return "wal"
}

func (r *raftNode) Close() error {
	// Order matters: shut raft first (it will stop using the transport and
	// stores), then close transport + stores.
	var firstErr error
	if r.raft != nil {
		var closePipelines func() int
		if r.pipelines != nil {
			closePipelines = r.pipelines.closePipelines
		}
		if err := awaitRaftShutdown(r.raft.Shutdown(), raftShutdownGrace, closePipelines, r.logger); err != nil {
			firstErr = fmt.Errorf("raft shutdown: %w", err)
		}
	}
	// raft.Shutdown does not wait for a heartbeat the transport is still
	// handing to raft, and that heartbeat may write the term to the stable
	// store: wait for it before the stores close (raft_heartbeat_gate.go).
	if r.heartbeats != nil {
		r.heartbeats.closeHeartbeats()
	}
	if r.transport != nil {
		_ = r.transport.Close()
	}
	if r.logStore != nil {
		if err := r.logStore.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("close log store: %w", err)
		}
	}
	if r.stableStr != nil {
		if err := r.stableStr.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("close stable store: %w", err)
		}
	}
	return firstErr
}

// hclogAdapter wraps an *slog.Logger as an hclog.Logger so we don't run two
// log frameworks. Mapping is best-effort — Trace folds into Debug.
func hclogAdapter(l *slog.Logger) hclog.Logger {
	return hclog.New(&hclog.LoggerOptions{
		Name:   "raft",
		Output: hclogWriter{l: l},
		Level:  hclog.Info,
	})
}

// hclogWriter is the io.Writer hclog writes to. It forwards each line as a
// single Info-level slog message, which is good enough for raft's chatter.
type hclogWriter struct{ l *slog.Logger }

func (w hclogWriter) Write(p []byte) (int, error) {
	w.l.Info(string(p))
	return len(p), nil
}
