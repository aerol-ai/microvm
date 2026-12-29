package service

import (
	"strings"
	"sync"
	"sync/atomic"
)

// A new remote cell's workers wait for the gateways' root (#2467). The
// chart makes the root ConfigMap empty; the first gateway pass fills it,
// and kubelet then updates each worker's mount, which takes up to about 2
// minutes. Until the worker pins that root and reads the gateways'
// approval keys, it cannot check an API token, and every call that lands
// on it gets 503 "identity data is stale on this node". The SDKs retry a
// 503 for about 15 to 18 s, so a customer's first program on a new cell
// failed.
//
// So a remote cell's worker reports not ready (/ready) and full (its
// capacity heartbeat says it cannot admit, with the reason) until it pins
// a root and holds a live approval key. Placement then sends it no create,
// and the operator does not call the node Serving: the wait moves to
// install time, where the operator sees it. No new credential is needed.
//
// It latches. Once a worker has both, a later problem with the ConfigMap
// or the keys never takes a running node out: that shows in the alerts
// (SandboxdGatewayRootMissing, SandboxdTokenRecordsUnchecked) and in the
// 503s of the calls it cannot check. Every other node never waits: a
// gateway (a signer holds its own root at once), a worker with no root
// file (a machine-install remote cell has no gateway signer), and every
// node that is not a remote cell's.

// gatewayRootReadyState is the latch, and the single flight of the check.
type gatewayRootReadyState struct {
	ready atomic.Bool
	mu    sync.Mutex
	// kicking is set while a key read the check started runs, so a probe
	// every 5 s starts at most one.
	kicking atomic.Bool
}

// gatewayRootGated reports whether this node waits for the gateways' root
// before it takes traffic: a remote cell's worker that mounts the root
// ConfigMap.
func (s *Service) gatewayRootGated() bool {
	return s.remoteDataNode() && !s.cfg.IsIngress() && strings.TrimSpace(s.cfg.GatewayRootFile) != ""
}

// gatewayRootWait is why this worker should take no traffic and no
// placement yet, or "" when it may. Past the latch it is one atomic load.
// Before it, a check reads the root file (a few hundred bytes) and the
// key mirror's state, never the network: a missing approval key starts
// one background read of the keys (refreshIfDue, spaced 5 s apart).
func (s *Service) gatewayRootWait() string {
	r := &s.gatewayRootReady
	if r.ready.Load() || !s.gatewayRootGated() {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ready.Load() {
		return ""
	}
	if len(s.gatewayRoots()) == 0 {
		return "this worker pins no gateway root yet: its mount of the root ConfigMap is empty (a new install fills it within about 2.5 minutes)"
	}
	m := s.gatewayMirror()
	if _, _, ok := m.approvalKeys(); !ok {
		if r.kicking.CompareAndSwap(false, true) {
			go func() {
				defer r.kicking.Store(false)
				m.refreshIfDue()
			}()
		}
		return "this worker pins the gateway root but holds no gateway approval key yet, so it cannot check an API token"
	}
	r.ready.Store(true)
	if s.logger != nil {
		s.logger.Info("gateway root: this worker pins the gateway root and holds an approval key; it reports ready and takes placements now")
	}
	return ""
}
