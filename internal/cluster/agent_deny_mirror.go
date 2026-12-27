package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// A worker or ingress node's copy of the deny set (fsm_node_deny.go) and of
// the revoked cert keys (fsm_join.go). It holds no Raft state, so it polls
// the server tier the way it keeps its API token copy: GET
// denied-nodes?since=V every denyMirrorInterval, 304 while nothing changed.
// A reply replaces the copy only when its version is newer than the one
// held, so a server that lags another never hands back an older set; a
// newer one may drop an ID, which is a fresh join replacing its deny
// record. Lookups are map reads; nothing on the request path waits on a
// poll.
//
// Until the first poll lands the set is empty, so a worker that boots while
// a deleted node is still running may accept that node's calls for one poll
// interval. Every server refuses it from its FSM in that time, so the node
// can neither apply a Raft write nor reach the control plane.

// denyMirrorInterval is how often a worker polls. A delete is an operator
// action; 5 s matches the token mirror's sync interval.
const denyMirrorInterval = 5 * time.Second

type agentDenyMirror struct {
	mu      sync.RWMutex
	set     map[string]bool
	revoked map[string]int64 // cert key hash -> expires (unix nano)
	// cutoffs are the by-identity tombstones (RevokedKey.byNodeID), by
	// node ID: every cert for the ID issued before the delete is refused.
	cutoffs map[string]certCutoff
	version uint64

	// A cell generation reset (a restore; cell_generation_followers.go)
	// puts the cell's version below this copy's, so the version rule above
	// would drop every answer until the new history passed the old one.
	// beginReset sets version to 0 and resetPending, and the next poll's
	// answer is taken whatever its version. epoch counts resets: an answer
	// to a poll sent before one belongs to the old history and is dropped.
	resetPending bool
	epoch        uint64
	// The key tombstones held at a reset are carried until they expire
	// (plans/cell-generation-id.md 2.4, Q4): a delete the restored history
	// lost still refuses the deleted node's certificate. Plain deny ids are
	// not carried; every join path and adopt writes an admitted key, so a
	// key covers the node.
	carriedRevoked map[string]int64
	carriedCutoffs map[string]certCutoff
	// kick asks the poll loop to poll now (cap 1).
	kick chan struct{}
}

// oldCert reports whether a cert for nodeID issued at notBefore predates
// the node's delete (a live by-identity tombstone, held or carried).
func (m *agentDenyMirror) oldCert(nodeID string, notBefore time.Time, now int64) bool {
	if m == nil || nodeID == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if c, ok := m.cutoffs[nodeID]; ok && c.refuses(notBefore, now) {
		return true
	}
	c, ok := m.carriedCutoffs[nodeID]
	return ok && c.refuses(notBefore, now)
}

// revokedKey reports whether keyHash is a live tombstone, held or carried.
func (m *agentDenyMirror) revokedKey(keyHash string, now int64) bool {
	if m == nil || keyHash == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if exp, ok := m.revoked[keyHash]; ok && now < exp {
		return true
	}
	exp, ok := m.carriedRevoked[keyHash]
	return ok && now < exp
}

// beginReset starts a cell generation reset: the live key tombstones are
// carried, and the next answer is taken whatever its version.
func (m *agentDenyMirror) beginReset(now int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, exp := range m.revoked {
		if now < exp && exp > m.carriedRevoked[k] {
			if m.carriedRevoked == nil {
				m.carriedRevoked = map[string]int64{}
			}
			m.carriedRevoked[k] = exp
		}
	}
	for id, c := range m.cutoffs {
		// Of two cutoffs for one node, the later delete refuses every cert
		// the earlier one does.
		if now < c.expires && c.before >= m.carriedCutoffs[id].before {
			if m.carriedCutoffs == nil {
				m.carriedCutoffs = map[string]certCutoff{}
			}
			m.carriedCutoffs[id] = c
		}
	}
	m.version = 0
	m.resetPending = true
	m.epoch++
}

// pollState is the cursor to send and the reset epoch it belongs to.
func (m *agentDenyMirror) pollState() (since, epoch uint64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.version, m.epoch
}

// resetting reports whether a reset waits for its first answer.
func (m *agentDenyMirror) resetting() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.resetPending
}

// kickPoll asks the poll loop to poll now.
func (m *agentDenyMirror) kickPoll() {
	m.mu.RLock()
	kick := m.kick
	m.mu.RUnlock()
	if kick == nil {
		return
	}
	select {
	case kick <- struct{}{}:
	default:
	}
}

func (m *agentDenyMirror) has(nodeID string) bool {
	if m == nil || nodeID == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.set[nodeID]
}

func (m *agentDenyMirror) cursor() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.version
}

// merge takes resp when it is newer and returns the IDs it added.
func (m *agentDenyMirror) merge(resp DeniedNodesResponse) []string {
	return m.mergeAt(resp, time.Now().UnixNano())
}

// mergeAt is merge at now: tombstones already past their life are not
// kept, so the copy holds only what can still refuse a cert (J10).
func (m *agentDenyMirror) mergeAt(resp DeniedNodesResponse, now int64) []string {
	m.mu.RLock()
	epoch := m.epoch
	m.mu.RUnlock()
	added, _ := m.mergePolled(resp, now, epoch)
	return added
}

// mergePolled is mergeAt for an answer to a poll sent at epoch. It reports
// whether the answer was taken. An answer from before a reset is dropped;
// the first answer after one is taken whatever its version, since the
// restored cell's version may be below this copy's.
func (m *agentDenyMirror) mergePolled(resp DeniedNodesResponse, now int64, epoch uint64) ([]string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if epoch != m.epoch {
		return nil, false
	}
	if !m.resetPending && resp.Version <= m.version {
		return nil, false
	}
	m.resetPending = false
	for k, exp := range m.carriedRevoked {
		if now >= exp {
			delete(m.carriedRevoked, k)
		}
	}
	for id, c := range m.carriedCutoffs {
		if now >= c.expires {
			delete(m.carriedCutoffs, id)
		}
	}
	set := make(map[string]bool, len(resp.Nodes))
	var added []string
	for _, rec := range resp.Nodes {
		if rec.NodeID == "" || set[rec.NodeID] {
			continue
		}
		set[rec.NodeID] = true
		if !m.set[rec.NodeID] {
			added = append(added, rec.NodeID)
		}
	}
	revoked := make(map[string]int64, len(resp.RevokedKeys))
	cutoffs := map[string]certCutoff{}
	for _, k := range resp.RevokedKeys {
		switch {
		case k.KeyHash == "" || now >= k.ExpiresUnixNano:
		case k.byNodeID():
			cutoffs[k.NodeID] = certCutoff{before: k.IssuedBeforeUnixNano, expires: k.ExpiresUnixNano}
		default:
			revoked[k.KeyHash] = k.ExpiresUnixNano
		}
	}
	m.set, m.revoked, m.cutoffs, m.version = set, revoked, cutoffs, resp.Version
	return added, true
}

// IsNodeDenied reports whether nodeID was deleted, from the mirror.
func (a *Agent) IsNodeDenied(nodeID string) bool {
	if a == nil {
		return false
	}
	return a.deny.has(nodeID)
}

// refuseDeniedPeer is the internal listener's deny check on a worker.
func (a *Agent) refuseDeniedPeer(nodeID string) bool {
	if !a.deny.has(nodeID) {
		return false
	}
	a.denyHits.hit(denyHitPeer, nodeID)
	return true
}

// syncDenied runs one poll. A server on a build without the route answers
// 404: it cannot hold a record either (the write gate), so that is "none".
func (a *Agent) syncDenied(ctx context.Context) error {
	since, epoch := a.deny.pollState()
	path := PublicInternalDeniedNodesPath + "?since=" + strconv.FormatUint(since, 10)
	body, err := a.fetchControlPlaneRaw(ctx, path)
	// A refusal of this node as deleted is the only sign a worker gets
	// that the cell deleted it (self_deleted.go, #2010).
	a.noteSelfDeletedPoll(err, time.Now())
	var resp DeniedNodesResponse
	switch {
	case isStatus(err, http.StatusNotModified) || isStatus(err, http.StatusNotFound):
		// Nothing newer than since. After a reset since is 0, so the cell
		// holds no record at all: that is the answer to take.
		if since != 0 || !a.deny.resetting() {
			return nil
		}
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(body, &resp); err != nil {
			return fmt.Errorf("cluster: decode denied nodes: %w", err)
		}
	}
	added, _ := a.deny.mergePolled(resp, time.Now().UnixNano(), epoch)
	if len(added) == 0 {
		return nil
	}
	for _, id := range added {
		a.invalidatePeerClient(id)
	}
	// Drop them from the member view now rather than at the next refresh.
	a.gossip.applyDenySet()
	if a.logger != nil {
		a.logger.Info("cluster agent: deny set updated", "added", added, "version", resp.Version)
	}
	return nil
}

// startDenyMirror polls until Close, and at once when a reset asks.
func (a *Agent) startDenyMirror(every time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	a.denyMirrorStop = cancel
	a.deny.mu.Lock()
	if a.deny.kick == nil {
		a.deny.kick = make(chan struct{}, 1)
	}
	kick := a.deny.kick
	a.deny.mu.Unlock()
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			if err := a.syncDenied(ctx); err != nil && ctx.Err() == nil && a.logger != nil {
				a.logger.Debug("cluster agent: deny set poll failed; keeping the current copy", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-kick:
			}
		}
	}()
}
