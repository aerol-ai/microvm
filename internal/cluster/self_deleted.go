package cluster

import (
	"context"
	"crypto/x509"
	"errors"
	"expvar"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// A node the cell deleted stops its sandboxes (#2010).
//
// `aerolvm delete node` writes a deny record (fsm_node_deny.go). From its
// commit every server refuses the node's internal calls with
// ErrPeerDeleted, so the node can no longer learn that its sandboxes moved
// or were deleted: its owner watcher and its reconcile cannot reach the
// cell. Before, nothing on the node acted on that, and a force-deleted
// node's sandboxes ran on until someone stopped its host.
//
// Now the node latches "deleted" for the rest of the process, and the
// service stops its sandboxes and refuses new ones
// (internal/service/self_delete_fence.go). It destroys nothing: disks and
// rows stay until the machine joins again or is wiped, so a wrong delete
// costs a restart of the workload, not its data.
//
// What counts as the sign:
//
//   - A worker or ingress node (Agent) reads the refusal itself: its deny
//     mirror's poll (agent_deny_mirror.go) answered 403 ErrPeerDeleted
//     with HeaderPeerDeletedCert. A server refuses a denied node by its
//     ID, but marks the refusal only when the deny record also covers the
//     cert the call presented (denyCoversCert). A server that is behind,
//     in a minority partition or restored from a snapshot taken between a
//     delete and a fresh join of the same ID, still refuses the ID, but
//     the new lifetime's cert is from after the delete and has a new key,
//     so its refusal is not marked. An unmarked refusal (also every one
//     from a server older than this rule), a 503, a membership refusal,
//     or a network error never counts.
//   - Once a fresh join of the same ID replaces the deny record, the
//     servers no longer refuse the ID, and an old process that still runs
//     is refused for its cert instead: ErrPeerKeyRevoked (#2403). The
//     server marks that refusal the same way, and only when a delete of
//     this ID covers the cert (lifetimeEnded): the cutoff the fresh join
//     wrote refuses it, or its key is a tombstone of this ID. A key
//     refusal is also how a node can be refused for a short time around
//     a rekey, but that one is ErrPeerKeyNotAdmitted (a key the server has
//     not seen yet), and no server ever marks it.
//   - A server or mixed node (Cluster) reads its own FSM with the same
//     rule: a deny record for its ID that covers its own cert, or after a
//     fresh join of its ID, a cutoff or key tombstone of its ID that
//     covers its own cert. A replay that passes through the old deny on
//     its way to the new admit never counts. A server the cell removed
//     from Raft before it applied its own deny never learns of it, and
//     runs on as before.
//
// The sign must hold on two checks at least denyMirrorInterval apart, with
// no other answer between them: one answer from one server does not stop
// a node's sandboxes. The latch lives in the process and is never written
// down. A restart with the old identity is refused again and latches again
// within about two polls; a fresh join brings a new identity, which is
// not refused, while the old process, refused for its cert, latches too.

// selfDeletedGauge is aerolvm_cluster_self_deleted: 1 once this process
// has latched, else 0.
var selfDeletedGauge = expvar.NewInt("aerolvm_cluster_self_deleted")

// SelfDeleteNotifier is implemented by Cluster and Agent. Like
// DeniedNodeChecker it is not part of Client: Noop is a single node, which
// nothing can delete.
type SelfDeleteNotifier interface {
	// SelfDeleted is closed once this process has learned that the cell
	// deleted its node. It is never reopened.
	SelfDeleted() <-chan struct{}
}

// selfDeletedLog is the line at the latch, on every role.
const selfDeletedLog = "cluster: the cell deleted this node (aerolvm delete node); stopping its sandboxes and refusing new ones. Disks and records are kept. Join the machine again with a new join token to use it"

// selfDeleteLatch is the two-check rule. The zero value is ready.
type selfDeleteLatch struct {
	mu sync.Mutex
	// every is the least gap between the two checks; 0 is
	// denyMirrorInterval.
	every time.Duration
	// first is the first check of the current run that saw the sign;
	// zero when the last check did not.
	first   time.Time
	latched bool
	done    chan struct{}
}

func (l *selfDeleteLatch) doneLocked() chan struct{} {
	if l.done == nil {
		l.done = make(chan struct{})
	}
	return l.done
}

// wait is closed once the latch is set.
func (l *selfDeleteLatch) wait() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.doneLocked()
}

// observe records one check at now; deleted says it saw the sign. It
// reports whether this call set the latch. A check without the sign ends
// the run; one with it, sooner than every after the run's first, neither
// ends it nor counts (a kicked poll).
func (l *selfDeleteLatch) observe(deleted bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.latched {
		return false
	}
	if !deleted {
		l.first = time.Time{}
		return false
	}
	if l.first.IsZero() {
		l.first = now
		return false
	}
	every := l.every
	if every <= 0 {
		every = denyMirrorInterval
	}
	if now.Sub(l.first) < every {
		return false
	}
	l.latched = true
	close(l.doneLocked())
	selfDeletedGauge.Set(1)
	return true
}

// HeaderPeerDeletedCert marks a 403 ErrPeerDeleted or ErrPeerKeyRevoked
// whose server found that a delete of the node covers the cert the call
// presented, not only its node ID (see the top of this file).
const HeaderPeerDeletedCert = "X-Aerolvm-Peer-Deleted-Cert"

// WritePeerDeleted answers a denied peer's call: 403 ErrPeerDeleted,
// marked when covered.
func WritePeerDeleted(w http.ResponseWriter, covered bool) {
	if covered {
		w.Header().Set(HeaderPeerDeletedCert, "1")
	}
	http.Error(w, ErrPeerDeleted.Error(), http.StatusForbidden)
}

// WritePeerKeyRefused answers a peer whose cert the key check refused
// (join_peer.go): 403 with err, marked only when err is ErrPeerKeyRevoked
// and covered. The caller asks for covered only on that error.
func WritePeerKeyRefused(w http.ResponseWriter, err error, covered bool) {
	if covered && errors.Is(err, ErrPeerKeyRevoked) {
		w.Header().Set(HeaderPeerDeletedCert, "1")
	}
	http.Error(w, err.Error(), http.StatusForbidden)
}

// DeletedPeerCertChecker is implemented by Cluster: only a server holds
// deny records.
type DeletedPeerCertChecker interface {
	DenyCoversPeerCert(nodeID string, leaf *x509.Certificate) bool
}

// PeerDeleteCovered reports whether c holds a delete of nodeID that covers
// the cert r presented (deleteCoversCert). The public API's internal
// routes ask it only for a peer they already refuse as deleted or for a
// revoked key.
func PeerDeleteCovered(c Client, nodeID string, r *http.Request) bool {
	checker, ok := c.(DeletedPeerCertChecker)
	if !ok || r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	return checker.DenyCoversPeerCert(strings.TrimSpace(nodeID), r.TLS.PeerCertificates[0])
}

// DenyCoversPeerCert is the server's mark rule (deleteCoversCert, now).
func (c *Cluster) DenyCoversPeerCert(nodeID string, leaf *x509.Certificate) bool {
	if c == nil {
		return false
	}
	return deleteCoversCert(c.fsm, nodeID, leaf, time.Now())
}

// deleteCoversCert is the whole mark rule: a delete of nodeID covers leaf,
// while its deny record stands (denyCoversCert) or after a fresh join of
// the ID replaced it (lifetimeEnded).
func deleteCoversCert(f *placementFSM, nodeID string, leaf *x509.Certificate, now time.Time) bool {
	return denyCoversCert(f, nodeID, leaf, now) || f.peerTrustSnapshot().lifetimeEnded(nodeID, leaf, now.UnixNano())
}

// lifetimeEnded reports whether a delete of nodeID covers leaf once a
// fresh join has replaced the deny record (#2403): the by-identity cutoff
// the join wrote refuses the cert, or its key is a live tombstone written
// for this node ID. The fresh join's own cert is from after the delete
// and has a new key, so neither holds for it. A key tombstone of another
// node never counts: it says nothing about this ID's lifetime. Lock-free.
func (v *peerTrustView) lifetimeEnded(nodeID string, leaf *x509.Certificate, now int64) bool {
	if v == nil || leaf == nil || nodeID == "" {
		return false
	}
	if c, ok := v.cutoffs[nodeID]; ok && c.refuses(leaf.NotBefore, now) {
		return true
	}
	key := CertKeyHash(leaf)
	exp, ok := v.revoked[key]
	return ok && now < exp && v.revokedNode[key] == nodeID
}

// hasCutoff reports whether the view holds a by-identity cutoff for nodeID:
// a fresh join replaced a deny record of the ID, so an older lifetime may
// still run.
func (v *peerTrustView) hasCutoff(nodeID string) bool {
	if v == nil {
		return false
	}
	_, ok := v.cutoffs[nodeID]
	return ok
}

// denyCoversCert reports whether f holds a deny record for nodeID that
// covers leaf: the cert is from before the delete (the cutoff a fresh join
// of the ID writes, tombstoneNodeCertsLocked), or its key is tombstoned (a
// cert renewed in the last minute before the delete, which the cutoff
// leaves out). A fresh join's cert is from after the delete and has a new
// key, so no deny record of an older lifetime covers it. It takes the
// FSM's read lock, so it is for refusals only, never a hot path.
func denyCoversCert(f *placementFSM, nodeID string, leaf *x509.Certificate, now time.Time) bool {
	if f == nil || leaf == nil || !f.isNodeDenied(nodeID) {
		return false
	}
	rec, ok := f.deniedRecord(nodeID)
	if !ok {
		return false
	}
	at := now.UnixNano()
	cut := certCutoff{before: rec.DeniedUnixNano - int64(nodeCertBackdate) - int64(nodeCertCutoffSkew), expires: rec.expiresAt()}
	return cut.refuses(leaf.NotBefore, at) || f.peerTrustSnapshot().revokedKey(CertKeyHash(leaf), at)
}

// peerDeletedRefusal reports a server's marked 403 for this node:
// ErrPeerDeleted, or ErrPeerKeyRevoked after a fresh join of its ID
// (doPeerHTTP leaves it a statusError). A mark on any other 403 does not
// count.
func peerDeletedRefusal(err error) bool {
	var se statusError
	if !errors.As(err, &se) || se.status != http.StatusForbidden || !se.deletedCert {
		return false
	}
	return strings.Contains(se.message, ErrPeerDeleted.Error()) || strings.Contains(se.message, ErrPeerKeyRevoked.Error())
}

// SelfDeleted is closed once the servers have refused this node as
// deleted on two deny polls in a row (noteSelfDeletedPoll).
func (a *Agent) SelfDeleted() <-chan struct{} {
	return a.selfDelete.wait()
}

// noteSelfDeletedPoll feeds one deny poll's answer to the latch.
func (a *Agent) noteSelfDeletedPoll(err error, now time.Time) {
	if a.selfDelete.observe(peerDeletedRefusal(err), now) && a.logger != nil {
		a.logger.Error(selfDeletedLog, "node_id", a.nodeID, "sign", "the servers refuse this node as deleted")
	}
}

// SelfDeleted is closed once this server's own FSM has said, on two checks
// in a row, that the cell deleted this lifetime of its node.
func (c *Cluster) SelfDeleted() <-chan struct{} {
	return c.selfDelete.wait()
}

// selfDeleteCheck is a server's check of its own FSM. It holds every value
// it reads, taken once at New, so its loop reads no Cluster field.
type selfDeleteCheck struct {
	self   string
	fsm    *placementFSM
	leaf   func() (*x509.Certificate, error)
	latch  *selfDeleteLatch
	logger *slog.Logger
}

// startSelfDeleteWatch checks this server's own FSM every
// denyMirrorInterval until Close. Two lock-free map reads a tick while the
// node is neither denied nor holds a cutoff.
func (c *Cluster) startSelfDeleteWatch() {
	ct := c.tls
	check := selfDeleteCheck{
		self:   c.nodeID,
		fsm:    c.fsm,
		leaf:   func() (*x509.Certificate, error) { return tlsLeaf(ct) },
		latch:  &c.selfDelete,
		logger: c.logger,
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.selfDeleteStop = cancel
	go func() {
		t := time.NewTicker(denyMirrorInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				check.run(now)
			}
		}
	}()
}

// run is one check at now.
func (k selfDeleteCheck) run(now time.Time) {
	if k.latch.observe(k.deniedByCell(now), now) && k.logger != nil {
		k.logger.Error(selfDeletedLog, "node_id", k.self, "sign", "this server's copy holds its own deny record")
	}
}

// deniedByCell reports whether the FSM holds a delete of this node that
// covers this process's cert: its deny record, or after a fresh join of
// the ID, the cutoff or a key tombstone (deleteCoversCert). Every key
// tombstone of this ID comes with one of the two, so a node with neither
// needs no cert.
func (k selfDeleteCheck) deniedByCell(now time.Time) bool {
	if k.fsm == nil || (!k.fsm.isNodeDenied(k.self) && !k.fsm.peerTrustSnapshot().hasCutoff(k.self)) {
		return false
	}
	leaf, err := k.leaf()
	if err != nil || leaf == nil {
		// No cert to compare: never act on a record that may be an
		// older lifetime's.
		return false
	}
	return deleteCoversCert(k.fsm, k.self, leaf, now)
}
