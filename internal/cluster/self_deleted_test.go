package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Regression tests for #2010: a node the cell deleted latches "deleted"
// (self_deleted.go), and only on two checks at least an interval apart.

func selfDeleteClosed(l *selfDeleteLatch) bool {
	select {
	case <-l.wait():
		return true
	default:
		return false
	}
}

// TestSelfDeleteLatch pins the two-check rule.
func TestSelfDeleteLatch(t *testing.T) {
	type check struct {
		deleted bool
		at      time.Duration
	}
	cases := []struct {
		name   string
		checks []check
		// latchAt is the check that sets the latch; -1 for none.
		latchAt int
	}{
		{name: "one refusal is not enough", checks: []check{{true, 0}}, latchAt: -1},
		{name: "two refusals one interval apart", checks: []check{{true, 0}, {true, denyMirrorInterval}}, latchAt: 1},
		{name: "a second refusal too soon neither counts nor ends the run", checks: []check{{true, 0}, {true, time.Second}, {true, denyMirrorInterval}}, latchAt: 2},
		{name: "a check without the sign ends the run", checks: []check{{true, 0}, {false, denyMirrorInterval}, {true, 2 * denyMirrorInterval}}, latchAt: -1},
		{name: "a new run needs its own two", checks: []check{{true, 0}, {false, denyMirrorInterval}, {true, 2 * denyMirrorInterval}, {true, 3 * denyMirrorInterval}}, latchAt: 3},
		{name: "after the latch nothing undoes it", checks: []check{{true, 0}, {true, denyMirrorInterval}, {false, 2 * denyMirrorInterval}, {true, 3 * denyMirrorInterval}}, latchAt: 1},
		{name: "never the sign", checks: []check{{false, 0}, {false, denyMirrorInterval}}, latchAt: -1},
	}
	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var l selfDeleteLatch
			latchedAt := -1
			for i, c := range tc.checks {
				if l.observe(c.deleted, base.Add(c.at)) {
					if latchedAt != -1 {
						t.Fatalf("set twice, at checks %d and %d", latchedAt, i)
					}
					latchedAt = i
				}
			}
			if latchedAt != tc.latchAt {
				t.Fatalf("set at check %d, want %d", latchedAt, tc.latchAt)
			}
			if closed := selfDeleteClosed(&l); closed != (tc.latchAt >= 0) {
				t.Fatalf("channel closed %v, want %v", closed, tc.latchAt >= 0)
			}
			if tc.latchAt >= 0 && selfDeletedGauge.Value() != 1 {
				t.Fatalf("gauge = %d, want 1", selfDeletedGauge.Value())
			}
		})
	}
	t.Run("a shorter every", func(t *testing.T) {
		l := selfDeleteLatch{every: time.Millisecond}
		if l.observe(true, base) || !l.observe(true, base.Add(time.Millisecond)) {
			t.Fatal("every was not used")
		}
	})
}

// TestPeerDeletedRefusal: only a 403 that names the node deleted counts.
func TestPeerDeletedRefusal(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"the deleted refusal, marked", statusError{status: http.StatusForbidden, message: ErrPeerDeleted.Error(), deletedCert: true}, true},
		{"wrapped", fmt.Errorf("poll: %w", statusError{status: http.StatusForbidden, message: ErrPeerDeleted.Error(), deletedCert: true}), true},
		{"unmarked: a server behind, or older", statusError{status: http.StatusForbidden, message: ErrPeerDeleted.Error()}, false},
		{"the mark on another 403", statusError{status: http.StatusForbidden, message: ErrPeerKeyRevoked.Error(), deletedCert: true}, false},
		{"no error", nil, false},
		{"a membership refusal", statusError{status: http.StatusForbidden, message: PeerNotInMembershipMessage}, false},
		{"a key refusal", statusError{status: http.StatusForbidden, message: ErrPeerKeyRevoked.Error()}, false},
		{"the words on a 503", statusError{status: http.StatusServiceUnavailable, message: ErrPeerDeleted.Error()}, false},
		{"the sentinel without the status", ErrPeerDeleted, false},
		{"a dial failure", &net.OpError{Op: "dial", Err: errors.New("refused")}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := peerDeletedRefusal(tc.err); got != tc.want {
				t.Fatalf("peerDeletedRefusal(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// selfDeleteServerTier answers the deny poll: 403 "deleted" while denied
// is true (marked unless unmarked is), else an empty set.
func selfDeleteServerTier(denied, unmarked *atomic.Bool) func(w http.ResponseWriter, r *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != PublicInternalDeniedNodesPath {
			return false
		}
		if denied.Load() {
			WritePeerDeleted(w, !unmarked.Load())
			return true
		}
		_, _ = w.Write([]byte(`{"version":1}`))
		return true
	}
}

// TestAgentSelfDeletedFromDenyPoll: a worker latches once the servers
// refuse it as deleted on two polls in a row. The latch is the process's:
// a restart with the old identity is refused again and latches again, and
// a fresh join (the servers no longer deny the ID) never latches.
func TestAgentSelfDeletedFromDenyPoll(t *testing.T) {
	var denied, unmarked atomic.Bool
	newWorker := func(t *testing.T) (*Agent, *bytes.Buffer) {
		t.Helper()
		capture := &agentControlPlaneCapture{}
		a := newAgentControlPlaneHarness(t, capture.handler(t, selfDeleteServerTier(&denied, &unmarked)))
		var logs bytes.Buffer
		a.logger = slog.New(slog.NewTextHandler(&logs, nil))
		a.selfDelete.every = time.Millisecond
		return a, &logs
	}
	poll := func(t *testing.T, a *Agent, n int) {
		t.Helper()
		for range n {
			_ = a.syncDenied(context.Background())
			time.Sleep(2 * time.Millisecond)
		}
	}

	denied.Store(true)
	first, logs := newWorker(t)
	poll(t, first, 1)
	if selfDeleteClosed(&first.selfDelete) {
		t.Fatal("latched on one refusal")
	}
	poll(t, first, 1)
	if !selfDeleteClosed(&first.selfDelete) {
		t.Fatal("not latched after two refusals")
	}
	select {
	case <-first.SelfDeleted():
	default:
		t.Fatal("SelfDeleted is not closed")
	}
	if !strings.Contains(logs.String(), "the cell deleted this node") {
		t.Fatalf("no log line at the latch: %q", logs.String())
	}

	t.Run("a refusal then an answer then a refusal", func(t *testing.T) {
		a, _ := newWorker(t)
		poll(t, a, 1)
		denied.Store(false)
		poll(t, a, 1)
		denied.Store(true)
		poll(t, a, 1)
		if selfDeleteClosed(&a.selfDelete) {
			t.Fatal("latched across an answer")
		}
	})
	t.Run("a restart with the old identity", func(t *testing.T) {
		denied.Store(true)
		a, _ := newWorker(t)
		if selfDeleteClosed(&a.selfDelete) {
			t.Fatal("a new process starts latched")
		}
		poll(t, a, 2)
		if !selfDeleteClosed(&a.selfDelete) {
			t.Fatal("the old identity, refused again, did not latch again")
		}
	})
	t.Run("a fresh join", func(t *testing.T) {
		denied.Store(false)
		a, _ := newWorker(t)
		poll(t, a, 4)
		if selfDeleteClosed(&a.selfDelete) {
			t.Fatal("a node the servers accept latched")
		}
	})
	t.Run("unmarked refusals: a server behind, or one older than the mark", func(t *testing.T) {
		denied.Store(true)
		unmarked.Store(true)
		defer unmarked.Store(false)
		a, _ := newWorker(t)
		poll(t, a, 4)
		if selfDeleteClosed(&a.selfDelete) {
			t.Fatal("latched on refusals that do not cover this node's cert")
		}
	})
}

// TestAgentSelfDeleteNeedsItsOwnCert is the stale-server case (review of
// #2010, P2-1): a server whose copy still holds the old deny for this ID
// (a minority partition, or a restore from a snapshot taken between the
// delete and a fresh join) refuses the ID, but the node joined again since:
// its cert is from after the delete and has a new key, so the refusal is
// not marked and the node never latches. A server whose deny covers the
// node's own cert marks it, and the node latches. Both run the real
// refusal (authorizePeerRequest) over a real FSM.
func TestAgentSelfDeleteNeedsItsOwnCert(t *testing.T) {
	cases := []struct {
		name string
		// deny writes the server's FSM, given the worker's cert.
		deny func(l *joinLog, leaf *x509.Certificate)
		want bool
	}{
		{
			name: "a server behind: the deny is from before this cert",
			deny: func(l *joinLog, leaf *x509.Certificate) {
				at := leaf.NotBefore.Add(nodeCertBackdate - 10*time.Minute)
				l.apply(certAdmitCmd("worker-self", JoinRoleWorker, "old-key", at.Add(-48*time.Hour).UnixNano()))
				l.apply(denyCmd("worker-self", at.UnixNano()))
			},
		},
		{
			name: "deleted in this lifetime: the deny covers this cert",
			deny: func(l *joinLog, leaf *x509.Certificate) {
				at := time.Now()
				l.apply(certAdmitCmd("worker-self", JoinRoleWorker, CertKeyHash(leaf), at.Add(-time.Hour).UnixNano()))
				l.apply(denyCmd("worker-self", at.UnixNano()))
			},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newJoinLog(t)
			srv := &internalServer{}
			srv.SetPeerDenyCheck(func(id string) bool { return l.f.isNodeDenied(id) })
			srv.SetPeerDeleteMark(func(id string, leaf *x509.Certificate) bool { return denyCoversCert(l.f, id, leaf, time.Now()) })
			var leaf atomic.Pointer[x509.Certificate]
			capture := &agentControlPlaneCapture{}
			a := newAgentControlPlaneHarness(t, capture.handler(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != PublicInternalDeniedNodesPath {
					return false
				}
				leaf.Store(r.TLS.PeerCertificates[0])
				if !l.f.isNodeDenied("worker-self") {
					_, _ = w.Write([]byte(`{"version":1}`))
					return true
				}
				if _, ok := srv.authorizePeerRequest(w, r); ok {
					t.Error("a denied node was let through")
				}
				return true
			}))
			a.selfDelete.every = time.Millisecond
			// The first poll shows the worker's cert; the server's copy
			// gets its deny before the next ones.
			_ = a.syncDenied(context.Background())
			if leaf.Load() == nil {
				t.Fatal("the poll never reached the server")
			}
			tc.deny(l, leaf.Load())
			for range 3 {
				// Both servers refuse the ID; only the mark differs.
				var se statusError
				if err := a.syncDenied(context.Background()); !errors.As(err, &se) || se.status != http.StatusForbidden || se.deletedCert != tc.want {
					t.Fatalf("poll = %v (marked %v), want the deleted refusal, marked %v", err, se.deletedCert, tc.want)
				}
				time.Sleep(2 * time.Millisecond)
			}
			if got := selfDeleteClosed(&a.selfDelete); got != tc.want {
				t.Fatalf("latched %v, want %v", got, tc.want)
			}
		})
	}
}

// TestSelfDeleteMarkCrossesTheGateway: a worker in a remote cell reaches
// the orchestrator through a gateway's entry. The gateway splices the raw
// stream and TLS runs worker to orchestrator (link_entry.go), so the
// orchestrator's refusal, header included, reaches the worker as sent: a
// covered deny latches the worker, an uncovered one does not.
func TestSelfDeleteMarkCrossesTheGateway(t *testing.T) {
	rig := newLinkCellRig(t)
	rig.is.SetPeerDenyCheck(func(id string) bool { return id == "w-1" })
	for _, covers := range []bool{true, false} {
		t.Run(fmt.Sprint("covers=", covers), func(t *testing.T) {
			rig.is.SetPeerDeleteMark(func(id string, leaf *x509.Certificate) bool {
				return covers && id == "w-1" && leaf != nil
			})
			client, _ := rig.workerClient("w-1")
			a := &Agent{nodeID: "w-1"}
			a.selfDelete.every = time.Millisecond
			for range 2 {
				// The deny poll's own call (tryControlPlaneMember).
				err := a.doHTTPRequest(context.Background(), client, "https://unused.invalid:7002"+PublicInternalDeniedNodesPath, http.MethodGet, nil, nil)
				var se statusError
				if !errors.As(err, &se) || se.status != http.StatusForbidden || se.deletedCert != covers {
					t.Fatalf("through the gateway: %v (marked %v), want the deleted refusal, marked %v", err, se.deletedCert, covers)
				}
				a.noteSelfDeletedPoll(err, time.Now())
				time.Sleep(2 * time.Millisecond)
			}
			if got := selfDeleteClosed(&a.selfDelete); got != covers {
				t.Fatalf("latched %v, want %v", got, covers)
			}
		})
	}
	if rig.calls.Load() != 0 {
		t.Fatalf("the refused worker reached the handler %d times", rig.calls.Load())
	}
}

// The mark on the server side: the cluster's own rule, and the public
// API's form of it.
func TestPeerDeleteCovered(t *testing.T) {
	deletedAt := time.Now()
	old := &x509.Certificate{NotBefore: deletedAt.Add(-24 * time.Hour), RawSubjectPublicKeyInfo: []byte("old-key")}
	fresh := &x509.Certificate{NotBefore: deletedAt.Add(time.Minute - nodeCertBackdate), RawSubjectPublicKeyInfo: []byte("new-key")}
	l := newJoinLog(t)
	l.apply(denyCmd("wkr-gone", deletedAt.UnixNano()))
	c := &Cluster{fsm: l.f}
	req := func(leaf *x509.Certificate) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "https://internal/", nil)
		if leaf != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		}
		return r
	}
	cases := []struct {
		name string
		c    Client
		id   string
		r    *http.Request
		want bool
	}{
		{"the deleted lifetime's cert", c, "wkr-gone", req(old), true},
		{"a fresh join's cert", c, "wkr-gone", req(fresh), false},
		{"a node not denied", c, "wkr-live", req(old), false},
		{"no cert", c, "wkr-gone", req(nil), false},
		{"no request", c, "wkr-gone", nil, false},
		{"a client with no deny records (Noop)", &Noop{}, "wkr-gone", req(old), false},
		{"a nil cluster", (*Cluster)(nil), "wkr-gone", req(old), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PeerDeleteCovered(tc.c, tc.id, tc.r); got != tc.want {
				t.Fatalf("PeerDeleteCovered = %v, want %v", got, tc.want)
			}
		})
	}
	if denyCoversCert(nil, "wkr-gone", old, deletedAt) || denyCoversCert(l.f, "wkr-gone", nil, deletedAt) {
		t.Fatal("covered with no FSM or no cert")
	}
	rr := httptest.NewRecorder()
	WritePeerDeleted(rr, false)
	if rr.Code != http.StatusForbidden || rr.Header().Get(HeaderPeerDeletedCert) != "" {
		t.Fatalf("unmarked refusal = %d %v", rr.Code, rr.Header())
	}
}

// TestClusterSelfDeleteCheck: a server reads its own FSM, and counts a
// deny record only for this process's lifetime of the node.
func TestClusterSelfDeleteCheck(t *testing.T) {
	const self = "srv-self"
	deletedAt := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	cert := func(issued time.Time, key string) *x509.Certificate {
		return &x509.Certificate{NotBefore: issued.Add(-nodeCertBackdate), RawSubjectPublicKeyInfo: []byte(key)}
	}
	oldLeaf := cert(deletedAt.Add(-24*time.Hour), "old-key")
	cases := []struct {
		name string
		// admitted is the key the cell admitted for the node before the
		// delete ("" for none).
		admitted string
		deny     bool
		leaf     *x509.Certificate
		leafErr  error
		at       time.Time
		want     bool
	}{
		{name: "denied, and this process's cert is from before the delete", admitted: "old-key", deny: true, leaf: oldLeaf, at: deletedAt.Add(time.Second), want: true},
		{name: "not denied", admitted: "old-key", leaf: oldLeaf, at: deletedAt.Add(time.Second)},
		{name: "a fresh join's cert, while a replay passes the old deny", admitted: "old-key", deny: true, leaf: cert(deletedAt.Add(time.Minute), "new-key"), at: deletedAt.Add(2 * time.Minute)},
		{name: "a cert renewed in the last minute: its key is tombstoned", admitted: "renewed-key", deny: true, leaf: cert(deletedAt.Add(-30*time.Second), "renewed-key"), at: deletedAt.Add(time.Second), want: true},
		{name: "a cert from the last minute whose key the cell never admitted", admitted: "other-key", deny: true, leaf: cert(deletedAt.Add(-30*time.Second), "renewed-key"), at: deletedAt.Add(time.Second)},
		{name: "no cert to compare", admitted: "old-key", deny: true, leafErr: errors.New("no cluster TLS"), at: deletedAt.Add(time.Second)},
		{name: "a record past every cert's life", admitted: "old-key", deny: true, leaf: oldLeaf, at: deletedAt.Add(2 * NodeCertLifetime)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newJoinLog(t)
			if tc.admitted != "" {
				hash := CertKeyHash(&x509.Certificate{RawSubjectPublicKeyInfo: []byte(tc.admitted)})
				l.apply(certAdmitCmd(self, JoinRoleServer, hash, deletedAt.Add(-48*time.Hour).UnixNano()))
			}
			if tc.deny {
				l.apply(denyCmd(self, deletedAt.UnixNano()))
			}
			var logs bytes.Buffer
			k := selfDeleteCheck{
				self:   self,
				fsm:    l.f,
				leaf:   func() (*x509.Certificate, error) { return tc.leaf, tc.leafErr },
				latch:  &selfDeleteLatch{},
				logger: slog.New(slog.NewTextHandler(&logs, nil)),
			}
			k.run(tc.at)
			k.run(tc.at.Add(denyMirrorInterval))
			if got := selfDeleteClosed(k.latch); got != tc.want {
				t.Fatalf("latched %v, want %v", got, tc.want)
			}
			if tc.want != strings.Contains(logs.String(), "the cell deleted this node") {
				t.Fatalf("log line %q, latched %v", logs.String(), tc.want)
			}
		})
	}
}

// TestClusterSelfDeleteWatchStartsAndStops: New starts the check and
// Close ends it; a node that was not deleted is not latched.
func TestClusterSelfDeleteWatchStartsAndStops(t *testing.T) {
	c, cleanup := newTestCluster(t, "srv-watch", true, nil)
	closed := false
	defer func() {
		if !closed {
			cleanup()
		}
	}()
	if c.selfDeleteStop == nil {
		t.Fatal("New did not start the check")
	}
	select {
	case <-c.SelfDeleted():
		t.Fatal("a node that was not deleted is latched")
	default:
	}
	var nilTLS *ClusterTLS
	if _, err := tlsLeaf(nilTLS); err == nil {
		t.Fatal("tlsLeaf with no TLS")
	}

	// Close must end the loop. Nothing else would: a loop left running
	// is a goroutine that reads the closed node's FSM every
	// denyMirrorInterval for the rest of the process. The wrapper still
	// calls the real stop, so the loop really ends here.
	stop, stopped := c.selfDeleteStop, false
	c.selfDeleteStop = func() {
		stopped = true
		stop()
	}
	closed = true
	cleanup()
	if !stopped {
		t.Fatal("Close did not stop the self-delete check")
	}
}
