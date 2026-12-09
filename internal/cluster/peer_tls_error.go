package cluster

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// ErrClusterTLS is a call to a peer that failed in TLS itself: the peer's
// certificate does not verify against this node's cluster CA (an unknown
// authority, an expired or not yet valid certificate, a wrong name), the
// peer refused this node's certificate, or the address does not speak TLS.
// Asking again cannot fix it; an operator must fix the certificates or the
// address. So it is not IsLeaderUnavailable. Before, the leader forward
// read every transport error as "not leader", and a bad CA looked like an
// election that never ended: a retryable 503, over and over.
var ErrClusterTLS = errors.New("cluster: TLS to a peer failed")

// isPeerTLSFailure reports whether err, from an HTTP call to a peer, is a
// TLS failure no retry fixes. A peer node id that does not match the one
// asked for ("cluster tls: peer node id mismatch") is left out on purpose:
// the address now belongs to another node, which a leader change or a
// restart on a new address causes, and the next try may reach the right
// one. Refused or reset connections and timeouts are left out too: those
// are a peer going away, the case the retry is for.
func isPeerTLSFailure(err error) bool {
	if err == nil {
		return false
	}
	var verify *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var record tls.RecordHeaderError
	if errors.As(err, &verify) || errors.As(err, &unknownAuthority) || errors.As(err, &invalid) ||
		errors.As(err, &hostname) || errors.As(err, &record) {
		return true
	}
	// An address that answers plain HTTP: net/http turns the TLS record
	// error into this sentinel. Plain HTTP on a node's internal port is a
	// TLS failure, not a peer going away: direct mTLS between nodes is the
	// only supported layout, so no proxy in between may answer in clear.
	if errors.Is(err, http.ErrSchemeMismatch) {
		return true
	}
	// The peer refused this node's certificate: crypto/tls reports the
	// alert it got as a net.OpError "remote error" ("tls: bad certificate",
	// "tls: unknown certificate authority", "tls: certificate required",
	// "tls: access denied", ...). Its alert type is not exported, so the
	// text is what there is to read.
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" && op.Err != nil {
		msg := op.Err.Error()
		return strings.Contains(msg, "certificate") || strings.Contains(msg, "access denied")
	}
	return false
}

// withoutURL is err without the *url.Error around it, when there is one:
// net/http puts the request's URL (a peer's internal address) in the text,
// and a caller's error can reach a tenant. errors.Is and errors.As still
// see the inner error (a context error, a TLS error).
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

// peerTLSError is ErrClusterTLS for a call (what) that failed in TLS: the
// TLS reason is kept, also for errors.As, and the URL is dropped.
func peerTLSError(what string, err error) error {
	return fmt.Errorf("%w: %s: %w", ErrClusterTLS, what, withoutURL(err))
}

// peerTLSLogEverySeconds spaces out a node's log lines for TLS failures to
// its peers: every call fails the same way until an operator fixes the
// certificates, and one line per call would bury the rest of the log.
const peerTLSLogEverySeconds = 15

// logPeerTLSFailure logs a call that failed in TLS, at most once per
// peerTLSLogEverySeconds per last. The endpoint is logged here, never put
// in the caller's error text: it is an internal address.
func logPeerTLSFailure(logger *slog.Logger, last *atomic.Int64, msg, endpoint string, err error) {
	if logger == nil || last == nil {
		return
	}
	now := time.Now().Unix()
	prev := last.Load()
	if prev > 0 && now-prev < peerTLSLogEverySeconds {
		return
	}
	if !last.CompareAndSwap(prev, now) {
		return
	}
	logger.Error(msg, "endpoint", endpoint, "error", err)
}

// logLeaderTLSFailure logs a leader forward that failed in TLS.
func (c *Cluster) logLeaderTLSFailure(endpoint string, err error) {
	if c == nil {
		return
	}
	logPeerTLSFailure(c.logger, &c.lastLeaderTLSLogUnix, "cluster: TLS to the leader failed; check the cluster CA and node certificates", endpoint, err)
}

// logControlPlaneTLSFailure logs an agent's control-plane call that failed
// in TLS.
func (a *Agent) logControlPlaneTLSFailure(endpoint string, err error) {
	if a == nil {
		return
	}
	logPeerTLSFailure(a.logger, &a.lastControlPlaneTLSLogUnix, "cluster agent: TLS to a server failed; check the cluster CA and node certificates", endpoint, err)
}
