package cluster

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strings"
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

// peerTLSLogEverySeconds spaces out this node's log lines for TLS failures
// to the leader: every forwarded write fails the same way until an
// operator fixes the certificates, and one line per write would bury the
// rest of the log.
const peerTLSLogEverySeconds = 15

// logLeaderTLSFailure logs a leader forward that failed in TLS, at most
// once per peerTLSLogEverySeconds. The endpoint is logged here, never put
// in the caller's error text: it is an internal address.
func (c *Cluster) logLeaderTLSFailure(endpoint string, err error) {
	if c == nil || c.logger == nil {
		return
	}
	now := time.Now().Unix()
	last := c.lastLeaderTLSLogUnix.Load()
	if last > 0 && now-last < peerTLSLogEverySeconds {
		return
	}
	if !c.lastLeaderTLSLogUnix.CompareAndSwap(last, now) {
		return
	}
	c.logger.Error("cluster: TLS to the leader failed; check the cluster CA and node certificates",
		"endpoint", endpoint, "error", err)
}
