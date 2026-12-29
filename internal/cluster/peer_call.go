package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"syscall"
)

// A call to another cluster node that failed in transport is one of two
// kinds, and the API must answer them apart. The SDKs read a 503 as "the
// server did no work" and send any call again after one, a create with no
// name included. They read a 502 or a 504 as "the call may have run" and
// send again only a call that is safe to repeat. So a failure the peer may
// have acted on must never become a 503: a create whose answer was lost
// after the peer made the sandbox would be made twice.
var (
	// ErrPeerUnavailable is a call that never reached the other node: the
	// dial failed (refused, no route, a DNS failure, a dial timeout), the
	// TLS handshake failed, or the caller's deadline ended before a
	// connection was ready. No request byte left this node, so a retry is
	// safe: the API answers a 503 with Retry-After (apihttp.Classify).
	ErrPeerUnavailable = errors.New("cluster: a call to another cluster node did not reach it")
	// ErrPeerReplyLost is a call that failed after this node had a
	// connection to the other node: the request may have reached it and
	// run, and its answer was lost (a reset, an EOF, a timeout, the
	// caller's deadline) before its headers, or partway through its body
	// (peerReplyBody, where the caller's own cancel or deadline passes as
	// is). The API answers a 502, or a 504 when the call ran out of time
	// (PeerCallTimedOut), never a 503.
	ErrPeerReplyLost = errors.New("cluster: a call to another cluster node may have run, and its answer was lost")
)

// DoPeer is how a node sends every request to another cluster node: this
// package's calls, and the API's own (an image build, a template build, a
// list fan-out). net/http wraps a transport failure in a *url.Error whose
// text names the peer's internal URL, and the transport error inside names
// the peer's (and this node's) IP and port. These errors reach API answers
// (a facade's 400, a create's 500, a leader-forwarded write's 503), some
// after a caller flattened them with %v. This is the one place that names
// the failure without them: ErrClusterTLS for TLS no retry fixes
// (isPeerTLSFailure), ErrPeerUnavailable when no connection was ready,
// and ErrPeerReplyLost once one was, each around a peerTransportError. A
// call that got a response returns it with its status as the caller's to
// read, and its body read the same way (peerReplyBody): a body that fails
// partway is ErrPeerReplyLost, with no address.
// TestPeerCallsGoThroughDoPeer keeps new peer calls on this path.
//
// "Had a connection" is httptrace's GotConn: nothing can be written before
// it, so a failure before it never reached the peer. After it, the request
// may be on the wire. A reused connection the peer had closed also counts
// as reached, though the peer saw nothing: that errs toward "may have
// run", the side that never makes a create twice.
func DoPeer(client *http.Client, req *http.Request) (*http.Response, error) {
	// Counts, never stops, a call the peer refuses (node_self_calls.go).
	noteNodeSelfCall(req)
	// A local tool's call that this node's own token cannot carry to a
	// peer gets the peer's 403 without leaving (local_tool_forwards.go).
	if req != nil && req.Header.Get(HeaderForwarded) == "1" && refuseLocalToolForward(req, req.URL) {
		return localToolRefusal(req), nil
	}
	var gotConn atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { gotConn.Store(true) }}
	resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err == nil {
		resp.Body = &peerReplyBody{ReadCloser: resp.Body}
		return resp, nil
	}
	failure := &peerTransportError{err: withoutURL(err)}
	if isPeerTLSFailure(err) {
		return nil, fmt.Errorf("%w: %w", ErrClusterTLS, failure)
	}
	if !gotConn.Load() {
		return nil, fmt.Errorf("%w: %w", ErrPeerUnavailable, failure)
	}
	return nil, fmt.Errorf("%w: %w", ErrPeerReplyLost, failure)
}

// peerReplyBody is the body of a peer's answer, as DoPeer returns it. The
// status and headers have come, so the peer got the call and may have run
// it; a body that fails partway (a reset, an answer cut off before its
// length, the client's timeout) is a reply lost like one lost before its
// headers: ErrPeerReplyLost, a 502 or a 504, never the 503 an SDK sends
// any call again on. Its text names no address, where net/http's read
// error names both ends ("read tcp 10.0.3.5:51234->10.0.3.17:7443: ..."),
// and callers pass a body error on as readily as a call error (a decode
// error in a facade's 400, a leader-forwarded write's 503). This is the
// one place that names it, so every reader of a peer's body, present and
// future, gets the same answer.
//
// Three errors pass as is. io.EOF, the end of a whole body: readers
// compare it with ==. And the caller's own context.Canceled and
// context.DeadlineExceeded, which net/http hands back as those very values
// and which name no address: the caller ended the read, not the peer, so
// they keep the answer they had before this wrapper. A caller that went
// away must not count as a failed call between nodes (a 502 for every
// dropped client would be 5xx noise across a fleet). The client's own
// Timeout is a *http.timeoutError, not context.DeadlineExceeded itself
// (errors.Is matches both), so the == below keeps it a 504.
type peerReplyBody struct{ io.ReadCloser }

func (b *peerReplyBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == nil || err == io.EOF || errors.Is(err, context.Canceled) || err == context.DeadlineExceeded {
		return n, err
	}
	return n, fmt.Errorf("%w: %w", ErrPeerReplyLost, &peerTransportError{err: err})
}

// peerTransportError is a failed peer call's transport error. Its text
// says what failed ("dial tcp: connection refused", "read tcp: connection
// reset by peer", "context deadline exceeded") and never where: no IP,
// port, host name or URL, and no certificate names. Unwrap gives the
// real error, so errors.Is and errors.As still see the dial error, the
// timeout, the context error and the TLS error, and peerCallDetail gives
// a log line the real text.
type peerTransportError struct{ err error }

func (e *peerTransportError) Error() string {
	cause := peerFailureCause(e.err)
	var op *net.OpError
	if errors.As(e.err, &op) && op.Op != "" && op.Op != "remote error" {
		if op.Net != "" {
			return op.Op + " " + op.Net + ": " + cause
		}
		return op.Op + ": " + cause
	}
	return cause
}

func (e *peerTransportError) Unwrap() error { return e.err }

// peerFailureCause is the reason in a peerTransportError's text. It reads
// only values whose text names no place: the context errors, a syscall
// errno, EOF, and fixed words for a TLS failure, a name lookup and a
// timeout. Anything else is "transport failure"; the log has the detail.
func peerFailureCause(err error) string {
	var errno syscall.Errno
	var dns *net.DNSError
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded.Error()
	case errors.Is(err, context.Canceled):
		return context.Canceled.Error()
	case isPeerTLSFailure(err):
		return "TLS handshake failed"
	case errors.As(err, &errno):
		return errno.Error()
	case errors.As(err, &dns):
		return "name lookup failed"
	case errors.As(err, &ne) && ne.Timeout():
		return "i/o timeout"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return io.ErrUnexpectedEOF.Error()
	case errors.Is(err, io.EOF):
		return io.EOF.Error()
	}
	return "transport failure"
}

// peerCallDetail is err's text with a peerTransportError's real text in
// place of its address-free one, for a log line: an operator needs the
// peer's address and the certificate's names. Never put it in an answer.
func peerCallDetail(err error) string {
	if err == nil {
		return ""
	}
	var failure *peerTransportError
	if !errors.As(err, &failure) {
		return err.Error()
	}
	return strings.Replace(err.Error(), failure.Error(), failure.err.Error(), 1)
}

// PeerCallTimedOut reports whether err is an ErrPeerReplyLost that ran out
// of time (a client timeout, or the caller's deadline): the API answers it
// with a 504, the other lost answers with a 502.
func PeerCallTimedOut(err error) bool {
	if !errors.Is(err, ErrPeerReplyLost) {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
