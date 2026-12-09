package cluster

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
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
	// caller's deadline). The API answers a 502, or a 504 when the call
	// ran out of time (PeerCallTimedOut), never a 503.
	ErrPeerReplyLost = errors.New("cluster: a call to another cluster node may have run, and its answer was lost")
)

// doPeer is how this package sends every request to another cluster node.
// net/http wraps a transport failure in a *url.Error whose text names the
// peer's internal URL, and these errors reach API answers (a facade's 400,
// a create's 500). This is the one place that drops the URL and names the
// failure: ErrClusterTLS for TLS no retry fixes (isPeerTLSFailure),
// ErrPeerUnavailable when no connection was ready, and ErrPeerReplyLost
// once one was. Both keep the transport error inside (errors.Is and
// errors.As still see a dial error, a timeout, a context error), but not
// the URL. A call that got a response returns it as is; its status is the
// caller's to read. TestPeerCallsGoThroughDoPeer keeps new peer calls on
// this path.
//
// "Had a connection" is httptrace's GotConn: nothing can be written before
// it, so a failure before it never reached the peer. After it, the request
// may be on the wire. A reused connection the peer had closed also counts
// as reached, though the peer saw nothing: that errs toward "may have
// run", the side that never makes a create twice.
func doPeer(client *http.Client, req *http.Request) (*http.Response, error) {
	var gotConn atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { gotConn.Store(true) }}
	resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err == nil {
		return resp, nil
	}
	if isPeerTLSFailure(err) {
		return nil, fmt.Errorf("%w: %w", ErrClusterTLS, withoutURL(err))
	}
	if !gotConn.Load() {
		return nil, fmt.Errorf("%w: %w", ErrPeerUnavailable, withoutURL(err))
	}
	return nil, fmt.Errorf("%w: %w", ErrPeerReplyLost, withoutURL(err))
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
