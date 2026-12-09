package v1

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
)

// agentPeerFailure is what a worker or ingress node's cluster agent returns
// when its call to a server failed in transport (doPeer), and the answer a
// create must give for it. The transport error still names the server's
// address; the answer must not.
type agentPeerFailure struct {
	name       string
	err        error
	status     int
	retryAfter string
}

func agentPeerFailures() []agentPeerFailure {
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.3.17"), Port: 7443}
	return []agentPeerFailure{
		// The dial was refused: the server never saw the call, so any retry
		// is safe.
		{"never reached", fmt.Errorf("%w: %w", cluster.ErrPeerUnavailable, &net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: syscall.ECONNREFUSED}),
			http.StatusServiceUnavailable, strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds)},
		// The server took the call and the connection dropped, or the call
		// ran out of time: the server may have run it. Never a 503, which
		// an SDK sends again even for a create with no name.
		{"reply lost", fmt.Errorf("%w: %w", cluster.ErrPeerReplyLost, &net.OpError{Op: "read", Net: "tcp", Addr: addr, Err: syscall.ECONNRESET}),
			http.StatusBadGateway, ""},
		{"timed out", fmt.Errorf("%w: %w", cluster.ErrPeerReplyLost, &net.OpError{Op: "read", Net: "tcp", Addr: addr, Err: os.ErrDeadlineExceeded}),
			http.StatusGatewayTimeout, ""},
	}
}

// checkPeerFailureAnswer checks a create's answer to f: f's status and
// Retry-After, and no server address.
func checkPeerFailureAnswer(t *testing.T, f agentPeerFailure, rr *httptest.ResponseRecorder) {
	t.Helper()
	if rr.Code != f.status || rr.Header().Get("Retry-After") != f.retryAfter {
		t.Fatalf("answer = %d (Retry-After %q) %s, want %d (Retry-After %q)", rr.Code, rr.Header().Get("Retry-After"), rr.Body.String(), f.status, f.retryAfter)
	}
	if errors.Is(f.err, cluster.ErrPeerReplyLost) && rr.Code == http.StatusServiceUnavailable {
		t.Fatalf("a call that may have run answered 503: an SDK would send the create again")
	}
	if strings.Contains(rr.Body.String(), "10.0.3.17") {
		t.Fatalf("answer %s names the server's address", rr.Body.String())
	}
}

// sealReadDownCluster fails the authoritative read before the secret seal.
type sealReadDownCluster struct {
	*promoteStubCluster
	readErr error
}

func (c *sealReadDownCluster) AuthoritativePlacementsByIDs(context.Context, []string) (map[string]cluster.Placement, error) {
	return nil, c.readErr
}

// A v1 create on an agent node whose seal read or promote call to a server
// fails in transport answers in fixed words, without the server's address:
// a 503 with Retry-After when the call never reached the server, and a 502
// or a 504 when the server may have run it. The seal leg used to answer a
// 500 that carried the whole error, the server's address included; the
// create is rolled back either way.
func TestCreateSandboxPeerFailureOnAnAgentNode(t *testing.T) {
	for _, f := range agentPeerFailures() {
		for _, tc := range []struct {
			name        string
			stub        cluster.Client
			reservation string
		}{
			{name: "overlap seal read", reservation: "sb-reserved", stub: &sealReadDownCluster{
				promoteStubCluster: &promoteStubCluster{Noop: cluster.NewNoop("worker-self", "http://worker-self", "")},
				readErr:            fmt.Errorf("authoritative reserved placement read before secret seal: %w", f.err),
			}},
			{name: "overlap promote", reservation: "sb-reserved", stub: &promoteStubCluster{Noop: cluster.NewNoop("worker-self", "http://worker-self", ""), recordErr: f.err}},
			{name: "local-only promote", stub: &promoteStubCluster{Noop: cluster.NewNoop("worker-self", "http://worker-self", ""), recordErr: f.err}},
		} {
			t.Run(tc.name+"/"+f.name, func(t *testing.T) {
				rt := &apiRecordingRuntime{}
				h, _ := newClusterCreateHarness(t, rt, tc.stub)
				rr := httptest.NewRecorder()
				h.createSandboxOnSelectedNode(rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), models.CreateSandboxRequest{Image: "alpine:3.20"}, tc.reservation)
				checkPeerFailureAnswer(t, f, rr)
			})
		}
	}
}

// writeSealError: a failed call between nodes, wrapped by the seal step,
// gets the table's answer (503, 502 or 504); an error the table does not know keeps the historical
// 500 with the seal's words.
func TestWriteSealErrorUsesTheAPITable(t *testing.T) {
	h := &handlers{deps: Deps{}}
	rr := httptest.NewRecorder()
	for _, f := range agentPeerFailures() {
		rr := httptest.NewRecorder()
		h.writeSealError(rr, fmt.Errorf("replicate secret to worker-b: %w", f.err))
		checkPeerFailureAnswer(t, f, rr)
	}
	rr = httptest.NewRecorder()
	h.writeSealError(rr, fmt.Errorf("secret provider returned an incomplete current-format handle"))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "cluster: store secret ref: secret provider returned an incomplete current-format handle") {
		t.Fatalf("unknown seal error = %d %s, want the historical 500", rr.Code, rr.Body.String())
	}
}
