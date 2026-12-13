package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// handshakeTimeoutErr is the error the Firecracker driver's Create returns
// when the VM's guest agent does not answer within
// SB_FIRECRACKER_HANDSHAKE_TIMEOUT, built the way the driver builds it
// (vsockHandshake, handshakeTimedOut, Create's wrap), with the host path
// the live run showed. Its text is the live run's log line.
func handshakeTimeoutErr() error {
	last := errors.New("vsock dial socket=/srv/jailer/firecracker/sb-5f0de909afe73a29/root/vsock.sock cid=3 port=1024: read connect ack: EOF")
	dial := fmt.Errorf("vsock dial cid=%d port=%d: %w (last error: %v)", 3, 1024, context.DeadlineExceeded, last)
	hinted := &models.GuestAgentTimeoutError{Limit: 300 * time.Millisecond, Err: dial}
	return fmt.Errorf("firecracker runtime: vsock handshake: %w", hinted)
}

// handshakeTimeoutMessage is the API's answer to handshakeTimeoutErr: the
// whole hint, and nothing of the dial's own error, which names a host path
// and stays in the log.
const handshakeTimeoutMessage = "firecracker runtime: vsock handshake: the guest agent did not answer within 300ms: " +
	"raise SB_FIRECRACKER_HANDSHAKE_TIMEOUT for slow hosts, such as a server that runs inside another VM (nested KVM)"

// A Firecracker create whose guest agent did not answer in time is a 500,
// with no Retry-After, whose message tells the caller which setting the
// operator can raise, on every way a v1 create reaches the service. Not a
// 504: no SDK sends a create again after a 500, and the node knows the
// create failed and was undone. Before, a running daemon
// (which always has a cluster client, cluster.Noop on a single node) sent
// it through the cluster create path to the 400 catch-all, cut at 200
// bytes before the hint; only the plain handler, which no running daemon
// reaches, gave a 504, with fixed words and no hint. A create that ran out
// of the service's own create timeout keeps the plain handler's fixed 504.
func TestCreateGuestAgentTimeoutIs500WithTheHint(t *testing.T) {
	const body = `{"runtime":"firecracker","image":"docker://alpine"}`
	singleNode := func(h *handlers, rr *httptest.ResponseRecorder, req *http.Request) { h.clusterCreateWrap(rr, req) }
	plain := func(h *handlers, rr *httptest.ResponseRecorder, req *http.Request) { h.createSandbox(rr, req) }
	for _, tc := range []struct {
		name string
		// stub is the cluster client; nil clears it (the plain handler).
		stub cluster.Client
		// serve runs the request through the case's entry point.
		serve       func(h *handlers, rr *httptest.ResponseRecorder, req *http.Request)
		key         string
		createErr   error
		wantStatus  int
		wantMessage string
	}{
		{
			name: "a single-node daemon (cluster.Noop)", stub: cluster.NewNoop("node-a", "http://node-a", ""), serve: singleNode,
			createErr: handshakeTimeoutErr(), wantStatus: http.StatusInternalServerError, wantMessage: handshakeTimeoutMessage,
		},
		{
			name: "a single-node daemon, with an Idempotency-Key", stub: cluster.NewNoop("node-a", "http://node-a", ""), serve: singleNode,
			key: "key-guest-timeout", createErr: handshakeTimeoutErr(), wantStatus: http.StatusInternalServerError, wantMessage: handshakeTimeoutMessage,
		},
		{
			name: "a cluster worker's local create (no reservation)",
			stub: &promoteStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")},
			serve: func(h *handlers, rr *httptest.ResponseRecorder, req *http.Request) {
				h.createSandboxOnSelectedNode(rr, req, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"}, "")
			},
			createErr: handshakeTimeoutErr(), wantStatus: http.StatusInternalServerError, wantMessage: handshakeTimeoutMessage,
		},
		{
			name: "the plain handler (no cluster client)", serve: plain,
			createErr: handshakeTimeoutErr(), wantStatus: http.StatusInternalServerError, wantMessage: handshakeTimeoutMessage,
		},
		{
			name: "the plain handler, the service's own create timeout", serve: plain,
			createErr:  fmt.Errorf("pull image: %w", context.DeadlineExceeded),
			wantStatus: http.StatusGatewayTimeout, wantMessage: "sandbox create exceeded timeout",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &apiRecordingRuntime{createErr: tc.createErr}
			stub := tc.stub
			if stub == nil {
				stub = cluster.NewNoop("node-a", "http://node-a", "")
			}
			h, _ := newClusterCreateHarnessWithConfig(t, rt, stub, func(c *config.Config) { c.EnableFirecracker = true })
			h.deps.Service.SetFirecrackerRuntime(rt)
			if tc.stub == nil {
				h.deps.Service.ClearClusterForTest()
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(body))
			if tc.key != "" {
				req.Header.Set("Idempotency-Key", tc.key)
			}
			rr := httptest.NewRecorder()
			tc.serve(h, rr, req)

			if rt.createCalls != 1 {
				t.Fatalf("runtime creates = %d, want 1", rt.createCalls)
			}
			var got models.ErrorResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
				t.Fatalf("body %q: %v", rr.Body.String(), err)
			}
			if rr.Code != tc.wantStatus || got.Error != tc.wantMessage || rr.Header().Get("Retry-After") != "" {
				t.Fatalf("create = %d %q (Retry-After %q), want %d %q and no Retry-After", rr.Code, got.Error, rr.Header().Get("Retry-After"), tc.wantStatus, tc.wantMessage)
			}
		})
	}
}
