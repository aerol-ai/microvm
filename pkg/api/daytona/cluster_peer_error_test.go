package daytona

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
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

// peerDownCluster is a cluster agent whose calls to the servers fail: the
// read before the secret seal (readErr) or the promote (recordErr).
type peerDownCluster struct {
	*cluster.Noop
	readErr   error
	recordErr error
}

func (c *peerDownCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	if c.readErr != nil {
		return nil, c.readErr
	}
	out := make(map[string]cluster.Placement, len(ids))
	for _, id := range ids {
		out[id] = cluster.Placement{SandboxID: id, OwnerNodeID: c.SelfNodeID(), IncarnationID: "inc-" + id,
			SecretRecipients: []string{c.SelfNodeID()}, State: cluster.PlacementStateReserved, ExpiresUnix: time.Now().Add(time.Minute).Unix()}
	}
	return out, nil
}

func (c *peerDownCluster) RecordPlacement(context.Context, string, *models.CreateSandboxRequest, cluster.PlacementSecrets) error {
	return c.recordErr
}

// A Daytona create on an agent node whose seal read or promote call to a
// server fails in transport answers in fixed words, without the server's
// address: a 503 with Retry-After when the call never reached the server,
// and a 502 or a 504 when the server may have run it. It used to be the
// catch-all 400 (which tells the SDK to give up) with the address.
func TestCreateSandboxPeerFailureOnAnAgentNode(t *testing.T) {
	for _, f := range agentPeerFailures() {
		for step, c := range map[string]*peerDownCluster{
			"seal read": {readErr: fmt.Errorf("authoritative reserved placement read before secret seal: %w", f.err)},
			"promote":   {recordErr: f.err},
		} {
			t.Run(step+"/"+f.name, func(t *testing.T) {
				st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = st.Close() })
				logger := slog.New(slog.NewTextHandler(io.Discard, nil))
				mgr, err := mounts.New(logger, mounts.Config{RootDir: filepath.Join(t.TempDir(), "mounts"), CredDir: filepath.Join(t.TempDir(), "cred"), WaitTimeout: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(mgr.Close)
				cfg := config.Config{Runtime: models.RuntimeDocker, EnableCaddy: false, EnableCluster: true, HTTPClientTimeout: time.Second}
				svc := service.New(cfg, logger, st, newFakeDaytonaContractRuntime(), nil, caddy.New(cfg), newDaytonaTestCipher(t), mgr, nil)
				c.Noop = cluster.NewNoop("worker-self", "http://worker-self", "")
				svc.AttachCluster(c)
				mux := http.NewServeMux()
				RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(next http.Handler) http.Handler { return next }})

				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/daytona/sandbox", strings.NewReader(`{"snapshot":"alpine:3.20"}`)))
				checkPeerFailureAnswer(t, f, rr)
			})
		}
	}
}
