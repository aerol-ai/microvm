package daytona

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A Daytona create whose VM's guest agent did not answer within the node's
// handshake timeout gets the 500 every surface gives it (apihttp.Classify),
// with no Retry-After, whose message names the setting to raise, not this
// handler's 504 "sandbox create exceeded timeout", which says nothing an
// operator can act on and tells a client the create may have run (issue
// #1499). A create that ran out of the service's own create timeout keeps
// the 504 and its fixed words.
func TestCreateGuestAgentTimeoutIs500WithTheHint(t *testing.T) {
	dial := fmt.Errorf("vsock dial cid=3 port=1024: %w (last error: vsock dial socket=/srv/jailer/firecracker/sb-1/root/vsock.sock cid=3 port=1024: read connect ack: EOF)", context.DeadlineExceeded)
	for _, tc := range []struct {
		name        string
		createErr   error
		wantStatus  int
		wantMessage string
	}{
		{
			name:        "the guest agent did not answer",
			createErr:   fmt.Errorf("firecracker runtime: vsock handshake: %w", &models.GuestAgentTimeoutError{Limit: 300 * time.Millisecond, Err: dial}),
			wantStatus:  http.StatusInternalServerError,
			wantMessage: "firecracker runtime: vsock handshake: the guest agent did not answer within 300ms: raise SB_FIRECRACKER_HANDSHAKE_TIMEOUT for slow hosts, such as a server that runs inside another VM (nested KVM)",
		},
		{
			name:        "the service's own create timeout",
			createErr:   fmt.Errorf("pull image: %w", context.DeadlineExceeded),
			wantStatus:  http.StatusGatewayTimeout,
			wantMessage: "sandbox create exceeded timeout",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			rt := &fakeDaytonaSnapshotRuntime{createErr: tc.createErr}
			svc := service.New(config.Config{}, logger, st, rt, nil, nil, newDaytonaTestCipher(t), newMountsManagerForTest(t), nil)
			mux := http.NewServeMux()
			RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(next http.Handler) http.Handler { return next }})

			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/daytona/sandbox", strings.NewReader(`{"snapshot":"alpine:3.20"}`)))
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
