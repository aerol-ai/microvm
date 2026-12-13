package clustercreate

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/volumes"
)

// workerAnswerStub is a server whose forward reaches a worker that fails
// the create with answer, written the way the worker's v1 handler writes a
// failed create leg (writeOverlapCreateError → apihttp.WriteStoreAwareError).
type workerAnswerStub struct {
	*signingServerStub
	answer error
}

func (s *workerAnswerStub) ForwardHTTP(target cluster.Endpoint, w http.ResponseWriter, _ *http.Request) {
	s.forwards++
	s.lastTarget = target
	apihttp.WriteStoreAwareError(nil, w, s.answer)
}

// A create the router sent to another node, whose VM's guest agent did not
// answer there in time, is a definite failure at the router: the worker
// answers 500, so the router drops the platform volume rows it made for
// the create, as it did for the old 400, and passes the hint on with no
// Retry-After. A 504 would read as "it may have run" and keep the rows.
// The router keeps the reservation, as for any 5xx: the worker already
// cancelled it when it undid the create (retractReservedCreate), and the
// expiry sweep is the net. A lost reply is the contrast: it may have run,
// so the rows stay.
func TestForwardedCreateGuestAgentTimeoutIsADefiniteFailure(t *testing.T) {
	tenant := volumes.TenantForOwnerRef("team:payments")
	dial := fmt.Errorf("vsock dial cid=3 port=1024: %w (last error: vsock dial socket=/srv/jailer/firecracker/sb-v/root/vsock.sock cid=3 port=1024: read connect ack: EOF)", context.DeadlineExceeded)
	for _, tc := range []struct {
		name        string
		answer      error
		wantCode    int
		wantMessage string
		wantRow     bool
	}{
		{
			name:        "the worker's guest agent did not answer",
			answer:      fmt.Errorf("firecracker runtime: vsock handshake: %w", &models.GuestAgentTimeoutError{Limit: 5 * time.Second, Err: dial}),
			wantCode:    http.StatusInternalServerError,
			wantMessage: "firecracker runtime: vsock handshake: the guest agent did not answer within 5s: raise SB_FIRECRACKER_HANDSHAKE_TIMEOUT for slow hosts, such as a server that runs inside another VM (nested KVM)",
			wantRow:     false,
		},
		{
			name:        "the worker's reply was lost",
			answer:      fmt.Errorf("promote: %w", cluster.ErrPeerReplyLost),
			wantCode:    http.StatusBadGateway,
			wantMessage: "a call between cluster nodes failed; it may have run",
			wantRow:     true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &workerAnswerStub{signingServerStub: &signingServerStub{clusterStub: &clusterStub{Noop: cluster.NewNoop("srv-1", "http://srv-1", ""),
				selectTarget: cluster.PlacementTarget{NodeID: "wkr-2", APIURL: "http://wkr-2", InternalURL: "https://wkr-2:7002"}}}, answer: tc.answer}
			svc, _ := newCreateServiceWithConfig(t, stub, newFakeRuntime(), false, func(cfg *config.Config) {
				cfg.NodeRole = config.NodeRoleServer
				cfg.PlatformVolumes = config.PlatformVolumesConfig{Enabled: true, Backend: config.PlatformVolumesBackendS3, S3Bucket: "vols", S3Prefix: "pfx"}
			})
			w := httptest.NewRecorder()
			if _, ok := Prepare(w, teamRequest(`{}`), svc, volumeCreate, nil, PrepareOptions{PreferredSandboxID: "sb-v"}); ok {
				t.Fatal("the create stayed here")
			}
			if stub.forwards != 1 || stub.lastTarget.NodeID != "wkr-2" {
				t.Fatalf("forwards %d to %+v, want one to wkr-2", stub.forwards, stub.lastTarget)
			}
			var got models.ErrorResponse
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("body %q: %v", w.Body.String(), err)
			}
			if w.Code != tc.wantCode || got.Error != tc.wantMessage || w.Header().Get("Retry-After") != "" {
				t.Fatalf("answer %d %q (Retry-After %q), want %d %q", w.Code, got.Error, w.Header().Get("Retry-After"), tc.wantCode, tc.wantMessage)
			}
			_, err := stub.VolumeByName(context.Background(), tenant, "data")
			if (err == nil) != tc.wantRow || stub.cancels != 0 {
				t.Fatalf("volume row kept %v (%v), want %v; router cancels %d, want 0", err == nil, err, tc.wantRow, stub.cancels)
			}
		})
	}
}
