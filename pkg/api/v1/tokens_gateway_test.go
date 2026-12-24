package v1

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// signedTokenCell is a server of a cell for the internal token write: a
// cell that serves the link unless flat.
type signedTokenCell struct {
	*tokenFeedCluster
	flat bool
}

func (c *signedTokenCell) ServesLink() bool { return !c.flat }

// tokenWriteBody is a create of a runner token for team payments, with
// change applied to the record first.
func tokenWriteBody(t *testing.T, change func(*cluster.APITokenWriteRequest)) string {
	t.Helper()
	req := cluster.APITokenWriteRequest{Token: identity.TokenRecord{
		ID: "tok_aaaaaaaaaaaa", Name: "ci", Role: controlplane.RoleRunner, OwnerRef: "team:payments",
		CreatedBy: "oidc:corp:alice", SecretHash: make([]byte, 32), Signed: []byte("customer signature"),
	}}
	if change != nil {
		change(&req)
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// On a split cell a gateway writes the tokens it makes, and nothing else
// (Phase 4i): only a signed create, never a revoke, never the cell's own
// credentials, and only where the cell serves the link. Its role comes from
// its certificate. A server writes as before, signed or not; a worker and
// a certificate with no role or a false one write nothing.
func TestTokenWriteFromAGateway(t *testing.T) {
	unsigned := func(r *cluster.APITokenWriteRequest) { r.Token.Signed = nil }
	for _, tc := range []struct {
		name     string
		id, role string
		flat     bool
		change   func(*cluster.APITokenWriteRequest)
		taken    bool
		why      string
	}{
		{"a server, unsigned", "srv-1", cluster.JoinRoleServer, false, unsigned, true, ""},
		{"a server, signed (a gateway's write it forwards)", "srv-1", cluster.JoinRoleServer, false, nil, true, ""},
		{"a server of a flat cluster, unsigned", "srv-1", cluster.JoinRoleServer, true, unsigned, true, ""},
		{"a gateway, signed", "gw-1", cluster.JoinRoleIngress, false, nil, true, ""},
		{"a gateway, signed, every team", "gw-1", cluster.JoinRoleIngress, false, func(r *cluster.APITokenWriteRequest) {
			r.Token.Role, r.Token.OwnerRef = controlplane.RoleAdmin, ""
		}, true, ""},
		{"a gateway, unsigned", "gw-1", cluster.JoinRoleIngress, false, unsigned, false, "only token records it signed"},
		{"a gateway, a revoke", "gw-1", cluster.JoinRoleIngress, false, func(r *cluster.APITokenWriteRequest) {
			r.Delete, r.ID = true, "tok_aaaaaaaaaaaa"
		}, false, "caller's own credential"},
		{"a gateway, an enrollment token", "gw-1", cluster.JoinRoleIngress, false, func(r *cluster.APITokenWriteRequest) {
			r.Token.Role, r.Token.OwnerRef = controlplane.RoleEnrollment, ""
		}, false, "made on the cell only"},
		{"a gateway, an operator token's name", "gw-1", cluster.JoinRoleIngress, false, func(r *cluster.APITokenWriteRequest) {
			r.Token.Name = identitywire.OperatorTokenPrefix + "1"
		}, false, "operator tokens"},
		{"a gateway of a flat cluster, signed", "gw-1", cluster.JoinRoleIngress, true, nil, false, "serves the link"},
		{"a worker, signed", "wkr-1", cluster.JoinRoleWorker, false, nil, false, "is not a server"},
		{"a certificate with no role, signed", "old-1", "", false, nil, false, "is not a server"},
		{"a certificate that says server but is not one", "fake-1", cluster.JoinRoleServer, false, nil, false, "is not a server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			svc := service.New(config.Config{EnableCluster: true}, logger, nil, nil, nil, nil, nil, nil, nil)
			stub := &signedTokenCell{tokenFeedCluster: &tokenFeedCluster{Noop: cluster.NewNoop("srv", "http://srv", "")}, flat: tc.flat}
			svc.AttachCluster(stub)
			sink := &tokenAuditSink{}
			svc.UseAuditSinkForTest(sink)
			h := &handlers{deps: Deps{Service: svc, Logger: logger}}
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, cluster.PublicInternalAPITokenWritePath, strings.NewReader(tokenWriteBody(t, tc.change)))
			h.clusterInternalAPITokenWrite(rr, asRolePeer(req, tc.id, tc.role))
			if rr.Code != http.StatusOK {
				t.Fatalf("status %d %s", rr.Code, rr.Body.String())
			}
			if tc.taken {
				if stub.writes != 1 || strings.Contains(rr.Body.String(), `"code"`) {
					t.Fatalf("%d writes, body %s; want the write taken", stub.writes, rr.Body.String())
				}
				return
			}
			var out cluster.APITokenWriteResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if stub.writes != 0 || out.Code != "writer_refused" || !strings.Contains(out.Message, tc.why) {
				t.Fatalf("%d writes, answer %+v; want writer_refused naming %q", stub.writes, out, tc.why)
			}
			if len(sink.events) != 1 || sink.events[0].Result != "denied" || sink.events[0].Caller == nil || sink.events[0].Caller.ID != "node:"+tc.id {
				t.Fatalf("the refusal is not on the record: %+v", sink.events)
			}
		})
	}
}
