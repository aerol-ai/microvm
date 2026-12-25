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

// On a split cell a gateway writes the tokens it makes and its revokes,
// and nothing else (Phase 4i): a signed create, or a revoke that the
// server marks signed-only whatever the gateway sent; never the cell's
// own credentials, and only where the cell serves the link. Its role comes
// from its certificate. A server writes as before, signed or not, and its
// revoke is not marked unless it forwards a gateway's; a worker and a
// certificate with no role or a false one write nothing.
func TestTokenWriteFromAGateway(t *testing.T) {
	unsigned := func(r *cluster.APITokenWriteRequest) { r.Token.Signed = nil }
	revoke := func(r *cluster.APITokenWriteRequest) { r.Delete, r.ID = true, "tok_aaaaaaaaaaaa" }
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
		{"a gateway, a revoke", "gw-1", cluster.JoinRoleIngress, false, revoke, true, ""},
		{"a server, a revoke", "srv-1", cluster.JoinRoleServer, false, revoke, true, ""},
		{"a server, a gateway's revoke it forwards", "srv-1", cluster.JoinRoleServer, false, func(r *cluster.APITokenWriteRequest) {
			revoke(r)
			r.SignedOnly = true
		}, true, ""},
		{"a gateway of a flat cluster, a revoke", "gw-1", cluster.JoinRoleIngress, true, revoke, false, "serves the link"},
		{"a worker, a revoke", "wkr-1", cluster.JoinRoleWorker, false, revoke, false, "is not a server"},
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
		{"a gateway, created_by over the bound", "gw-1", cluster.JoinRoleIngress, false, func(r *cluster.APITokenWriteRequest) {
			r.Token.CreatedBy = strings.Repeat("a", cluster.MaxSignedCreatedByLen+1)
		}, false, "created_by of 257 bytes"},
		{"a gateway, 900 KiB created_by with an escape and a bidi override", "gw-1", cluster.JoinRoleIngress, false, func(r *cluster.APITokenWriteRequest) {
			r.Token.CreatedBy = "\x1b[2J\u202e" + strings.Repeat("a", 900<<10)
		}, false, "created_by is not printable text by this build"},
		{"a gateway, created_by with an escape", "gw-1", cluster.JoinRoleIngress, false, func(r *cluster.APITokenWriteRequest) {
			r.Token.CreatedBy = "alice\x1b[2J"
		}, false, "created_by is not printable text by this build"},
		{"a gateway, created_by with a variation selector", "gw-1", cluster.JoinRoleIngress, false, func(r *cluster.APITokenWriteRequest) {
			r.Token.CreatedBy = "alice\ufe0f"
		}, false, "created_by is not printable text by this build"},
		{"a gateway, a Vietnamese created_by with an emoji", "gw-1", cluster.JoinRoleIngress, false, func(r *cluster.APITokenWriteRequest) {
			r.Token.CreatedBy = "oidc:corp:Nguyễn Văn An \U0001F600"
		}, true, ""},
		{"a server, a long created_by (the apply judges a signed one)", "srv-1", cluster.JoinRoleServer, false, func(r *cluster.APITokenWriteRequest) {
			r.Token.CreatedBy = strings.Repeat("a", cluster.MaxSignedCreatedByLen+1)
		}, true, ""},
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
				// A gateway's revoke is marked, and a server keeps the mark
				// of one it forwards; nothing else is.
				marked := stub.last.Delete && (tc.role == cluster.JoinRoleIngress || strings.Contains(tc.name, "forwards"))
				if stub.last.SignedOnly != marked {
					t.Fatalf("the write reached the cluster marked signed-only %v, want %v", stub.last.SignedOnly, marked)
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

// admittedRoleCell is a server whose admitted records give each node a
// role (cluster.PeerRoleReader), as a real server's FSM does.
type admittedRoleCell struct {
	*signedTokenCell
	admitted map[string]string
}

func (c *admittedRoleCell) PeerRoleFor(nodeID, _ string) string { return c.admitted[nodeID] }

// P3-18: the role is the admitted record's, never the certificate's alone.
// A certificate that says gateway, for a node the cell admitted as a
// worker, writes nothing; one that says worker, for a node admitted as a
// gateway, writes its signed create.
func TestTokenWriteRoleFromTheAdmittedRecord(t *testing.T) {
	for _, tc := range []struct {
		name           string
		cert, admitted string
		taken          bool
	}{
		{"a gateway certificate, admitted as a worker", cluster.JoinRoleIngress, cluster.JoinRoleWorker, false},
		{"a worker certificate, admitted as a gateway", cluster.JoinRoleWorker, cluster.JoinRoleIngress, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			svc := service.New(config.Config{EnableCluster: true}, logger, nil, nil, nil, nil, nil, nil, nil)
			stub := &admittedRoleCell{
				signedTokenCell: &signedTokenCell{tokenFeedCluster: &tokenFeedCluster{Noop: cluster.NewNoop("srv", "http://srv", "")}},
				admitted:        map[string]string{"node-1": tc.admitted},
			}
			svc.AttachCluster(stub)
			svc.UseAuditSinkForTest(&tokenAuditSink{})
			h := &handlers{deps: Deps{Service: svc, Logger: logger}}
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, cluster.PublicInternalAPITokenWritePath, strings.NewReader(tokenWriteBody(t, nil)))
			h.clusterInternalAPITokenWrite(rr, asRolePeer(req, "node-1", tc.cert))
			if got := stub.writes == 1; rr.Code != http.StatusOK || got != tc.taken {
				t.Fatalf("status %d, written %v, body %s; want written %v", rr.Code, got, rr.Body.String(), tc.taken)
			}
		})
	}
}
