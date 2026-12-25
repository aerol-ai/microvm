package v1

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The approval key routes reach the service as the caller: a customer
// without fleet.admin stops at the route, a fleet admin that is not the
// node's operator at the service (403), and the operator on a node that
// is not a signer gateway gets 409. A body that is not JSON is a 400 before
// the service. (The service test covers a signer gateway.)
func TestGatewayApprovalKeyRoutes(t *testing.T) {
	svc := service.New(config.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
	as := func(a controlplane.Access) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(controlplane.ContextWithAccess(r.Context(), a)))
			})
		}
	}
	const key, rotate = "/v1/cluster/gateway-signer/approval-key", "/v1/cluster/gateway-signer/approval-key/rotate"
	for _, tc := range []struct {
		name         string
		access       controlplane.Access
		method, path string
		body         string
		want         int
	}{
		{"a customer, read", controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}}, http.MethodGet, key, "", http.StatusForbidden},
		{"a customer, rotate", controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}}, http.MethodPost, rotate, `{"if_current":"1"}`, http.StatusForbidden},
		{"a fleet admin, read", controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin}, http.MethodGet, key, "", http.StatusForbidden},
		{"a fleet admin, rotate", controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin}, http.MethodPost, rotate, `{"if_current":"1"}`, http.StatusForbidden},
		{"the operator off a gateway, read", controlplane.OperatorAccess(), http.MethodGet, key, "", http.StatusConflict},
		{"the operator off a gateway, rotate", controlplane.OperatorAccess(), http.MethodPost, rotate, `{"if_current":"1"}`, http.StatusConflict},
		{"the operator, not JSON", controlplane.OperatorAccess(), http.MethodPost, rotate, `{`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			RegisterRoutes(mux, Deps{Service: svc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Auth: as(tc.access)})
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
			if rr.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}

// On a signer gateway the operator reads the key, and a rotate that names
// it answers the new key and the one it replaced.
func TestGatewayApprovalKeyAtASignerGateway(t *testing.T) {
	h := signerGatewayHandlers(t, true)
	op := func(r *http.Request) *http.Request {
		return r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.OperatorAccess()))
	}
	rr := httptest.NewRecorder()
	h.gatewayApprovalKey(rr, op(httptest.NewRequest(http.MethodGet, "/v1/cluster/gateway-signer/approval-key", nil)))
	var cur models.GatewayApprovalKey
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &cur) != nil || cur.KeyID == "" {
		t.Fatalf("the read: %d %s", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	h.rotateGatewayApprovalKey(rr, op(httptest.NewRequest(http.MethodPost, "/v1/cluster/gateway-signer/approval-key/rotate", strings.NewReader(`{"if_current":"`+cur.KeyID+`"}`))))
	var out models.GatewayApprovalKey
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &out) != nil || !out.Rotated || out.PreviousKeyID != cur.KeyID || out.KeyID == cur.KeyID {
		t.Fatalf("the rotate: %d %s", rr.Code, rr.Body.String())
	}
}
