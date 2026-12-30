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
	const key, rotate, ack = "/v1/cluster/gateway-signer/approval-key", "/v1/cluster/gateway-signer/approval-key/rotate", "/v1/cluster/gateway-signer/reset/ack"
	const floor, reset = "/v1/identity/floor", "/v1/identity/floor/reset"
	const resetBody = `{"from":"2:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","to":"1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ticket":"INC-1"}`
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
		{"a customer, ack", controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}}, http.MethodPost, ack, `{"generation":8}`, http.StatusForbidden},
		{"a fleet admin, ack", controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin}, http.MethodPost, ack, `{"generation":8}`, http.StatusForbidden},
		{"the operator off a gateway, ack", controlplane.OperatorAccess(), http.MethodPost, ack, `{"generation":8}`, http.StatusConflict},
		{"the operator, ack not JSON", controlplane.OperatorAccess(), http.MethodPost, ack, `{`, http.StatusBadRequest},
		// The identity floor (#2228): the node's operator only.
		{"a customer, floor", controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}}, http.MethodGet, floor, "", http.StatusForbidden},
		{"a customer, floor reset", controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}}, http.MethodPost, reset, resetBody, http.StatusForbidden},
		{"a fleet admin, floor", controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin}, http.MethodGet, floor, "", http.StatusForbidden},
		{"a fleet admin, floor reset", controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin}, http.MethodPost, reset, resetBody, http.StatusForbidden},
		{"the operator off a remote cell, floor", controlplane.OperatorAccess(), http.MethodGet, floor, "", http.StatusConflict},
		{"the operator off a remote cell, floor reset", controlplane.OperatorAccess(), http.MethodPost, reset, resetBody, http.StatusConflict},
		{"the operator, floor reset with no ticket", controlplane.OperatorAccess(), http.MethodPost, reset, strings.Replace(resetBody, "INC-1", "", 1), http.StatusBadRequest},
		{"the operator, floor reset not JSON", controlplane.OperatorAccess(), http.MethodPost, reset, `{`, http.StatusBadRequest},
		// The command-call gates (#2691): the node's operator only.
		{"a customer, gates", controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}}, http.MethodGet, "/v1/action-log/command-gates", "", http.StatusForbidden},
		{"a fleet admin, gate lower", controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin}, http.MethodPost, "/v1/action-log/command-gates/lower", `{"gate":"CommandCallsStamped","ticket":"CHG-1"}`, http.StatusForbidden},
		{"the operator off a remote cell, gates", controlplane.OperatorAccess(), http.MethodGet, "/v1/action-log/command-gates", "", http.StatusConflict},
		{"the operator off a remote cell, gate lower", controlplane.OperatorAccess(), http.MethodPost, "/v1/action-log/command-gates/lower", `{"gate":"CommandCallsStamped","ticket":"CHG-1"}`, http.StatusConflict},
		{"the operator, gate lower not JSON", controlplane.OperatorAccess(), http.MethodPost, "/v1/action-log/command-gates/lower", `{`, http.StatusBadRequest},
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

// On a signer gateway with no reset pending, the read shows none, an ack
// that names no reset is a 400, and an ack that names one clears nothing
// (200, not acked): a retry after the reset was cleared is not an error.
// (The service test covers a pending reset.)
func TestGatewaySignerResetAckAtASignerGateway(t *testing.T) {
	h := signerGatewayHandlers(t, true)
	op := func(r *http.Request) *http.Request {
		return r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.OperatorAccess()))
	}
	rr := httptest.NewRecorder()
	h.gatewayApprovalKey(rr, op(httptest.NewRequest(http.MethodGet, "/v1/cluster/gateway-signer/approval-key", nil)))
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "reset_pending") {
		t.Fatalf("the read: %d %s", rr.Code, rr.Body.String())
	}
	for _, tc := range []struct {
		body string
		code int
		want string
	}{
		{`{}`, http.StatusBadRequest, "generation must name the reset"},
		{`{"generation":8}`, http.StatusOK, `"acked":false,"reset_pending":0`},
	} {
		rr := httptest.NewRecorder()
		h.ackGatewaySignerReset(rr, op(httptest.NewRequest(http.MethodPost, "/v1/cluster/gateway-signer/reset/ack", strings.NewReader(tc.body))))
		if rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.want) {
			t.Errorf("%s: %d %s", tc.body, rr.Code, rr.Body.String())
		}
	}
}
